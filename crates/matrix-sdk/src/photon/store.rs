//! Persistence for room DAGs: the photon tables of the event cache store,
//! with event contents kept as ordinary cached events.
//!
//! [`Photon::with_dag`] runs a closure on a room's [`RoomDag`] working set,
//! loading from the store whatever the closure turns out to need and saving
//! what it changed. The other functions here (what a peer lacks, ancestor
//! tests, history samples) walk the store's records directly, without
//! loading the DAG.

use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};

use matrix_sdk_base::{
    cross_process_lock::MappedCrossProcessLockState,
    deserialized_responses::TimelineEvent,
    event_cache::store::{
        EventCacheStoreLockGuard,
        photon::{PhotonEvent, PhotonEventRange, PhotonStateRow},
    },
};
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedUserId, RoomId, UserId,
    events::room::member::MembershipState, serde::Raw,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use tracing::{debug, warn};

use super::{
    Error, Photon, Result,
    dag::{DagError, Need, RoomDag},
    event::{Pdu, PduWire},
};

/// How many times [`Photon::with_dag`] loads and retries before giving up.
const MAX_LOADS: usize = 1000;

/// How many records a [`Walk`] reads ahead at a time.
const READ_AHEAD: usize = 64;

/// How far back [`Photon::history_sample`] reaches.
const HISTORY_SAMPLE: usize = 256;

/// How many event contents [`Photon::events_for`] loads at a time.
const LOAD_BATCH: usize = 16;

impl Photon {
    pub(super) async fn store(&self) -> Result<EventCacheStoreLockGuard> {
        match self.client.event_cache_store().lock().await.map_err(crate::Error::from)? {
            MappedCrossProcessLockState::Clean(store)
            | MappedCrossProcessLockState::Dirty(store) => Ok(store),
        }
    }

    /// Run `f` on the room's DAG and save what it changed. Whenever `f`
    /// fails with a [`DagError::Need`], what it needs is loaded and `f` is
    /// run again, so `f` must be safe to repeat and must pass a `Need` on
    /// rather than handle it. Returns `None` if we don't have the room.
    pub(crate) async fn with_dag<R>(
        &self,
        room_id: &RoomId,
        mut f: impl FnMut(&mut RoomDag) -> Result<R>,
    ) -> Result<Option<R>> {
        let mut dags = self.state().dags.lock().await;
        if !dags.contains_key(room_id) {
            let Some(value) =
                self.store().await?.photon_room(room_id).await.map_err(store_error)?
            else {
                return Ok(None);
            };
            dags.insert(room_id.to_owned(), RoomDag::load(room_id.to_owned(), &value)?);
        }
        let dag = dags.get_mut(room_id).expect("just loaded");
        dag.begin();
        for _ in 0..MAX_LOADS {
            let result = f(dag);
            // Save before loading anything: loads read the store, so it must
            // hold every change made so far.
            if let Err(error) = self.save(dag).await {
                // The working set is now ahead of the store. Drop it, so
                // that the next use loads the room from the store again.
                dags.remove(room_id);
                return Err(error);
            }
            match result {
                Err(Error::Dag(DagError::Need(need))) => self.fill(dag, need).await?,
                result => {
                    dag.trim();
                    return result.map(Some);
                }
            }
        }
        dags.remove(room_id);
        Err(Error::Stuck)
    }

    /// Move the room's seal (see [`RoomDag::move_seal`]). If that changes
    /// whether any event counts, rebuild the room from every event it holds
    /// and show the state that results.
    // Shortcut: a full rebuild per change in what counts; recompute from the
    // earliest changed event if rooms grow to where this shows.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn seal_at(&self, room_id: &RoomId, seal: Vec<OwnedEventId>) -> Result<()> {
        let Some(reseal) =
            self.with_dag(room_id, |dag| Ok(dag.move_seal(seal.clone())?)).await?.flatten()
        else {
            return Ok(());
        };
        tracing::info!(%room_id, "photon: the seal moved; rebuilding the room");
        let Some(wires) = self
            .with_dag(room_id, |dag| {
                Ok(dag.all_events()?.into_iter().map(|p| p.wire.clone()).collect::<Vec<_>>())
            })
            .await?
        else {
            return Ok(());
        };
        let (dag, leftovers) = RoomDag::rebuild_sealed(wires, seal, reseal)?;
        if !leftovers.is_empty() {
            warn!(%room_id, count = leftovers.len(), "photon: events left over by the rebuild");
        }
        self.insert_dag(dag).await?;
        self.show_state(room_id).await
    }

    /// Store a DAG built in memory (a room we created, were invited to, or
    /// rebuilt), replacing any we had for the room.
    pub(crate) async fn insert_dag(&self, mut dag: RoomDag) -> Result<()> {
        let room_id = dag.room_id().to_owned();
        // No event is signed in a room created without member keys, so
        // anyone who can reach us could have fabricated it.
        if self.require_cross_signed() && !dag.strict() {
            return Err(Error::NotAuthorized(format!("{room_id} has no member keys")));
        }
        let mut dags = self.state().dags.lock().await;
        dags.remove(&room_id);
        self.store().await?.photon_remove_room(&room_id).await.map_err(store_error)?;
        self.save(&mut dag).await?;
        dag.trim();
        dags.insert(room_id, dag);
        Ok(())
    }

    /// Drop a room we left and forget: the copy in memory with the stored
    /// one. (Left in memory, a later invite was merged into it and only
    /// what the invite added was stored: a room with no create event at
    /// the next start.)
    pub(crate) async fn forget_dag(&self, room_id: &RoomId) -> Result<()> {
        let mut dags = self.state().dags.lock().await;
        dags.remove(room_id);
        self.store().await?.photon_remove_room(room_id).await.map_err(store_error)
    }

    /// Drop the copy of a room held in memory, as a restart does.
    #[cfg(any(test, feature = "testing"))]
    pub async fn unload_for_testing(&self, room_id: &RoomId) {
        self.state().dags.lock().await.remove(room_id);
    }

    /// Write the DAG's unsaved changes and the new events' contents, in one
    /// transaction.
    async fn save(&self, dag: &mut RoomDag) -> Result<()> {
        let Some((mut changes, pdus)) = dag.take_changes() else { return Ok(()) };
        let store = self.store().await?;
        let started = ruma::time::Instant::now();
        let count = pdus.len();
        changes.contents = pdus
            .iter()
            .map(|pdu| {
                let epoch = self.state().epoch_of(&pdu.event_id);
                TimelineEvent::from_plaintext(pdu.to_sync_event_with(
                    None,
                    epoch.as_deref(),
                    dag.prev_content(pdu),
                ))
            })
            .collect();
        store.photon_save(dag.room_id(), changes).await.map_err(store_error)?;
        let ms = started.elapsed().as_millis();
        if ms > 20 {
            debug!(count, ms, "photon: slow save");
        }
        Ok(())
    }

    /// Load what the DAG asked for from the store.
    async fn fill(&self, dag: &mut RoomDag, need: Need) -> Result<()> {
        let store = self.store().await?;
        let room_id = dag.room_id().to_owned();
        match need {
            Need::Events(ids) => {
                let found = load(&store, &room_id, &ids).await?;
                dag.loaded_events(&ids, found);
            }
            Need::AuthChain(seeds) => {
                // Walk the records, which carry `auth_events`, then load the
                // contents in one go.
                let mut seen: HashSet<OwnedEventId> = seeds.iter().cloned().collect();
                let (mut frontier, mut unloaded) = (seeds, Vec::new());
                while !frontier.is_empty() {
                    let mut next = Vec::new();
                    let mut ask = Vec::new();
                    for id in frontier {
                        match dag.loaded_auth_events(&id) {
                            Some(auth) => next.extend(auth.iter().cloned()),
                            None => ask.push(id),
                        }
                    }
                    for record in records(&store, &room_id, &ask).await? {
                        next.extend(record.auth_events);
                    }
                    unloaded.extend(ask);
                    frontier = next.into_iter().filter(|id| seen.insert(id.clone())).collect();
                }
                let found = load(&store, &room_id, &unloaded).await?;
                dag.loaded_events(&unloaded, found);
            }
            Need::StateAfter(id) => {
                let time = dag.loaded_time(&id).expect("looked up before its state").to_owned();
                let rows = store.photon_state_at(&room_id, &time).await.map_err(store_error)?;
                dag.loaded_state_after(id, rows);
            }
            Need::After(after) => {
                let range = PhotonEventRange {
                    after: after.clone(),
                    limit: usize::MAX,
                    ..Default::default()
                };
                let events =
                    store.photon_event_range(&room_id, range).await.map_err(store_error)?;
                dag.loaded_times(after, events);
            }
            Need::RowsAt(time) => {
                let rows = store.photon_state_at(&room_id, &time).await.map_err(store_error)?;
                dag.loaded_rows_at(time, rows);
            }
            Need::Open => {
                // No row ends after the last time, so those live then are
                // the open ones.
                let rows = match dag.last_time() {
                    Some(time) => {
                        store.photon_state_at(&room_id, &time).await.map_err(store_error)?
                    }
                    None => Vec::new(),
                };
                dag.loaded_open(rows);
            }
        }
        Ok(())
    }

    /// The events to send a peer that asks for `want`: those events and
    /// their ancestors, latest first, leaving out `have` and its ancestors
    /// (except for events in `want` itself) and anything in `parked` (which
    /// the peer already holds without having accepted it). The result is
    /// split into at most `max_chunks` chunks of at most `max_bytes` of JSON
    /// each (but at least one event each); the flag says whether that limit
    /// cut the walk short.
    ///
    /// If `reader` is given, only events that user is entitled to read are
    /// included: every commit ([`is_commit`]), every state event (an invitee is sent the whole state DAG
    /// anyway, and a commit's parents may include joins concurrent with the
    /// reader's invite), and messages sent while the reader was joined or
    /// invited. Without this filter any current member could fetch the
    /// room's earlier history in plaintext, which would defeat MLS forward
    /// secrecy.
    ///
    /// Where the reader's member event names a shared leaf, messages are
    /// theirs to read only from where a member event of theirs first named
    /// a leaf of the same line (`identity::line_in`): a leaf a recovery
    /// put in place of another is given nothing from before it, so the
    /// recovery key alone opens no history (`docs/hadron/INVARIANTS.md`
    /// S21). A member event that names no leaf (an invite by someone who
    /// knew none) is not held to this.
    pub(crate) async fn events_for(
        &self,
        room_id: &RoomId,
        want: &[OwnedEventId],
        have: &[OwnedEventId],
        parked: &[OwnedEventId],
        max_bytes: usize,
        max_chunks: usize,
        reader: Option<&UserId>,
    ) -> Result<(Vec<Vec<PduWire>>, bool)> {
        // The line of the leaf the reader's member event names now.
        let line = match reader {
            Some(user) => self
                .with_dag(room_id, |dag| {
                    let state = dag.current_state()?;
                    let Some(id) = state.get(&("m.room.member".to_owned(), user.to_string()))
                    else {
                        return Ok(None);
                    };
                    Ok(dag.get(id)?.and_then(|pdu| super::identity::line_in(&pdu)))
                })
                .await?
                .flatten(),
            None => None,
        };
        let store = self.store().await?;
        // The reader's membership row covering the last event visited, and
        // whether that membership may read.
        // Shortcut: one lookup per event outside any row; index the rows
        // by slot if that shows up.
        let mut row: Option<(PhotonStateRow, bool)> = None;
        let parked: HashSet<_> = parked.iter().collect();
        let mut walk = Walk::default();
        walk.known.extend(have.iter().cloned());
        walk.wanted.extend(want.iter().cloned());
        let start: Vec<_> = want.iter().chain(have).cloned().collect();
        walk.start(&store, room_id, &start).await?;
        let lacked: Vec<_> = want.iter().filter(|id| !walk.records.contains_key(*id)).collect();
        if !lacked.is_empty() {
            tracing::debug!(%room_id, ?lacked, "photon trace: wanted events we do not hold");
        }
        let (mut chunks, mut out, mut size, mut batch) = (Vec::new(), Vec::new(), 0, Vec::new());
        // Events asked for by id that the rows say the reader may not
        // read: sent all the same if they turn out to be commits.
        let mut unreadable: HashSet<OwnedEventId> = HashSet::new();
        // The walk is done once every event left in the heap is known to
        // the peer.
        loop {
            let done = !walk.heap.iter().any(|(_, id)| !walk.known.contains(id));
            if batch.len() >= LOAD_BATCH || (done && !batch.is_empty()) {
                for (pdu, _) in load(&store, room_id, &std::mem::take(&mut batch)).await? {
                    if unreadable.contains(&pdu.event_id) && !is_commit(&pdu) {
                        continue;
                    }
                    let len = serde_json::to_vec(&pdu.wire).map_or(0, |v| v.len());
                    if size + len > max_bytes && !out.is_empty() {
                        chunks.push(std::mem::take(&mut out));
                        if chunks.len() == max_chunks {
                            return Ok((chunks, true));
                        }
                        size = 0;
                    }
                    size += len;
                    out.push(pdu.wire);
                }
            }
            if done {
                chunks.extend((!out.is_empty()).then_some(out));
                return Ok((chunks, false));
            }
            let record = walk.pop().expect("not empty");
            let known = walk.known.contains(&record.event_id);
            let readable = match reader {
                None => true,
                Some(_) if record.state => true,
                Some(user) => {
                    if !row.as_ref().is_some_and(|(r, _)| r.covers(&record.time)) {
                        row = membership_at(&store, room_id, user, &record.time, line.as_deref())
                            .await?;
                    }
                    row.as_ref().is_some_and(|(_, may)| *may)
                }
            };
            // Of what the rows say the reader may not read, only what it
            // asked for by id is looked at: a commit it lacks is one it
            // parks events on, and asks for by id next.
            let asked = !readable && walk.wanted.contains(&record.event_id);
            if !known && (readable || asked) && !parked.contains(&record.event_id) {
                if asked {
                    unreadable.insert(record.event_id.clone());
                }
                batch.push(record.event_id.clone());
            }
            walk.expand(&store, room_id, &record, known).await?;
        }
    }

    /// Every event of the room's DAG in its wire form, in canonical order,
    /// and the current state it resolves to, as JSON. A debugging aid: the
    /// export can be replayed offline with `RoomDag::from_wires`.
    pub async fn export_room(&self, room_id: &RoomId) -> Result<serde_json::Value> {
        self.with_dag(room_id, |dag| {
            let all = dag.all_events()?;
            // Wires carry no event id (it is the reference hash); list them
            // beside, in the same order, for tooling that draws the DAG.
            let event_ids: Vec<_> = all.iter().map(|p| p.event_id.clone()).collect();
            let events: Vec<_> = all.into_iter().map(|p| p.wire.clone()).collect();
            let mut state: Vec<_> = dag
                .current_state()?
                .iter()
                .map(|((t, k), id)| (t.clone(), k.clone(), id.clone()))
                .collect();
            state.sort();
            Ok(serde_json::json!({ "room_id": room_id, "events": events, "event_ids": event_ids, "state": state }))
        })
        .await?
        .ok_or_else(|| Error::UnknownRoom(room_id.to_owned()))
    }

    /// Which of `among` are `from` or its ancestors.
    pub(crate) async fn ancestors_among(
        &self,
        room_id: &RoomId,
        from: &EventId,
        among: &[OwnedEventId],
    ) -> Result<HashSet<OwnedEventId>> {
        let store = self.store().await?;
        let targets = records(&store, room_id, among).await?;
        let Some(floor) = targets.iter().map(|r| r.time.clone()).min() else {
            return Ok(HashSet::new());
        };
        let targets: HashSet<_> = targets.into_iter().map(|r| r.event_id).collect();
        let mut walk = Walk::default();
        walk.start(&store, room_id, &[from.to_owned()]).await?;
        let mut found = HashSet::new();
        while let Some(record) = walk.pop() {
            // Ancestors sort earlier, so nothing below the floor can be one
            // of `among`.
            if record.time < floor {
                break;
            }
            if targets.contains(&record.event_id) {
                found.insert(record.event_id.clone());
            }
            walk.expand(&store, room_id, &record, false).await?;
        }
        Ok(found)
    }

    /// The live events at exponentially growing distances back from the
    /// latest (the 1st, 2nd, 4th, 8th, ... up to [`HISTORY_SAMPLE`]). Sent
    /// along with our heads as a `have`, so that a peer that does not hold
    /// our heads can still find where our histories meet.
    pub(crate) async fn history_sample(&self, room_id: &RoomId) -> Result<Vec<OwnedEventId>> {
        let store = self.store().await?;
        let range =
            PhotonEventRange { descending: true, limit: HISTORY_SAMPLE, ..Default::default() };
        let recent = store.photon_event_range(room_id, range).await.map_err(store_error)?;
        let live: Vec<_> = recent.into_iter().filter(|r| !r.rejected && !r.soft_failed).collect();
        Ok((0..)
            .map(|k| (1usize << k) - 1)
            .take_while(|&i| i < live.len())
            .map(|i| live[i].event_id.clone())
            .collect())
    }

    /// The room's accepted state events in canonical order: its state DAG.
    pub(crate) async fn state_wires(&self, room_id: &RoomId) -> Result<Vec<PduWire>> {
        let store = self.store().await?;
        let range =
            PhotonEventRange { accepted_state_only: true, limit: usize::MAX, ..Default::default() };
        let ids: Vec<_> = store
            .photon_event_range(room_id, range)
            .await
            .map_err(store_error)?
            .into_iter()
            .map(|r| r.event_id)
            .collect();
        Ok(load(&store, room_id, &ids).await?.into_iter().map(|(pdu, _)| pdu.wire).collect())
    }
}

/// A walk back through a room's records, latest first. An event's
/// descendants sort after it, so by the time the walk reaches an event it
/// has followed every path to it. Records are read from the store a page
/// at a time going back from the walk's start, since most parents sort
/// just before their children.
#[derive(Default)]
struct Walk {
    heap: BinaryHeap<(String, OwnedEventId)>,
    records: HashMap<OwnedEventId, PhotonEvent>,
    queued: HashSet<OwnedEventId>,
    /// The events the peer has: its `have` and their ancestors.
    known: HashSet<OwnedEventId>,
    /// The events the peer asked for by id. These are never marked known:
    /// the peer's `have` may include events whose ancestors it does not hold
    /// (still in flight from others, or accepted with gaps).
    wanted: HashSet<OwnedEventId>,
    /// Records read ahead: every one from `floor` up to the start.
    ahead: HashMap<OwnedEventId, PhotonEvent>,
    floor: Option<String>,
    exhausted: bool,
}

impl Walk {
    async fn start(
        &mut self,
        store: &EventCacheStoreLockGuard,
        room_id: &RoomId,
        ids: &[OwnedEventId],
    ) -> Result<()> {
        let found = records(store, room_id, ids).await?;
        self.queued.extend(ids.iter().cloned());
        self.floor = found.iter().map(|r| r.time.clone()).max();
        self.exhausted = self.floor.is_none();
        self.push(found);
        Ok(())
    }

    fn push(&mut self, records: Vec<PhotonEvent>) {
        for record in records {
            if self.records.contains_key(&record.event_id) {
                continue;
            }
            self.heap.push((record.time.clone(), record.event_id.clone()));
            self.records.insert(record.event_id.clone(), record);
        }
    }

    fn pop(&mut self) -> Option<PhotonEvent> {
        let (_, id) = self.heap.pop()?;
        self.records.remove(&id)
    }

    /// Queue the parents of `record` not seen yet; if it's `known`, so are
    /// they.
    async fn expand(
        &mut self,
        store: &EventCacheStoreLockGuard,
        room_id: &RoomId,
        record: &PhotonEvent,
        known: bool,
    ) -> Result<()> {
        let parents: Vec<_> =
            record.prev_events.iter().chain(&record.prev_state_events).cloned().collect();
        if known {
            self.known.extend(parents.iter().filter(|id| !self.wanted.contains(*id)).cloned());
        }
        let new: Vec<_> = parents.into_iter().filter(|id| self.queued.insert(id.clone())).collect();
        // Read another page only for a missing `prev_event`: those sort
        // just before the event, while a `prev_state_event` may be far back
        // and is fetched by id below.
        if record.prev_events.iter().any(|id| new.contains(id) && !self.ahead.contains_key(id))
            && !self.exhausted
            && let Some(floor) = self.floor.clone()
        {
            let range = PhotonEventRange {
                before: Some(floor),
                descending: true,
                limit: READ_AHEAD,
                ..Default::default()
            };
            let page = store.photon_event_range(room_id, range).await.map_err(store_error)?;
            self.exhausted = page.len() < READ_AHEAD;
            if let Some(last) = page.last() {
                self.floor = Some(last.time.clone());
            }
            self.ahead.extend(page.into_iter().map(|r| (r.event_id.clone(), r)));
        }
        let (mut found, mut missing) = (Vec::new(), Vec::new());
        for id in new {
            match self.ahead.remove(&id) {
                Some(record) => found.push(record),
                // Older than the page, or sorting above the start (a late
                // parent).
                None => missing.push(id),
            }
        }
        found.extend(records(store, room_id, &missing).await?);
        self.push(found);
        Ok(())
    }
}

fn store_error(error: matrix_sdk_base::event_cache::store::EventCacheStoreError) -> Error {
    Error::Sdk(error.into())
}

/// Whether `pdu` is a group's commit. A member needs every commit to
/// follow the group, as it needs the room's state, and a commit says no
/// more of the room than state does: its payload is for whoever holds the
/// epoch it was made on. The rows cannot say who may read one: they give
/// the state after the last state event before it on any fork, which for
/// a commit that joins forks is one fork's, and may lack a member the
/// commit's own state has.
// ponytail: only a commit asked for by id is sent this way (its type is
// not in the event's record, so it is loaded to see), which costs a round
// of repair per commit in a chain; keep the type in the record to send
// the chain at once.
fn is_commit(pdu: &Pdu) -> bool {
    #[cfg(feature = "experimental-fermion")]
    return pdu.wire.event_type == super::fermion::arbiter::COMMIT_TYPE;
    #[cfg(not(feature = "experimental-fermion"))]
    return {
        let _ = pdu;
        false
    };
}

/// `user`'s membership row live at `time`, and whether it was joined or
/// invited then, by a leaf of `line` if it names a leaf and a line is given.
async fn membership_at(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    user: &UserId,
    time: &str,
    line: Option<&str>,
) -> Result<Option<(PhotonStateRow, bool)>> {
    let rows = store.photon_state_at(room_id, time).await.map_err(store_error)?;
    let Some(row) =
        rows.into_iter().find(|r| r.event_type == "m.room.member" && r.state_key == user.as_str())
    else {
        return Ok(None);
    };
    let may = load(store, room_id, std::slice::from_ref(&row.event_id))
        .await?
        .into_iter()
        .next()
        .is_some_and(|(pdu, _)| {
            matches!(
                super::membership_of(&pdu.wire.content),
                Some(MembershipState::Join | MembershipState::Invite)
            ) && line.is_none_or(|line| {
                super::identity::line_in(&pdu).is_none_or(|theirs| theirs == line)
            })
        });
    Ok(Some((row, may)))
}

async fn records(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    ids: &[OwnedEventId],
) -> Result<Vec<PhotonEvent>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    store.photon_events(room_id, ids).await.map_err(store_error)
}

/// The fields read back from an event in the event cache, which keeps it
/// in its sync form.
#[derive(Deserialize)]
struct Cached {
    #[serde(rename = "type")]
    event_type: String,
    content: Box<RawValue>,
    state_key: Option<String>,
    sender: OwnedUserId,
    origin_server_ts: MilliSecondsSinceUnixEpoch,
    #[serde(default)]
    hashes: Option<super::event::Hashes>,
    #[serde(default)]
    signatures: Option<BTreeMap<String, BTreeMap<String, String>>>,
    #[serde(default)]
    unsigned: CachedUnsigned,
}

/// The original fields of an event whose member ids were replaced with
/// aliases before it was cached (see `identity::alias_event`).
#[derive(Default, Deserialize)]
struct CachedUnsigned {
    #[serde(default, rename = "photon_canonical")]
    canonical: super::identity::Canonical,
}

/// The events among `ids` that the room has, in the order of `ids`, with
/// their times. Each is rebuilt from its DAG record and its cached content.
async fn load(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    ids: &[OwnedEventId],
) -> Result<Vec<(Pdu, String)>> {
    let mut records: HashMap<_, _> =
        records(store, room_id, ids).await?.into_iter().map(|r| (r.event_id.clone(), r)).collect();
    let found: Vec<_> = records.keys().cloned().collect();
    let mut contents: HashMap<OwnedEventId, TimelineEvent> = if found.is_empty() {
        HashMap::new()
    } else {
        store
            .photon_find_events(room_id, &found)
            .await
            .map_err(store_error)?
            .into_iter()
            .filter_map(|event| Some((event.event_id()?.to_owned(), event)))
            .collect()
    };
    let mut out = Vec::with_capacity(records.len());
    for id in ids {
        let Some(record) = records.remove(id) else { continue };
        let Some(event) = contents.remove(id) else {
            warn!(%id, "photon: DAG record without content");
            continue;
        };
        match rebuild(room_id, record.clone(), event.raw()) {
            Ok(pdu) if pdu.event_id == *id => out.push((pdu, record.time)),
            other => warn!(%id, ?other, "photon: stored event doesn't rebuild"),
        }
    }
    Ok(out)
}

/// Rebuild an event from its DAG record and its cached sync form.
fn rebuild(
    room_id: &RoomId,
    record: PhotonEvent,
    raw: &Raw<ruma::events::AnySyncTimelineEvent>,
) -> Result<Pdu> {
    let cached: Cached = raw.deserialize_as_unchecked()?;
    let is_create = cached.event_type == "m.room.create";
    let canonical = cached.unsigned.canonical;
    let mut pdu = Pdu::from_wire(PduWire {
        event_type: cached.event_type,
        content: canonical.content.unwrap_or(cached.content),
        state_key: canonical.state_key.or(cached.state_key),
        sender: canonical.sender.unwrap_or(cached.sender),
        origin_server_ts: cached.origin_server_ts,
        room_id: (!is_create).then(|| room_id.to_owned()),
        prev_events: record.prev_events,
        prev_state_events: record.prev_state_events,
        hashes: cached.hashes,
        signatures: cached.signatures,
    })?;
    pdu.auth_events = record.auth_events;
    pdu.rejected = record.rejected;
    pdu.soft_failed = record.soft_failed;
    Ok(pdu)
}
