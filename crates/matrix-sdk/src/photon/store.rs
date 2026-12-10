//! Persistence for room DAGs: the photon tables of the event cache store,
//! with event contents kept as ordinary cached events.
//!
//! [`Photon::with_dag`] runs a closure on a room's [`RoomDag`] working set,
//! loading from the store whatever the closure turns out to need and saving
//! what it changed. The other functions here (what a peer lacks, ancestor
//! tests, history samples) walk the store's records directly, without
//! loading the DAG.

use std::collections::{BTreeMap, HashMap, HashSet};

use matrix_sdk_base::{
    cross_process_lock::MappedCrossProcessLockState,
    deserialized_responses::TimelineEvent,
    event_cache::store::{
        EventCacheStoreLockGuard,
        photon::{PhotonEvent, PhotonEventRange},
    },
};
use ruma::{MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedUserId, RoomId, serde::Raw};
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

    /// Store a DAG built in memory (a room we created or were invited to),
    /// replacing any we had for the room.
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
                TimelineEvent::from_plaintext(pdu.to_sync_event_with(None, dag.prev_content(pdu)))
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

fn store_error(error: matrix_sdk_base::event_cache::store::EventCacheStoreError) -> Error {
    Error::Sdk(error.into())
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
