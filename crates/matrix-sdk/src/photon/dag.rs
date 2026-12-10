//! The room DAG a photon client keeps for each room.
//!
//! Every event carries `prev_events` (room DAG) and `prev_state_events`
//! (state DAG, MSC4242). The state before an event is the resolution of the
//! state after each of its `prev_state_events`; auth runs against that state
//! with neutrino's v12 rules (see [`super::neutrino`]). Nothing here is
//! transport-specific.
//!
//! The DAG itself lives in the event cache store (see
//! [`matrix_sdk_base::event_cache::store::photon`]): event contents as cached
//! events, links, verdicts and times as photon records, and the state history
//! as a temporal state table. A [`RoomDag`] is a synchronous working set over
//! it. Whatever it hasn't loaded it asks for with [`DagError::Need`]; the
//! caller loads that and retries (`store.rs`). Every lookup that can miss
//! comes before any mutation, so a retry is safe, and accepting an event is
//! idempotent. Changes accumulate until `RoomDag::take_changes`.
//!
//! Each event gets a *time* (see `photon/time.rs`) placing it in the room's
//! canonical order: a topological sort of `prev_events` and
//! `prev_state_events`, ties broken by `(origin_server_ts, event_id)`. A newly
//! accepted event has no descendants yet, so it is given a time between two
//! existing ones and no other event's time changes.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::Bound,
    sync::{Arc, Mutex},
};

use matrix_sdk_base::event_cache::store::photon::{PhotonChanges, PhotonEvent, PhotonStateRow};
use ruma::{EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, RoomId, UserId};

use super::{
    event::{Pdu, PduError, PduWire},
    identity,
    neutrino::{
        self, StateProvider, StateResError,
        auth_events::calculate_auth_events,
        auth_rules::check_auth_rules,
        state_res::{StateBeforeCache, state_at_heads},
        validate_pdu,
    },
    time,
};

/// Resolved room state: `(type, state_key) -> event id`.
pub type StateMap = neutrino::StateMap<OwnedEventId>;

type Slot = (String, String);

/// What happened to an event offered to [`RoomDag::accept`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Passed every check; it is part of the room's history and extremities.
    Accepted,
    /// A message authorised against its own state-before but not against the
    /// current state (e.g. from a user kicked since). Kept in the DAG for its
    /// descendants, but not shown, no part of the state and not an
    /// extremity.
    SoftFailed(String),
    /// Failed the shape checks, the MSC4242 reference checks or the auth
    /// rules. Kept only so descendants citing it can be rejected too.
    Rejected(String),
    /// Already known.
    Duplicate,
}

/// What a [`RoomDag`] needs loaded before it can answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Need {
    /// These events (any we don't hold are noted as unknown).
    Events(Vec<OwnedEventId>),
    /// The auth chains of these events.
    AuthChain(Vec<OwnedEventId>),
    /// The state after this accepted state event.
    StateAfter(OwnedEventId),
    /// The times of every event after this one (all events if `None`).
    After(Option<String>),
    /// The state rows live at this time.
    RowsAt(String),
    /// The state rows still open.
    Open,
}

/// Why an event could not even be evaluated.
#[derive(Debug, thiserror::Error)]
pub enum DagError {
    /// Some `prev_events` / `prev_state_events` are unknown; park and retry.
    #[error("missing parents: {0:?}")]
    MissingParents(Vec<OwnedEventId>),
    /// The event belongs to another room.
    #[error("event is for room {0}, not {1}")]
    WrongRoom(OwnedRoomId, OwnedRoomId),
    /// Malformed event.
    #[error(transparent)]
    Pdu(#[from] PduError),
    /// State resolution failed.
    #[error("state resolution failed: {0}")]
    StateRes(#[from] StateResError),
    /// Load this and try again.
    #[error("needs {0:?} loaded")]
    Need(Need),
    /// Not signed by its sender (see [`RoomDag::authentic`]). The event is
    /// dropped rather than kept as rejected: the event id does not cover
    /// the signature, so the genuine event has the same id and must still
    /// be accepted when it arrives.
    #[error("event {0} is not signed by its sender")]
    Unsigned(OwnedEventId),
}

#[derive(Clone, Debug)]
struct Node {
    pdu: Arc<Pdu>,
    time: String,
}

/// Whether `pdu` is a member event its sender wrote about themselves (a
/// join or a leave).
fn own_membership(pdu: &Pdu) -> bool {
    pdu.event_type == "m.room.member" && pdu.state_key.as_deref() == Some(pdu.sender.as_str())
}

/// Whether `pdu` commits to its content and is signed by the key that
/// `delegating` (member or create content) delegates for its sender.
fn signed(pdu: &Pdu, delegating: &str) -> bool {
    pdu.hashes.is_some()
        && identity::delegated_key(&pdu.sender, delegating).zip(pdu.signature()).is_some_and(
            |(key, signature)| identity::verifies(&key, pdu.event_id.as_str(), signature),
        )
}

/// An event's entry in the time index.
#[derive(Clone, Debug)]
struct Placed {
    key: (MilliSecondsSinceUnixEpoch, OwnedEventId),
    accepted_state: bool,
}

/// Where the [`StateProvider`] impl records the [`Need`] behind a failed
/// lookup, since neutrino's error type cannot carry it. A clone starts
/// empty.
#[derive(Debug, Default)]
struct Missed(Mutex<Option<Need>>);

impl Clone for Missed {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// A room's DAG, state and verdicts: the loaded part.
#[derive(Clone, Debug)]
pub struct RoomDag {
    room_id: OwnedRoomId,
    create_id: OwnedEventId,
    nodes: HashMap<OwnedEventId, Node>,
    /// Whether `nodes` holds every event (a DAG built in memory), so nothing
    /// needs loading.
    whole: bool,
    /// Ids the store doesn't have.
    absent: HashSet<OwnedEventId>,
    /// The state after accepted state events; neutrino's
    /// `StateProvider::state_after` fast path.
    state_after: HashMap<OwnedEventId, Arc<StateMap>>,
    event_extremities: BTreeSet<OwnedEventId>,
    state_extremities: BTreeSet<OwnedEventId>,
    current_state: Option<Arc<StateMap>>,
    /// A cache of [`identity::member_locators`], with the state it was
    /// computed from (compared by `Arc` identity), so that a lookup per
    /// member does not parse every member event again.
    pub(crate) locators: Option<(Arc<StateMap>, Arc<identity::MemberLocators>)>,
    /// Event times, complete above `complete_after` (entirely if `None`).
    by_time: BTreeMap<String, Placed>,
    complete_after: Option<String>,
    /// The state rows still open, by slot.
    open: Option<HashMap<Slot, PhotonStateRow>>,
    /// The state rows live at a time, for splicing in a late state event.
    rows_at: Option<(String, Vec<PhotonStateRow>)>,
    /// Every state row, by slot and start, while the DAG is `whole`.
    all_rows: Option<HashMap<(Slot, String), PhotonStateRow>>,
    missed: Missed,
    /// Unsaved changes.
    changes: PhotonChanges,
    /// Events added since [`Self::begin`], in order.
    fresh: Vec<OwnedEventId>,
    /// Whether the room's creator is a member key. If so, every sender must
    /// be a member key and sign its events (see [`Self::authentic`]).
    strict: bool,
}

impl StateProvider for RoomDag {
    fn get_event(&self, id: &EventId) -> Result<Option<Arc<Pdu>>, StateResError> {
        if let Some(node) = self.nodes.get(id) {
            return Ok(Some(node.pdu.clone()));
        }
        if self.whole || self.absent.contains(id) {
            return Ok(None);
        }
        Err(self.miss(Need::Events(vec![id.to_owned()])))
    }

    fn auth_chain(
        &self,
        seeds: &HashSet<OwnedEventId>,
    ) -> Result<HashSet<OwnedEventId>, StateResError> {
        let mut visited = HashSet::new();
        let mut stack: Vec<OwnedEventId> = seeds.iter().cloned().collect();
        while let Some(id) = stack.pop() {
            if !visited.insert(id.clone()) {
                continue;
            }
            let Some(node) = self.nodes.get(&id) else {
                if self.whole || self.absent.contains(&id) {
                    return Err(StateResError::MissingEvent(id));
                }
                return Err(self.miss(Need::AuthChain(seeds.iter().cloned().collect())));
            };
            stack.extend(node.pdu.auth_events.iter().filter(|p| !visited.contains(*p)).cloned());
        }
        Ok(visited)
    }

    fn state_after(&self, id: &EventId) -> Result<Option<StateMap>, StateResError> {
        if let Some(state) = self.state_after.get(id) {
            return Ok(Some((**state).clone()));
        }
        match self.get_event(id)? {
            Some(pdu) if pdu.is_state() && !pdu.rejected => {
                Err(self.miss(Need::StateAfter(id.to_owned())))
            }
            _ => Ok(None),
        }
    }
}

impl RoomDag {
    /// Start a room from its `m.room.create` event.
    pub fn new(create: Pdu) -> Result<Self, DagError> {
        if !create.is_create() {
            return Err(PduError::RoomId("first event must be m.room.create").into());
        }
        if let Err(reason) = validate_pdu(&create) {
            return Err(PduError::RoomId(Box::leak(reason.to_string().into_boxed_str())).into());
        }
        let create_id = create.event_id.clone();
        let time = time::between(None, None);
        let slot: Slot = ("m.room.create".to_owned(), String::new());
        let row = PhotonStateRow {
            event_type: slot.0.clone(),
            state_key: slot.1.clone(),
            event_id: create_id.clone(),
            start: time.clone(),
            end: None,
        };
        let mut dag = Self::empty(create.room_id(), create_id.clone(), None);
        dag.strict = identity::is_member_key(&create.sender);
        if dag.strict && !signed(&create, create.content.get()) {
            return Err(DagError::Unsigned(create_id));
        }
        dag.whole = true;
        dag.all_rows = Some(HashMap::new());
        dag.open = Some(HashMap::new());
        dag.apply_rows(vec![row]);
        dag.state_after.insert(create_id.clone(), Arc::new([(slot, create_id.clone())].into()));
        dag.event_extremities.insert(create_id.clone());
        dag.state_extremities.insert(create_id);
        dag.insert(create, time);
        Ok(dag)
    }

    fn empty(
        room_id: OwnedRoomId,
        create_id: OwnedEventId,
        complete_after: Option<String>,
    ) -> Self {
        Self {
            room_id,
            create_id,
            nodes: HashMap::new(),
            whole: false,
            absent: HashSet::new(),
            state_after: HashMap::new(),
            event_extremities: BTreeSet::new(),
            state_extremities: BTreeSet::new(),
            current_state: None,
            locators: None,
            by_time: BTreeMap::new(),
            complete_after,
            open: None,
            rows_at: None,
            all_rows: None,
            missed: Missed::default(),
            changes: PhotonChanges::default(),
            fresh: Vec::new(),
            strict: false,
        }
    }

    /// Build a DAG from events in any order (a peer's state bundle). Returns
    /// the DAG and the events whose `prev_state_events` never showed up.
    ///
    /// Unknown `prev_events` are tolerated: a bundle carries the complete
    /// state DAG but not necessarily the messages between state events
    /// (MSC4242), and the room DAG is only needed for ordering.
    pub fn from_wires(wires: Vec<PduWire>) -> Result<(Self, Vec<PduWire>), DagError> {
        let mut pdus = wires.into_iter().map(Pdu::from_wire).collect::<Result<Vec<_>, _>>()?;
        let Some(create_idx) = pdus.iter().position(Pdu::is_create) else {
            return Err(PduError::RoomId("no m.room.create in events").into());
        };
        let mut dag = Self::new(pdus.swap_remove(create_idx))?;
        let leftovers = dag.accept_all_inner(pdus, false)?;
        Ok((dag, leftovers.into_iter().map(|pdu| pdu.wire).collect()))
    }

    /// Accept events in any order, retrying ones whose parents arrive later.
    /// Returns the events still missing parents.
    pub fn accept_all(&mut self, pending: Vec<Pdu>) -> Result<Vec<Pdu>, DagError> {
        self.accept_all_inner(pending, true)
    }

    fn accept_all_inner(
        &mut self,
        mut pending: Vec<Pdu>,
        require_prev_events: bool,
    ) -> Result<Vec<Pdu>, DagError> {
        loop {
            let before = pending.len();
            let mut still = Vec::new();
            for pdu in pending {
                match self.accept_inner(pdu.clone(), require_prev_events) {
                    Err(DagError::MissingParents(_)) => still.push(pdu),
                    Err(need @ DagError::Need(_)) => return Err(need),
                    _ => {}
                }
            }
            pending = still;
            if pending.is_empty() || pending.len() == before {
                return Ok(pending);
            }
        }
    }

    /// [`Self::accept_all`], but tolerating unknown `prev_events`: for events
    /// whose message ancestors nobody could supply. Auth depends only on
    /// `prev_state_events` (MSC4242), so a gap costs only some precision in
    /// the canonical order.
    pub fn accept_all_with_gaps(&mut self, pending: Vec<Pdu>) -> Result<Vec<Pdu>, DagError> {
        self.accept_all_inner(pending, false)
    }

    /// The room id.
    pub fn room_id(&self) -> &RoomId {
        &self.room_id
    }

    /// The create event id.
    pub fn create_id(&self) -> &EventId {
        &self.create_id
    }

    /// For a member event, the content of the member event it replaced, if
    /// we hold it: the one of its auth events with the same type and state
    /// key. This becomes the sync event's `unsigned.prev_content`, which
    /// lets a client tell a kick from a leave. Other state events have no
    /// such auth event, and so get no `prev_content`.
    pub fn prev_content(&self, pdu: &Pdu) -> Option<&serde_json::value::RawValue> {
        pdu.wire.state_key.as_ref()?;
        // `auth_events` is filled in when the DAG accepts the event, so
        // prefer the DAG's copy: the caller's may be from before that.
        let auth =
            self.nodes.get(&pdu.event_id).map(|n| &n.pdu.auth_events).unwrap_or(&pdu.auth_events);
        auth.iter()
            .filter_map(|id| self.nodes.get(id))
            .map(|n| &n.pdu.wire)
            .find(|w| w.event_type == pdu.wire.event_type && w.state_key == pdu.wire.state_key)
            .map(|w| &*w.content)
    }

    /// Look up an event: `None` if the room doesn't have it.
    pub fn get(&self, event_id: &EventId) -> Result<Option<&Pdu>, DagError> {
        self.require([event_id])?;
        Ok(self.nodes.get(event_id).map(|n| &*n.pdu))
    }

    /// Look up several events, skipping any the room doesn't have.
    pub fn get_all<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a OwnedEventId> + Clone,
    ) -> Result<Vec<&Pdu>, DagError> {
        self.require(ids.clone().into_iter().map(|id| &**id))?;
        Ok(ids.into_iter().filter_map(|id| self.nodes.get(id)).map(|n| &*n.pdu).collect())
    }

    /// Whether the event is known (accepted, soft-failed or rejected).
    pub fn contains(&self, event_id: &EventId) -> Result<bool, DagError> {
        Ok(self.get(event_id)?.is_some())
    }

    /// Where the event sorts in the room, if the room has it.
    pub fn time_of(&self, event_id: &EventId) -> Result<Option<&str>, DagError> {
        self.require([event_id])?;
        Ok(self.nodes.get(event_id).map(|n| n.time.as_str()))
    }

    /// Ask for whichever of `ids` aren't loaded yet.
    fn require<'a>(&self, ids: impl IntoIterator<Item = &'a EventId>) -> Result<(), DagError> {
        if self.whole {
            return Ok(());
        }
        let missing: BTreeSet<OwnedEventId> = ids
            .into_iter()
            .filter(|id| !self.nodes.contains_key(*id) && !self.absent.contains(*id))
            .map(ToOwned::to_owned)
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(DagError::Need(Need::Events(missing.into_iter().collect())))
        }
    }

    /// Forward extremities of the room DAG: what a new event cites in
    /// `prev_events`.
    pub fn event_extremities(&self) -> Vec<OwnedEventId> {
        self.event_extremities.iter().cloned().collect()
    }

    /// Forward extremities of the state DAG: what a new event cites in
    /// `prev_state_events`.
    pub fn state_extremities(&self) -> Vec<OwnedEventId> {
        self.state_extremities.iter().cloned().collect()
    }

    /// Offer an event to the room.
    pub fn accept(&mut self, pdu: Pdu) -> Result<Verdict, DagError> {
        self.accept_inner(pdu, true)
    }

    fn accept_inner(
        &mut self,
        mut pdu: Pdu,
        require_prev_events: bool,
    ) -> Result<Verdict, DagError> {
        self.missed.0.lock().unwrap().take();
        self.require(
            std::iter::once(&pdu.event_id)
                .chain(&pdu.prev_events)
                .chain(&pdu.prev_state_events)
                .map(|id| &**id),
        )?;
        if let Some(node) = self.nodes.get(&pdu.event_id) {
            // Added earlier in this round (see `Self::begin`): the caller is
            // retrying after a `Need`, so repeat the verdict rather than
            // report a duplicate.
            if !self.whole && self.fresh.contains(&pdu.event_id) {
                return Ok(match (node.pdu.rejected, node.pdu.soft_failed) {
                    (true, _) => Verdict::Rejected(String::new()),
                    (_, true) => Verdict::SoftFailed(String::new()),
                    _ => Verdict::Accepted,
                });
            }
            return Ok(Verdict::Duplicate);
        }
        if pdu.is_create() {
            return self.reject(pdu, "second m.room.create");
        }
        let room_id = pdu.room_id();
        if room_id != self.room_id {
            return Err(DagError::WrongRoom(room_id, self.room_id.clone()));
        }

        let prev_events: &[OwnedEventId] = if require_prev_events { &pdu.prev_events } else { &[] };
        let missing: Vec<_> = prev_events
            .iter()
            .chain(&pdu.prev_state_events)
            .filter(|id| !self.nodes.contains_key(*id))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !missing.is_empty() {
            return Err(DagError::MissingParents(missing));
        }

        // MSC4242 reference checks.
        if pdu.prev_state_events.is_empty() {
            return self.reject(pdu, "no prev_state_events");
        }
        for id in &pdu.prev_state_events {
            let parent = &self.nodes[id].pdu;
            if !parent.is_state() {
                return self.reject(pdu, "prev_state_event is not a state event");
            }
            if parent.rejected {
                return self.reject(pdu, "prev_state_event was rejected");
            }
        }
        if pdu.prev_events.iter().any(|id| self.nodes.get(id).is_some_and(|n| n.pdu.rejected)) {
            return self.reject(pdu, "prev_event was rejected");
        }

        // The state before the event, which it is authorised against.
        let before_ids =
            state_at_heads(&pdu.prev_state_events, &*self, &mut StateBeforeCache::new())
                .map_err(|e| self.missed_or(e))?;
        // Check the signature before any check that reads the content (the
        // ones above do not): an event its sender did not sign is not kept
        // at all, not even as rejected.
        if !self.authentic(&pdu, &before_ids)? {
            return Err(DagError::Unsigned(pdu.event_id));
        }
        // State-independent rules.
        if let Err(reason) = validate_pdu(&pdu) {
            return self.reject(pdu, &reason.to_string());
        }
        pdu.auth_events = calculate_auth_events(&pdu, &before_ids);
        let auth = check_auth_rules(&pdu, &self.materialize(&before_ids)?, &*self);
        self.check_missed()?;
        if let Err(reason) = auth {
            return self.reject(pdu, &reason.to_string());
        }

        let event_id = pdu.event_id.clone();
        if pdu.is_state() {
            let mut after = before_ids;
            after.insert(
                (pdu.event_type.clone(), pdu.state_key.clone().unwrap_or_default()),
                event_id.clone(),
            );
            let time = self.place(&pdu)?;
            let rows = self.splice(&time, &after)?;
            self.apply_rows(rows);
            self.state_after.insert(event_id.clone(), Arc::new(after));
            for prev in &pdu.prev_state_events {
                self.state_extremities.remove(prev);
            }
            self.state_extremities.insert(event_id);
            self.current_state = None;
            self.extend_events(&pdu);
            self.insert(pdu, time);
        } else {
            // A message must also pass against the current state, or it is
            // soft-failed.
            let current = self.current_state()?;
            let auth = check_auth_rules(&pdu, &self.materialize(&current)?, &*self);
            self.check_missed()?;
            let time = self.place(&pdu)?;
            if let Err(reason) = auth {
                pdu.soft_failed = true;
                self.insert(pdu, time);
                return Ok(Verdict::SoftFailed(reason.to_string()));
            }
            self.extend_events(&pdu);
            self.insert(pdu, time);
        }
        Ok(Verdict::Accepted)
    }

    /// Whether the event was written by its sender: it is signed by the
    /// signing key that the sender's member event delegates in `before`
    /// (the state before the event). The sender's own member event carries
    /// its delegation in its content, and any other event may carry one
    /// beside its signature (see [`Pdu::carried`]). This check, not the
    /// transport an event arrived over, is what establishes its author.
    ///
    /// A sender that is an mxid has no key to check. Such senders are
    /// accepted on the transport's word in a room created by an mxid, and
    /// refused in a room created by a member key (see [`Self::strict()`]).
    pub fn authentic(&self, pdu: &Pdu, before: &StateMap) -> Result<bool, DagError> {
        if !identity::is_member_key(&pdu.sender) {
            return Ok(!self.strict);
        }
        let said = match before.get(&("m.room.member".to_owned(), pdu.sender.to_string())) {
            Some(id) => self.get(id)?.map(|member| member.content.get()),
            None => None,
        };
        // The delegation to check the signature against is, in order: the
        // event's own content if it is the sender's member event; the one
        // the event carries (for when the sender's member event does not
        // yet delegate the key they sign with); else the one in the
        // sender's member event in `before` (`said`). All of this is judged
        // in the state before the event, not the current state.
        let carried = match own_membership(pdu) {
            true => Some(pdu.content.get().to_owned()),
            false => pdu.carried(),
        };
        Ok(match (&carried, said) {
            (Some(carried), _) => signed(pdu, carried),
            (None, Some(said)) => signed(pdu, said),
            (None, None) => false,
        })
    }

    /// The signing key `member`'s member event delegates in the current
    /// state.
    pub fn delegated(&mut self, member: &UserId) -> Result<Option<String>, DagError> {
        let state = self.current_state()?;
        let Some(id) = state.get(&("m.room.member".to_owned(), member.to_string())) else {
            return Ok(None);
        };
        Ok(self
            .get(id)?
            .and_then(|event| identity::delegated_key(member, event.content.get()))
            .map(|key| key.to_base64()))
    }

    /// Whether the room's creator is a member key. If so, every sender must
    /// be a member key and sign its events.
    pub fn strict(&self) -> bool {
        self.strict
    }

    fn extend_events(&mut self, pdu: &Pdu) {
        for prev in &pdu.prev_events {
            self.event_extremities.remove(prev);
        }
        self.event_extremities.insert(pdu.event_id.clone());
    }

    fn reject(&mut self, mut pdu: Pdu, reason: &str) -> Result<Verdict, DagError> {
        let time = self.place(&pdu)?;
        pdu.rejected = true;
        self.insert(pdu, time);
        Ok(Verdict::Rejected(reason.to_owned()))
    }

    fn insert(&mut self, pdu: Pdu, time: String) {
        let id = pdu.event_id.clone();
        self.absent.remove(&id);
        self.by_time.insert(
            time.clone(),
            Placed {
                key: (pdu.origin_server_ts, id.clone()),
                accepted_state: pdu.is_state() && !pdu.rejected,
            },
        );
        self.changes.events.push(PhotonEvent {
            event_id: id.clone(),
            time: time.clone(),
            origin_server_ts: pdu.origin_server_ts,
            state: pdu.is_state(),
            rejected: pdu.rejected,
            soft_failed: pdu.soft_failed,
            prev_events: pdu.prev_events.clone(),
            prev_state_events: pdu.prev_state_events.clone(),
            auth_events: pdu.auth_events.clone(),
        });
        self.fresh.push(id.clone());
        self.nodes.insert(id, Node { pdu: Arc::new(pdu), time });
    }

    /// The time of a new event: after its latest parent, and before the
    /// first event after that parent with a greater `(origin_server_ts,
    /// event_id)`. That is where a topological sort breaking ties by that
    /// key would emit it.
    fn place(&self, pdu: &Pdu) -> Result<String, DagError> {
        // Parents we don't hold (gaps) place no constraint.
        let floor = pdu
            .prev_events
            .iter()
            .chain(&pdu.prev_state_events)
            .filter_map(|id| self.nodes.get(id))
            .map(|n| n.time.as_str())
            .max();
        let complete = match (&self.complete_after, floor) {
            (None, _) => true,
            (Some(after), Some(floor)) => floor >= after.as_str(),
            (Some(_), None) => false,
        };
        if !complete {
            return Err(DagError::Need(Need::After(floor.map(ToOwned::to_owned))));
        }
        let key = (pdu.origin_server_ts, &pdu.event_id);
        let lower = floor.map_or(Bound::Unbounded, Bound::Excluded);
        let (mut prev, mut next) = (floor, None);
        for (time, placed) in self.by_time.range::<str, _>((lower, Bound::Unbounded)) {
            if (placed.key.0, &placed.key.1) > key {
                next = Some(time.as_str());
                break;
            }
            prev = Some(time);
        }
        Ok(time::between(prev, next))
    }

    /// The state-row changes for a state event accepted at `time` with state
    /// `after`. From `time` until the next accepted state event, `after`
    /// replaces the rows that were live; a replaced row that was live beyond
    /// that event resumes there.
    fn splice(&self, time: &str, after: &StateMap) -> Result<Vec<PhotonStateRow>, DagError> {
        let next = self
            .by_time
            .range::<str, _>((Bound::Excluded(time), Bound::Unbounded))
            .find(|(_, placed)| placed.accepted_state)
            .map(|(t, _)| t.clone());
        let live: HashMap<Slot, &PhotonStateRow> = match &next {
            None => self
                .open
                .as_ref()
                .ok_or(DagError::Need(Need::Open))?
                .iter()
                .map(|(slot, row)| (slot.clone(), row))
                .collect(),
            Some(_) => match (&self.rows_at, &self.all_rows) {
                (Some((at, rows)), _) if at == time => rows
                    .iter()
                    .map(|row| ((row.event_type.clone(), row.state_key.clone()), row))
                    .collect(),
                (_, Some(all)) => all
                    .iter()
                    .filter(|(_, row)| row.covers(time))
                    .map(|((slot, _), row)| (slot.clone(), row))
                    .collect(),
                _ => return Err(DagError::Need(Need::RowsAt(time.to_owned()))),
            },
        };
        let slots: BTreeSet<&Slot> = live.keys().chain(after.keys()).collect();
        let mut rows = Vec::new();
        for slot in slots {
            let (old, new) = (live.get(slot), after.get(slot));
            if old.map(|row| &row.event_id) == new {
                continue;
            }
            if let Some(old) = old {
                rows.push(PhotonStateRow { end: Some(time.to_owned()), ..(*old).clone() });
                if let Some(next) = &next
                    && old.end.as_ref() != Some(next)
                {
                    rows.push(PhotonStateRow { start: next.clone(), ..(*old).clone() });
                }
            }
            if let Some(new) = new {
                rows.push(PhotonStateRow {
                    event_type: slot.0.clone(),
                    state_key: slot.1.clone(),
                    event_id: new.clone(),
                    start: time.to_owned(),
                    end: next.clone(),
                });
            }
        }
        Ok(rows)
    }

    fn apply_rows(&mut self, rows: Vec<PhotonStateRow>) {
        for row in &rows {
            let slot = (row.event_type.clone(), row.state_key.clone());
            if let Some(all) = &mut self.all_rows {
                all.insert((slot.clone(), row.start.clone()), row.clone());
            }
            if let Some(open) = &mut self.open {
                if row.end.is_none() {
                    open.insert(slot, row.clone());
                } else if open.get(&slot).is_some_and(|o| o.start == row.start) {
                    open.remove(&slot);
                }
            }
        }
        self.rows_at = None;
        self.changes.state_rows.extend(rows);
    }

    /// The [`Need`] the provider recorded while neutrino ran, else `error`.
    fn missed_or(&self, error: StateResError) -> DagError {
        match self.missed.0.lock().unwrap().take() {
            Some(need) => DagError::Need(need),
            None => error.into(),
        }
    }

    /// Fails with the [`Need`] the provider recorded, if any. Called after
    /// an auth check, because neutrino can report a failed provider lookup
    /// as an auth failure.
    fn check_missed(&self) -> Result<(), DagError> {
        match self.missed.0.lock().unwrap().take() {
            Some(need) => Err(DagError::Need(need)),
            None => Ok(()),
        }
    }

    fn miss(&self, need: Need) -> StateResError {
        *self.missed.0.lock().unwrap() = Some(need);
        StateResError::Internal("photon: not loaded".to_owned())
    }

    fn materialize(&self, ids: &StateMap) -> Result<neutrino::StateMap<Arc<Pdu>>, DagError> {
        self.require(ids.values().map(|id| &**id))?;
        ids.iter()
            .map(|(key, id)| {
                let node =
                    self.nodes.get(id).ok_or_else(|| StateResError::MissingEvent(id.clone()))?;
                Ok((key.clone(), node.pdu.clone()))
            })
            .collect()
    }

    /// The room's current state: the resolution of the state extremities.
    pub fn current_state(&mut self) -> Result<Arc<StateMap>, DagError> {
        if let Some(state) = &self.current_state {
            return Ok(state.clone());
        }
        self.missed.0.lock().unwrap().take();
        let heads = self.state_extremities();
        let state = state_at_heads(&heads, &*self, &mut StateBeforeCache::new())
            .map_err(|e| self.missed_or(e))?;
        let state = Arc::new(state);
        self.current_state = Some(state.clone());
        Ok(state)
    }

    /// The live (accepted, not soft-failed) events from `time` on, in
    /// canonical order; all of them if `None`.
    pub fn timeline(&self, time: Option<&str>) -> Result<Vec<&Pdu>, DagError> {
        let complete = match (&self.complete_after, time) {
            (None, _) => true,
            (Some(after), Some(time)) => time >= after.as_str(),
            (Some(_), None) => false,
        };
        if !complete {
            return Err(DagError::Need(Need::After(time.map(ToOwned::to_owned))));
        }
        let lower = time.map_or(Bound::Unbounded, Bound::Included);
        let ids: Vec<&OwnedEventId> = self
            .by_time
            .range::<str, _>((lower, Bound::Unbounded))
            .map(|(_, placed)| &placed.key.1)
            .collect();
        Ok(self
            .get_all(ids.iter().copied())?
            .into_iter()
            .filter(|p| !p.rejected && !p.soft_failed)
            .collect())
    }

    /// Every event we hold, rejected and soft-failed included, in canonical
    /// order.
    pub fn all_events(&self) -> Result<Vec<&Pdu>, DagError> {
        if self.complete_after.is_some() {
            return Err(DagError::Need(Need::After(None)));
        }
        self.get_all(self.by_time.values().map(|placed| &placed.key.1))
    }

    /// [`Self::timeline`] of the whole room.
    pub fn linearize(&self) -> Result<Vec<&Pdu>, DagError> {
        self.timeline(None)
    }

    /// The wire form of every event we hold, rejected and soft-failed ones
    /// included, in canonical order. For a DAG built in memory.
    #[cfg(test)]
    pub fn to_wires(&self) -> Vec<PduWire> {
        assert!(self.complete_after.is_none(), "a loaded DAG");
        self.by_time.values().map(|placed| self.nodes[&placed.key.1].pdu.wire.clone()).collect()
    }

    /// The accepted state events, in canonical order. For a DAG built in
    /// memory.
    #[cfg(test)]
    pub fn state_wires(&self) -> Vec<PduWire> {
        assert!(self.complete_after.is_none(), "a loaded DAG");
        self.by_time
            .values()
            .filter(|placed| placed.accepted_state)
            .map(|placed| self.nodes[&placed.key.1].pdu.wire.clone())
            .collect()
    }

    /// Whether `pdu` is a redaction that must not take effect. The auth
    /// rules let any member send a redaction; it applies only if its sender
    /// also sent the target, is a creator, or has the room's `redact` power
    /// level. A member event is never redacted.
    // Shortcut: judged on the current state, not the state at the
    // redaction, so clients can disagree for a moment around a power
    // change; and a target we do not hold yet is judged on power alone.
    pub fn unauthorised_redaction(&mut self, pdu: &Pdu) -> Result<bool, DagError> {
        if pdu.event_type != "m.room.redaction" {
            return Ok(false);
        }
        let content: serde_json::Value =
            serde_json::from_str(pdu.content.get()).unwrap_or_default();
        let target = content["redacts"].as_str().and_then(|id| EventId::parse(id).ok());
        let Some(target) = target else { return Ok(true) };
        // A member event holds its member's locators and key delegation,
        // which later events are checked against.
        if self.get(&target)?.is_some_and(|t| t.event_type == "m.room.member") {
            return Ok(true);
        }
        if self.get(&target)?.is_some_and(|t| t.sender == pdu.sender) {
            return Ok(false);
        }
        let state = self.current_state()?;
        let content_of = |dag: &Self, event_type: &str| -> Result<serde_json::Value, DagError> {
            Ok(state
                .get(&(event_type.to_owned(), String::new()))
                .map(|id| dag.get(id))
                .transpose()?
                .flatten()
                .and_then(|pdu| serde_json::from_str(pdu.content.get()).ok())
                .unwrap_or_default())
        };
        let create = self.get(&self.create_id().to_owned())?.map(|c| c.sender.clone());
        let creators = content_of(self, "m.room.create")?;
        if create.as_ref() == Some(&pdu.sender)
            || creators["additional_creators"]
                .as_array()
                .is_some_and(|a| a.iter().any(|u| u.as_str() == Some(pdu.sender.as_str())))
        {
            return Ok(false);
        }
        let levels = content_of(self, "m.room.power_levels")?;
        let power = levels["users"][pdu.sender.as_str()]
            .as_i64()
            .or_else(|| levels["users_default"].as_i64())
            .unwrap_or(0);
        Ok(power < levels["redact"].as_i64().unwrap_or(50))
    }

    /// The state after an accepted state event, if loaded.
    #[cfg(test)]
    pub fn state_after_of(&self, id: &EventId) -> Option<Arc<StateMap>> {
        self.state_after.get(id).cloned()
    }
}
