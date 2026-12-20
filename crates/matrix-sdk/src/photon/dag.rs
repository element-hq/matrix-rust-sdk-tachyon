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
//!
//! A room whose MLS group orders its changes (fermion) has a *seal*: the
//! state heads cited by the commit that opened the group's canonical epoch.
//! A state event counts if that commit's author had seen it (it is an
//! ancestor of the seal), if its own author had seen the seal (one of its
//! `prev_state_events` is the seal or descends from it), or if the sealed
//! state (the state at the seal) authorises it. Any other state event is
//! *void*: kept in the DAG for its descendants, soft-failed, and no part of
//! the state. What a partitioned member was and still is entitled to send
//! counts, and is resolved like any concurrent event. The seal moves when the canonical epoch does, and that
//! can change which events count; when it does, the DAG is rebuilt from its
//! events under the new seal ([`RoomDag::rebuild_sealed`]).
//!
//! An event that fails the auth rules and stands on a void event (one of
//! its state-DAG ancestors is soft-failed) is soft-failed too, not
//! rejected: it may fail only for what the seal voided, and what a seal
//! voids changes when the seal moves.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::Bound,
    sync::{Arc, Mutex},
};

use matrix_sdk_base::event_cache::store::photon::{PhotonChanges, PhotonEvent, PhotonStateRow};
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId,
};
use serde::{Deserialize, Serialize};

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

/// Events kept loaded before the working set is dropped and reloaded on
/// demand.
// Shortcut: all-or-nothing eviction; LRU if reloading shows up in profiles.
// Small under test, so tests run through eviction.
const CACHE_CAP: usize = if cfg!(test) { 40 } else { 4096 };

/// Times kept when the time index is cut back.
const KEEP_TIMES: usize = if cfg!(test) { 10 } else { 1024 };

/// What happened to an event offered to [`RoomDag::accept`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Passed every check; it is part of the room's history and extremities.
    Accepted,
    /// A message authorised against its own state-before but not against the
    /// current state (e.g. from a user kicked since), or a state event void
    /// under the room's seal (see the module docs). Kept in the DAG for its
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

/// What the store keeps per room besides its events and state rows.
#[derive(Serialize, Deserialize)]
pub(crate) struct RoomValue {
    create_id: OwnedEventId,
    event_extremities: BTreeSet<OwnedEventId>,
    state_extremities: BTreeSet<OwnedEventId>,
    last_time: Option<String>,
    #[serde(default)]
    seal: Option<Vec<OwnedEventId>>,
    #[serde(default)]
    unsealed: BTreeMap<OwnedEventId, OwnedUserId>,
    #[serde(default)]
    voided: BTreeMap<OwnedEventId, OwnedUserId>,
    #[serde(default)]
    strict: bool,
}

#[derive(Clone, Debug)]
struct Node {
    pdu: Arc<Pdu>,
    time: String,
}

/// Whether the sender of this state event must follow it with an MLS commit
/// of their own, so that the next seal covers it: power levels and the
/// arbiter. A membership change is sealed by the commit that adds or
/// removes the member; other state (name, topic, ...) is not sealed.
pub(crate) fn needs_sealing(pdu: &Pdu) -> bool {
    #[cfg(feature = "experimental-fermion")]
    if pdu.event_type == super::fermion::arbiter::ARBITER_TYPE {
        return true;
    }
    pdu.event_type == "m.room.power_levels"
}

/// Whether `pdu` is a member event its sender wrote about themselves (a
/// join or a leave). These are never void under a seal: a join needs a
/// standing invite and a leave only gives up access, and a member whose
/// join was voided would be shown as still invited.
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

/// What [`RoomDag::move_seal`] returns when the new seal changes whether
/// some event counts: the input to [`RoomDag::rebuild_sealed`].
#[derive(Clone, Debug, Default)]
pub struct Reseal {
    /// The state-DAG ancestors of the new seal, which all count under it.
    pub sealed: HashSet<OwnedEventId>,
    /// The state events that were void under the old seal.
    pub was_void: HashSet<OwnedEventId>,
    /// The void events, by sender, that their senders had not yet collected
    /// with [`RoomDag::take_voided_by`].
    pub pending: BTreeMap<OwnedEventId, OwnedUserId>,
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
    /// A cache of [`crate::photon::axion::mailboxes_in`], kept the same way.
    #[cfg(feature = "experimental-axion")]
    pub(crate) mailboxes:
        Option<(Arc<StateMap>, Arc<BTreeMap<OwnedUserId, (crate::photon::axion::Address, bool)>>)>,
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
    /// The seal (see the module docs): the state heads cited by the commit
    /// that opened the canonical epoch. `None` if the room has none, in
    /// which case every state event counts.
    seal: Option<Vec<OwnedEventId>>,
    /// Accepted state events that [`needs_sealing`] and that the author of
    /// the seal's commit had not seen, with their senders. Whether they
    /// count is settled by the next seal, so each sender makes a commit to
    /// seal its own.
    unsealed: BTreeMap<OwnedEventId, OwnedUserId>,
    /// State events void under a seal, with their senders, until the sender
    /// collects them ([`Self::take_voided_by`]) to send again or drop.
    voided: BTreeMap<OwnedEventId, OwnedUserId>,
    /// Set during [`Self::rebuild_sealed`]: the state-DAG ancestors of the
    /// new seal.
    rebuilding: Option<HashSet<OwnedEventId>>,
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

    /// Of two conflicting member events a member wrote about themselves,
    /// the one that delegates the newer key of their shared MLS leaf wins:
    /// a device that was logged out still holds the old key, and its member
    /// event must not stand over the one under the key the leaf moved to.
    fn supersedes(&self, later: &Pdu, earlier: &Pdu) -> bool {
        own_membership(later)
            && own_membership(earlier)
            && later.sender == earlier.sender
            && identity::moved_on(earlier.content.get(), later.content.get())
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
            #[cfg(feature = "experimental-axion")]
            mailboxes: None,
            by_time: BTreeMap::new(),
            complete_after,
            open: None,
            rows_at: None,
            all_rows: None,
            missed: Missed::default(),
            changes: PhotonChanges::default(),
            fresh: Vec::new(),
            seal: None,
            unsealed: BTreeMap::new(),
            voided: BTreeMap::new(),
            rebuilding: None,
            strict: false,
        }
    }

    /// A stored room, from its serialised [`RoomValue`]. Everything else is
    /// loaded on demand.
    pub(crate) fn load(room_id: OwnedRoomId, value: &[u8]) -> serde_json::Result<Self> {
        let value: RoomValue = serde_json::from_slice(value)?;
        let mut dag = Self::empty(room_id, value.create_id, value.last_time);
        dag.event_extremities = value.event_extremities;
        dag.state_extremities = value.state_extremities;
        dag.seal = value.seal;
        dag.unsealed = value.unsealed;
        dag.voided = value.voided;
        dag.strict = value.strict;
        Ok(dag)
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
        let mut void = None;
        if let Err(reason) = auth {
            // An event that stands on a void one may fail only for what
            // the seal voided (a join whose invite is void). It is
            // soft-failed, so that its descendants are judged on their own;
            // and since that is decided by its ancestors, not by whether
            // the seal moved before or after it arrived, every member
            // decides the same.
            if !self.stands_on_void(&pdu.prev_state_events)? {
                return self.reject(pdu, &reason.to_string());
            }
            void = Some(reason.to_string());
        }

        let event_id = pdu.event_id.clone();
        if pdu.is_state() {
            if void.is_none() && !self.sealed_live(&pdu)? {
                void = Some("void under the seal".to_owned());
            }
            let mut after = before_ids;
            if void.is_none() {
                after.insert(
                    (pdu.event_type.clone(), pdu.state_key.clone().unwrap_or_default()),
                    event_id.clone(),
                );
            }
            let time = self.place(&pdu)?;
            let rows = self.splice(&time, &after)?;
            self.apply_rows(rows);
            self.state_after.insert(event_id.clone(), Arc::new(after));
            if void.is_none() {
                for prev in &pdu.prev_state_events {
                    self.state_extremities.remove(prev);
                }
                self.state_extremities.insert(event_id.clone());
                if self.seal.is_some() && needs_sealing(&pdu) {
                    self.unsealed.insert(event_id, pdu.sender.clone());
                }
            } else {
                self.voided.insert(event_id, pdu.sender.clone());
            }
            self.current_state = None;
            if let Some(reason) = void {
                pdu.soft_failed = true;
                self.insert(pdu, time);
                return Ok(Verdict::SoftFailed(reason));
            }
            self.extend_events(&pdu);
            self.insert(pdu, time);
        } else if let Some(reason) = void {
            let time = self.place(&pdu)?;
            pdu.soft_failed = true;
            self.insert(pdu, time);
            return Ok(Verdict::SoftFailed(reason));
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
        let standing = match before.get(&("m.room.member".to_owned(), pdu.sender.to_string())) {
            Some(id) => self.get(id)?.map(|member| member.content.get()),
            None => None,
        };
        // The delegation to check the signature against is, in order: the
        // event's own content if it is the sender's member event; the one
        // the event carries (for when the sender's member event does not
        // yet delegate the key they sign with); else the one in the
        // sender's member event in `before` (`standing`). A delegation taken
        // from the event must be one that `standing` may be followed by
        // (`identity::follows`), so a key the sender has moved on from
        // signs nothing after the move. All of this is judged in the state
        // before the event, not the current state.
        let carried = match own_membership(pdu) {
            true => Some(pdu.content.get().to_owned()),
            false => pdu.carried(),
        };
        // An invite may not name the invited user by an older leaf than
        // the member event it replaces did.
        if pdu.event_type == "m.room.member"
            && !own_membership(pdu)
            && let Some(key) = &pdu.state_key
            && let Some(id) = before.get(&("m.room.member".to_owned(), key.clone()))
            && let Some(prior) = self.get(id)?
            && !identity::invite_keeps(prior, pdu)
        {
            return Ok(false);
        }
        Ok(match (&carried, standing) {
            (Some(carried), standing) => {
                signed(pdu, carried)
                    && standing.is_none_or(|standing| identity::follows(standing, carried))
            }
            (None, Some(standing)) => signed(pdu, standing),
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

    /// The state at `heads`: what the author of an event citing them as
    /// its `prev_state_events` saw.
    pub fn state_at(&self, heads: &[OwnedEventId]) -> Result<StateMap, DagError> {
        self.missed.0.lock().unwrap().take();
        state_at_heads(heads, self, &mut StateBeforeCache::new()).map_err(|e| self.missed_or(e))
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

    /// Whether a newly arrived state event counts under the seal. It does
    /// if the room has no seal, if it is its sender's own membership, if
    /// one of its `prev_state_events` is in the seal or descends from it in
    /// the state DAG, or if the sealed state authorises it. (Outside a
    /// rebuild it cannot be an ancestor of the seal: we held all of those
    /// before the seal was set.)
    fn sealed_live(&self, pdu: &Pdu) -> Result<bool, DagError> {
        if own_membership(pdu) {
            return Ok(true);
        }
        let Some(seal) = &self.seal else { return Ok(true) };
        if self.rebuilding.as_ref().is_some_and(|sealed| sealed.contains(&pdu.event_id)) {
            return Ok(true);
        }
        Ok(self.descends_from(&pdu.prev_state_events, seal, &HashSet::new())?
            || self.authorised_at(seal, pdu)?)
    }

    /// Whether the state at `heads` authorises `pdu`.
    fn authorised_at(&self, heads: &[OwnedEventId], pdu: &Pdu) -> Result<bool, DagError> {
        let state = state_at_heads(heads, self, &mut StateBeforeCache::new())
            .map_err(|e| self.missed_or(e))?;
        let auth = check_auth_rules(pdu, &self.materialize(&state)?, self);
        self.check_missed()?;
        Ok(auth.is_ok())
    }

    /// Whether any of `heads` is a soft-failed state event or descends from
    /// one in the state DAG.
    // Shortcut: walks the state DAG down to the seal's heads, or to the
    // create event along paths that miss them, for each event that fails
    // auth; keep the answer per state event if that shows.
    fn stands_on_void(&self, heads: &[OwnedEventId]) -> Result<bool, DagError> {
        let seal = self.seal.as_deref().unwrap_or_default();
        let mut seen = HashSet::new();
        let mut stack: Vec<&EventId> = heads.iter().map(|id| &**id).collect();
        while let Some(id) = stack.pop() {
            if seal.iter().any(|s| s == id) || !seen.insert(id) {
                continue;
            }
            let Some(pdu) = self.get(id)? else { continue };
            if pdu.soft_failed {
                return Ok(true);
            }
            stack.extend(pdu.prev_state_events.iter().map(|id| &**id));
        }
        Ok(false)
    }

    /// Whether any of `heads` is one of `targets` or descends from one in the
    /// state DAG. The walk up `prev_state_events` stops below the earliest
    /// target's time (an ancestor is always earlier than its descendants)
    /// and at `below` (known not to descend).
    fn descends_from(
        &self,
        heads: &[OwnedEventId],
        targets: &[OwnedEventId],
        below: &HashSet<OwnedEventId>,
    ) -> Result<bool, DagError> {
        self.require(targets.iter().map(|id| &**id))?;
        let Some(floor) = targets.iter().filter_map(|t| self.nodes.get(t)).map(|n| &n.time).min()
        else {
            return Ok(false);
        };
        let mut seen = HashSet::new();
        let mut stack: Vec<&EventId> = heads.iter().map(|id| &**id).collect();
        while let Some(id) = stack.pop() {
            if targets.iter().any(|t| t == id) {
                return Ok(true);
            }
            if below.contains(id) || !seen.insert(id.to_owned()) {
                continue;
            }
            let Some(node) = self.get(id)? else { continue };
            if self.nodes[id].time < *floor {
                continue;
            }
            stack.extend(node.prev_state_events.iter().map(|id| &**id));
        }
        Ok(false)
    }

    /// The state-DAG ancestors of `heads`, themselves included.
    pub(crate) fn state_ancestors(
        &self,
        heads: &[OwnedEventId],
    ) -> Result<HashSet<OwnedEventId>, DagError> {
        let mut seen: HashSet<OwnedEventId> = HashSet::new();
        let mut stack: Vec<OwnedEventId> = heads.to_vec();
        while let Some(id) = stack.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            if let Some(pdu) = self.get(&id)? {
                stack.extend(pdu.prev_state_events.iter().cloned());
            }
        }
        Ok(seen)
    }

    /// The seal, if one was set (a test probe).
    #[cfg(any(test, feature = "testing"))]
    pub fn seal(&self) -> Option<&Vec<OwnedEventId>> {
        self.seal.as_ref()
    }

    /// Move the seal (see the module docs) to `seal`. If that changes
    /// whether any state event counts, the seal is left as it is and the
    /// [`Reseal`] that [`Self::rebuild_sealed`] needs is returned.
    /// Otherwise the new seal is set, the unsealed set is recomputed, and
    /// `None` is returned.
    // Shortcut: walks the whole state DAG on every new seal; cache the
    // sealed set between seals if it shows in profiles.
    pub fn move_seal(&mut self, seal: Vec<OwnedEventId>) -> Result<Option<Reseal>, DagError> {
        if self.seal.as_ref() == Some(&seal) {
            return Ok(None);
        }
        if self.complete_after.is_some() {
            return Err(DagError::Need(Need::After(None)));
        }
        let sealed = self.state_ancestors(&seal)?;
        let all: Vec<OwnedEventId> = self.by_time.values().map(|p| p.key.1.clone()).collect();
        let pdus = self.get_all(all.iter())?;
        let mut reseal = Reseal::default();
        let mut unsealed = BTreeMap::new();
        let mut changed = false;
        let mut unseen = Vec::new();
        for pdu in pdus {
            if pdu.rejected || !pdu.is_state() || own_membership(pdu) {
                continue;
            }
            if pdu.soft_failed {
                reseal.was_void.insert(pdu.event_id.clone());
            }
            if sealed.contains(&pdu.event_id) {
                changed |= pdu.soft_failed;
            } else {
                unseen.push(pdu);
            }
        }
        // If an ancestor of the new seal does not count yet, the state at
        // the seal is not known until the rebuild; otherwise judge the rest
        // against it.
        for pdu in unseen {
            if changed {
                break;
            }
            let counts = self.descends_from(&pdu.prev_state_events, &seal, &sealed)?
                || self.authorised_at(&seal, pdu)?;
            changed = counts == pdu.soft_failed;
            if counts && needs_sealing(pdu) {
                unsealed.insert(pdu.event_id.clone(), pdu.sender.clone());
            }
        }
        if changed {
            reseal.sealed = sealed;
            reseal.pending = self.voided.clone();
            return Ok(Some(reseal));
        }
        self.seal = Some(seal);
        self.unsealed = unsealed;
        Ok(None)
    }

    /// Rebuild a room under `seal` from every event it holds (`wires`, in
    /// canonical order), with the [`Reseal`] that [`Self::move_seal`]
    /// returned. Events that were void and no longer are count again. Events
    /// that are void now are recorded for their senders to collect
    /// ([`Self::take_voided_by`]), except those that were already void and
    /// that their sender had already collected. Returns the DAG and the
    /// events whose `prev_state_events` are missing.
    pub fn rebuild_sealed(
        wires: Vec<PduWire>,
        seal: Vec<OwnedEventId>,
        reseal: Reseal,
    ) -> Result<(Self, Vec<PduWire>), DagError> {
        let mut pdus = wires.into_iter().map(Pdu::from_wire).collect::<Result<Vec<_>, _>>()?;
        let Some(create_idx) = pdus.iter().position(Pdu::is_create) else {
            return Err(PduError::RoomId("no m.room.create in events").into());
        };
        let Reseal { sealed, was_void, pending } = reseal;
        let mut dag = Self::new(pdus.swap_remove(create_idx))?;
        dag.seal = Some(seal.clone());
        // The seal's ancestors first: the rest are judged against the state
        // at the seal.
        let (seen, unseen): (Vec<_>, Vec<_>) =
            pdus.into_iter().partition(|pdu| sealed.contains(&pdu.event_id));
        dag.rebuilding = Some(sealed);
        let mut leftovers = dag.accept_all_inner(seen, false)?;
        leftovers.extend(dag.accept_all_inner(unseen, false)?);
        dag.rebuilding = None;
        // The accepted state events that need sealing and that the author
        // of the seal's commit had not seen.
        let sealed = dag.state_ancestors(&seal)?;
        dag.unsealed = dag
            .by_time
            .values()
            .filter(|p| p.accepted_state)
            .filter_map(|p| dag.nodes.get(&p.key.1))
            .filter(|n| !n.pdu.soft_failed && !sealed.contains(&n.pdu.event_id))
            .filter(|n| needs_sealing(&n.pdu))
            .map(|n| (n.pdu.event_id.clone(), n.pdu.sender.clone()))
            .collect();
        dag.voided.retain(|id, _| !was_void.contains(id) || pending.contains_key(id));
        Ok((dag, leftovers.into_iter().map(|pdu| pdu.wire).collect()))
    }

    /// Whether `sender` has an accepted state event that needs sealing and
    /// that the author of the seal's commit had not seen. If so, `sender`
    /// makes a commit of its own to seal it.
    pub fn has_unsealed_by(&self, sender: &UserId) -> bool {
        self.unsealed.values().any(|s| s == sender)
    }

    /// Removes and returns `sender`'s state events that a seal voided. The
    /// sender sends again those that are not [`Self::superseded`].
    pub fn take_voided_by(&mut self, sender: &UserId) -> Result<Vec<Pdu>, DagError> {
        let ids: Vec<OwnedEventId> =
            self.voided.iter().filter(|(_, s)| *s == sender).map(|(id, _)| id.clone()).collect();
        let pdus = self.get_all(ids.iter())?.into_iter().cloned().collect();
        for id in &ids {
            self.voided.remove(id);
        }
        Ok(pdus)
    }

    /// Whether the slot of a void state event has changed since the event
    /// was written: the event now holding the slot is not among the void
    /// event's state-DAG ancestors. If so, a later change has taken the
    /// slot and the void event should be dropped rather than sent again.
    pub fn superseded(&mut self, pdu: &Pdu) -> Result<bool, DagError> {
        let slot = (pdu.event_type.clone(), pdu.state_key.clone().unwrap_or_default());
        let current = self.current_state()?;
        let Some(holder) = current.get(&slot) else { return Ok(false) };
        Ok(!self.descends_from(
            &pdu.prev_state_events,
            std::slice::from_ref(holder),
            &HashSet::new(),
        )?)
    }

    /// Start a round of work: [`Self::fresh_live`] counts from here.
    pub(crate) fn begin(&mut self) {
        self.fresh.clear();
    }

    /// The events accepted (and not soft-failed) in the current round of
    /// work (since `Self::begin`), in canonical order.
    pub fn fresh_live(&self) -> Vec<Pdu> {
        let mut live: Vec<&Node> = self
            .fresh
            .iter()
            .filter_map(|id| self.nodes.get(id))
            .filter(|n| !n.pdu.rejected && !n.pdu.soft_failed)
            .collect();
        live.sort_by(|a, b| a.time.cmp(&b.time));
        live.into_iter().map(|n| (*n.pdu).clone()).collect()
    }

    /// The unsaved changes, with the room value, and the events whose
    /// contents to save alongside.
    pub(crate) fn take_changes(&mut self) -> Option<(PhotonChanges, Vec<Arc<Pdu>>)> {
        if self.changes.is_empty() {
            return None;
        }
        let mut changes = std::mem::take(&mut self.changes);
        let pdus = changes.events.iter().map(|e| self.nodes[&e.event_id].pdu.clone()).collect();
        let value = RoomValue {
            create_id: self.create_id.clone(),
            event_extremities: self.event_extremities.clone(),
            state_extremities: self.state_extremities.clone(),
            last_time: self.last_time(),
            seal: self.seal.clone(),
            unsealed: self.unsealed.clone(),
            voided: self.voided.clone(),
            strict: self.strict,
        };
        changes.room = Some(serde_json::to_vec(&value).expect("room value serializes"));
        Some((changes, pdus))
    }

    /// The latest time in the room.
    pub(crate) fn last_time(&self) -> Option<String> {
        self.by_time.keys().next_back().cloned().max(self.complete_after.clone())
    }

    /// Add the events loaded for a [`Need::Events`] or [`Need::AuthChain`],
    /// with their times. Any of `requested` not among `found` is recorded
    /// as one the store does not have.
    pub(crate) fn loaded_events(&mut self, requested: &[OwnedEventId], found: Vec<(Pdu, String)>) {
        for (pdu, time) in found {
            self.nodes.insert(pdu.event_id.clone(), Node { pdu: Arc::new(pdu), time });
        }
        for id in requested {
            if !self.nodes.contains_key(id) {
                self.absent.insert(id.clone());
            }
        }
    }

    /// The `auth_events` of a loaded event.
    pub(crate) fn loaded_auth_events(&self, id: &EventId) -> Option<&[OwnedEventId]> {
        self.nodes.get(id).map(|n| &*n.pdu.auth_events)
    }

    /// Add the state after `id`, loaded for a [`Need::StateAfter`] as the
    /// rows live at its time.
    pub(crate) fn loaded_state_after(&mut self, id: OwnedEventId, rows: Vec<PhotonStateRow>) {
        let state = rows.into_iter().map(|r| ((r.event_type, r.state_key), r.event_id)).collect();
        self.state_after.insert(id, Arc::new(state));
    }

    /// Add the times of every event after `after` (all events if `None`),
    /// loaded for a [`Need::After`].
    pub(crate) fn loaded_times(&mut self, after: Option<String>, events: Vec<PhotonEvent>) {
        for event in events {
            let accepted_state = event.is_accepted_state();
            self.by_time.insert(
                event.time,
                Placed { key: (event.origin_server_ts, event.event_id), accepted_state },
            );
        }
        self.complete_after = after.min(self.complete_after.take());
    }

    /// Set the rows live at `time`, loaded for a [`Need::RowsAt`].
    pub(crate) fn loaded_rows_at(&mut self, time: String, rows: Vec<PhotonStateRow>) {
        self.rows_at = Some((time, rows));
    }

    /// Set the open rows, loaded for a [`Need::Open`].
    pub(crate) fn loaded_open(&mut self, rows: Vec<PhotonStateRow>) {
        self.open = Some(
            rows.into_iter().map(|r| ((r.event_type.clone(), r.state_key.clone()), r)).collect(),
        );
    }

    /// The time of a loaded event.
    pub(crate) fn loaded_time(&self, id: &EventId) -> Option<&str> {
        self.nodes.get(id).map(|n| n.time.as_str())
    }

    /// Drop cached state, and the loaded events and times if they have
    /// grown past [`CACHE_CAP`].
    pub(crate) fn trim(&mut self) {
        // Keep the state after the current heads only. The state after any
        // other event is needed only for an event that cites old heads,
        // and is then read back from the store's rows. Each entry is a map
        // of the whole room's state, so keeping one per loaded event costs
        // memory in proportion to events times members.
        let heads = &self.state_extremities;
        self.state_after.retain(|id, _| heads.contains(id));
        if self.nodes.len() > CACHE_CAP {
            let create = self.nodes.remove(&self.create_id);
            self.nodes.clear();
            self.nodes.extend(create.map(|node| (self.create_id.clone(), node)));
            self.state_after.clear();
            self.absent.clear();
            self.whole = false;
            self.all_rows = None;
        }
        if self.by_time.len() > CACHE_CAP {
            let cut = self.by_time.keys().nth_back(KEEP_TIMES).cloned().expect("over the cap");
            self.by_time = self.by_time.split_off(&cut);
            self.complete_after = self.complete_after.take().max(Some(cut));
        }
    }
}

#[cfg(test)]
mod tests {
    use ruma::{MilliSecondsSinceUnixEpoch, OwnedUserId, UInt, user_id};
    use serde_json::{Value, json};

    use super::*;

    const ALICE: &str = "@alice:example.org";
    const BOB: &str = "@bob:example.org";

    /// Replays a client's room exported with `Photon::export_room`
    /// (`PHOTON_REPLAY=<file>`) into an in-memory DAG and prints where the
    /// state it resolves to differs from what the client had.
    #[test]
    #[ignore = "debugging aid: needs PHOTON_REPLAY"]
    fn replay_export() {
        let path = std::env::var("PHOTON_REPLAY").expect("PHOTON_REPLAY=<export.json>");
        let export: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let wires: Vec<PduWire> = serde_json::from_value(export["events"].clone()).unwrap();
        let count = wires.len();
        let (mut dag, leftovers) = RoomDag::from_wires(wires).unwrap();
        println!("{count} events, {} left over", leftovers.len());
        let theirs: StateMap =
            serde_json::from_value::<Vec<(String, String, OwnedEventId)>>(export["state"].clone())
                .unwrap()
                .into_iter()
                .map(|(t, k, id)| ((t, k), id))
                .collect();
        let ours = dag.current_state().unwrap();
        let slots: BTreeSet<&Slot> = theirs.keys().chain(ours.keys()).collect();
        let describe = |id: Option<&OwnedEventId>| match id.and_then(|id| dag.nodes.get(id)) {
            Some(node) => format!(
                "{} {} by {} (rejected={} soft_failed={}) {}",
                node.pdu.event_id,
                node.pdu.wire.event_type,
                node.pdu.wire.sender,
                node.pdu.rejected,
                node.pdu.soft_failed,
                node.pdu.wire.content.get(),
            ),
            None => format!("{id:?}"),
        };
        let mut differ = 0;
        for slot in slots {
            if theirs.get(slot) != ours.get(slot) {
                differ += 1;
                println!(
                    "{slot:?}\n  client: {}\n  replay: {}",
                    describe(theirs.get(slot)),
                    describe(ours.get(slot))
                );
            }
        }
        println!("{differ} slots differ; state extremities {:?}", dag.state_extremities());
        // PHOTON_SHOW=<id>,<id>: each event's verdict and the PL and
        // memberships its state after holds.
        for id in
            std::env::var("PHOTON_SHOW").unwrap_or_default().split(',').filter(|s| !s.is_empty())
        {
            let id = OwnedEventId::try_from(id).unwrap();
            println!("{}", describe(Some(&id)));
            let Some(after) = dag.state_after_of(&id) else { continue };
            for ((t, k), v) in after.iter() {
                if t == "m.room.power_levels" || t == "m.room.member" {
                    println!("    after {t} {k}: {}", describe(Some(v)));
                }
            }
        }
    }

    /// In a room made by a member key, an event is its sender's only by
    /// their signature: whoever relays it, and whatever it claims.
    #[test]
    fn only_its_senders_signature_makes_an_event_theirs() {
        use crate::photon::identity::{Signer, tests::signer};
        let (alice, a) = signer(1);
        let (_, m) = signer(2);
        let raw = |v: Value| serde_json::value::to_raw_value(&v).unwrap();
        let create = PduWire {
            content: a.delegate(&raw(json!({"room_version": "12"}))).unwrap(),
            sender: alice.clone(),
            ..create().wire
        };
        assert!(matches!(
            RoomDag::new(create.clone().sealed(None).unwrap()),
            Err(DagError::Unsigned(_))
        ));
        let mut dag = RoomDag::new(create.sealed(Some(&a)).unwrap()).unwrap();
        let by = |dag: &RoomDag, sender: &UserId, signer: Option<&Signer>, t: &str, c: Value| {
            let own = t == "m.room.member";
            let wire = PduWire {
                content: if own { a.delegate(&raw(c)).unwrap() } else { raw(c) },
                state_key: Some(if own { sender.to_string() } else { String::new() }),
                ..ev(dag, sender.as_str(), t, None, json!({}), 1).wire
            };
            wire.sealed(signer).unwrap()
        };
        let join = by(&dag, &alice, Some(&a), "m.room.member", json!({"membership": "join"}));
        assert_eq!(dag.accept(join).unwrap(), Verdict::Accepted);

        // Mallory relays a rename "from Alice": unsigned, then signed by
        // her own key. Neither is kept, so the real event (the same id)
        // still gets in.
        let name = json!({"name": "mine"});
        let unsigned = by(&dag, &alice, None, "m.room.name", name.clone());
        let forged = by(&dag, &alice, Some(&m), "m.room.name", name.clone());
        let real = by(&dag, &alice, Some(&a), "m.room.name", name);
        assert_eq!(unsigned.event_id, real.event_id);
        assert!(matches!(dag.accept(unsigned), Err(DagError::Unsigned(_))));
        assert!(matches!(dag.accept(forged), Err(DagError::Unsigned(_))));
        assert!(!dag.contains(&real.event_id).unwrap());
        assert_eq!(dag.accept(real).unwrap(), Verdict::Accepted);

        // Nor can she write Alice a member event, or bring in an mxid.
        let leave = by(&dag, &alice, Some(&m), "m.room.member", json!({"membership": "leave"}));
        assert!(matches!(dag.accept(leave), Err(DagError::Unsigned(_))));
        let bob = user_id!("@bob:example.org");
        let stray = by(&dag, bob, None, "m.room.topic", json!({"topic": "hi"}));
        assert!(matches!(dag.accept(stray), Err(DagError::Unsigned(_))));
    }

    /// Where a member's devices share a leaf, what signs their events
    /// moves with the leaf's key (`docs/hadron/INVARIANTS.md` E3): a key
    /// they moved on from says nothing after the move, and everything
    /// before it.
    #[cfg(feature = "experimental-fermion")]
    #[test]
    fn a_key_the_leaf_moved_on_from_signs_nothing_after_the_move() {
        use crate::photon::identity::{
            Signer,
            tests::{leaf_signer, signer},
        };
        let (alice, by_seed) = signer(1);
        let (_, old) = leaf_signer(1, 0);
        let (_, new) = leaf_signer(1, 1);
        let raw = |v: Value| serde_json::value::to_raw_value(&v).unwrap();
        let create = PduWire {
            content: old.delegate(&raw(json!({"room_version": "12"}))).unwrap(),
            sender: alice.clone(),
            ..create().wire
        };
        let mut dag = RoomDag::new(create.sealed(Some(&old)).unwrap()).unwrap();
        // An event of alice's on the DAG's heads, signed by `signer`: her
        // member event (which delegates `signer`'s key) if `own`, else a
        // message, which carries the delegation if `carry`.
        let mut n = 0;
        let mut by = |dag: &RoomDag, signer: &Signer, own: bool, carry: bool| {
            n += 1;
            let base = match own {
                true => {
                    ev(dag, alice.as_str(), "m.room.member", Some(alice.as_str()), json!({}), n)
                }
                false => ev(dag, alice.as_str(), "m.room.message", None, json!({}), n),
            };
            let content = raw(json!({"membership": "join", "n": n}));
            let wire = PduWire {
                content: if own { signer.delegate(&content).unwrap() } else { content },
                ..base.wire
            };
            wire.sealed_carrying(Some(signer), carry).unwrap()
        };
        let join = by(&dag, &old, true, false);
        assert_eq!(dag.accept(join).unwrap(), Verdict::Accepted);
        // Written before the move, shown to us after it.
        let before = by(&dag, &old, false, false);
        // Ahead of her member event the new key signs by carrying its
        // delegation, and without it does not.
        let bare = by(&dag, &new, false, false);
        assert!(matches!(dag.accept(bare), Err(DagError::Unsigned(_))));
        let carried = by(&dag, &new, false, true);
        assert_eq!(dag.accept(carried).unwrap(), Verdict::Accepted);
        // Her member event moves to the new key.
        let moved = by(&dag, &new, true, false);
        assert_eq!(dag.accept(moved).unwrap(), Verdict::Accepted);
        let after = by(&dag, &new, false, false);
        assert_eq!(dag.accept(after).unwrap(), Verdict::Accepted);

        // The old key after the move: not as it was, not carrying its
        // delegation, not by a member event that goes back to it; nor
        // does the self-signing key's word take the member back.
        for (signer, own, carry) in [
            (&old, false, false),
            (&old, false, true),
            (&old, true, false),
            (&by_seed, true, false),
            (&by_seed, false, true),
        ] {
            let stale = by(&dag, signer, own, carry);
            assert!(matches!(dag.accept(stale), Err(DagError::Unsigned(_))), "{own} {carry}");
        }
        // What it signed before the move still stands, whenever it comes.
        assert_eq!(dag.accept(before).unwrap(), Verdict::Accepted);
    }

    /// A device that was logged out writes the member's member event
    /// from before the leaf moved, with a later timestamp: it does not
    /// take the slot from the one under the key the leaf moved to.
    #[cfg(feature = "experimental-fermion")]
    #[test]
    fn a_member_event_under_the_key_the_leaf_left_does_not_take_the_slot() {
        use crate::photon::identity::tests::leaf_signer;
        let (alice, old) = leaf_signer(1, 0);
        let (_, new) = leaf_signer(1, 1);
        let raw = |v: Value| serde_json::value::to_raw_value(&v).unwrap();
        let create = PduWire {
            content: old.delegate(&raw(json!({"room_version": "12"}))).unwrap(),
            sender: alice.clone(),
            ..create().wire
        };
        let create = create.sealed(Some(&old)).unwrap();
        let own = |dag: &RoomDag, signer: &identity::Signer, n: u64| {
            let base = ev(dag, alice.as_str(), "m.room.member", Some(alice.as_str()), json!({}), n);
            let content = signer.delegate(&raw(json!({"membership": "join", "n": n}))).unwrap();
            PduWire { content, ..base.wire }.sealed(Some(signer)).unwrap()
        };
        for stale_first in [false, true] {
            let mut dag = RoomDag::new(create.clone()).unwrap();
            let join = own(&dag, &old, 1);
            assert_eq!(dag.accept(join).unwrap(), Verdict::Accepted);
            // Both on the same heads.
            let moved = own(&dag, &new, 2);
            let stale = own(&dag, &old, 3);
            let moved_id = moved.event_id.clone();
            let order = if stale_first { [stale, moved] } else { [moved, stale] };
            for pdu in order {
                assert_eq!(dag.accept(pdu).unwrap(), Verdict::Accepted);
            }
            let state = dag.current_state().unwrap();
            let held = state.get(&("m.room.member".to_owned(), alice.to_string())).unwrap();
            assert_eq!(*held, moved_id, "stale first: {stale_first}");
        }
    }

    /// The leaf an invite names for the invited user cannot be stripped by
    /// whoever relays the invite, nor replaced with an older leaf by a
    /// second invite; and a kick that carries a copy of the user's
    /// delegation names no leaf for them.
    #[cfg(feature = "experimental-fermion")]
    #[test]
    fn what_an_invite_names_stays_named() {
        use crate::photon::identity::{self, INVITED_LEAF, tests::leaf_signer};
        let (alice, a) = leaf_signer(1, 0);
        let (bob, old) = leaf_signer(2, 0);
        let (_, new) = leaf_signer(2, 1);
        let leaf = |s: &identity::Signer| s.delegation().leaf.clone().unwrap();
        let raw = |v: Value| serde_json::value::to_raw_value(&v).unwrap();
        let create = PduWire {
            content: a.delegate(&raw(json!({"room_version": "12"}))).unwrap(),
            sender: alice.clone(),
            ..create().wire
        };
        let mut dag = RoomDag::new(create.sealed(Some(&a)).unwrap()).unwrap();
        let member =
            |dag: &RoomDag, of: &UserId, content: Box<serde_json::value::RawValue>, n: u64| {
                let base =
                    ev(dag, alice.as_str(), "m.room.member", Some(of.as_str()), json!({}), n);
                PduWire { content, ..base.wire }.sealed(Some(&a)).unwrap()
            };
        let join =
            member(&dag, &alice, a.delegate(&raw(json!({"membership": "join"}))).unwrap(), 1);
        assert_eq!(dag.accept(join).unwrap(), Verdict::Accepted);
        let invite = |dag: &RoomDag, named: Option<String>, n: u64| {
            let mut content = json!({"membership": "invite"});
            if let Some(named) = named {
                content[INVITED_LEAF] = named.into();
            }
            member(dag, &bob, raw(content), n)
        };
        let first = invite(&dag, Some(leaf(&new)), 2);
        assert_eq!(identity::leaf_in(&first), Some(leaf(&new)));

        // A relay hands the invite over without its content.
        let stripped =
            PduWire { content: raw(json!({"membership": "invite"})), ..first.wire.clone() };
        assert!(matches!(Pdu::from_wire(stripped), Err(PduError::Stripped)));

        assert_eq!(dag.accept(first).unwrap(), Verdict::Accepted);
        // A second invite by the leaf Bob left, or by none.
        for named in [Some(leaf(&old)), None] {
            let again = invite(&dag, named, 3);
            assert!(!matches!(dag.accept(again), Ok(Verdict::Accepted)));
        }
        let again = invite(&dag, Some(leaf(&new)), 4);
        assert_eq!(dag.accept(again).unwrap(), Verdict::Accepted);

        // A kick with a copy of Bob's old delegation.
        let kick =
            member(&dag, &bob, old.delegate(&raw(json!({"membership": "leave"}))).unwrap(), 5);
        assert_eq!(identity::leaf_in(&kick), None);
    }

    /// A leaf that a commit adds to the group must follow from the leaf
    /// that the user's member event (a join or an invite) named in the
    /// state the commit cites.
    #[cfg(feature = "experimental-fermion")]
    #[test]
    fn a_new_leaf_follows_the_named_leaf() {
        use std::collections::BTreeMap;

        use openmls::prelude::{BasicCredential, Credential};

        use crate::photon::{fermion::Wanted, identity::tests::leaf_signer};
        let user = user_id!("@alice:example.org").to_owned();
        let leaf = |generation| leaf_signer(2, generation).1.delegation().leaf.clone().unwrap();
        let credential =
            |leaf: &str| -> Credential { BasicCredential::new(leaf.as_bytes().to_vec()).into() };
        let master = vodozemac::Ed25519SecretKey::from_slice(&[2; 32]).public_key();
        let wanted =
            Wanted { masters: Some([(user.clone(), master)].into()), ..Default::default() };
        let named = |leaves: &[String]| BTreeMap::from([(user.clone(), leaves.to_vec())]);

        assert!(wanted.follows_named_leaf(&named(&[leaf(1)]), &credential(&leaf(1))));
        assert!(wanted.follows_named_leaf(&named(&[leaf(0)]), &credential(&leaf(1))));
        assert!(
            !wanted.follows_named_leaf(&named(&[leaf(1)]), &credential(&leaf(0))),
            "the leaf they left"
        );
        // No leaf named, or only by another user's leaf (which says nothing).
        assert!(wanted.follows_named_leaf(&BTreeMap::new(), &credential(&leaf(0))));
        let stranger = leaf_signer(3, 1).1.delegation().leaf.clone().unwrap();
        assert!(wanted.follows_named_leaf(&named(&[stranger.clone()]), &credential(&leaf(0))));
        assert!(!wanted.follows_named_leaf(&named(&[stranger, leaf(1)]), &credential(&leaf(0))));

        // A leaf in a tree taken whole is asked the same, by the leaves
        // our state names.
        let key = |leaf: &str| {
            serde_json::from_str::<crate::photon::fermion::Identity>(leaf).unwrap().key
        };
        let wanted = Wanted { named: named(&[leaf(1)]), ..wanted };
        assert!(wanted.accepts_in_tree(&credential(&leaf(1)), key(&leaf(1)).as_bytes()));
        assert!(wanted.accepts(&credential(&leaf(0)), key(&leaf(0)).as_bytes()));
        assert!(
            !wanted.accepts_in_tree(&credential(&leaf(0)), key(&leaf(0)).as_bytes()),
            "the leaf they left, in a tree"
        );
    }

    fn ts(n: u64) -> MilliSecondsSinceUnixEpoch {
        MilliSecondsSinceUnixEpoch(UInt::new(1_700_000_000_000 + n).unwrap())
    }

    fn create() -> Pdu {
        Pdu::from_wire(PduWire {
            event_type: "m.room.create".into(),
            content: serde_json::value::to_raw_value(&json!({"room_version": "12"})).unwrap(),
            state_key: Some(String::new()),
            sender: user_id!("@alice:example.org").to_owned(),
            origin_server_ts: ts(0),
            room_id: None,
            prev_events: vec![],
            prev_state_events: vec![],
            hashes: None,
            signatures: None,
        })
        .unwrap()
    }

    /// Build an event on the DAG's current extremities.
    fn ev(
        dag: &RoomDag,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        n: u64,
    ) -> Pdu {
        Pdu::from_wire(PduWire {
            event_type: event_type.into(),
            content: serde_json::value::to_raw_value(&content).unwrap(),
            state_key: state_key.map(ToOwned::to_owned),
            sender: OwnedUserId::try_from(sender).unwrap(),
            origin_server_ts: ts(n),
            room_id: Some(dag.room_id().to_owned()),
            prev_events: dag.event_extremities(),
            prev_state_events: dag.state_extremities(),
            hashes: None,
            signatures: None,
        })
        .unwrap()
    }

    fn send(
        dag: &mut RoomDag,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        n: u64,
    ) -> (Pdu, Verdict) {
        let pdu = ev(dag, sender, event_type, state_key, content, n);
        let verdict = dag.accept(pdu.clone()).unwrap();
        (pdu, verdict)
    }

    fn member(m: &str) -> Value {
        json!({"membership": m})
    }

    /// create -> alice joins -> power levels -> join rules -> name
    fn genesis() -> RoomDag {
        let mut dag = RoomDag::new(create()).unwrap();
        assert_eq!(
            send(&mut dag, ALICE, "m.room.member", Some(ALICE), member("join"), 1).1,
            Verdict::Accepted
        );
        assert_eq!(
            send(&mut dag, ALICE, "m.room.power_levels", Some(""), json!({"invite": 50}), 2).1,
            Verdict::Accepted
        );
        assert_eq!(
            send(&mut dag, ALICE, "m.room.join_rules", Some(""), json!({"join_rule": "invite"}), 3)
                .1,
            Verdict::Accepted
        );
        assert_eq!(
            send(&mut dag, ALICE, "m.room.name", Some(""), json!({"name": "photon"}), 4).1,
            Verdict::Accepted
        );
        dag
    }

    fn state_ids(dag: &mut RoomDag) -> Vec<(String, String)> {
        let mut keys: Vec<_> =
            dag.current_state().unwrap().keys().map(|(t, k)| (t.to_string(), k.clone())).collect();
        keys.sort();
        keys
    }

    /// `cargo test --release ... bench_concurrent_senders -- --ignored
    /// --nocapture`
    #[test]
    #[ignore = "benchmark"]
    fn bench_concurrent_senders() {
        use std::time::{Duration, Instant};
        let users: Vec<String> = (0..20).map(|i| format!("@u{i}:example.org")).collect();
        let mut main = genesis();
        let mut n = 10;
        for u in &users {
            send(&mut main, ALICE, "m.room.member", Some(u), member("invite"), n);
            send(&mut main, u, "m.room.member", Some(u), member("join"), n + 1);
            n += 2;
        }
        // Each user authors on its own, periodically refreshed, copy.
        let mut views: Vec<RoomDag> = users.iter().map(|_| main.clone()).collect();
        let mut authored = Vec::new();
        let mut seed = 1u64;
        let mut rnd = |m: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % m
        };
        for _ in 0..1000 {
            let i = rnd(20) as usize;
            if rnd(10) == 0 {
                let missing: Vec<Pdu> = authored
                    .iter()
                    .filter(|p: &&Pdu| !views[i].contains(&p.event_id).unwrap())
                    .cloned()
                    .collect();
                views[i].accept_all(missing).unwrap();
            }
            n += 1;
            let (pdu, _) = if rnd(10) == 0 {
                send(&mut views[i], &users[i], "m.room.topic", Some(""), json!({"topic": n}), n)
            } else {
                send(&mut views[i], &users[i], "m.room.message", None, json!({"body": n}), n)
            };
            authored.push(pdu);
        }
        let mut fresh = main.clone();
        let (mut accept, mut state, mut linear) = (Duration::ZERO, Duration::ZERO, Duration::ZERO);
        for pdu in authored {
            let t = Instant::now();
            fresh.accept_all(vec![pdu]).unwrap();
            accept += t.elapsed();
            let t = Instant::now();
            fresh.current_state().unwrap();
            state += t.elapsed();
            let t = Instant::now();
            fresh.linearize().unwrap();
            linear += t.elapsed();
        }
        let t = Instant::now();
        let bytes = serde_json::to_vec(&fresh.to_wires()).unwrap();
        println!(
            "1000 events: accept {accept:?}, current_state {state:?}, linearize {linear:?}; \
             one persist: {} KiB in {:?}",
            bytes.len() / 1024,
            t.elapsed()
        );
    }

    #[test]
    fn genesis_and_messages() {
        let mut dag = genesis();
        assert_eq!(
            state_ids(&mut dag),
            vec![
                ("m.room.create".to_owned(), String::new()),
                ("m.room.join_rules".to_owned(), String::new()),
                ("m.room.member".to_owned(), ALICE.to_owned()),
                ("m.room.name".to_owned(), String::new()),
                ("m.room.power_levels".to_owned(), String::new()),
            ]
        );
        let (msg, verdict) = send(
            &mut dag,
            ALICE,
            "m.room.message",
            None,
            json!({"body": "hi", "msgtype": "m.text"}),
            4,
        );
        assert_eq!(verdict, Verdict::Accepted);
        assert_eq!(dag.event_extremities(), vec![msg.event_id.clone()]);
        assert_eq!(dag.state_extremities().len(), 1, "a message is not a state extremity");
        assert_eq!(dag.accept(msg).unwrap(), Verdict::Duplicate);
        assert_eq!(dag.linearize().unwrap().len(), 6);
    }

    #[test]
    fn outsiders_are_rejected_until_invited() {
        let mut dag = genesis();
        let (_, v) = send(&mut dag, BOB, "m.room.message", None, json!({"body": "hi"}), 4);
        assert!(matches!(v, Verdict::Rejected(_)), "{v:?}");
        let (_, v) = send(&mut dag, BOB, "m.room.member", Some(BOB), member("join"), 5);
        assert!(matches!(v, Verdict::Rejected(_)), "no invite: {v:?}");

        assert_eq!(
            send(&mut dag, ALICE, "m.room.member", Some(BOB), member("invite"), 6).1,
            Verdict::Accepted
        );
        assert_eq!(
            send(&mut dag, BOB, "m.room.member", Some(BOB), member("join"), 7).1,
            Verdict::Accepted
        );
        assert_eq!(
            send(&mut dag, BOB, "m.room.message", None, json!({"body": "hi"}), 8).1,
            Verdict::Accepted
        );
        // Bob (PL 0) may not invite (needs 50).
        let (_, v) =
            send(&mut dag, BOB, "m.room.member", Some("@carol:example.org"), member("invite"), 9);
        assert!(matches!(v, Verdict::Rejected(_)), "{v:?}");
    }

    #[test]
    fn kicked_user_is_soft_failed_on_old_heads() {
        let mut dag = genesis();
        send(&mut dag, ALICE, "m.room.member", Some(BOB), member("invite"), 4);
        send(&mut dag, BOB, "m.room.member", Some(BOB), member("join"), 5);
        // Bob's message built before he sees the kick...
        let stale = ev(&dag, BOB, "m.room.message", None, json!({"body": "late"}), 7);
        assert_eq!(
            send(&mut dag, ALICE, "m.room.member", Some(BOB), member("leave"), 6).1,
            Verdict::Accepted
        );
        assert!(matches!(dag.accept(stale).unwrap(), Verdict::SoftFailed(_)));
        // ...and one built after it.
        let (_, v) = send(&mut dag, BOB, "m.room.message", None, json!({"body": "late"}), 8);
        assert!(matches!(v, Verdict::Rejected(_)));
        assert_eq!(dag.linearize().unwrap().len(), 8, "neither shows in the timeline");
        // Both persist, so a reload can still place events that cite them.
        let (reloaded, leftovers) = RoomDag::from_wires(dag.to_wires()).unwrap();
        assert!(leftovers.is_empty());
        assert_eq!(reloaded.to_wires().len(), 10);
        assert_eq!(reloaded.linearize().unwrap().len(), 8);
    }

    /// A partition heals. Bob (an admin throughout) changed the power
    /// levels on his side; the commit that wins was made on the other side
    /// and seals a state that does not include the change. The sealed state
    /// still authorises it, so it counts, before and after the seal moves,
    /// and bob has it to seal.
    #[test]
    fn an_unseen_state_event_the_sealed_state_authorises_counts() {
        let mut dag = genesis();
        send(&mut dag, ALICE, "m.room.member", Some(BOB), member("invite"), 5);
        send(&mut dag, BOB, "m.room.member", Some(BOB), member("join"), 6);
        let levels = json!({"users": {BOB: 100}});
        let (base, _) = send(&mut dag, ALICE, "m.room.power_levels", Some(""), levels, 7);
        assert!(dag.move_seal(vec![base.event_id.clone()]).unwrap().is_none());
        // Bob's side of the partition, and alice's.
        let levels = json!({"users": {BOB: 100}, "invite": 50});
        let unseen = ev(&dag, BOB, "m.room.power_levels", Some(""), levels, 8);
        let (theirs, _) = send(&mut dag, ALICE, "m.room.name", Some(""), json!({"name": "a"}), 9);
        let slot = ("m.room.power_levels".to_owned(), String::new());

        // Held before the seal moves: it stays.
        let mut held = dag.clone();
        assert_eq!(held.accept(unseen.clone()).unwrap(), Verdict::Accepted);
        assert!(held.move_seal(vec![theirs.event_id.clone()]).unwrap().is_none());
        assert_eq!(held.current_state().unwrap()[&slot], unseen.event_id);
        assert!(held.has_unsealed_by(user_id!("@bob:example.org")));

        // Arriving after: it counts on arrival.
        assert!(dag.move_seal(vec![theirs.event_id.clone()]).unwrap().is_none());
        assert_eq!(dag.accept(unseen.clone()).unwrap(), Verdict::Accepted);
        assert_eq!(dag.current_state().unwrap()[&slot], unseen.event_id);
    }

    #[test]
    fn missing_parents_park_then_accept() {
        let mut dag = genesis();
        let mut fork = dag.clone();
        let (a, _) = send(&mut fork, ALICE, "m.room.message", None, json!({"body": "a"}), 4);
        let (b, _) = send(&mut fork, ALICE, "m.room.topic", Some(""), json!({"topic": "t"}), 5);
        assert!(
            matches!(dag.accept(b.clone()), Err(DagError::MissingParents(ids)) if ids == vec![a.event_id.clone()])
        );
        assert!(dag.accept_all(vec![b, a]).unwrap().is_empty());
        assert_eq!(dag.linearize().unwrap().len(), 7);
    }

    #[test]
    fn gaps_are_tolerated() {
        let mut dag = genesis();
        let mut behind = dag.clone();
        send(&mut dag, ALICE, "m.room.message", None, json!({"body": "a"}), 4);
        let (b, _) = send(&mut dag, ALICE, "m.room.message", None, json!({"body": "b"}), 5);

        // Without `a`, `b` only goes in with gaps allowed.
        assert_eq!(behind.accept_all(vec![b.clone()]).unwrap().len(), 1);
        assert!(behind.accept_all_with_gaps(vec![b.clone()]).unwrap().is_empty());
        // The old head stays an extremity until the next event merges it.
        assert!(behind.event_extremities().contains(&b.event_id));
    }

    #[test]
    fn concurrent_forks_converge_regardless_of_order() {
        let mut base = genesis();
        send(&mut base, ALICE, "m.room.member", Some(BOB), member("invite"), 4);
        send(&mut base, BOB, "m.room.member", Some(BOB), member("join"), 5);
        send(
            &mut base,
            ALICE,
            "m.room.power_levels",
            Some(""),
            json!({"users": {BOB: 50}, "invite": 50}),
            6,
        );

        // Alice and Bob each set the topic and send a message without
        // seeing each other's events.
        let (a_topic, _) =
            send(&mut base.clone(), ALICE, "m.room.topic", Some(""), json!({"topic": "alice"}), 10);
        let (a_msg, _) = {
            let mut d = base.clone();
            d.accept(a_topic.clone()).unwrap();
            send(&mut d, ALICE, "m.room.message", None, json!({"body": "a"}), 11)
        };
        let (b_topic, _) =
            send(&mut base.clone(), BOB, "m.room.topic", Some(""), json!({"topic": "bob"}), 10);
        let (b_msg, _) = {
            let mut d = base.clone();
            d.accept(b_topic.clone()).unwrap();
            send(&mut d, BOB, "m.room.message", None, json!({"body": "b"}), 11)
        };

        let mut one = base.clone();
        for e in [&a_topic, &a_msg, &b_topic, &b_msg] {
            assert_eq!(one.accept(e.clone()).unwrap(), Verdict::Accepted);
        }
        let mut two = base.clone();
        for e in [&b_msg, &b_topic, &a_msg, &a_topic] {
            let _ = two.accept(e.clone());
        }
        two.accept_all(vec![b_msg, a_msg]).unwrap();

        assert_eq!(*one.current_state().unwrap(), *two.current_state().unwrap());
        let topic =
            one.current_state().unwrap()[&("m.room.topic".to_owned(), String::new())].clone();
        assert_eq!(topic, a_topic.event_id, "alice (creator, infinite PL) wins the topic conflict");
        let ids = |d: &RoomDag| {
            d.linearize().unwrap().iter().map(|p| p.event_id.clone()).collect::<Vec<_>>()
        };
        assert_eq!(ids(&one), ids(&two));
        assert_eq!(one.state_extremities().len(), 2);

        // A merge event by alice heals the fork.
        let (_, v) = send(&mut one, ALICE, "m.room.message", None, json!({"body": "merge"}), 12);
        assert_eq!(v, Verdict::Accepted);
        assert_eq!(one.event_extremities().len(), 1);
        assert_eq!(one.state_extremities().len(), 2, "messages don't merge the state DAG");
        send(&mut one, ALICE, "m.room.topic", Some(""), json!({"topic": "final"}), 13);
        assert_eq!(one.state_extremities().len(), 1);
    }

    #[test]
    fn snapshot_roundtrip_rederives_verdicts() {
        let mut dag = genesis();
        send(&mut dag, BOB, "m.room.message", None, json!({"body": "spam"}), 4); // rejected
        send(&mut dag, ALICE, "m.room.message", None, json!({"body": "hi"}), 5);
        let wires = dag.to_wires();
        assert_eq!(wires.len(), 7, "rejected events persist: later events may cite them");
        let (mut again, leftovers) =
            RoomDag::from_wires(wires.into_iter().rev().collect()).unwrap();
        assert!(leftovers.is_empty());
        assert_eq!(*again.current_state().unwrap(), *dag.current_state().unwrap());
        assert_eq!(again.event_extremities(), dag.event_extremities());
    }

    #[test]
    fn wrong_room_and_second_create() {
        let mut dag = genesis();
        let mut other = RoomDag::new(
            Pdu::from_wire(PduWire { origin_server_ts: ts(99), ..create().wire }).unwrap(),
        )
        .unwrap();
        let foreign = ev(&other, ALICE, "m.room.member", Some(ALICE), member("join"), 1);
        assert!(matches!(dag.accept(foreign.clone()), Err(DagError::WrongRoom(..))));
        assert_eq!(other.accept(foreign).unwrap(), Verdict::Accepted);
        assert!(matches!(dag.accept(create()).unwrap(), Verdict::Duplicate));
    }
}
