//! Photon: client-side Matrix rooms over to-device messages.
//!
//! Rooms exist only on the participating clients. Each client keeps the room
//! DAG, authorises and resolves state itself (neutrino's v12 rules plus the
//! MSC4242 state-DAG links), fans events out as encrypted to-device messages
//! to the cross-signed devices of the room's users, and injects what it
//! receives into the normal sync pipeline so the room list and timeline work
//! unchanged.
//!
//! Events are Megolm-encrypted, and control messages (invites, repair)
//! Olm-encrypted. With `experimental-fermion` the room has an MLS group
//! instead, and events are its application messages (see [`fermion`]).
//!
//! See `docs/photon/DESIGN.md` for the design.

/// The create content's flag for a room its transport carries: see
/// [`Photon::carried`].
pub const CARRIED: &str = "org.matrix.experimental.photon.carried";

/// Axion: an unlinkability layer over hadron's shared leaf, removing the
/// metadata hadron still shows a homeserver (`docs/axion/DESIGN.md`).
#[cfg(feature = "experimental-axion")]
pub mod axion;
/// The axion entry points when axion is off: every message is addressed to
/// an account.
#[cfg(all(feature = "experimental-fermion", not(feature = "experimental-axion")))]
#[path = "axion_off.rs"]
pub mod axion;
pub mod dag;
pub mod delivery;
pub mod ephemeral;
pub mod event;
#[cfg(feature = "experimental-fermion")]
pub mod fermion;
pub mod identity;
pub mod inject;
pub mod lifecycle;
pub mod neutrino;
#[cfg(feature = "experimental-portable")]
pub mod portable;
pub mod repair;
mod store;
mod time;
pub mod transport;

#[cfg(not(feature = "experimental-fermion"))]
use std::ops::Deref as _;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use matrix_sdk_base::{
    RoomState,
    crypto::{CollectStrategy, DecryptionSettings, TrustRequirement},
    deserialized_responses::{AlgorithmInfo, EncryptionInfo, VerificationLevel, VerificationState},
};
use matrix_sdk_common::{executor::spawn, sleep::sleep};
#[cfg(not(feature = "experimental-fermion"))]
use ruma::to_device::DeviceIdOrAllDevices;
use ruma::{
    DeviceId, EventId, MilliSecondsSinceUnixEpoch, OwnedDeviceId, OwnedEventId, OwnedRoomId,
    OwnedUserId, RoomId, TransactionId, UserId,
    events::{
        AnySyncStateEvent, StaticEventContent as _, ToDeviceEvent, room::member::MembershipState,
    },
    serde::Raw,
};
use serde::Serialize;
use tokio::sync::Mutex;
use tracing::{Instrument as _, debug, info, info_span, instrument, warn};

use self::{
    dag::{DagError, RoomDag, StateMap, Verdict},
    event::{Pdu, PduError, PduWire},
    inject::RoomUpdate,
    transport::{
        DEVICES_FIELD, PhotonEncryptedContent, PhotonEphemeralContent, PhotonEventContent,
        PhotonInviteContent, PhotonSyncContent, Recipient, SHARED_TO_DEVICE_FEATURE,
        device_list_hash, recipient_set_hash, shared_to_device,
    },
};
use crate::{
    Client,
    encryption::identities::Device,
    event_handler::{EventHandlerHandle, RawEvent},
};

/// The device-list hash in a to-device event's (or Megolm plaintext's)
/// content.
fn claim(event: &serde_json::value::RawValue) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Content {
        devices: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct Event {
        content: Content,
    }
    serde_json::from_str::<Event>(event.get()).ok()?.content.devices
}

/// How long inbound events wait to be injected together.
const SHOW_BATCH_DELAY: Duration = Duration::from_millis(50);

/// The longest shown tail re-sent to keep the timeline in canonical order
/// when older events arrive; past it only the new events go, appended out
/// of order. Without the cap, every repair answer in a busy room re-injects
/// most of the timeline, and the view falls minutes behind the DAG.
// Shortcut: an insert-at-position event cache API would remove the
// trade-off.
const MAX_SHOWN_TAIL: usize = 64;

/// The most events parked for one room, and the most rooms parked for (or
/// asked for, or holding a parked Welcome). Past either, an arrival is
/// dropped: any authenticated user can make us park, and a dropped event
/// that mattered is a missing parent the next heads exchange asks for.
pub(crate) const MAX_PARKED: usize = 4096;
pub(crate) const MAX_PARKED_ROOMS: usize = 1024;

/// A user's devices photon talks to, and their [`device_list_hash`].
struct Eligible {
    /// The crypto crate's devices, not [`Device`]: that one holds the
    /// client, which holds this cache, and the reference cycle would keep
    /// the client from ever being freed.
    devices: Vec<matrix_sdk_base::crypto::Device>,
    /// Their devices whether cross-signed or not: where a room names their
    /// master key, a leaf is checked against that, not against the
    /// identity our homeserver serves for them.
    #[cfg_attr(not(feature = "experimental-fermion"), allow(dead_code))]
    listed: Vec<matrix_sdk_base::crypto::Device>,
    hash: String,
    /// Whether these needed cross-signing.
    required: bool,
}

impl Eligible {
    fn devices<'a>(&'a self, client: &'a Client) -> impl Iterator<Item = Device> + 'a {
        self.devices.iter().map(|inner| Device { inner: inner.clone(), client: client.clone() })
    }

    #[cfg(feature = "experimental-fermion")]
    fn listed<'a>(&'a self, client: &'a Client) -> impl Iterator<Item = Device> + 'a {
        self.listed.iter().map(|inner| Device { inner: inner.clone(), client: client.clone() })
    }
}

/// An outstanding `get_missing`.
struct Asking {
    /// When it was sent, or when its latest chunk of answer arrived.
    at: ruma::time::Instant,
    /// Ids we'd have asked for meanwhile, to ask for once it's answered.
    deferred: HashSet<OwnedEventId>,
}

/// Per-client photon state, hung off `ClientInner`.
#[derive(Default)]
pub(crate) struct PhotonState {
    /// Photon is off for this client ([`Client::set_photon_off`]): no
    /// handlers, and recovery makes and takes no succession key.
    pub(crate) off: std::sync::atomic::AtomicBool,
    /// The transport standing in for the homeserver, if any (`portable`).
    #[cfg(feature = "experimental-portable")]
    pub(crate) portable: OnceLock<Arc<dyn portable::Transport>>,
    /// The route beside the homeserver, if any (`portable::route`).
    #[cfg(feature = "experimental-portable")]
    pub(crate) route: OnceLock<portable::route::RouteState>,
    /// Loaded room DAG working sets.
    dags: Mutex<HashMap<OwnedRoomId, RoomDag>>,
    /// Events whose parents haven't arrived yet, per room (see
    /// [`MAX_PARKED`]).
    parked: Mutex<HashMap<OwnedRoomId, Vec<Pdu>>>,
    /// The DMLS epoch (hex) each fermion event was decrypted under, for the
    /// timeline to show. In memory only: a restart forgets, and the UI
    /// just shows nothing.
    // Shortcut: cleared when it reaches EPOCH_OF_CAP entries.
    pub(crate) epoch_of: std::sync::Mutex<HashMap<OwnedEventId, String>>,
    /// The events that first reached us by the route (`portable::route`),
    /// not the server: for an application to show.
    // ponytail: in memory, cleared at EPOCH_OF_CAP entries; keep it with the
    // stored event if it should outlive a restart.
    pub(crate) by_route: std::sync::Mutex<HashSet<OwnedEventId>>,
    /// Where the events this device sent have got to ([`delivery`]).
    pub(crate) delivery: std::sync::Mutex<HashMap<OwnedEventId, delivery::Delivery>>,
    /// Changes with `delivery`.
    pub(crate) delivery_version: AtomicU64,
    /// Whether `delivery` holds what was saved.
    pub(crate) delivery_loaded: AtomicBool,
    /// Held from building an event to encrypting it, and across a commit,
    /// so an event is encrypted under the epoch it was built in: a commit's
    /// parents are then all readable before it, and receivers can apply
    /// commits in DAG order.
    // Shortcut: one lock per client; per room if sends contend.
    sending: Mutex<()>,
    /// The device each parked event came from, which holds its ancestry and
    /// so is the one to ask for its missing parents.
    parked_from: Mutex<HashMap<OwnedEventId, OwnedDeviceId>>,
    #[cfg(not(feature = "experimental-fermion"))]
    handler: OnceLock<[EventHandlerHandle; 3]>,
    #[cfg(feature = "experimental-fermion")]
    handler: OnceLock<[EventHandlerHandle; 7]>,
    /// Event ids we asked a peer for, and which device we asked: we may
    /// accept them from any answer until they arrive.
    wanted: Mutex<HashMap<OwnedRoomId, HashMap<OwnedEventId, OwnedDeviceId>>>,
    /// Event ids a peer was asked for and answered without, per room:
    /// nobody has supplied them, so events waiting on them may be accepted
    /// over the gap. Still accepted from any answer that brings them.
    lacking: Mutex<HashMap<OwnedRoomId, HashSet<OwnedEventId>>>,
    /// Parents of accepted events that the DAG lacks (accepted over gaps),
    /// per room: asked for on every repair, and never claimed as held, as
    /// a peer takes every ancestor of what we hold as held too.
    // Shortcut: in memory; a restart forgets them until rediscovered.
    holes: Mutex<HashMap<OwnedRoomId, HashSet<OwnedEventId>>>,
    /// Outstanding `get_missing`s, one per room and peer at a time, as
    /// answers can queue for a minute behind the peer's backlog and every
    /// overlapping request refetches the same gap.
    asking: Mutex<HashMap<(OwnedRoomId, OwnedDeviceId), Asking>>,
    /// Rooms we asked a peer for with `get_room`.
    asked_rooms: Mutex<HashSet<OwnedRoomId>>,
    /// Users whose device lists we have queried; later changes reach us via
    /// the device-list hash their messages carry.
    queried: Mutex<HashSet<OwnedUserId>>,
    /// The last device-list hash each user claimed that made us re-query
    /// them, so a claim we can't match (their view is stale, or the server
    /// hides a device) isn't re-queried on every message.
    claims: Mutex<HashMap<OwnedUserId, String>>,
    /// Who is typing in each room, until when.
    typing: Mutex<HashMap<OwnedRoomId, HashMap<OwnedUserId, ruma::time::Instant>>>,
    /// The recipient set we last sent each room's events to, as a base for
    /// the next delta when the server supports shared to-device content.
    sent_sets: Mutex<HashMap<OwnedRoomId, BTreeSet<Recipient>>>,
    /// The resolved state we last injected for each room, so injections carry
    /// only what resolution changed.
    shown: Mutex<HashMap<OwnedRoomId, Arc<StateMap>>>,
    /// Inbound events waiting to be injected together, per room.
    pending_show: Mutex<HashMap<OwnedRoomId, Vec<Pdu>>>,
    /// Keeps batched injections in order.
    show_lock: Mutex<()>,
    /// Only talk to devices cross-signed by their owner (and require our own
    /// cross-signing). Off in tests.
    require_cross_signed: AtomicBool,
    /// Whether rooms we create name an arbiter on our homeserver. Without
    /// one, forks resolve by epoch id (MSC §5.5).
    arbiter_rooms: AtomicBool,
    /// Each user's eligible devices, cached because verifying their
    /// cross-signing for every message is expensive. A user's entry is
    /// dropped whenever a key query returns them.
    eligible: Mutex<HashMap<OwnedUserId, Arc<Eligible>>>,
    /// Bumped on every invalidation, so a lookup racing one isn't cached.
    eligible_gen: AtomicU64,
    /// Whether the task that invalidates `eligible` is running.
    watching_devices: AtomicBool,
    /// How long an unanswered `get_missing` keeps other peers from being
    /// asked (see [`repair`]).
    ask_patience_ms: AtomicU64,
    /// How long an unanswered `get_missing` holds off asking the same peer
    /// again (see [`repair`]).
    ask_timeout_ms: AtomicU64,
    /// Every event id a peer sent us by repair or Welcome history, read or
    /// not: what crossed the wire in plaintext.
    #[cfg(any(test, feature = "testing"))]
    fetched: Mutex<Vec<OwnedEventId>>,
    /// How many timeline events [`Photon::show`] has injected, ever.
    #[cfg(any(test, feature = "testing"))]
    shown_timeline: AtomicU64,
    #[cfg(feature = "experimental-fermion")]
    fermion: fermion::State,
}

/// How many events' epochs are remembered before forgetting them all.
#[cfg(feature = "experimental-fermion")]
pub(crate) const EPOCH_OF_CAP: usize = 4096;

impl PhotonState {
    /// The DMLS epoch an event was decrypted under, if we saw it.
    pub(crate) fn epoch_of(&self, event_id: &EventId) -> Option<String> {
        self.epoch_of.lock().expect("not poisoned").get(event_id).cloned()
    }

    /// Remember that an event first reached us by the route.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) fn set_by_route(&self, event_id: OwnedEventId) {
        let mut set = self.by_route.lock().expect("not poisoned");
        if set.len() >= EPOCH_OF_CAP {
            set.clear();
        }
        set.insert(event_id);
    }

    /// Remember the DMLS epoch an event was decrypted under.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) fn set_epoch_of(&self, event_id: OwnedEventId, epoch: String) {
        let mut map = self.epoch_of.lock().expect("not poisoned");
        if map.len() >= EPOCH_OF_CAP {
            map.clear();
        }
        map.insert(event_id, epoch);
    }

    pub(crate) fn new() -> Self {
        Self {
            require_cross_signed: AtomicBool::new(true),
            arbiter_rooms: AtomicBool::new(false),
            ask_patience_ms: AtomicU64::new(repair::ASK_PATIENCE_MS),
            ask_timeout_ms: AtomicU64::new(repair::ASK_TIMEOUT_MS),
            ..Default::default()
        }
    }
}

/// Errors from the photon layer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The event failed the auth rules on our own copy of the room.
    #[error("not authorised: {0}")]
    NotAuthorized(String),
    /// We don't have this room.
    #[error("unknown photon room {0}")]
    UnknownRoom(OwnedRoomId),
    /// The DAG refused the event.
    #[error(transparent)]
    Dag(#[from] DagError),
    /// Malformed event.
    #[error(transparent)]
    Pdu(#[from] PduError),
    /// A store or network error.
    #[error(transparent)]
    Sdk(#[from] crate::Error),
    /// A store error.
    #[error(transparent)]
    Store(#[from] matrix_sdk_base::StoreError),
    /// JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Loading a room's DAG made no progress.
    #[error("loading the DAG made no progress")]
    Stuck,
    /// OpenMLS refused.
    #[cfg(feature = "experimental-fermion")]
    #[error("mls: {0}")]
    Mls(String),
}

pub(crate) type Result<T, E = Error> = std::result::Result<T, E>;

impl From<Error> for crate::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Sdk(error) => error,
            Error::Store(error) => error.into(),
            other => crate::Error::UnknownError(Box::new(other)),
        }
    }
}

/// What became of an inbound event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ingested {
    /// Accepted into the DAG (and injected if we're joined).
    Accepted,
    /// Known already, soft-failed or rejected; nothing shown.
    Ignored(String),
    /// Waiting for its parents.
    Parked,
    /// Dropped before evaluation (sender mismatch, unknown room, untrusted
    /// device).
    Dropped(String),
}

/// Run an inbound handler in a span naming our user, logging its outcome and
/// whether it was slow.
async fn handled(client: &Client, kind: &str, handler: impl Future<Output = Result<Ingested>>) {
    let span = info_span!("photon", me = ?client.user_id());
    let started = ruma::time::Instant::now();
    let outcome = handler.instrument(span.clone()).await;
    let _entered = span.enter();
    let ms = started.elapsed().as_millis();
    if ms > 20 {
        debug!(kind, ms, "photon: slow inbound");
    }
    match outcome {
        Ok(Ingested::Accepted) => {}
        Ok(outcome) => debug!(kind, ?outcome, "photon: inbound not accepted"),
        Err(error) => warn!(kind, ?error, "photon: failed to handle inbound"),
    }
}

/// The photon handle of a [`Client`].
#[derive(Clone, Debug)]
pub struct Photon {
    client: Client,
}

impl Client {
    /// Leave photon off for this client: [`Self::photon`] registers no
    /// handlers (what arrives for photon rooms is ignored, so none appear),
    /// and setting recovery up or recovering makes and takes no succession
    /// key. Call before anything else is asked of the client; on by default.
    pub fn set_photon_off(&self, off: bool) {
        self.inner.photon.off.store(off, Ordering::Relaxed);
    }

    /// Photon: client-side rooms over to-device messages.
    pub fn photon(&self) -> Photon {
        let photon = Photon { client: self.clone() };
        if photon.state().off.load(Ordering::Relaxed) {
            return photon;
        }
        photon.state().handler.get_or_init(|| {
            let events = self.add_event_handler(
                |event: ToDeviceEvent<PhotonEncryptedContent>, client: Client| async move {
                    let photon = client.photon();
                    handled(&client, "event", photon.receive(event)).await;
                },
            );
            let invites = self.add_event_handler(
                |event: ToDeviceEvent<PhotonInviteContent>,
                 info: Option<EncryptionInfo>,
                 raw: RawEvent,
                 client: Client| async move {
                    let photon = client.photon();
                    handled(&client, "invite", photon.receive_invite(event, info, claim(&raw)))
                        .await;
                },
            );
            let sync = self.add_event_handler(
                |event: ToDeviceEvent<PhotonSyncContent>,
                 info: Option<EncryptionInfo>,
                 raw: RawEvent,
                 client: Client| async move {
                    let photon = client.photon();
                    handled(&client, "sync", photon.receive_sync(event, info, claim(&raw))).await;
                },
            );
            #[cfg(feature = "experimental-fermion")]
            let welcomes = self.add_event_handler(
                |event: ToDeviceEvent<fermion::arbiter::FermionWelcomeContent>,
                 info: Option<EncryptionInfo>,
                 raw: RawEvent,
                 client: Client| async move {
                    let photon = client.photon();
                    handled(&client, "welcome", photon.receive_welcome(event, info, claim(&raw)))
                        .await;
                },
            );
            #[cfg(feature = "experimental-fermion")]
            let mls = self.add_event_handler(
                |event: ToDeviceEvent<fermion::transport::FermionEncryptedContent>,
                 client: Client| async move {
                    let photon = client.photon();
                    handled(&client, "mls", photon.receive_mls(event)).await;
                },
            );
            #[cfg(feature = "experimental-fermion")]
            let sealed = self.add_event_handler(
                |event: ToDeviceEvent<fermion::inbox::SealedContent>, client: Client| async move {
                    let photon = client.photon();
                    handled(&client, "sealed", photon.receive_sealed(event)).await;
                },
            );
            #[cfg(feature = "experimental-fermion")]
            let moved = self.add_event_handler(
                |event: ToDeviceEvent<fermion::inbox::MovedContent>, client: Client| async move {
                    let photon = client.photon();
                    handled(&client, "moved", photon.receive_moved(event)).await;
                },
            );
            // Resume reading the mailboxes a previous session left open.
            #[cfg(feature = "experimental-fermion")]
            {
                let client = self.downgrade();
                spawn(async move {
                    if let Some(client) = client.get() {
                        client.photon().start_mailbox_loop();
                    }
                });
            }
            #[cfg(feature = "experimental-fermion")]
            return [events, invites, sync, welcomes, mls, sealed, moved];
            #[cfg(not(feature = "experimental-fermion"))]
            [events, invites, sync]
        });
        photon
    }
}

/// Who a control message came from, and where an answer to it goes.
#[derive(Clone, Debug)]
pub(crate) enum Peer {
    /// A device, reached by Olm.
    Device(Device),
    /// A user whose devices share a leaf (hadron): reached by a message
    /// sealed to their inbox key, see `fermion::inbox`.
    #[cfg_attr(not(feature = "experimental-fermion"), allow(dead_code))]
    User {
        /// The user.
        user: OwnedUserId,
        /// The device that spoke, as it names itself; `*` if none did.
        device: OwnedDeviceId,
        /// Their inbox key.
        inbox: Vec<u8>,
    },
}

impl Peer {
    pub(crate) fn user_id(&self) -> &UserId {
        match self {
            Self::Device(device) => device.user_id(),
            Self::User { user, .. } => user,
        }
    }

    pub(crate) fn device_id(&self) -> &DeviceId {
        match self {
            Self::Device(device) => device.device_id(),
            Self::User { device, .. } => device,
        }
    }
}

impl Peer {
    /// What asks of this peer and its answers are filed under: a device,
    /// or a user where devices share a leaf (we ask `*` and any device of
    /// theirs answers, under its own name).
    pub(crate) fn asked_as(&self) -> &DeviceId {
        match self {
            Self::Device(device) => device.device_id(),
            Self::User { user, .. } => user.as_str().into(),
        }
    }
}

impl From<Device> for Peer {
    fn from(device: Device) -> Self {
        Self::Device(device)
    }
}

impl Photon {
    fn state(&self) -> &PhotonState {
        &self.client.inner.photon
    }

    /// How long an unanswered `get_missing` keeps other peers from being
    /// asked (default 30 s); 0 asks any peer whose heads show it ahead.
    pub fn set_ask_patience_ms(&self, ms: u64) {
        self.state().ask_patience_ms.store(ms, Ordering::Relaxed);
    }

    /// How long an unanswered `get_missing` holds off asking the same peer
    /// again (default 90 s).
    pub fn set_ask_timeout_ms(&self, ms: u64) {
        self.state().ask_timeout_ms.store(ms, Ordering::Relaxed);
    }

    /// Test access: every event id peers have sent this device by repair or
    /// Welcome history, whether or not it was kept.
    #[cfg(any(test, feature = "testing"))]
    pub async fn fetched_for_testing(&self) -> Vec<OwnedEventId> {
        self.state().fetched.lock().await.clone()
    }

    /// Test access: how many timeline events `show` has injected, ever.
    #[cfg(any(test, feature = "testing"))]
    pub fn shown_timeline_for_testing(&self) -> u64 {
        self.state().shown_timeline.load(Ordering::Relaxed)
    }

    /// Whether to only use devices cross-signed by their owner (default:
    /// yes).
    pub fn set_require_cross_signed_devices(&self, require: bool) {
        self.state().require_cross_signed.store(require, Ordering::Relaxed);
    }

    fn require_cross_signed(&self) -> bool {
        self.state().require_cross_signed.load(Ordering::Relaxed)
    }

    /// Whether rooms created from now on name an arbiter (not by default:
    /// forks resolve by epoch id, MSC §5.5). A sequenced (vanilla MLS)
    /// room names one regardless.
    pub fn set_arbiter_rooms(&self, arbiter: bool) {
        self.state().arbiter_rooms.store(arbiter, Ordering::Relaxed);
    }

    #[cfg_attr(not(feature = "experimental-fermion"), allow(dead_code))]
    pub(crate) fn arbiter_rooms(&self) -> bool {
        // A portable transport has no arbiter.
        #[cfg(feature = "experimental-portable")]
        if self.is_portable() {
            return false;
        }
        // A route takes plain to-device requests apart by recipient; the
        // shared form would pass it by.
        #[cfg(feature = "experimental-portable")]
        if self.state().route.get().is_some() {
            return false;
        }
        self.state().arbiter_rooms.load(Ordering::Relaxed)
    }

    /// Test access to a room's DAG.
    #[cfg(any(test, feature = "testing"))]
    pub async fn with_dag_for_testing<R>(
        &self,
        room_id: &RoomId,
        mut f: impl FnMut(&mut RoomDag) -> R,
    ) -> R {
        self.with_dag(room_id, |dag| Ok(f(dag))).await.unwrap().expect("room exists")
    }

    /// Author an event in a photon room: accept it locally, show it, and fan
    /// it out to every device of the room's joined and invited users.
    #[instrument(skip(self, content))]
    pub async fn send_event(
        &self,
        room_id: &RoomId,
        event_type: &str,
        state_key: Option<&str>,
        content: &impl Serialize,
    ) -> Result<OwnedEventId> {
        self.send_event_with_txn(room_id, event_type, state_key, content, None).await
    }

    /// [`Self::send_event`] with the transaction id of the local echo this
    /// event retires.
    pub(crate) async fn send_event_with_txn(
        &self,
        room_id: &RoomId,
        event_type: &str,
        state_key: Option<&str>,
        content: &impl Serialize,
        txn_id: Option<&TransactionId>,
    ) -> Result<OwnedEventId> {
        #[cfg(feature = "experimental-fermion")]
        self.ensure_slot(room_id).await?;
        let _one_epoch = self.state().sending.lock().await;
        // A vanilla MLS room refuses what its sequencer could not order:
        // see `refuse_membership_change_if_arbiter_unreachable`.
        #[cfg(feature = "experimental-fermion")]
        if event_type == "m.room.member" {
            self.refuse_membership_change_if_arbiter_unreachable(room_id).await?;
        } else if state_key.is_none() {
            self.refuse_if_group_stale(room_id).await?;
        }
        let (pdu, recipients) = self.author(room_id, event_type, state_key, content).await?;
        // Record the epoch our event goes out under (the `sending` lock
        // keeps it current) before injecting, as for a received event.
        #[cfg(feature = "experimental-fermion")]
        self.stamp_own(room_id, &pdu.event_id, None).await?;
        self.inject_with_txn(room_id, &[&pdu], txn_id).await?;
        let (sent, direct) = delivery::watch(self.fan_out(&recipients, &pdu)).await;
        if let Err(error) = &sent
            && !self.left_to_repair(error)
        {
            return sent.map(|()| pdu.event_id);
        }
        self.note_sent(&pdu.event_id, &recipients, direct, sent.is_ok()).await;
        if let Err(error) = sent {
            warn!(%room_id, event_id = %pdu.event_id, ?error, "photon: the server took no copy of an event; left to repair");
        }
        Ok(pdu.event_id)
    }

    /// Whether an event of ours that the server could not be handed is
    /// sent all the same: with a route beside the server, when the server
    /// did not answer. The event is in the room by then, the route has
    /// carried it to whoever it reaches, and the rest pull it when they
    /// next hear our heads ([`Self::resync`]). Failing instead would have
    /// the caller send it again as a second event, and (the send queue
    /// stops at a network error) hold back what the route could carry
    /// until the server returns.
    fn left_to_repair(&self, error: &Error) -> bool {
        #[cfg(feature = "experimental-portable")]
        if let Error::Sdk(crate::Error::Http(http)) = error {
            use crate::error::RetryKind;
            return self.state().route.get().is_some_and(|route| !route.closed())
                && matches!(
                    http.retry_kind(),
                    RetryKind::NetworkFailure | RetryKind::Transient { .. }
                );
        }
        let _ = error;
        false
    }

    /// Build an event on the room's extremities and accept it into our DAG,
    /// refusing what our own copy of the room would reject. Returns the event
    /// and the users who should receive it.
    pub(crate) async fn author(
        &self,
        room_id: &RoomId,
        event_type: &str,
        state_key: Option<&str>,
        content: &impl Serialize,
    ) -> Result<(Pdu, Vec<OwnedUserId>)> {
        let sender = self.member_id().await?;
        self.author_as(room_id, &sender, event_type, state_key, content).await
    }

    /// [`Self::author`] under one of our ids other than the member id: a
    /// join of an invite that named our mxid.
    pub(crate) async fn author_as(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        event_type: &str,
        state_key: Option<&str>,
        content: &impl Serialize,
    ) -> Result<(Pdu, Vec<OwnedUserId>)> {
        let pdu =
            self.build_event_as(room_id, sender, event_type, state_key, content, None).await?;
        let users = self.accept_built(room_id, &pdu).await?;
        Ok((pdu, users))
    }

    /// The first half of [`Self::author`]: the event, built on the room's
    /// extremities but not yet accepted, so a caller can still drop it.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn build_event(
        &self,
        room_id: &RoomId,
        event_type: &str,
        state_key: Option<&str>,
        content: &impl Serialize,
    ) -> Result<Pdu> {
        let sender = self.member_id().await?;
        self.build_event_as(room_id, &sender, event_type, state_key, content, None).await
    }

    /// [`Self::build_event`] for an event with no state key, on the state
    /// heads `heads` rather than the room's state extremities as they are
    /// now (a commit, whose seal was fixed before it was built).
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn build_event_on(
        &self,
        room_id: &RoomId,
        event_type: &str,
        content: &impl Serialize,
        heads: Vec<OwnedEventId>,
    ) -> Result<Pdu> {
        let sender = self.member_id().await?;
        self.build_event_as(room_id, &sender, event_type, None, content, Some(heads)).await
    }

    async fn build_event_as(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        event_type: &str,
        state_key: Option<&str>,
        content: &impl Serialize,
        heads: Option<Vec<OwnedEventId>>,
    ) -> Result<Pdu> {
        let sender = sender.to_owned();
        let signer = self.signer(Some(room_id), &sender).await?;
        let mut content = serde_json::value::to_raw_value(content)?;
        // The app names users by address; the room's power levels are by
        // member id (what `identity::alias_event` undoes on the way out).
        if event_type == "m.room.power_levels" {
            let mut levels: serde_json::Value = serde_json::from_str(content.get())?;
            if let Some(users) = levels.get_mut("users").and_then(|u| u.as_object_mut()) {
                let mut by_member = serde_json::Map::new();
                for (user, level) in std::mem::take(users) {
                    let member = match <&UserId>::try_from(user.as_str()) {
                        Ok(user) => self.member_in(room_id, user).await?.to_string(),
                        Err(_) => user,
                    };
                    by_member.insert(member, level);
                }
                *users = by_member;
                content = serde_json::value::to_raw_value(&levels)?;
            }
        }
        let ts = MilliSecondsSinceUnixEpoch::now();
        // `with_dag` may run the closure again after loading more of the
        // DAG: a rerun must return the same event.
        let mut built = None;
        self.with_dag(room_id, |dag| match &built {
            Some(pdu) => Ok(Pdu::clone(pdu)),
            None => Ok(built
                .insert(build(
                    dag,
                    sender.clone(),
                    event_type,
                    state_key,
                    content.clone(),
                    ts,
                    signer.as_ref(),
                    heads.clone(),
                )?)
                .clone()),
        })
        .await?
        .ok_or_else(|| Error::UnknownRoom(room_id.to_owned()))
    }

    /// The second half of [`Self::author`]: accept a built event into our
    /// DAG, refusing what our own copy of the room would reject, and return
    /// the users who should receive it.
    pub(crate) async fn accept_built(
        &self,
        room_id: &RoomId,
        pdu: &Pdu,
    ) -> Result<Vec<OwnedUserId>> {
        // `with_dag` may run the closure again after loading more of the
        // DAG, by when the event may be accepted: keep the members before.
        let mut before = None;
        self.with_dag(room_id, |dag| {
            // Members before as well as after, so a kick, ban or leave still
            // reaches the user it removes.
            let memberships = [MembershipState::Join, MembershipState::Invite];
            let mut users = match &before {
                Some(users) => Vec::clone(users),
                None => before.insert(members(dag, &memberships)?).clone(),
            };
            let pdu = submit(dag, pdu.clone())?;
            debug!(sender = %pdu.wire.sender, event_id = %pdu.event_id, event_type = pdu.wire.event_type, "photon: authored");
            for user in members(dag, &memberships)? {
                if !users.contains(&user) {
                    users.push(user);
                }
            }
            Ok(users)
        })
        .await?
        .ok_or_else(|| Error::UnknownRoom(room_id.to_owned()))
    }

    fn strategy(&self) -> CollectStrategy {
        if self.require_cross_signed() {
            CollectStrategy::IdentityBasedStrategy
        } else {
            CollectStrategy::AllDevices
        }
    }

    /// Forget that we queried `user`'s devices, so the next send or check
    /// asks the server again.
    pub(crate) async fn forget_queried(&self, user: &UserId) {
        self.state().queried.lock().await.remove(user);
        self.state().eligible.lock().await.remove(user);
    }

    /// Whether the room is one its transport carries itself
    /// ([`portable::Transport::carries_rooms`]): it has no MLS group. The
    /// flag is in the create event, so every member sees the same value
    /// and it can never change.
    pub(crate) async fn carried(&self, room_id: &RoomId) -> bool {
        self.with_dag(room_id, |dag| {
            let create = dag.create_id().to_owned();
            Ok(dag.get(&create)?.is_some_and(|pdu| {
                serde_json::from_str::<serde_json::Value>(pdu.content.get())
                    .is_ok_and(|content| content[CARRIED] == true)
            }))
        })
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
    }

    /// Whether the room is only to be reached by mailbox. The flag is in
    /// the create event, so every member sees the same value and it can
    /// never change.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn axion_only(&self, room_id: &RoomId) -> bool {
        self.with_dag(room_id, |dag| {
            let create = dag.create_id().to_owned();
            Ok(dag.get(&create)?.is_some_and(|pdu| {
                serde_json::from_str::<serde_json::Value>(pdu.content.get())
                    .is_ok_and(|content| content[axion::ONLY] == true)
            }))
        })
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
    }

    /// Fetch `users`' keys from their homeservers, and if `track` also
    /// subscribe to changes to them. With axion the query is made
    /// anonymously where our homeserver allows it (`docs/axion/DESIGN.md`
    /// §6).
    pub(crate) async fn query_keys(&self, users: &[OwnedUserId], track: bool) -> Result<()> {
        #[cfg(feature = "experimental-fermion")]
        if self.query_keys_as_nobody(users).await? {
            return Ok(());
        }
        let encryption = self.client.encryption();
        if track {
            return Ok(encryption.track_and_query_users(users).await?);
        }
        for user in users {
            encryption.request_user_identity(user).await?;
        }
        Ok(())
    }

    /// The eligible devices of `users`, after refreshing their device lists.
    pub(crate) async fn devices(&self, users: &[OwnedUserId]) -> Result<Vec<Device>> {
        let own_device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        // No server room is shared, so the server never reports these users'
        // device-list changes: query each once, then rely on the hash of
        // their own devices that every message of theirs carries
        // (`check_devices`). Inbound traffic from a device we don't know
        // triggers its own query (`signed_after_query`).
        #[cfg_attr(not(feature = "experimental-fermion"), allow(unused_mut))]
        let mut fresh: Vec<OwnedUserId> = {
            let queried = self.state().queried.lock().await;
            users.iter().filter(|u| !queried.contains(*u)).cloned().collect()
        };
        // Axion: each query costs a token and tells the server that
        // somebody asked about this user, so a user whose keys we already
        // hold is not queried again.
        #[cfg(feature = "experimental-fermion")]
        {
            let mut held = Vec::new();
            for user in &fresh {
                if self.keys_held(user).await {
                    held.push(user.clone());
                }
            }
            fresh.retain(|user| !held.contains(user));
            self.state().queried.lock().await.extend(held);
        }
        if !fresh.is_empty() {
            self.query_keys(&fresh, true).await?;
            self.state().queried.lock().await.extend(fresh);
        }
        let mut devices = Vec::new();
        for user in users {
            let eligible = self.eligible(user).await?;
            devices.extend(eligible.devices(&self.client).filter(|d| d.device_id() != own_device));
        }
        Ok(devices)
    }

    /// [`device_list_hash`] of `user`'s eligible devices as we know them.
    async fn devices_hash(&self, user: &UserId) -> Result<String> {
        Ok(self.eligible(user).await?.hash.clone())
    }

    /// `user`'s devices we talk to: not dehydrated, and cross-signed by their
    /// owner if we require that.
    async fn eligible(&self, user: &UserId) -> Result<Arc<Eligible>> {
        self.watch_devices().await;
        let require = self.require_cross_signed();
        if let Some(eligible) = self.state().eligible.lock().await.get(user)
            && eligible.required == require
        {
            return Ok(eligible.clone());
        }
        let generation = self.state().eligible_gen.load(Ordering::SeqCst);
        let listed: Vec<Device> = self
            .client
            .encryption()
            .get_user_devices(user)
            .await?
            .devices()
            .filter(|d| !d.is_dehydrated())
            .collect();
        let devices: Vec<Device> =
            listed.iter().filter(|d| !require || d.is_cross_signed_by_owner()).cloned().collect();
        let listed = listed.into_iter().map(|d| d.inner).collect();
        let keys: Vec<_> = devices
            .iter()
            .filter_map(|d| Some((d.device_id().to_owned(), d.ed25519_key()?.to_base64())))
            .collect();
        let hash = device_list_hash(keys.iter().map(|(id, key)| (id.as_str(), key.clone())));
        let devices = devices.into_iter().map(|d| d.inner).collect();
        let eligible = Arc::new(Eligible { devices, listed, hash, required: require });
        let mut cache = self.state().eligible.lock().await;
        if self.state().eligible_gen.load(Ordering::SeqCst) == generation {
            cache.insert(user.to_owned(), eligible.clone());
        }
        Ok(eligible)
    }

    /// Drop users' cached devices whenever a key query returns them (new,
    /// changed or deleted devices; any identity, changed or not).
    async fn watch_devices(&self) {
        if self.state().watching_devices.swap(true, Ordering::SeqCst) {
            return;
        }
        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else {
            self.state().watching_devices.store(false, Ordering::SeqCst);
            return;
        };
        let mut changes = olm.store().identities_stream_raw();
        // Weak, so the task doesn't keep the client alive.
        let client = self.client.downgrade();
        spawn(async move {
            use futures_util::StreamExt as _;
            while let Some((identities, devices)) = changes.next().await {
                let Some(client) = client.get() else { return };
                let users: HashSet<OwnedUserId> = identities
                    .new
                    .iter()
                    .chain(&identities.changed)
                    .chain(&identities.unchanged)
                    .map(|i| i.user_id().to_owned())
                    .chain(
                        devices
                            .new
                            .iter()
                            .chain(&devices.changed)
                            .chain(&devices.deleted)
                            .map(|d| d.user_id().to_owned()),
                    )
                    .collect();
                let state = &client.inner.photon;
                state.eligible_gen.fetch_add(1, Ordering::SeqCst);
                let mut eligible = state.eligible.lock().await;
                for user in users {
                    eligible.remove(&user);
                }
                drop(eligible);
                #[cfg(feature = "experimental-fermion")]
                client.photon().reconcile_all_later();
            }
        });
    }

    /// Whether Olm is unused and device lists are irrelevant: where a
    /// user's devices share a leaf, every message is either sealed to an
    /// inbox key or an MLS message (`docs/hadron/DESIGN.md` §6.6).
    pub(crate) fn olm_off(&self) -> bool {
        #[cfg(feature = "experimental-fermion")]
        return self.shared_leaf();
        #[cfg(not(feature = "experimental-fermion"))]
        false
    }

    /// Add the hash of our own devices to an outbound payload. The server
    /// always reports our own device-list changes, so this is fresh. Where
    /// leaves are shared ([`Self::olm_off`]) the payload instead carries
    /// the key to seal a reply to this device with.
    async fn stamp<T>(&self, content: Raw<T>) -> Result<Raw<T>> {
        #[cfg(feature = "experimental-fermion")]
        if self.olm_off() {
            let mut object: serde_json::Map<String, serde_json::Value> =
                content.deserialize_as_unchecked().map_err(crate::Error::from)?;
            let reply =
                ruma::serde::Base64::<ruma::serde::base64::Standard>::new(self.reply_key().await?);
            object.insert(transport::REPLY_FIELD.to_owned(), reply.encode().into());
            return Ok(Raw::new(&object).map_err(crate::Error::from)?.cast_unchecked());
        }
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let mut object: serde_json::Map<String, serde_json::Value> =
            content.deserialize_as_unchecked().map_err(crate::Error::from)?;
        object.insert(DEVICES_FIELD.to_owned(), self.devices_hash(&me).await?.into());
        Ok(Raw::new(&object).map_err(crate::Error::from)?.cast_unchecked())
    }

    /// Re-query `sender`'s device list if the hash of its devices that it
    /// claims differs from ours, unless we already did for that claim.
    pub(crate) async fn check_devices(&self, sender: &UserId, claim: Option<String>) {
        if self.olm_off() {
            return;
        }
        let Some(claim) = claim else { return };
        if self.devices_hash(sender).await.is_ok_and(|ours| ours == claim) {
            return;
        }
        {
            let mut claims = self.state().claims.lock().await;
            if claims.get(sender) == Some(&claim) {
                return;
            }
            claims.insert(sender.to_owned(), claim);
        }
        debug!(%sender, "photon: device list changed, re-querying");
        if let Err(error) = self.query_keys(&[sender.to_owned()], true).await {
            warn!(?error, "photon: re-querying device list failed");
        }
    }

    /// Encrypt a PDU once and send the same ciphertext to every eligible
    /// device of `users`. Without fermion this is Megolm: our room key is
    /// shared with them first, and the crypto crate rotates it when a device
    /// it was shared with is no longer among them.
    pub(crate) async fn fan_out(&self, users: &[OwnedUserId], pdu: &Pdu) -> Result<()> {
        let plaintext = Raw::new(&PhotonEventContent { event: pdu.wire.clone() })
            .map_err(crate::Error::from)?
            .cast_unchecked();
        // Axion: only an event a user would be notified of (a message,
        // not state or a commit) wakes their devices.
        // Shortcut: so an invite, a kick or a call's state does not;
        // widen by type if they should.
        #[cfg(feature = "experimental-fermion")]
        let wake =
            pdu.wire.state_key.is_none() && pdu.wire.event_type != fermion::arbiter::COMMIT_TYPE;
        #[cfg(not(feature = "experimental-fermion"))]
        let wake = false;
        self.fan_out_payload(users, &pdu.room_id(), PhotonEventContent::TYPE, plaintext, wake).await
    }

    /// [`Self::fan_out`] for any plaintext payload of the room.
    pub(crate) async fn fan_out_payload(
        &self,
        users: &[OwnedUserId],
        room_id: &RoomId,
        event_type: &str,
        plaintext: Raw<ruma::events::AnyMessageLikeEventContent>,
        wake: bool,
    ) -> Result<()> {
        // A room its transport carries: as it is, to wherever that is.
        #[cfg(feature = "experimental-portable")]
        if self.carried(room_id).await {
            let carrier = self.carrier().ok_or_else(|| {
                Error::NotAuthorized("the room's transport is not connected".into())
            })?;
            let content = serde_json::to_value(&plaintext)?;
            return Ok(carrier.room_post(room_id, event_type, content).await?);
        }
        let plaintext = self.stamp(plaintext).await?;
        #[cfg(feature = "experimental-fermion")]
        return self.fan_out_mls(users, room_id, event_type, plaintext, wake).await;
        #[cfg(not(feature = "experimental-fermion"))]
        {
            let _ = wake;
            self.fan_out_megolm(users, room_id, event_type, plaintext).await
        }
    }

    /// Megolm-encrypt and send, sharing our room key first.
    #[cfg(not(feature = "experimental-fermion"))]
    async fn fan_out_megolm(
        &self,
        users: &[OwnedUserId],
        room_id: &RoomId,
        event_type: &str,
        plaintext: Raw<ruma::events::AnyMessageLikeEventContent>,
    ) -> Result<()> {
        let devices = self.devices(users).await?;
        let room_id = room_id.to_owned();
        if devices.is_empty() {
            // Nobody to send to; still drop the key so whoever left doesn't
            // get it back when the next member arrives.
            if let Some(olm) = self.client.olm_machine().await.as_ref() {
                olm.discard_room_key(&room_id).await.map_err(crate::Error::from)?;
            }
            return Ok(());
        }
        self.client.claim_one_time_keys(users.iter().map(|u| u.deref())).await?;
        let settings = matrix_sdk_base::crypto::EncryptionSettings {
            sharing_strategy: self.strategy(),
            ..Default::default()
        };
        // Shortcut: not deduplicated against concurrent sends to the same
        // room; wrap in `group_session_deduplicated_handler` if they race.
        let (requests, ciphertext, devices) = {
            let olm = self.client.olm_machine().await;
            let olm = olm.as_ref().ok_or(crate::Error::NoOlmMachine)?;
            let requests = olm
                .share_room_key(&room_id, users.iter().map(|u| u.deref()), settings)
                .await
                .map_err(crate::Error::from)?;
            // The key may not have gone to every device we know (the sharing
            // strategy, a pending key query); sending them the ciphertext
            // anyway loses the event for them for good.
            let session = olm
                .store()
                .get_outbound_group_session(&room_id)
                .await
                .map_err(crate::Error::from)?;
            let (keyed, unkeyed): (Vec<_>, Vec<_>) = devices
                .into_iter()
                .partition(|d| session.as_ref().is_some_and(|s| s.is_shared_with(d)));
            if !unkeyed.is_empty() {
                let unkeyed: Vec<_> = unkeyed.iter().map(|d| d.device_id().to_owned()).collect();
                debug!(?unkeyed, "photon: not sending to devices without the room key");
            }
            let encrypted = olm
                .encrypt_room_event_raw(&room_id, event_type, &plaintext)
                .await
                .map_err(crate::Error::from)?;
            (requests, encrypted.content, keyed)
        };
        for request in requests {
            let response =
                self.client.send_to_device(&request).await.map_err(crate::Error::from)?;
            self.client
                .mark_request_as_sent(&request.txn_id, &response)
                .await
                .map_err(crate::Error::from)?;
        }

        let content = PhotonEncryptedContent {
            room_id: room_id.clone(),
            ciphertext: ciphertext.cast_unchecked(),
        };
        let content: Raw<serde_json::Value> =
            Raw::new(&content).map_err(crate::Error::from)?.cast_unchecked();
        if self.shared_to_device().await {
            let set = devices
                .iter()
                .map(|d| (d.user_id().to_owned(), d.device_id().to_owned()))
                .collect();
            return self.send_shared(&room_id, set, PhotonEncryptedContent::TYPE, content).await;
        }

        let content: Raw<ruma::events::AnyToDeviceEventContent> = content.cast_unchecked();
        let mut messages = BTreeMap::<_, BTreeMap<_, _>>::new();
        for device in &devices {
            messages.entry(device.user_id().to_owned()).or_default().insert(
                DeviceIdOrAllDevices::DeviceId(device.device_id().to_owned()),
                content.clone(),
            );
        }
        let request = ruma::api::client::to_device::send_event_to_device::v3::Request::new_raw(
            PhotonEncryptedContent::TYPE.into(),
            TransactionId::new(),
            messages,
        );
        self.client.send(request).await.map_err(crate::Error::from)?;
        Ok(())
    }

    /// Whether the server takes shared to-device content.
    async fn shared_to_device(&self) -> bool {
        #[cfg(feature = "experimental-portable")]
        if self.is_portable() {
            return false;
        }
        // A route takes plain to-device requests apart by recipient; the
        // shared form would pass it by.
        #[cfg(feature = "experimental-portable")]
        if self.state().route.get().is_some() {
            return false;
        }
        self.client
            .unstable_features()
            .await
            .is_ok_and(|features| features.contains(&SHARED_TO_DEVICE_FEATURE.into()))
    }

    /// Send `content` once to `set`, as a delta against the set we last sent
    /// this room's events to, falling back to the full list if the server
    /// no longer has that one.
    async fn send_shared(
        &self,
        room_id: &RoomId,
        set: BTreeSet<Recipient>,
        event_type: &str,
        content: Raw<serde_json::Value>,
    ) -> Result<()> {
        let full = shared_to_device::Recipients {
            add: set.iter().cloned().collect(),
            ..Default::default()
        };
        let previous = self.state().sent_sets.lock().await.get(room_id).cloned();
        let mut recipients = match &previous {
            Some(previous) => shared_to_device::Recipients {
                base: Some(recipient_set_hash(previous)),
                add: set.difference(previous).cloned().collect(),
                remove: previous.difference(&set).cloned().collect(),
            },
            None => full.clone(),
        };
        loop {
            let had_base = recipients.base.is_some();
            let request = shared_to_device::Request {
                event_type: event_type.to_owned(),
                txn_id: TransactionId::new(),
                body: shared_to_device::RequestBody { content: content.clone(), recipients },
            };
            match self.client.send(request).await {
                Ok(_) => break,
                // Shortcut: any 400 on a delta is taken as an evicted base.
                Err(error)
                    if had_base
                        && error.as_client_api_error().is_some_and(|e| e.status_code == 400) =>
                {
                    debug!("photon: recipient set evicted, resending the full list");
                    recipients = full.clone();
                }
                Err(error) => return Err(crate::Error::from(error).into()),
            }
        }
        self.state().sent_sets.lock().await.insert(room_id.to_owned(), set);
        Ok(())
    }

    /// Olm-encrypt a to-device message to every eligible device of `users`,
    /// after refreshing their device lists.
    pub(crate) async fn send_to_users(
        &self,
        users: &[OwnedUserId],
        event_type: &str,
        content: &impl Serialize,
    ) -> Result<()> {
        let devices = self.devices(users).await?;
        self.send_to_devices(&devices, event_type, content).await
    }

    /// Olm-encrypt a to-device message to exactly `devices`.
    pub(crate) async fn send_to_devices(
        &self,
        devices: &[Device],
        event_type: &str,
        content: &impl Serialize,
    ) -> Result<()> {
        if devices.is_empty() {
            return Ok(());
        }
        if self.olm_off() {
            warn!(event_type, "hadron: not sent: nothing goes by Olm where leaves are shared");
            return Ok(());
        }
        let failures = self
            .client
            .encryption()
            .encrypt_and_send_raw_to_device(
                devices.iter().collect(),
                event_type,
                self.stamp(Raw::new(content).map_err(crate::Error::from)?.cast_unchecked()).await?,
                self.strategy(),
            )
            .await?;
        if !failures.is_empty() {
            warn!(event_type, ?failures, "photon: some devices did not get the message");
        }
        Ok(())
    }

    /// Check an inbound message was encrypted by a device of
    /// `claimed_sender` that we trust, and return the authenticated sender.
    pub(crate) async fn authenticate(
        &self,
        claimed_sender: &UserId,
        info: Option<&EncryptionInfo>,
    ) -> std::result::Result<OwnedUserId, String> {
        if self.olm_off() {
            return Err("nothing is heard by Olm where leaves are shared".into());
        }
        let Some(info) = info else {
            return Err("not encrypted".into());
        };
        if info.sender != claimed_sender {
            return Err("encrypting user != event sender".into());
        }
        if self.require_cross_signed()
            && matches!(
                info.verification_state,
                VerificationState::Unverified(
                    VerificationLevel::UnsignedDevice
                        | VerificationLevel::None(_)
                        | VerificationLevel::MismatchedSender
                )
            )
            && !self.signed_after_query(info).await
        {
            return Err(format!("sender device not trusted: {:?}", info.verification_state));
        }
        Ok(info.sender.clone())
    }

    /// No server room is shared, so device-list changes never reach us: the
    /// sender may be a device we never queried, or one cross-signed since we
    /// did. Query it and look again.
    // Shortcut: one /keys/query per message from a genuinely unsigned
    // device; remember recent misses if that gets noisy.
    async fn signed_after_query(&self, info: &EncryptionInfo) -> bool {
        if !matches!(
            info.verification_state,
            VerificationState::Unverified(
                VerificationLevel::None(_) | VerificationLevel::UnsignedDevice
            )
        ) {
            return false;
        }
        if let Err(error) = self.query_keys(std::slice::from_ref(&info.sender), true).await {
            warn!(?error, "photon: querying sender keys failed");
            return false;
        }
        self.sender_device(info).await.is_some_and(|d| d.is_cross_signed_by_owner())
    }

    /// The device that encrypted a message, by its Curve25519 key.
    pub(crate) async fn sender_device(&self, info: &EncryptionInfo) -> Option<Device> {
        let key = match &info.algorithm_info {
            AlgorithmInfo::MegolmV1AesSha2 { curve25519_key, .. } => curve25519_key,
            AlgorithmInfo::OlmV1Curve25519AesSha2 { curve25519_public_key_base64 } => {
                curve25519_public_key_base64
            }
        };
        let devices = self.client.encryption().get_user_devices(&info.sender).await.ok()?;
        devices.devices().find(|d| d.curve25519_key().is_some_and(|k| k.to_base64() == *key))
    }

    /// A Megolm-encrypted event arrived.
    async fn receive(&self, event: ToDeviceEvent<PhotonEncryptedContent>) -> Result<Ingested> {
        let ToDeviceEvent { sender, content, .. } = event;
        let PhotonEncryptedContent { room_id, ciphertext } = content;
        // `decrypt_room_event` wants a room event; the id and timestamp are
        // placeholders, the PDU inside carries the real ones.
        let wrapped = Raw::new(&serde_json::json!({
            "type": "m.room.encrypted",
            "content": ciphertext,
            "sender": sender,
            "room_id": room_id,
            "event_id": "$photon",
            "origin_server_ts": 0,
        }))
        .map_err(crate::Error::from)?
        .cast_unchecked();
        // We check trust ourselves in `authenticate`.
        let settings =
            DecryptionSettings { sender_device_trust_requirement: TrustRequirement::Untrusted };
        let decrypted = {
            let olm = self.client.olm_machine().await;
            let olm = olm.as_ref().ok_or(crate::Error::NoOlmMachine)?;
            // Shortcut: an event that beats its room key is dropped, not
            // retried; key shares are sent first so this needs reordering.
            match olm.decrypt_room_event(&wrapped, &room_id, &settings).await {
                Ok(decrypted) => decrypted,
                Err(error) => return Ok(Ingested::Dropped(format!("undecryptable: {error}"))),
            }
        };
        let event_type = decrypted.event.get_field::<String>("type")?;
        if event_type.as_deref() == Some(PhotonEphemeralContent::TYPE) {
            let sender = match self.authenticate(&sender, Some(&decrypted.encryption_info)).await {
                Ok(sender) => sender,
                Err(reason) => return Ok(Ingested::Dropped(reason)),
            };
            let Some(content) = decrypted.event.get_field::<PhotonEphemeralContent>("content")?
            else {
                return Ok(Ingested::Dropped("no content".into()));
            };
            self.check_devices(&sender, claim(decrypted.event.json())).await;
            return self.receive_ephemeral(&room_id, &sender, content.edu).await;
        }
        if event_type.as_deref() != Some(PhotonEventContent::TYPE) {
            return Ok(Ingested::Dropped("not a photon event".into()));
        }
        let Some(content) = decrypted.event.get_field::<PhotonEventContent>("content")? else {
            return Ok(Ingested::Dropped("no content".into()));
        };
        let sender = match self.authenticate(&sender, Some(&decrypted.encryption_info)).await {
            Ok(sender) => sender,
            Err(reason) => return Ok(Ingested::Dropped(reason)),
        };
        self.check_devices(&sender, claim(decrypted.event.json())).await;
        let pdu = Pdu::from_wire(content.event)?;
        if pdu.room_id() != room_id {
            return Ok(Ingested::Dropped("PDU room != Megolm session room".into()));
        }
        let device = self.sender_device(&decrypted.encryption_info).await.map(Peer::from);
        if self.with_dag(&room_id, |_| Ok(())).await?.is_none() {
            // A room we hold no DAG for: likely our account is in it but this
            // device is new. Keep the event and ask the sender for the room.
            if let Some(device) = device {
                self.request_room(&room_id, &device).await?;
            }
            // An event sent by a member key is instead checked by its
            // signature once the room is here.
            if !identity::is_member_key(&pdu.wire.sender) && pdu.wire.sender != sender {
                return Ok(Ingested::Dropped("PDU sender != authenticated sender".into()));
            }
            self.park(&room_id, [pdu]).await;
            return Ok(Ingested::Parked);
        }
        let event_id = pdu.event_id.clone();
        let outcome = self.ingest(&sender, pdu).await?;
        if outcome == Ingested::Parked
            && let Some(device) = device
        {
            self.state().parked_from.lock().await.insert(event_id, device.asked_as().to_owned());
            self.request_parents(&room_id, &device).await?;
        }
        Ok(outcome)
    }

    /// Park events until their parents (or their room) arrive, within
    /// [`MAX_PARKED`] and [`MAX_PARKED_ROOMS`].
    pub(crate) async fn park(&self, room_id: &RoomId, pdus: impl IntoIterator<Item = Pdu>) {
        let mut parked = self.state().parked.lock().await;
        if !parked.contains_key(room_id) && parked.len() >= MAX_PARKED_ROOMS {
            warn!(%room_id, "photon: too many rooms with parked events, dropping");
            return;
        }
        let room = parked.entry(room_id.to_owned()).or_default();
        let space = MAX_PARKED.saturating_sub(room.len());
        room.extend(pdus.into_iter().take(space));
    }

    /// Evaluate an event whose `sender` has been authenticated as `sender`.
    pub(crate) async fn ingest(&self, sender: &UserId, pdu: Pdu) -> Result<Ingested> {
        let room_id = pdu.room_id();
        let event_id = pdu.event_id.clone();
        // An mxid sender must be the user whose device encrypted the event.
        // A member key's events are signed, which the DAG checks. Mapping
        // the key to a user through room state here instead would drop an
        // event that arrives before its sender's invite, rather than park
        // it.
        let outcome = self
            .with_dag(&room_id, |dag| {
                if !identity::is_member_key(&pdu.wire.sender)
                    && !identity::reaches(dag, &pdu.wire.sender, sender)?
                {
                    return Ok(None);
                }
                Ok(Some(dag.accept(pdu.clone())?))
            })
            .await;
        let verdict = match outcome {
            Ok(Some(Some(verdict))) => verdict,
            Ok(Some(None)) => {
                return Ok(Ingested::Dropped("PDU sender != authenticated sender".into()));
            }
            // An event alone never makes us hold a room.
            Ok(None) => return Ok(Ingested::Dropped(format!("unknown room {room_id}"))),
            Err(Error::Dag(DagError::MissingParents(missing))) => {
                debug!(%event_id, ?missing, "photon: parking event until its parents arrive");
                self.park(&room_id, [pdu]).await;
                return Ok(Ingested::Parked);
            }
            Err(Error::Dag(error @ DagError::Unsigned(_))) => {
                return Ok(Ingested::Dropped(error.to_string()));
            }
            Err(e) => return Err(e),
        };
        if verdict != Verdict::Accepted {
            info!(%event_id, ?verdict, "photon: event not shown");
            // A soft-failed commit is still merged, refused (see
            // `fermion::member::catch_up`).
            #[cfg(feature = "experimental-fermion")]
            if matches!(verdict, Verdict::SoftFailed(_))
                && pdu.wire.event_type == fermion::arbiter::COMMIT_TYPE
                && let Err(error) = self.catch_up(&room_id).await
            {
                warn!(%room_id, ?error, "fermion: following commits failed");
            }
            return Ok(Ingested::Ignored(format!("{verdict:?}")));
        }
        debug!(%event_id, %sender, "photon trace: accepted live");
        let mut accepted = vec![pdu];

        // Its arrival may unblock parked descendants.
        accepted.extend(self.drain_parked(&room_id, None).await?);

        self.show_later(&room_id, accepted).await;
        Ok(Ingested::Accepted)
    }

    /// Retry the room's parked events. On a peer's final answer
    /// (`gaps_from` is that peer), an event may be accepted over unknown
    /// `prev_events` if every one of them was asked of some peer that did
    /// not have it. Returns the events now live, in canonical order.
    pub(crate) async fn drain_parked(
        &self,
        room_id: &RoomId,
        gaps_from: Option<&DeviceId>,
    ) -> Result<Vec<Pdu>> {
        let parked = self.state().parked.lock().await.remove(room_id).unwrap_or_default();
        if parked.is_empty() {
            return Ok(Vec::new());
        }
        // A gap is a parent that was asked for and not sent, whichever
        // peer was asked and whichever peer the parked event came from.
        // Requiring the ask keeps us from accepting over (and then
        // forgetting) parents nobody was asked for. Not requiring it to be
        // of the answering peer matters because an event's parents may be
        // spread over many peers, and some (messages concurrent with our
        // invite) are withheld by all of them.
        let lacked: Option<HashSet<OwnedEventId>> = match gaps_from {
            Some(_) => {
                Some(self.state().lacking.lock().await.get(room_id).cloned().unwrap_or_default())
            }
            None => None,
        };
        let outcome = self
            .with_dag(room_id, |dag| {
                // Events we already hold (a repair answer re-sending
                // ancestors) are duplicates, not news: only what this round
                // added counts.
                let mut leftovers = dag.accept_all(parked.clone())?;
                let mut holes = HashSet::new();
                // Layer by layer, to a fixed point: an event parked on
                // both a gap and another parked event becomes acceptable
                // once that other event is in. Taking one layer per answer
                // would leave a long chain waiting for many rounds of
                // repair.
                while let Some(lacked) = &lacked
                    && !lacked.is_empty()
                {
                    let parents: Vec<_> =
                        leftovers.iter().flat_map(|p| p.prev_events.iter().cloned()).collect();
                    dag.get_all(&parents)?;
                    let (mut gaps, mut rest) = (Vec::new(), Vec::new());
                    for p in leftovers {
                        let mut gappy = true;
                        for id in &p.prev_events {
                            if gappy && !lacked.contains(id) && !dag.contains(id)? {
                                gappy = false;
                            }
                        }
                        if gappy { gaps.push(p) } else { rest.push(p) }
                    }
                    let tried = gaps.clone();
                    leftovers = dag.accept_all_with_gaps(gaps)?;
                    let mut gapped = Vec::new();
                    for p in tried {
                        if leftovers.iter().any(|l| l.event_id == p.event_id) {
                            continue;
                        }
                        for id in &p.prev_events {
                            if !dag.contains(id)? {
                                holes.insert(id.clone());
                            }
                        }
                        gapped.push(p.event_id);
                    }
                    // What waited on the gap-accepted ones can follow now.
                    leftovers.extend(dag.accept_all(rest)?);
                    if gapped.is_empty() {
                        break;
                    }
                    debug!(%room_id, from = ?gaps_from, ?gapped, "photon trace: accepted with gaps");
                }
                Ok((leftovers, dag.fresh_live(), holes))
            })
            .await?;
        let (leftovers, live, holes) =
            outcome.unwrap_or((parked.clone(), Vec::new(), HashSet::new()));
        {
            let mut all = self.state().holes.lock().await;
            let mine = all.entry(room_id.to_owned()).or_default();
            mine.extend(holes);
            for p in &live {
                mine.remove(&p.event_id);
            }
        }
        {
            let kept: HashSet<_> = leftovers.iter().map(|p| &p.event_id).collect();
            let mut from = self.state().parked_from.lock().await;
            for p in parked.iter().filter(|p| !kept.contains(&p.event_id)) {
                from.remove(&p.event_id);
            }
        }
        if !leftovers.is_empty() {
            self.state()
                .parked
                .lock()
                .await
                .entry(room_id.to_owned())
                .or_default()
                .extend(leftovers);
        }
        Ok(live)
    }

    /// Queue inbound events for [`Self::show`], so a burst becomes one
    /// injection: each costs a sync-processing pass and an event cache store
    /// round trip, which is too slow to pay per event.
    pub(crate) async fn show_later(&self, room_id: &RoomId, pdus: Vec<Pdu>) {
        if pdus.is_empty() {
            return;
        }
        #[cfg(feature = "experimental-fermion")]
        self.on_accepted(room_id, &pdus).await;
        let first = {
            let mut pending = self.state().pending_show.lock().await;
            let queued = pending.entry(room_id.to_owned()).or_default();
            let first = queued.is_empty();
            queued.extend(pdus);
            first
        };
        if first {
            // Weak, so a pending task doesn't keep the client alive.
            let client = self.client.downgrade();
            let room_id = room_id.to_owned();
            spawn(
                async move {
                    sleep(SHOW_BATCH_DELAY).await;
                    let Some(client) = client.get() else { return };
                    if let Err(error) = client.photon().flush_shows(&room_id).await {
                        warn!(?error, "photon: failed to show inbound events");
                    }
                }
                .instrument(tracing::Span::current()),
            );
        }
    }

    async fn flush_shows(&self, room_id: &RoomId) -> Result<()> {
        let _ordered = self.state().show_lock.lock().await;
        let pdus = self.state().pending_show.lock().await.remove(room_id).unwrap_or_default();
        self.show(room_id, &pdus).await
    }

    /// Show queued inbound events now rather than after the batching delay.
    #[cfg(any(test, feature = "testing"))]
    pub async fn flush_for_testing(&self) {
        let rooms: Vec<_> = self.state().pending_show.lock().await.keys().cloned().collect();
        for room_id in rooms {
            self.flush_shows(&room_id).await.unwrap();
        }
    }

    /// Whether the room's resolved state says we have joined.
    async fn joined_elsewhere(&self, room_id: &RoomId) -> Result<bool> {
        // A room the transport carries is somewhere a device has to get
        // to: it is joined there by the user, not by hearing of a join.
        #[cfg(feature = "experimental-portable")]
        if self.carried(room_id).await {
            return Ok(false);
        }
        let me = self.my_member_in(room_id).await?;
        Ok(self
            .with_dag(room_id, |dag| {
                let state = dag.current_state()?;
                let Some(id) = state.get(&("m.room.member".to_owned(), me.to_string())) else {
                    return Ok(false);
                };
                Ok(dag.get(id)?.and_then(|pdu| membership_of(&pdu.wire.content))
                    == Some(MembershipState::Join))
            })
            .await?
            .unwrap_or(false))
    }

    /// Inject newly accepted events if we're joined (an invited room shows
    /// only its invite shell), keeping the timeline in canonical order: if
    /// one sorts before events already shown (fetched history, or a
    /// concurrent event with an earlier timestamp), the shown tail from it
    /// onwards is re-sent too, up to [`MAX_SHOWN_TAIL`] events; past that
    /// the new events go alone, appended out of order. The event cache
    /// drops a re-delivered event's old copy and appends the new one, so a
    /// re-sent tail lands in order. The state delta is unaffected either
    /// way: resolution, not timeline order, decides what the room shows.
    pub(crate) async fn show(&self, room_id: &RoomId, pdus: &[Pdu]) -> Result<()> {
        #[cfg(feature = "experimental-fermion")]
        self.note_files(room_id, pdus).await;
        if pdus.is_empty() {
            return Ok(());
        }
        match self.client.get_room(room_id).map(|r| r.state()) {
            Some(RoomState::Joined) => {}
            // Another device of ours accepted the invite: our join is in
            // the room's state, so the room is shown here as joined too,
            // with everything we hold of it.
            Some(RoomState::Invited) if self.joined_elsewhere(room_id).await? => {
                info!(%room_id, "photon: another device of ours joined");
                let all: Vec<Pdu> = self
                    .with_dag(room_id, |dag| Ok(dag.linearize()?.into_iter().cloned().collect()))
                    .await?
                    .unwrap_or_default();
                self.inject(room_id, &all.iter().collect::<Vec<_>>()).await?;
                #[cfg(feature = "experimental-fermion")]
                self.save_snapshots_later();
                return Ok(());
            }
            _ => return Ok(()),
        }
        let new: HashSet<&OwnedEventId> = pdus.iter().map(|p| &p.event_id).collect();
        let tail = self
            .with_dag(room_id, |dag| {
                let mut first: Option<String> = None;
                for id in &new {
                    if let Some(time) = dag.time_of(id)?
                        && first.as_deref().is_none_or(|first| time < first)
                    {
                        first = Some(time.to_owned());
                    }
                }
                let Some(first) = first else { return Ok(Vec::new()) };
                let tail = dag.timeline(Some(&first))?;
                let tail = if tail.len() > MAX_SHOWN_TAIL { pdus.iter().collect() } else { tail };
                let tail: Vec<Pdu> = tail.into_iter().cloned().collect();
                let mut shown = Vec::with_capacity(tail.len());
                for p in tail {
                    if dag.unauthorised_redaction(&p)? {
                        info!(event_id = %p.event_id, "photon: a redaction its sender may not make");
                        continue;
                    }
                    let prev = dag.prev_content(&p).map(ToOwned::to_owned);
                    shown.push((p, prev));
                }
                Ok(shown)
            })
            .await?
            .unwrap_or_default();
        #[cfg(any(test, feature = "testing"))]
        self.state().shown_timeline.fetch_add(tail.len() as u64, Ordering::Relaxed);
        let update = RoomUpdate {
            state: self.state_delta(room_id).await?,
            timeline: tail
                .iter()
                .map(|(p, prev)| {
                    p.to_sync_event_with(
                        None,
                        self.state().epoch_of(&p.event_id).as_deref(),
                        prev.as_deref(),
                    )
                })
                .collect(),
            bump_stamp: pdus.iter().map(|p| p.wire.origin_server_ts.0).max(),
        };
        self.inject_update(room_id, update).await?;
        #[cfg(feature = "experimental-fermion")]
        self.reconcile_later(room_id);
        Ok(())
    }

    /// Hand an update to the base store with member ids aliased to
    /// addresses (see [`identity`]). Every injection of events or state
    /// goes through here.
    async fn inject_update(&self, room_id: &RoomId, mut update: RoomUpdate) -> Result<()> {
        let aliases =
            self.with_dag(room_id, |dag| identity::aliases(dag)).await?.unwrap_or_default();
        if !aliases.is_empty() {
            fn alias<T>(raw: &mut Raw<T>, aliases: &BTreeMap<String, String>) {
                let mut value: serde_json::Value =
                    raw.deserialize_as_unchecked().expect("built here");
                identity::alias_event(&mut value, aliases);
                *raw = Raw::from_json(
                    serde_json::value::to_raw_value(&value).expect("value serializes"),
                );
            }
            update.state.iter_mut().for_each(|e| alias(e, &aliases));
            update.timeline.iter_mut().for_each(|e| alias(e, &aliases));
        }
        self.client.photon_inject(room_id, update).await?;
        Ok(())
    }

    /// Show the room's state as it is now, for when it changed with no new
    /// event to show (after the DAG was rebuilt).
    #[cfg_attr(not(feature = "experimental-fermion"), allow(dead_code))]
    pub(crate) async fn show_state(&self, room_id: &RoomId) -> Result<()> {
        let update = RoomUpdate {
            state: self.state_delta(room_id).await?,
            timeline: Vec::new(),
            bump_stamp: None,
        };
        if update.state.is_empty() {
            return Ok(());
        }
        self.inject_update(room_id, update).await?;
        Ok(())
    }

    /// Show accepted events: state events update the room state, every event
    /// goes to the timeline.
    pub(crate) async fn inject(&self, room_id: &RoomId, pdus: &[&Pdu]) -> Result<()> {
        self.inject_with_txn(room_id, pdus, None).await
    }

    async fn inject_with_txn(
        &self,
        room_id: &RoomId,
        pdus: &[&Pdu],
        txn_id: Option<&TransactionId>,
    ) -> Result<()> {
        if pdus.is_empty() {
            return Ok(());
        }
        let allowed = self
            .with_dag(room_id, |dag| {
                let mut allowed = Vec::with_capacity(pdus.len());
                for p in pdus {
                    if !dag.unauthorised_redaction(p)? {
                        allowed.push((*p, dag.prev_content(p).map(ToOwned::to_owned)));
                    }
                }
                Ok(allowed)
            })
            .await?
            .unwrap_or_else(|| pdus.iter().map(|p| (*p, None)).collect());
        let (pdus, prevs): (Vec<&Pdu>, Vec<_>) = allowed.into_iter().unzip();
        let pdus = &pdus[..];
        let update = RoomUpdate {
            state: self.state_delta(room_id).await?,
            timeline: pdus
                .iter()
                .zip(&prevs)
                .map(|(p, prev)| {
                    p.to_sync_event_with(
                        txn_id,
                        self.state().epoch_of(&p.event_id).as_deref(),
                        prev.as_deref(),
                    )
                })
                .collect(),
            bump_stamp: pdus.iter().map(|p| p.wire.origin_server_ts.0).max(),
        };
        self.inject_update(room_id, update).await?;
        #[cfg(feature = "experimental-fermion")]
        self.reconcile_later(room_id);
        Ok(())
    }

    /// The resolved state entries that changed since the last injection.
    /// Injecting accepted events' state directly is wrong: a re-delivered
    /// old event, or one that lost resolution, would override current state.
    async fn state_delta(&self, room_id: &RoomId) -> Result<Vec<Raw<AnySyncStateEvent>>> {
        let mut shown = self.state().shown.lock().await;
        let old = shown.get(room_id).cloned().unwrap_or_default();
        let delta = self
            .with_dag(room_id, |dag| {
                let current = dag.current_state()?;
                for (key, id) in current.iter().filter(|(key, id)| old.get(*key) != Some(*id)) {
                    info!(%room_id, slot = ?key, from = ?old.get(key), to = %id, "photon trace: state changed");
                }
                for key in old.keys().filter(|key| !current.contains_key(*key)) {
                    info!(%room_id, slot = ?key, from = ?old.get(key), "photon trace: state slot dropped");
                }
                let mut ids: Vec<_> = current
                    .iter()
                    .filter(|(key, id)| old.get(*key) != Some(*id))
                    .map(|(_, id)| id.clone())
                    .collect();
                // The base store holds power levels with member ids aliased
                // as far as they could be when shown. A member whose event
                // arrived (or was re-issued, as a seal does) after the
                // levels naming it would stay there under its raw member
                // id, so the levels are shown again whenever such a member
                // event changes.
                let levels = current.get(&("m.room.power_levels".to_owned(), String::new()));
                if let Some(levels) = levels.filter(|id| !ids.contains(id))
                    && let Some(pdu) = dag.get(levels)?
                {
                    let moved = current
                        .iter()
                        .filter(|((kind, _), id)| kind == "m.room.member" && ids.contains(id))
                        .map(|((_, member), _)| member.as_str());
                    if identity::levels_name(pdu.wire.content.get(), moved) {
                        ids.push(levels.clone());
                    }
                }
                let changed = dag
                    .get_all(ids.iter())?
                    .into_iter()
                    .map(|p| p.to_sync_event().cast_unchecked())
                    .collect();
                Ok((current, changed))
            })
            .await?;
        let Some((current, changed)) = delta else { return Ok(Vec::new()) };
        shown.insert(room_id.to_owned(), current);
        Ok(changed)
    }
}

/// Build an event by `sender` on the DAG's extremities and accept it.
pub(crate) fn author_into(
    dag: &mut RoomDag,
    sender: OwnedUserId,
    event_type: &str,
    state_key: Option<&str>,
    content: Box<serde_json::value::RawValue>,
    signer: Option<&identity::Signer>,
) -> Result<Pdu> {
    let now = MilliSecondsSinceUnixEpoch::now();
    let pdu = build(dag, sender, event_type, state_key, content, now, signer, None)?;
    submit(dag, pdu)
}

/// An event by `sender` on the DAG's extremities.
fn build(
    dag: &mut RoomDag,
    sender: OwnedUserId,
    event_type: &str,
    state_key: Option<&str>,
    mut content: Box<serde_json::value::RawValue>,
    origin_server_ts: MilliSecondsSinceUnixEpoch,
    signer: Option<&identity::Signer>,
    heads: Option<Vec<OwnedEventId>>,
) -> Result<Pdu> {
    // Our own member event carries the delegation to our signing key. Any
    // other event carries it itself for as long as our member event in the
    // room names a different key.
    let own = event_type == "m.room.member" && state_key == Some(sender.as_str());
    let mut carry = false;
    if let Some(signer) = signer {
        if own {
            content = signer.delegate(&content)?;
        } else {
            carry = dag.delegated(&sender)?.as_deref() != Some(&signer.delegation().key);
        }
    }
    Ok(PduWire {
        event_type: event_type.into(),
        content,
        state_key: state_key.map(ToOwned::to_owned),
        sender,
        origin_server_ts,
        room_id: Some(dag.room_id().to_owned()),
        prev_events: dag.event_extremities(),
        prev_state_events: heads.unwrap_or_else(|| dag.state_extremities()),
        hashes: None,
        signatures: None,
    }
    .sealed_carrying(signer, carry)?)
}

/// Accept an event we authored, refusing what our own copy would reject.
fn submit(dag: &mut RoomDag, pdu: Pdu) -> Result<Pdu> {
    match dag.accept(pdu.clone())? {
        Verdict::Accepted => Ok(pdu),
        Verdict::Rejected(reason) | Verdict::SoftFailed(reason) => {
            Err(Error::NotAuthorized(reason))
        }
        Verdict::Duplicate => unreachable!("fresh timestamp"),
    }
}

/// A member event's `membership`, reading nothing else: auth looks at this
/// field alone, so content that is otherwise malformed (a numeric
/// `displayname`) is still a membership and must not fail the room.
pub(crate) fn membership_of(content: &serde_json::value::RawValue) -> Option<MembershipState> {
    #[derive(serde::Deserialize)]
    struct Content {
        membership: MembershipState,
    }
    serde_json::from_str::<Content>(content.get()).ok().map(|c| c.membership)
}

/// Members with one of `memberships`, as the Matrix users they are reached
/// at (see [`identity`]), which is what recipient lists, device lists and
/// sender checks need. The member ids themselves are in the DAG's state.
pub(crate) fn members(
    dag: &mut RoomDag,
    memberships: &[MembershipState],
) -> Result<Vec<OwnedUserId>> {
    identity::member_users(dag, memberships)
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use matrix_sdk_test::async_test;
    use ruma::{owned_user_id, user_id};
    use serde_json::json;

    use super::*;
    use crate::{photon::event::tests::create, test_utils::logged_in_client};

    const ALICE: &str = "@alice:example.org";

    fn pdu(
        dag: &RoomDag,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: serde_json::Value,
    ) -> Pdu {
        Pdu::from_wire(PduWire {
            event_type: event_type.into(),
            content: serde_json::value::to_raw_value(&content).unwrap(),
            state_key: state_key.map(ToOwned::to_owned),
            sender: OwnedUserId::try_from(sender).unwrap(),
            origin_server_ts: MilliSecondsSinceUnixEpoch::now(),
            room_id: Some(dag.room_id().to_owned()),
            prev_events: dag.event_extremities(),
            prev_state_events: dag.state_extremities(),
            hashes: None,
            signatures: None,
        })
        .unwrap()
    }

    /// A room created by alice in which `me` (the test client) is joined.
    async fn room_with(client: &Client) -> (RoomDag, OwnedRoomId) {
        let me = client.user_id().unwrap().to_owned();
        let mut dag = RoomDag::new(create()).unwrap();
        for (t, k, c) in [
            ("m.room.member", ALICE, json!({"membership": "join"})),
            ("m.room.join_rules", "", json!({"join_rule": "invite"})),
            ("m.room.member", me.as_str(), json!({"membership": "invite"})),
        ] {
            assert_eq!(dag.accept(pdu(&dag, ALICE, t, Some(k), c)).unwrap(), Verdict::Accepted);
        }
        let join = pdu(
            &dag,
            me.as_str(),
            "m.room.member",
            Some(me.as_str()),
            json!({"membership": "join"}),
        );
        assert_eq!(dag.accept(join).unwrap(), Verdict::Accepted);
        let room_id = dag.room_id().to_owned();
        let all = dag.linearize().unwrap().into_iter().cloned().collect::<Vec<_>>();
        // A room of mxids, as a client without cross-signing makes.
        client.photon().set_require_cross_signed_devices(false);
        client.photon().insert_dag(dag.clone()).await.unwrap();
        client.photon().inject(&room_id, &all.iter().collect::<Vec<_>>()).await.unwrap();
        (dag, room_id)
    }

    /// Random forks (three replicas authoring concurrently, syncing now and
    /// then) fed to a store-backed DAG in shuffled batches from a cold cache
    /// must resolve as an in-memory DAG does, and the temporal state table
    /// must give every state event its own state after.
    #[async_test]
    async fn test_store_backed_dag_matches_in_memory_under_forks() {
        for seed in 1..=15 {
            check_forks(seed).await;
        }
    }

    async fn check_forks(seed: u64) {
        let mut rng = seed;
        let mut next = move |n: usize| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((rng >> 33) as usize) % n
        };
        let users = [ALICE, "@bob:example.org", "@carol:example.org", "@dave:example.org"];
        let at = |pdu: Pdu, ts: u64| {
            let mut wire = pdu.wire;
            wire.origin_server_ts =
                MilliSecondsSinceUnixEpoch((1_700_000_000_000 + ts).try_into().unwrap());
            Pdu::from_wire(wire).unwrap()
        };

        let client = logged_in_client(None).await;
        let photon = client.photon();
        let mut base = RoomDag::new(create()).unwrap();
        let mut setup = vec![
            (ALICE, "m.room.member", ALICE, json!({"membership": "join"})),
            (ALICE, "m.room.join_rules", "", json!({"join_rule": "invite"})),
        ];
        for user in &users[1..] {
            setup.push((ALICE, "m.room.member", user, json!({"membership": "invite"})));
            setup.push((user, "m.room.member", user, json!({"membership": "join"})));
        }
        // Ranked moderators, so kicks, re-invites and rejoins mostly pass and
        // contend across forks.
        setup.push((
            ALICE,
            "m.room.power_levels",
            "",
            json!({"users": {users[1]: 75, users[2]: 60}}),
        ));
        for (i, (sender, t, k, c)) in setup.into_iter().enumerate() {
            let event = at(pdu(&base, sender, t, Some(k), c), i as u64);
            assert_eq!(base.accept(event).unwrap(), Verdict::Accepted);
        }
        let room_id = base.room_id().to_owned();
        photon.set_require_cross_signed_devices(false);
        photon.insert_dag(base.clone()).await.unwrap();

        let mut replicas = [base.clone(), base.clone(), base.clone()];
        let mut made: Vec<Pdu> = Vec::new();
        for step in 0..150u64 {
            let r = next(3);
            if next(6) == 0 {
                let from = replicas[next(3)].all_events().unwrap().into_iter().cloned().collect();
                replicas[r].accept_all(from).unwrap();
                continue;
            }
            let sender = users[next(4)];
            let target = users[1 + next(3)];
            let (t, k, c) = match next(6) {
                0 => ("m.room.message", None, json!({"body": step})),
                1 => ("m.room.name", Some(""), json!({"name": format!("n{step}")})),
                2 => ("m.room.member", Some(target), json!({"membership": "leave"})),
                3 => ("m.room.member", Some(target), json!({"membership": "invite"})),
                4 => ("m.room.member", Some(sender), json!({"membership": "join"})),
                _ => ("m.room.power_levels", Some(""), json!({"users": {target: 50}})),
            };
            // Overlapping timestamps, so concurrent events interleave in the
            // canonical order and late state events get spliced in.
            let event = at(pdu(&replicas[r], sender, t, k, c), 100 + step * 10 + next(60) as u64);
            replicas[r].accept(event.clone()).unwrap();
            made.push(event);
        }

        let mut shuffle = |mut v: Vec<Pdu>| {
            for i in (1..v.len()).rev() {
                v.swap(i, next(i + 1));
            }
            v
        };
        let mut reference = base.clone();
        assert!(reference.accept_all(shuffle(made.clone())).unwrap().is_empty());

        let mut pending = shuffle(made.clone());
        let mut stalled = 0;
        while !pending.is_empty() {
            let take = (1 + next(8)).min(pending.len());
            let batch: Vec<Pdu> = pending.drain(..take).collect();
            // Now and then from a cold start; otherwise the working set
            // carries on, trimmed whenever it outgrows the (test-sized) cap.
            if next(4) == 0 {
                photon.state().dags.lock().await.clear();
            }
            let left = photon
                .with_dag(&room_id, |d| Ok(d.accept_all(batch.clone())?))
                .await
                .unwrap()
                .unwrap();
            stalled = if left.len() == batch.len() { stalled + 1 } else { 0 };
            assert!(stalled <= pending.len() + 1, "seed {seed}: stuck with {} left", pending.len());
            pending.extend(left);
        }

        photon.state().dags.lock().await.clear();
        let stored = photon.with_dag(&room_id, |d| Ok(d.current_state()?)).await.unwrap().unwrap();
        assert_eq!(*stored, *reference.current_state().unwrap(), "seed {seed}: current state");

        let store = photon.store().await.unwrap();
        for event in reference.all_events().unwrap() {
            let stored_rejected = photon
                .with_dag(&room_id, |d| Ok(d.get(&event.event_id)?.map(|p| p.rejected)))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                stored_rejected,
                Some(event.rejected),
                "seed {seed}: verdict of {}",
                event.event_id
            );
            if !event.is_state() || event.rejected {
                continue;
            }
            let time = photon
                .with_dag(&room_id, |d| Ok(d.time_of(&event.event_id)?.unwrap().to_owned()))
                .await
                .unwrap()
                .unwrap();
            let rows = store.photon_state_at(&room_id, &time).await.unwrap();
            let stored: StateMap =
                rows.into_iter().map(|r| ((r.event_type, r.state_key), r.event_id)).collect();
            assert_eq!(
                stored,
                *reference.state_after_of(&event.event_id).unwrap(),
                "seed {seed}: state after {}",
                event.event_id
            );
        }
    }

    #[async_test]
    async fn test_dag_lives_in_the_store_and_reloads() {
        let client = logged_in_client(None).await;
        let photon = client.photon();
        let (mut dag, room_id) = room_with(&client).await;
        // Each event goes into an in-memory copy and, from a cold start,
        // into the stored room.
        let offer = async |dag: &mut RoomDag, event: Pdu| {
            let expected = dag.accept(event.clone()).unwrap();
            photon.state().dags.lock().await.clear();
            let verdict = photon.with_dag(&room_id, |d| Ok(d.accept(event.clone())?)).await;
            assert_eq!(verdict.unwrap().unwrap(), expected);
        };
        for i in 0..5 {
            let msg = pdu(&dag, ALICE, "m.room.message", None, json!({"body": i}));
            offer(&mut dag, msg).await;
        }
        // Concurrent topics, the later-sorting one first, so the other lands
        // before it in the order and its state rows are spliced in.
        let base = dag.clone();
        let mut early = pdu(&base, ALICE, "m.room.topic", Some(""), json!({"topic": "early"}));
        let late = pdu(&base, ALICE, "m.room.name", Some(""), json!({"name": "late"}));
        early.wire.origin_server_ts = MilliSecondsSinceUnixEpoch(
            (u64::from(late.wire.origin_server_ts.0) - 1).try_into().unwrap(),
        );
        let early = Pdu::from_wire(early.wire).unwrap();
        offer(&mut dag, late.clone()).await;
        offer(&mut dag, early.clone()).await;
        let merge = pdu(&dag, ALICE, "m.room.message", None, json!({"body": "merge"}));
        offer(&mut dag, merge).await;

        photon.state().dags.lock().await.clear();
        let (stored_order, stored_state, heads) = photon
            .with_dag(&room_id, |d| {
                let order: Vec<_> = d.linearize()?.iter().map(|p| p.event_id.clone()).collect();
                Ok((order, d.current_state()?, d.event_extremities()))
            })
            .await
            .unwrap()
            .unwrap();
        let order: Vec<_> = dag.linearize().unwrap().iter().map(|p| p.event_id.clone()).collect();
        assert_eq!(stored_order, order);
        assert_eq!(*stored_state, *dag.current_state().unwrap());
        assert_eq!(heads, dag.event_extremities());
        let position = |id: &OwnedEventId| order.iter().position(|o| o == id).unwrap();
        assert!(position(&early.event_id) < position(&late.event_id));

        // The temporal state table gives each state event its own state
        // after, the spliced one and the one it landed before included.
        let store = photon.store().await.unwrap();
        let state = dag.state_wires();
        assert_eq!(photon.state_wires(&room_id).await.unwrap().len(), state.len());
        for wire in state {
            let id = Pdu::from_wire(wire).unwrap().event_id;
            let time = photon
                .with_dag(&room_id, |d| Ok(d.time_of(&id)?.unwrap().to_owned()))
                .await
                .unwrap()
                .unwrap();
            let rows = store.photon_state_at(&room_id, &time).await.unwrap();
            let stored: StateMap =
                rows.into_iter().map(|r| ((r.event_type, r.state_key), r.event_id)).collect();
            assert_eq!(stored, *dag.state_after_of(&id).unwrap(), "state after {id}");
        }

        // A peer holding the events before the topics gets everything since,
        // latest first, within the cap.
        let have = base.event_extremities();
        let want = dag.event_extremities();
        let (chunks, more) =
            photon.events_for(&room_id, &want, &have, &[], usize::MAX, 1, None).await.unwrap();
        assert_eq!((chunks.len(), chunks[0].len(), more), (1, 3, false));
        let (chunks, more) =
            photon.events_for(&room_id, &want, &have, &[], 1, 1, None).await.unwrap();
        assert_eq!((chunks.len(), chunks[0].len(), more), (1, 1, true));
        // What the peer has parked from a capped answer isn't sent again, so
        // the next answer gets further back.
        let sent = Pdu::from_wire(chunks[0][0].clone()).unwrap().event_id;
        let (chunks, _) = photon
            .events_for(&room_id, &want, &have, std::slice::from_ref(&sent), 1, 1, None)
            .await
            .unwrap();
        assert_ne!(Pdu::from_wire(chunks[0][0].clone()).unwrap().event_id, sent);
        // Chunked, one event each, the walk finishes.
        let (chunks, more) =
            photon.events_for(&room_id, &want, &have, &[], 1, 8, None).await.unwrap();
        assert_eq!((chunks.iter().map(Vec::len).collect::<Vec<_>>(), more), (vec![1, 1, 1], false));
        // An event asked for by id is sent even when the peer claims a
        // descendant: that claim may be an event still in flight to it.
        let (chunks, _) =
            photon.events_for(&room_id, &have, &want, &[], usize::MAX, 1, None).await.unwrap();
        let first = Pdu::from_wire(chunks[0][0].clone()).unwrap().event_id;
        assert_eq!(vec![first], have);
        let seen = photon
            .ancestors_among(&room_id, &late.event_id, &[early.event_id.clone(), have[0].clone()])
            .await
            .unwrap();
        assert_eq!(seen, [have[0].clone()].into());
    }

    #[async_test]
    async fn test_ingest_binds_sender_and_parks_until_parents_arrive() {
        let client = logged_in_client(None).await;
        let photon = client.photon();
        let (mut dag, room_id) = room_with(&client).await;
        let (cache, _) = client.event_cache().unwrap().room(&room_id).await.unwrap();
        let baseline = cache.subscribe().await.unwrap().0.len();

        // Spoofed sender: Olm says bob, PDU says alice.
        let spoof = pdu(&dag, ALICE, "m.room.message", None, json!({"body": "spoof"}));
        assert!(matches!(
            photon.ingest(user_id!("@bob:example.org"), spoof).await.unwrap(),
            Ingested::Dropped(_)
        ));

        // Alice's second message arrives before her first.
        let first = pdu(&dag, ALICE, "m.room.message", None, json!({"body": "1"}));
        dag.accept(first.clone()).unwrap();
        let second = pdu(&dag, ALICE, "m.room.message", None, json!({"body": "2"}));
        let alice = owned_user_id!("@alice:example.org");
        assert_eq!(photon.ingest(&alice, second.clone()).await.unwrap(), Ingested::Parked);
        assert_eq!(cache.subscribe().await.unwrap().0.len(), baseline);
        assert_eq!(photon.ingest(&alice, first.clone()).await.unwrap(), Ingested::Accepted);
        photon.flush_for_testing().await;
        let events = cache.subscribe().await.unwrap().0;
        assert_eq!(events.len(), baseline + 2);
        assert_eq!(events[baseline].event_id(), Some(&*first.event_id));
        assert_eq!(events[baseline + 1].event_id(), Some(&*second.event_id));
        assert_eq!(
            photon.ingest(&alice, first).await.unwrap(),
            Ingested::Ignored("Duplicate".into())
        );

        // An outsider is ignored, and so is anything for a room we don't have.
        let carol = owned_user_id!("@carol:example.org");
        let spam = pdu(&dag, carol.as_str(), "m.room.message", None, json!({"body": "spam"}));
        assert!(matches!(photon.ingest(&carol, spam).await.unwrap(), Ingested::Ignored(_)));
        let other = RoomDag::new(
            Pdu::from_wire(PduWire {
                origin_server_ts: MilliSecondsSinceUnixEpoch::now(),
                ..create().wire
            })
            .unwrap(),
        )
        .unwrap();
        let stray = pdu(&other, ALICE, "m.room.member", Some(ALICE), json!({"membership": "join"}));
        assert!(matches!(photon.ingest(&alice, stray).await.unwrap(), Ingested::Dropped(_)));

        // The DAG survives a fresh load from the store.
        photon.state().dags.lock().await.clear();
        let heads =
            photon.with_dag(&room_id, |d| Ok(d.event_extremities())).await.unwrap().unwrap();
        assert_eq!(heads, vec![second.event_id]);
    }

    #[async_test]
    async fn test_members_by_membership() {
        let client = logged_in_client(None).await;
        let (mut dag, _) = room_with(&client).await;
        let me = client.user_id().unwrap().to_owned();
        let mut expected = vec![owned_user_id!("@alice:example.org"), me];
        expected.sort();
        assert_eq!(members(&mut dag, &[MembershipState::Join]).unwrap(), expected);
        assert!(members(&mut dag, &[MembershipState::Invite]).unwrap().is_empty());
    }

    /// A redaction takes effect only for the target's sender or a user
    /// with the `redact` power level.
    #[async_test]
    async fn test_a_redaction_needs_the_target_sender_or_power() {
        let client = logged_in_client(None).await;
        let (mut dag, _) = room_with(&client).await;
        let me = client.user_id().unwrap().to_owned();
        let text = json!({"msgtype": "m.text", "body": "hi"});
        let hers = pdu(&dag, ALICE, "m.room.message", None, text.clone());
        let mine = pdu(&dag, me.as_str(), "m.room.message", None, text);
        for p in [&hers, &mine] {
            assert_eq!(dag.accept(p.clone()).unwrap(), Verdict::Accepted);
        }
        let redaction = |dag: &RoomDag, by: &str, of: &Pdu| {
            pdu(dag, by, "m.room.redaction", None, json!({"redacts": of.event_id}))
        };
        let cases =
            [(me.as_str(), &hers, true), (me.as_str(), &mine, false), (ALICE, &mine, false)];
        for (by, of, refused) in cases {
            let r = redaction(&dag, by, of);
            assert_eq!(dag.unauthorised_redaction(&r).unwrap(), refused, "{by}");
        }
    }

    /// A member event that auth accepts must not fail the room for content
    /// ruma would not parse.
    #[async_test]
    async fn test_a_malformed_member_event_is_still_a_membership() {
        let client = logged_in_client(None).await;
        let (mut dag, _) = room_with(&client).await;
        let odd = pdu(
            &dag,
            ALICE,
            "m.room.member",
            Some(ALICE),
            json!({"membership": "join", "displayname": 5}),
        );
        assert_eq!(dag.accept(odd).unwrap(), Verdict::Accepted);
        assert_eq!(members(&mut dag, &[MembershipState::Join]).unwrap().len(), 2);
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod send_tests {
    // Some of these are for a leaf per device, which hadron has not.
    #![cfg_attr(feature = "experimental-hadron", allow(unused_imports, dead_code))]

    use std::time::Duration;

    use matrix_sdk_test::async_test;
    use ruma::{TransactionId, events::room::message::RoomMessageEventContent};
    use serde_json::json;
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path_regex},
    };

    use super::MAX_SHOWN_TAIL;
    use crate::{
        photon::{
            dag::RoomDag,
            event::{Pdu, PduWire},
        },
        send_queue::RoomSendQueueUpdate,
        test_utils::logged_in_client_with_server,
    };

    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_device_lists_are_requeried_only_when_a_claimed_hash_differs() {
        let (client, server) = logged_in_client_with_server().await;
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"device_keys": {"@bob:localhost": {}}})),
            )
            // The first use, then one per new mismatching claim.
            .expect(3)
            .mount(&server)
            .await;
        let photon = client.photon();
        photon.set_require_cross_signed_devices(false);
        let bob = ruma::owned_user_id!("@bob:localhost");
        photon.devices(std::slice::from_ref(&bob)).await.unwrap();
        photon.devices(std::slice::from_ref(&bob)).await.unwrap();

        let ours = photon.devices_hash(&bob).await.unwrap();
        photon.check_devices(&bob, Some(ours)).await;
        photon.check_devices(&bob, None).await;
        photon.check_devices(&bob, Some("changed".into())).await;
        // Still unmatched after the re-query: don't ask again for it.
        photon.check_devices(&bob, Some("changed".into())).await;
        photon.check_devices(&bob, Some("changed again".into())).await;
    }

    #[cfg(feature = "experimental-fermion")]
    #[cfg(feature = "experimental-hadron")]
    #[async_test]
    async fn test_nothing_is_olm_where_leaves_are_shared() {
        let (client, server) = logged_in_client_with_server().await;
        // Nobody's keys are asked for.
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .expect(0)
            .mount(&server)
            .await;
        let photon = client.photon();
        let bob = ruma::owned_user_id!("@bob:localhost");
        let stamped = photon
            .stamp(ruma::serde::Raw::new(&json!({"body": "hi"})).unwrap().cast_unchecked::<()>())
            .await
            .unwrap();
        // No hash of our devices: only where to answer this device.
        let stamped: serde_json::Value = stamped.deserialize_as_unchecked().unwrap();
        assert_eq!(stamped["body"], "hi");
        assert!(stamped.get("devices").is_none());
        assert!(stamped["io.element.hadron.reply_to"].is_string());
        photon.check_devices(&bob, Some("changed".into())).await;
        assert!(photon.authenticate(&bob, None).await.unwrap_err().contains("Olm"));
    }

    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_payloads_carry_our_device_list_hash() {
        let (client, _server) = logged_in_client_with_server().await;
        let photon = client.photon();
        let stamped = photon
            .stamp(ruma::serde::Raw::new(&json!({"body": "hi"})).unwrap().cast_unchecked::<()>())
            .await
            .unwrap();
        let event = serde_json::value::to_raw_value(&json!({"content": stamped})).unwrap();
        let ours = photon.devices_hash(client.user_id().unwrap()).await.unwrap();
        assert_eq!(super::claim(&event), Some(ours));
    }

    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_redelivered_old_state_does_not_override_resolved_state() {
        let (client, server) = logged_in_client_with_server().await;
        client.photon().set_require_cross_signed_devices(false);
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"device_keys": {}})))
            .mount(&server)
            .await;
        let photon = client.photon();
        let room_id = photon.create_room(Some("one")).await.unwrap();
        photon
            .send_event(&room_id, "m.room.name", Some(""), &json!({"name": "two"}))
            .await
            .unwrap();
        let room = client.get_room(&room_id).unwrap();
        assert_eq!(room.name().as_deref(), Some("two"));

        // A repair answer re-delivers the original name event.
        let old = photon
            .with_dag(&room_id, |dag| {
                Ok(dag
                    .linearize()?
                    .into_iter()
                    .find(|p| p.wire.event_type == "m.room.name")
                    .cloned()
                    .unwrap())
            })
            .await
            .unwrap()
            .unwrap();
        photon.state().parked.lock().await.insert(room_id.clone(), vec![old.clone()]);
        assert!(photon.drain_parked(&room_id, None).await.unwrap().is_empty(), "not news");
        // Even if it were shown, it can't override what resolution chose.
        photon.show(&room_id, &[old]).await.unwrap();
        assert_eq!(room.name().as_deref(), Some("two"));
    }

    /// Past [`MAX_SHOWN_TAIL`] an old event goes alone; within it the tail
    /// is re-sent so order holds.
    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_showing_an_old_event_re_sends_a_bounded_tail() {
        let (client, server) = logged_in_client_with_server().await;
        client.photon().set_require_cross_signed_devices(false);
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"device_keys": {}})))
            .mount(&server)
            .await;
        let photon = client.photon();
        let room_id = photon.create_room(Some("tail")).await.unwrap();
        // Old events hang off genesis, so they sort before everything sent.
        let genesis = photon
            .with_dag(&room_id, |dag| Ok((dag.event_extremities(), dag.state_extremities())))
            .await
            .unwrap()
            .unwrap();
        let old = |_: &RoomDag, i: u64| {
            Pdu::from_wire(PduWire {
                event_type: "m.room.message".into(),
                content: serde_json::value::to_raw_value(
                    &json!({"body": format!("old {i}"), "msgtype": "m.text"}),
                )
                .unwrap(),
                state_key: None,
                sender: client.user_id().unwrap().to_owned(),
                origin_server_ts: ruma::MilliSecondsSinceUnixEpoch(1u32.into()),
                room_id: Some(room_id.clone()),
                prev_events: genesis.0.clone(),
                prev_state_events: genesis.1.clone(),
                hashes: None,
                signatures: None,
            })
            .unwrap()
        };
        for i in 0..10 {
            photon
                .send_event(
                    &room_id,
                    "m.room.message",
                    None,
                    &json!({"body": format!("m{i}"), "msgtype": "m.text"}),
                )
                .await
                .unwrap();
        }
        // A fetched event older than everything shown: the tail (it and the
        // ten after it, plus genesis) is re-sent while it is short.
        let before = photon.shown_timeline_for_testing();
        let pdu = photon
            .with_dag(&room_id, |dag| {
                let p = old(dag, 0);
                dag.accept(p.clone())?;
                Ok(p)
            })
            .await
            .unwrap()
            .unwrap();
        photon.show(&room_id, &[pdu]).await.unwrap();
        let short = photon.shown_timeline_for_testing() - before;
        assert!(short > 1 && short as usize <= MAX_SHOWN_TAIL, "{short}");

        for i in 0..MAX_SHOWN_TAIL {
            photon
                .send_event(
                    &room_id,
                    "m.room.message",
                    None,
                    &json!({"body": format!("n{i}"), "msgtype": "m.text"}),
                )
                .await
                .unwrap();
        }
        let before = photon.shown_timeline_for_testing();
        let pdu = photon
            .with_dag(&room_id, |dag| {
                let p = old(dag, 1);
                dag.accept(p.clone())?;
                Ok(p)
            })
            .await
            .unwrap()
            .unwrap();
        photon.show(&room_id, &[pdu]).await.unwrap();
        assert_eq!(
            photon.shown_timeline_for_testing() - before,
            1,
            "past the cap the old event goes alone"
        );
    }

    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_room_send_paths_go_through_photon() {
        let (client, server) = logged_in_client_with_server().await;
        client.photon().set_require_cross_signed_devices(false);
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"device_keys": {}})))
            // Three sends, one device-list query (the list is queried once
            // per user); none at all when MLS addresses the group's leaves.
            .expect(if cfg!(feature = "experimental-fermion") { 0 } else { 1 })
            .mount(&server)
            .await;
        let room_id = client.photon().create_room(Some("photon")).await.unwrap();
        let room = client.get_room(&room_id).unwrap();
        let (cache, _) = client.event_cache().unwrap().room(&room_id).await.unwrap();
        let baseline = cache.subscribe().await.unwrap().0.len();

        // Direct send: no /send on the (unmocked) server, echo carries the txn.
        let txn = TransactionId::new();
        let response = room
            .send(RoomMessageEventContent::text_plain("hi"))
            .with_transaction_id(txn.clone())
            .await
            .unwrap();
        let events = cache.subscribe().await.unwrap().0;
        assert_eq!(events.len(), baseline + 1);
        assert_eq!(events[baseline].event_id(), Some(&*response.response.event_id));
        let echo = events[baseline].raw().deserialize_as::<serde_json::Value>().unwrap();
        assert_eq!(echo["unsigned"]["transaction_id"], json!(txn));

        // State: shows up in the room state.
        room.send_state_event_raw("m.room.topic", "", json!({"topic": "photons"})).await.unwrap();
        assert_eq!(room.topic().as_deref(), Some("photons"));
        // A membership event's echo carries the membership it replaced.
        let me = client.user_id().unwrap().to_owned();
        room.send_state_event_raw(
            "m.room.member",
            me.as_str(),
            json!({"membership": "join", "displayname": "p"}),
        )
        .await
        .unwrap();
        let events = cache.subscribe().await.unwrap().0;
        let echo = events.last().unwrap().raw().deserialize_as::<serde_json::Value>().unwrap();
        assert_eq!(echo["unsigned"]["prev_content"]["membership"], json!("join"));

        // Send queue: sent, and exactly one copy in the cache.
        let queue = room.send_queue();
        let (_, mut watch) = queue.subscribe().await.unwrap();
        queue.send(RoomMessageEventContent::text_plain("queued").into()).await.unwrap();
        let sent = loop {
            let update =
                tokio::time::timeout(Duration::from_secs(5), watch.recv()).await.unwrap().unwrap();
            if let RoomSendQueueUpdate::SentEvent { event_id, .. } = update {
                break event_id;
            }
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let events = cache.subscribe().await.unwrap().0;
        assert_eq!(events.len(), baseline + 4);
        assert_eq!(events.iter().filter(|e| e.event_id() == Some(&*sent)).count(), 1);
    }

    #[async_test]
    async fn test_shared_sends_deltas_and_reseeds_after_eviction() {
        use std::{
            collections::BTreeSet,
            sync::{Arc, Mutex},
        };

        use ruma::{UserId, owned_room_id};

        use super::{PhotonEncryptedContent, Recipient, recipient_set_hash};

        let (client, server) = logged_in_client_with_server().await;
        let bodies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let evicted = Arc::new(Mutex::new(false));
        let (b, e) = (bodies.clone(), evicted.clone());
        Mock::given(method("PUT"))
            .and(path_regex("/sendToDevice/org.matrix.experimental.photon.v1.encrypted/"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = request.body_json().unwrap();
                let has_base = body["recipients"].get("base").is_some();
                b.lock().unwrap().push(body);
                if has_base && *e.lock().unwrap() {
                    ResponseTemplate::new(400).set_body_json(json!({
                        "errcode": "ORG.MATRIX.EXPERIMENTAL.UNKNOWN_RECIPIENT_SET",
                        "error": "unknown",
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(json!({}))
                }
            })
            .mount(&server)
            .await;

        let room_id = owned_room_id!("!r:example.org");
        let content = PhotonEncryptedContent {
            room_id: room_id.clone(),
            ciphertext: serde_json::from_value(json!({"algorithm": "m.megolm.v1.aes-sha2"}))
                .unwrap(),
        };
        let pair = |user: &str, device: &str| -> Recipient {
            (UserId::parse(format!("@{user}:example.org")).unwrap(), device.into())
        };
        let (a, b, c) = (pair("a", "A"), pair("b", "B"), pair("c", "C"));
        let photon = client.photon();
        let abc = BTreeSet::from([a.clone(), b.clone(), c.clone()]);

        let content: ruma::serde::Raw<serde_json::Value> =
            ruma::serde::Raw::new(&content).unwrap().cast_unchecked();
        let event_type = <PhotonEncryptedContent as ruma::events::StaticEventContent>::TYPE;
        let send = |set: BTreeSet<Recipient>| {
            let (photon, room_id, content) = (photon.clone(), room_id.clone(), content.clone());
            async move { photon.send_shared(&room_id, set, event_type, content).await.unwrap() }
        };
        // First send: full list.
        send(abc.clone()).await;
        // hash(a b c) - b.
        let ac = BTreeSet::from([a.clone(), c.clone()]);
        send(ac.clone()).await;
        // Server forgot: the delta is refused and the full list resent.
        *evicted.lock().unwrap() = true;
        send(abc.clone()).await;

        let bodies = bodies.lock().unwrap();
        let recipients: Vec<_> = bodies.iter().map(|b| b["recipients"].clone()).collect();
        assert_eq!(recipients[0], json!({"add": [a, b, c]}));
        assert_eq!(recipients[1], json!({"base": recipient_set_hash(&abc), "remove": [b]}));
        assert_eq!(recipients[2], json!({"base": recipient_set_hash(&ac), "add": [b]}));
        assert_eq!(recipients[3], json!({"add": [a, b, c]}));
        assert_eq!(bodies.len(), 4);
        assert_eq!(bodies[0]["content"]["room_id"], json!(room_id));
        // Matches Synapse's `recipient_set_hash` for the same set.
        assert_eq!(recipient_set_hash(&abc), "KRO/o0xYG7dLXmUh/JZwuKXg0/AUYoBx+CXxGJopT6M");
    }
}
