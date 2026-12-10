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
//! Olm-encrypted.
//!
//! See `docs/photon/DESIGN.md` for the design.

pub mod dag;
pub mod event;
pub mod identity;
pub mod inject;
pub mod lifecycle;
pub mod neutrino;
mod store;
mod time;
pub mod transport;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::Deref as _,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use matrix_sdk_base::crypto::CollectStrategy;
use matrix_sdk_common::executor::spawn;
use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, TransactionId,
    UserId,
    events::{AnySyncStateEvent, StaticEventContent as _, room::member::MembershipState},
    serde::Raw,
    to_device::DeviceIdOrAllDevices,
};
use serde::Serialize;
use tokio::sync::Mutex;
use tracing::{debug, info, instrument, warn};

use self::{
    dag::{DagError, RoomDag, StateMap, Verdict},
    event::{Pdu, PduError, PduWire},
    inject::RoomUpdate,
    transport::{
        DEVICES_FIELD, PhotonEncryptedContent, PhotonEventContent, Recipient,
        SHARED_TO_DEVICE_FEATURE, device_list_hash, recipient_set_hash, shared_to_device,
    },
};
use crate::{Client, encryption::identities::Device};

/// A user's devices photon talks to, and their [`device_list_hash`].
struct Eligible {
    /// The crypto crate's devices, not [`Device`]: that one holds the
    /// client, which holds this cache, and the reference cycle would keep
    /// the client from ever being freed.
    devices: Vec<matrix_sdk_base::crypto::Device>,
    hash: String,
    /// Whether these needed cross-signing.
    required: bool,
}

impl Eligible {
    fn devices<'a>(&'a self, client: &'a Client) -> impl Iterator<Item = Device> + 'a {
        self.devices.iter().map(|inner| Device { inner: inner.clone(), client: client.clone() })
    }
}

/// Per-client photon state, hung off `ClientInner`.
#[derive(Default)]
pub(crate) struct PhotonState {
    /// Loaded room DAG working sets.
    dags: Mutex<HashMap<OwnedRoomId, RoomDag>>,
    /// Users whose device lists we have queried; later changes reach us via
    /// the device-list hash their messages carry.
    queried: Mutex<HashSet<OwnedUserId>>,
    /// The recipient set we last sent each room's events to, as a base for
    /// the next delta when the server supports shared to-device content.
    sent_sets: Mutex<HashMap<OwnedRoomId, BTreeSet<Recipient>>>,
    /// The resolved state we last injected for each room, so injections carry
    /// only what resolution changed.
    shown: Mutex<HashMap<OwnedRoomId, Arc<StateMap>>>,
    /// Only talk to devices cross-signed by their owner (and require our own
    /// cross-signing). Off in tests.
    require_cross_signed: AtomicBool,
    /// Each user's eligible devices, cached because verifying their
    /// cross-signing for every message is expensive. A user's entry is
    /// dropped whenever a key query returns them.
    eligible: Mutex<HashMap<OwnedUserId, Arc<Eligible>>>,
    /// Bumped on every invalidation, so a lookup racing one isn't cached.
    eligible_gen: AtomicU64,
    /// Whether the task that invalidates `eligible` is running.
    watching_devices: AtomicBool,
}

impl PhotonState {
    pub(crate) fn new() -> Self {
        Self { require_cross_signed: AtomicBool::new(true), ..Default::default() }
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
}

type Result<T, E = Error> = std::result::Result<T, E>;

impl From<Error> for crate::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Sdk(error) => error,
            Error::Store(error) => error.into(),
            other => crate::Error::UnknownError(Box::new(other)),
        }
    }
}

/// The photon handle of a [`Client`].
#[derive(Clone, Debug)]
pub struct Photon {
    client: Client,
}

impl Client {
    /// Photon: client-side rooms over to-device messages.
    pub fn photon(&self) -> Photon {
        Photon { client: self.clone() }
    }
}

impl Photon {
    fn state(&self) -> &PhotonState {
        &self.client.inner.photon
    }

    /// Whether to only use devices cross-signed by their owner (default:
    /// yes).
    pub fn set_require_cross_signed_devices(&self, require: bool) {
        self.state().require_cross_signed.store(require, Ordering::Relaxed);
    }

    fn require_cross_signed(&self) -> bool {
        self.state().require_cross_signed.load(Ordering::Relaxed)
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
        let (pdu, recipients) = self.author(room_id, event_type, state_key, content).await?;
        self.inject_with_txn(room_id, &[&pdu], txn_id).await?;
        self.fan_out(&recipients, &pdu).await?;
        Ok(pdu.event_id)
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
        let pdu = self.build_event_as(room_id, sender, event_type, state_key, content).await?;
        let users = self.accept_built(room_id, &pdu).await?;
        Ok((pdu, users))
    }

    async fn build_event_as(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        event_type: &str,
        state_key: Option<&str>,
        content: &impl Serialize,
    ) -> Result<Pdu> {
        let sender = sender.to_owned();
        let signer = self.signer(&sender).await?;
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

    /// Fetch `users`' keys from their homeservers, and if `track` also
    /// subscribe to changes to them.
    pub(crate) async fn query_keys(&self, users: &[OwnedUserId], track: bool) -> Result<()> {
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
        let fresh: Vec<OwnedUserId> = {
            let queried = self.state().queried.lock().await;
            users.iter().filter(|u| !queried.contains(*u)).cloned().collect()
        };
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
        let devices: Vec<Device> = self
            .client
            .encryption()
            .get_user_devices(user)
            .await?
            .devices()
            .filter(|d| !d.is_dehydrated() && (!require || d.is_cross_signed_by_owner()))
            .collect();
        let keys: Vec<_> = devices
            .iter()
            .filter_map(|d| Some((d.device_id().to_owned(), d.ed25519_key()?.to_base64())))
            .collect();
        let hash = device_list_hash(keys.iter().map(|(id, key)| (id.as_str(), key.clone())));
        let devices = devices.into_iter().map(|d| d.inner).collect();
        let eligible = Arc::new(Eligible { devices, hash, required: require });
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
            }
        });
    }

    /// Add the hash of our own devices to an outbound payload. The server
    /// always reports our own device-list changes, so this is fresh.
    async fn stamp<T>(&self, content: Raw<T>) -> Result<Raw<T>> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let mut object: serde_json::Map<String, serde_json::Value> =
            content.deserialize_as_unchecked().map_err(crate::Error::from)?;
        object.insert(DEVICES_FIELD.to_owned(), self.devices_hash(&me).await?.into());
        Ok(Raw::new(&object).map_err(crate::Error::from)?.cast_unchecked())
    }

    /// Encrypt a PDU once and send the same ciphertext to every eligible
    /// device of `users`. This is Megolm: our room key is shared with them
    /// first, and the crypto crate rotates it when a device it was shared
    /// with is no longer among them.
    pub(crate) async fn fan_out(&self, users: &[OwnedUserId], pdu: &Pdu) -> Result<()> {
        let plaintext = Raw::new(&PhotonEventContent { event: pdu.wire.clone() })
            .map_err(crate::Error::from)?
            .cast_unchecked();
        self.fan_out_payload(users, &pdu.room_id(), PhotonEventContent::TYPE, plaintext).await
    }

    /// [`Self::fan_out`] for any plaintext payload of the room.
    pub(crate) async fn fan_out_payload(
        &self,
        users: &[OwnedUserId],
        room_id: &RoomId,
        event_type: &str,
        plaintext: Raw<ruma::events::AnyMessageLikeEventContent>,
    ) -> Result<()> {
        let plaintext = self.stamp(plaintext).await?;
        self.fan_out_megolm(users, room_id, event_type, plaintext).await
    }

    /// Megolm-encrypt and send, sharing our room key first.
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
                .map(|(p, prev)| p.to_sync_event_with(txn_id, prev.as_deref()))
                .collect(),
            bump_stamp: pdus.iter().map(|p| p.wire.origin_server_ts.0).max(),
        };
        self.inject_update(room_id, update).await?;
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
                // arrived after the levels naming it would stay there under
                // its raw member id, so the levels are shown again whenever
                // such a member event changes.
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
    let pdu = build(dag, sender, event_type, state_key, content, now, signer)?;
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
        prev_state_events: dag.state_extremities(),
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
    use ruma::owned_user_id;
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
    use std::time::Duration;

    use matrix_sdk_test::async_test;
    use ruma::{TransactionId, events::room::message::RoomMessageEventContent};
    use serde_json::json;
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path_regex},
    };

    use crate::{send_queue::RoomSendQueueUpdate, test_utils::logged_in_client_with_server};

    #[async_test]
    async fn test_room_send_paths_go_through_photon() {
        let (client, server) = logged_in_client_with_server().await;
        client.photon().set_require_cross_signed_devices(false);
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"device_keys": {}})))
            // Three sends, one device-list query (the list is queried once
            // per user).
            .expect(1)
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
