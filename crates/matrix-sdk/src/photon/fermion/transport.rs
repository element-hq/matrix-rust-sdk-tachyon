//! Room traffic as MLS application messages.
//!
//! A PDU or ephemeral payload is encrypted once by the room's group and sent
//! as the same plain to-device message to every leaf's device (minus those
//! outside the photon recipient set). The sender is the leaf's credential:
//! every member checked that it is bound to an eligible device when the
//! leaf was added (see [`super::member`]).
//! Each message names the DMLS epoch it was encrypted in and nothing else:
//! the epoch id is an exporter secret of the epoch, so to its holders it
//! picks the room and the group state to read the message with, and to a
//! server it is a value that changes with every commit. One from an epoch
//! we do not hold waits for the commit.

use std::collections::{BTreeMap, BTreeSet};

use matrix_sdk_common::executor::spawn;
use openmls::{
    group::dmls::dmls_message::DmlsMessageIn,
    prelude::{tls_codec::Deserialize as _, *},
};
use openmls_traits::dmls_traits::DmlsEpoch;
use ruma::{
    OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, TransactionId,
    events::{
        AnyMessageLikeEventContent, StaticEventContent as _, ToDeviceEvent, macros::EventContent,
    },
    serde::{Base64, Raw},
    to_device::DeviceIdOrAllDevices,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use super::{
    arbiter::{COMMIT_TYPE, Ruling},
    commit_name, device_of, mls_err,
};
use crate::photon::{
    Error, Ingested, Photon, Result,
    event::Pdu,
    transport::{PhotonEphemeralContent, PhotonEventContent, Recipient},
};

/// How many messages of epochs we do not hold are kept waiting, across all
/// rooms (an epoch nobody holds names no room).
// Shortcut: a flood from a peer drops the oldest; per-sender caps if needed.
const MAX_FUTURE: usize = 1024;

/// An MLS application message of a room, sent as a plain to-device event:
/// MLS authenticates and encrypts it.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.fermion.v1.encrypted", kind = ToDevice)]
pub struct FermionEncryptedContent {
    /// The TLS-serialised `MLSMessage`, without the group id and epoch
    /// number of its header (see [`strip_header`]).
    pub message: Base64,
    /// The DMLS epoch id it was encrypted in: all that says which room
    /// this is for.
    pub epoch: Base64,
    /// In a vanilla-MLS room, a commit's ruling: the arbiter logged this
    /// ciphertext (the ruling names its hash) at this index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruling: Option<Ruling>,
}

/// A message waiting for its epoch, with its ruling if it carried one.
pub(crate) type Waiting = (DmlsEpoch, Vec<u8>, Option<Ruling>);

/// `MLSMessage.wire_format` of a PrivateMessage (RFC 9420 §6).
const PRIVATE_MESSAGE: [u8; 2] = [0, 2];

/// Cut the group id and epoch number out of a serialised PrivateMessage.
/// Both sit in the clear at the head of every MLS message (RFC 9420 §6.3),
/// and the group id never changes, so a server would know a room by it.
/// The receiver knows both from the DMLS epoch id beside the message and
/// puts them back ([`restore_header`]); they stay authenticated, since
/// they are part of what the ciphertext is bound to.
fn strip_header(mut message: Vec<u8>) -> Result<Vec<u8>> {
    let bad = || mls_err("not a private message");
    if message.get(2..4) != Some(&PRIVATE_MESSAGE) {
        return Err(bad());
    }
    // The group id is a vector with a variable-size length (RFC 9420 §2.1.2).
    let first = *message.get(4).ok_or_else(bad)?;
    let prefix = 1usize << (first >> 6);
    let length = message.get(4..4 + prefix).ok_or_else(bad)?;
    let length =
        length.iter().fold(0usize, |n, b| n << 8 | *b as usize) & ((1 << (prefix * 8 - 2)) - 1);
    let end = 4 + prefix + length + 8;
    if prefix > 4 || message.len() < end {
        return Err(bad());
    }
    message.drain(4..end);
    Ok(message)
}

/// Undo [`strip_header`] for the group and epoch a message was routed to.
fn restore_header(stripped: &[u8], group_id: &[u8], epoch: u64) -> Result<Vec<u8>> {
    if stripped.get(2..4) != Some(&PRIVATE_MESSAGE) {
        return Err(mls_err("not a private message"));
    }
    let mut message = stripped[..4].to_vec();
    match group_id.len() {
        n @ 0..=0x3f => message.push(n as u8),
        n @ 0x40..=0x3fff => message.extend((n as u16 | 0x4000).to_be_bytes()),
        _ => return Err(mls_err("group id too long")),
    }
    message.extend(group_id);
    message.extend(epoch.to_be_bytes());
    message.extend(&stripped[4..]);
    Ok(message)
}

impl Photon {
    /// Encrypt `plaintext` for the room's group and send it to the leaves
    /// whose users are among `users`.
    pub(crate) async fn fan_out_mls(
        &self,
        users: &[OwnedUserId],
        room_id: &RoomId,
        event_type: &str,
        plaintext: Raw<AnyMessageLikeEventContent>,
        wake: bool,
    ) -> Result<()> {
        let (message, epoch, devices) =
            self.encrypt_mls(users, room_id, event_type, plaintext).await?;
        self.send_encrypted(room_id, devices, message, &epoch, None, wake).await
    }

    /// Encrypt a PDU as [`Self::fan_out`] would, without sending: the
    /// ciphertext, the epoch it is under, and the devices it is for.
    pub(crate) async fn encrypt_event(
        &self,
        room_id: &RoomId,
        users: &[OwnedUserId],
        pdu: &Pdu,
    ) -> Result<(Vec<u8>, DmlsEpoch, BTreeSet<Recipient>)> {
        let plaintext = Raw::new(&PhotonEventContent { event: pdu.wire.clone() })
            .map_err(crate::Error::from)?
            .cast_unchecked();
        let plaintext = self.stamp(plaintext).await?;
        self.encrypt_mls(users, room_id, PhotonEventContent::TYPE, plaintext).await
    }

    /// Send `content` (a repair answer) to `asker` as an MLS message of an
    /// epoch both hold: ours now if `theirs` names it, else the first of
    /// `theirs` we hold. False if we hold none of them.
    pub(crate) async fn answer_by_ratchet(
        &self,
        room_id: &RoomId,
        asker: &ruma::UserId,
        theirs: &[Base64],
        content: &crate::photon::transport::PhotonSyncContent,
    ) -> Result<bool> {
        let theirs: Vec<DmlsEpoch> =
            theirs.iter().map(|epoch| DmlsEpoch(epoch.as_bytes().to_vec())).collect();
        let epoch = self
            .with_loaded(|mls| {
                Ok(mls.epochs.get(room_id).and_then(|held| {
                    theirs
                        .iter()
                        .find(|epoch| held.current == **epoch)
                        .or_else(|| theirs.iter().find(|epoch| held.holds(epoch)))
                        .cloned()
                }))
            })
            .await?;
        let Some(epoch) = epoch else { return Ok(false) };
        let plaintext = Raw::new(content).map_err(crate::Error::from)?.cast_unchecked();
        let plaintext = self.stamp(plaintext).await?;
        let users = [asker.to_owned()];
        let (message, epoch, devices) = self
            .encrypt_mls_at(
                &users,
                room_id,
                crate::photon::transport::PhotonSyncContent::TYPE,
                plaintext,
                Some(&epoch),
            )
            .await?;
        self.send_encrypted(room_id, devices, message, &epoch, None, false).await?;
        Ok(true)
    }

    /// Encrypt `{type, content}` under the room's current epoch for the
    /// leaves whose users are among `users`.
    async fn encrypt_mls(
        &self,
        users: &[OwnedUserId],
        room_id: &RoomId,
        event_type: &str,
        plaintext: Raw<AnyMessageLikeEventContent>,
    ) -> Result<(Vec<u8>, DmlsEpoch, BTreeSet<Recipient>)> {
        self.encrypt_mls_at(users, room_id, event_type, plaintext, None).await
    }

    /// [`Self::encrypt_mls`] under `at`, an epoch we hold (the current one
    /// if `None`).
    async fn encrypt_mls_at(
        &self,
        users: &[OwnedUserId],
        room_id: &RoomId,
        event_type: &str,
        plaintext: Raw<AnyMessageLikeEventContent>,
        at: Option<&DmlsEpoch>,
    ) -> Result<(Vec<u8>, DmlsEpoch, BTreeSet<Recipient>)> {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "type": event_type,
            "content": plaintext,
        }))?;
        let at = match at {
            Some(at) => at.clone(),
            None => {
                let current =
                    self.with_loaded(|mls| Ok(mls.epochs.get(room_id).map(|e| e.current.clone())));
                current.await?.ok_or_else(|| Error::UnknownRoom(room_id.to_owned()))?
            }
        };
        let Some(encrypted) = self
            .with_group_at(room_id, &at, |group, provider, signer| {
                if !group.is_active() {
                    return Err(mls_err("not in the room's group"));
                }
                let own = group.own_leaf_index();
                let devices: BTreeSet<Recipient> = group
                    .members()
                    .filter(|m| m.index != own)
                    .filter_map(|m| device_of(&m.credential))
                    .filter(|(user, _)| users.contains(user))
                    .collect();
                let epoch = group.derive_epoch_id(provider.crypto()).map_err(mls_err)?;
                let out = group.create_message(provider, signer, &bytes).map_err(mls_err)?;
                Ok((strip_header(out.to_bytes().map_err(mls_err)?)?, epoch, devices))
            })
            .await?
        else {
            return Err(Error::UnknownRoom(room_id.to_owned()));
        };
        if !self.shared_in(room_id).await {
            return Ok(encrypted);
        }
        // One leaf per user: a leaf names a user, and the message goes to
        // all their devices, whichever those are (to-device's own `*`, as
        // the leaf is named): nobody's device list is looked at. Ours too,
        // which share our leaf.
        // Shortcut: so this device is sent its own messages back, and drops
        // them unread (a device cannot read its own slot).
        let (message, epoch, mut leaves) = encrypted;
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        if users.iter().any(|user| user == me) {
            leaves.insert((me.to_owned(), super::SHARED.into()));
        }
        Ok((message, epoch, leaves))
    }

    /// Send a ciphertext of the room's group to `devices`, with the ruling
    /// the arbiter gave it if the room is sequenced.
    pub(crate) async fn send_encrypted(
        &self,
        room_id: &RoomId,
        devices: BTreeSet<Recipient>,
        message: Vec<u8>,
        epoch: &DmlsEpoch,
        ruling: Option<Ruling>,
        wake: bool,
    ) -> Result<()> {
        if devices.is_empty() {
            return Ok(());
        }
        let content = FermionEncryptedContent {
            message: Base64::new(message),
            epoch: Base64::new(epoch.0.clone()),
            ruling,
        };
        let content: Raw<serde_json::Value> =
            Raw::new(&content).map_err(crate::Error::from)?.cast_unchecked();
        // Those with a mailbox in the room are written to there.
        let devices =
            self.deliver(room_id, devices, FermionEncryptedContent::TYPE, &content, wake).await?;
        if devices.is_empty() {
            return Ok(());
        }
        // (A recipient may be a user's `*`: the server expands it as it
        // does in an ordinary request.)
        if self.shared_to_device().await {
            return self
                .send_shared(room_id, devices, FermionEncryptedContent::TYPE, content)
                .await;
        }
        self.send_plain(devices, FermionEncryptedContent::TYPE, &content).await
    }

    /// Send `content` to `devices` as a plain (unencrypted) to-device event.
    pub(crate) async fn send_plain(
        &self,
        devices: BTreeSet<Recipient>,
        event_type: &str,
        content: &impl Serialize,
    ) -> Result<()> {
        let content: Raw<serde_json::Value> =
            Raw::new(content).map_err(crate::Error::from)?.cast_unchecked();
        let mut messages = BTreeMap::<_, BTreeMap<_, _>>::new();
        for (user, device) in devices {
            let device = match device == super::SHARED {
                true => DeviceIdOrAllDevices::AllDevices,
                false => DeviceIdOrAllDevices::DeviceId(device),
            };
            messages.entry(user).or_default().insert(device, content.clone().cast_unchecked());
        }
        let request = ruma::api::client::to_device::send_event_to_device::v3::Request::new_raw(
            event_type.into(),
            TransactionId::new(),
            messages,
        );
        self.client.send(request).await.map_err(crate::Error::from)?;
        Ok(())
    }

    /// An MLS message arrived.
    pub(crate) async fn receive_mls(
        &self,
        event: ToDeviceEvent<FermionEncryptedContent>,
    ) -> Result<Ingested> {
        // A member we have not told where to reach us directly.
        #[cfg(feature = "experimental-portable")]
        if self.direct_untold(&event.sender) {
            let epoch = DmlsEpoch(event.content.epoch.clone().into_inner());
            let room_id = self
                .with_loaded(|mls| {
                    Ok(mls.epochs.iter().find(|(_, h)| h.holds(&epoch)).map(|(r, _)| r.clone()))
                })
                .await?;
            if let Some(room_id) = room_id {
                self.greet_direct(&room_id, &event.sender).await;
            }
        }
        self.receive_mls_content(event.content).await
    }

    /// An MLS message, however it came.
    pub(crate) async fn receive_mls_content(
        &self,
        content: FermionEncryptedContent,
    ) -> Result<Ingested> {
        let FermionEncryptedContent { message, epoch, ruling } = content;
        let message = message.into_inner();
        // A ruling names the ciphertext it was given: one naming another
        // is not this message's.
        let ruling = ruling.filter(|r| r.canonical == commit_name(&message));
        self.receive_mls_bytes(None, (DmlsEpoch(epoch.into_inner()), message, ruling)).await
    }

    /// An entry of the arbiter's log, read because we were behind: the
    /// ciphertext under what we take to be its epoch (our current one, in
    /// a sequenced room), and its ruling.
    pub(crate) async fn receive_entry(
        &self,
        room_id: &RoomId,
        epoch: DmlsEpoch,
        bytes: Vec<u8>,
        ruling: Ruling,
    ) -> Result<Ingested> {
        self.receive_mls_bytes(Some(room_id), (epoch, bytes, Some(ruling))).await
    }

    /// Keep a message for the commit that brings its epoch.
    async fn park_future(&self, waiting: Waiting) {
        let mut queue = self.state().fermion.parked.future.lock().await;
        if queue.len() >= MAX_FUTURE {
            queue.remove(0);
        }
        queue.push(waiting);
    }

    /// Read a message of `room_id`, or of whichever room holds its epoch.
    async fn receive_mls_bytes(
        &self,
        room_id: Option<&RoomId>,
        waiting: Waiting,
    ) -> Result<Ingested> {
        let (epoch, bytes, ruling) = waiting;
        let room_id = match room_id {
            Some(room_id) => Some(room_id.to_owned()),
            None => {
                self.with_loaded(|mls| {
                    Ok(mls.epochs.iter().find(|(_, h)| h.holds(&epoch)).map(|(r, _)| r.clone()))
                })
                .await?
            }
        };
        let Some(room_id) = room_id else {
            // An epoch of no room we hold: the Welcome or the commit is
            // behind this, or it is not ours at all.
            debug!("fermion: message from an epoch no room holds");
            self.park_future((epoch, bytes, ruling)).await;
            // Sequenced: what we lack is in the arbiter's log.
            // Shortcut: every sequenced room's log, as the message does not
            // say which; fine while there are few.
            let sequenced: Vec<OwnedRoomId> = self
                .with_loaded(|mls| {
                    Ok(mls
                        .epochs
                        .iter()
                        .filter(|(_, h)| h.vanilla)
                        .map(|(r, _)| r.clone())
                        .collect())
                })
                .await?;
            for room_id in sequenced {
                self.pull_log_later(&room_id);
            }
            return Ok(Ingested::Parked);
        };
        let room_id = &*room_id;
        // A commit we refused leaves an epoch behind (kept so the branch
        // stays readable), in which leaves nobody checked can speak: there
        // a sender's leaf is weighed again.
        let wanted = match self.epochs(room_id).await?.is_some_and(|h| h.is_tainted(&epoch)) {
            true => self.wanted_devices(room_id).await?,
            false => None,
        };
        let decrypted = self
            .with_group_at(room_id, &epoch, |group, provider, _| {
                let bytes = match restore_header(
                    &bytes,
                    super::group_id(room_id).as_slice(),
                    group.epoch().as_u64(),
                ) {
                    Ok(bytes) => bytes,
                    Err(error) => return Ok(Err(error.to_string())),
                };
                let message = MlsMessageIn::tls_deserialize_exact(&bytes).map_err(mls_err)?;
                let message = DmlsMessageIn { epoch: epoch.clone(), message };
                let processed = match group.process_message(provider, message) {
                    Ok(processed) => processed,
                    Err(error) => {
                        return Ok(Err(format!("{error} (epoch {})", group.epoch().as_u64())));
                    }
                };
                // Every leaf in the group was checked, on its Add or in the
                // Welcome's tree, to be bound to the device it names
                // (`bound_device`), so the credential is the sender; except
                // in an epoch a refused commit made (`wanted`, above) and
                // in a sequenced room, where a refused commit's leaves are
                // in the tree unaccepted (`Epochs::unaccepted`).
                let Some(sender) = device_of(processed.credential()) else {
                    return Ok(Err("sender credential".into()));
                };
                let key = match processed.sender() {
                    Sender::Member(index) => group.member_at(*index).map(|m| m.signature_key),
                    _ => None,
                };
                if let Some(wanted) = &wanted
                    && !key.as_ref().is_some_and(|k| wanted.accepts(processed.credential(), k))
                {
                    return Ok(Err("from a leaf the room does not want".into()));
                }
                match processed.into_content() {
                    ProcessedMessageContent::ApplicationMessage(message) => {
                        Ok(Ok((sender, key, message.into_bytes())))
                    }
                    _ => Ok(Err("not an application message".into())),
                }
            })
            .await?;
        if let Some(Ok((_, Some(key), _))) = &decrypted
            && self.epochs(room_id).await?.is_some_and(|h| h.unaccepted.contains(key))
        {
            return Ok(Ingested::Dropped("from a leaf the room does not accept".into()));
        }
        let ((user, device_id), _, plaintext) = match decrypted {
            // An epoch we have not reached, or no group yet (the Welcome is
            // behind this, or we are a new device): keep it for the commit.
            None => {
                debug!(%room_id, "fermion: message from an epoch we do not hold");
                // An entry read from the log is never parked: it was given
                // our epoch, so this is a group we are not in yet.
                if ruling.is_some() && self.vanilla_mls(room_id).await {
                    return Ok(Ingested::Dropped("no group to read the log with".into()));
                }
                self.park_future((epoch, bytes, ruling)).await;
                // Sequenced: what we lack is in the arbiter's log.
                if self.vanilla_mls(room_id).await {
                    self.pull_log_later(room_id);
                }
                return Ok(Ingested::Parked);
            }
            Some(Err(reason)) => {
                return Ok(Ingested::Dropped(format!("undecryptable: {reason}")));
            }
            Some(Ok(decrypted)) => decrypted,
        };
        self.dispatch(room_id, user, device_id, &plaintext, Some(&epoch), ruling).await
    }

    /// [`Photon::pull_log`] on its own task.
    pub(crate) fn pull_log_later(&self, room_id: &RoomId) {
        let client = self.client.downgrade();
        let room_id = room_id.to_owned();
        spawn(async move {
            let Some(client) = client.get() else { return };
            client.photon().pull_log(&room_id).await;
        });
    }

    /// Handle a decrypted `{type, content}` from an authenticated device.
    async fn dispatch(
        &self,
        room_id: &RoomId,
        user: OwnedUserId,
        device_id: OwnedDeviceId,
        plaintext: &[u8],
        epoch: Option<&DmlsEpoch>,
        ruling: Option<Ruling>,
    ) -> Result<Ingested> {
        #[derive(Deserialize)]
        struct Plaintext {
            #[serde(rename = "type")]
            event_type: String,
            content: serde_json::Value,
        }
        let Plaintext { event_type, content } = serde_json::from_slice(plaintext)?;
        let claim = content.get("devices").and_then(|d| d.as_str()).map(ToOwned::to_owned);
        self.check_devices(&user, claim).await;
        // Where the sending device takes a sealed request, if it said.
        let reply_to = content
            .get(crate::photon::transport::REPLY_FIELD)
            .and_then(|key| key.as_str())
            .and_then(|key| Base64::<ruma::serde::base64::Standard>::parse(key).ok())
            .map(Base64::into_inner);
        if event_type == PhotonEphemeralContent::TYPE {
            let content: PhotonEphemeralContent = serde_json::from_value(content)?;
            return self.receive_ephemeral(room_id, &user, content.edu).await;
        }
        if event_type == super::shared::LEAF_TYPE {
            let content = serde_json::from_value(content)?;
            return self.on_devices(room_id, &user, &device_id, content).await;
        }
        if event_type == crate::photon::transport::PhotonSyncContent::TYPE {
            // A repair answer: the events we asked for, and nothing else
            // of repair's, comes this way.
            let content: crate::photon::transport::PhotonSyncContent =
                serde_json::from_value(content)?;
            let crate::photon::transport::SyncBody::Events { events, more, continued } =
                content.body
            else {
                return Ok(Ingested::Dropped("not an answer".into()));
            };
            if content.room_id != room_id {
                return Ok(Ingested::Dropped("answer's room != group's room".into()));
            }
            let peer = match reply_to {
                Some(inbox) => Some(crate::photon::Peer::User {
                    user: user.clone(),
                    device: super::SHARED.into(),
                    inbox,
                }),
                None => self.user_peer(room_id, &user).await?,
            };
            let Some(peer) = peer else {
                return Ok(Ingested::Dropped("an answer from nobody the room names".into()));
            };
            return self.on_events(room_id, &peer, events, more, continued).await;
        }
        if event_type != PhotonEventContent::TYPE {
            return Ok(Ingested::Dropped("not a photon event".into()));
        }
        let content: PhotonEventContent = serde_json::from_value(content)?;
        let pdu = Pdu::from_wire(content.event)?;
        if pdu.room_id() != room_id {
            return Ok(Ingested::Dropped("PDU room != group's room".into()));
        }
        let event_id = pdu.event_id.clone();
        if let Some(epoch) = epoch {
            let hex: String = epoch.iter().map(|b| format!("{b:02x}")).collect();
            self.state().set_epoch_of(event_id.clone(), hex);
        }
        #[cfg(all(feature = "experimental-portable", not(target_family = "wasm")))]
        if crate::photon::portable::route::arriving() {
            self.note_by_route(event_id.clone()).await;
        }
        // A commit's ruling rode beside the ciphertext: kept for
        // `apply_commit`, which may run now or once the event's parents are
        // in.
        if let Some(ruling) = ruling
            && pdu.wire.event_type == COMMIT_TYPE
        {
            let mut logged = self.state().fermion.logged.lock().await;
            if logged.len() >= super::APPLIED {
                logged.remove(0);
            }
            logged.push((event_id.clone(), ruling));
        }
        let outcome = self.ingest(&user, pdu).await?;
        // A shared leaf does not say which device sent this.
        // Shortcut: any device of theirs; the sender's slot names the one.
        let device: Option<crate::photon::Peer> = match device_id == super::SHARED {
            true => match reply_to {
                // The device that sent this, whatever the room's state
                // says of its user by now (a joiner's message may beat
                // its join, and with it the inbox key).
                Some(inbox) => Some(crate::photon::Peer::User {
                    user: user.clone(),
                    device: super::SHARED.into(),
                    inbox,
                }),
                None => self.user_peer(room_id, &user).await?,
            },
            false => self
                .client
                .encryption()
                .get_device(&user, &device_id)
                .await
                .ok()
                .flatten()
                .map(Into::into),
        };
        if outcome == Ingested::Parked
            && let Some(device) = device
        {
            self.state().parked_from.lock().await.insert(event_id, device.asked_as().to_owned());
            self.request_parents(room_id, &device).await?;
        }
        Ok(outcome)
    }

    /// Retry the room's messages that waited for an epoch, now that commits
    /// have landed. On its own task: a retried message may carry the next
    /// commit, which retries again.
    pub(crate) fn retry_future_later(&self, room_id: &RoomId) {
        let client = self.client.downgrade();
        let room_id = room_id.to_owned();
        spawn(async move {
            let Some(client) = client.get() else { return };
            client.photon().retry_future(&room_id).await;
        });
    }

    async fn retry_future(&self, room_id: &RoomId) {
        // Every waiting message, whatever its room: one names none until
        // its epoch is held.
        let waiting = std::mem::take(&mut *self.state().fermion.parked.future.lock().await);
        if waiting.is_empty() {
            return;
        }
        debug!(%room_id, count = waiting.len(), "fermion: retrying messages that waited for a commit");
        for waiting in waiting {
            match self.receive_mls_bytes(None, waiting).await {
                Ok(Ingested::Accepted | Ingested::Parked) => {}
                Ok(outcome) => debug!(%room_id, ?outcome, "fermion: retried message not accepted"),
                Err(error) => warn!(%room_id, ?error, "fermion: retrying a message failed"),
            }
        }
    }

    /// Test access: wait for parked messages to be retried.
    #[cfg(any(test, feature = "testing"))]
    pub async fn retry_future_for_testing(&self, room_id: &RoomId) {
        self.retry_future(room_id).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{restore_header, strip_header};

    #[test]
    fn test_a_stripped_header_is_restored() {
        for group_id in [vec![7u8; 5], vec![7u8; 0x3f], vec![7u8; 0x40], vec![7u8; 255]] {
            let mut message = vec![0, 1, 0, 2];
            match group_id.len() {
                n @ 0..=0x3f => message.push(n as u8),
                n => message.extend((n as u16 | 0x4000).to_be_bytes()),
            }
            message.extend(&group_id);
            message.extend(9u64.to_be_bytes());
            message.extend(b"the rest");
            let stripped = strip_header(message.clone()).unwrap();
            assert_eq!(stripped, [&[0, 1, 0, 2][..], b"the rest"].concat());
            assert_eq!(restore_header(&stripped, &group_id, 9).unwrap(), message);
        }
        // Not a PrivateMessage, or cut short.
        assert!(strip_header(vec![0, 1, 0, 1, 1, 7]).is_err());
        assert!(strip_header(vec![0, 1, 0, 2, 5, 7]).is_err());
    }
}
