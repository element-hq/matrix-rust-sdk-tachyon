//! Hadron: boson rooms whose devices add themselves to the room's MLS
//! group.
//!
//! In boson a device enters a room's group when a member commits an Add
//! for it and sends it the Welcome, so a member must be online: an invitee
//! whose inviter left before committing, or a member's new device, waits
//! for one. In hadron no member adds another's device. A device joins by an
//! MLS *external commit* (RFC 9420 §12.4.3.2) built on a GroupInfo it was
//! handed (a [`GroupTicket`]):
//!
//! - an invitee, on the ticket in its invite bundle, when it joins;
//! - a member's new device, on the ticket in the user's account data
//!   ([`Photon::save_snapshots`] keeps each room's state DAG and ticket there,
//!   sealed), so it has its rooms as soon as it holds the key they are sealed
//!   under ([`Photon::restore_rooms`]);
//! - a device the group moved on without (it joined on a branch that lost a
//!   fork, or on a stale ticket), on a fresh ticket it asks a peer for
//!   (`SyncBody::GetGroup`), replacing its old leaf.
//!
//! The joiner holds no epoch the members hold, so its commit event cannot
//! be sent as an MLS message of the epoch it closes. It is sent to every
//! member directly (`SyncBody::Join`: Olm to each device, or sealed to
//! each user's inbox key where a user's devices share a leaf), after the
//! joiner's own join event if it has one to send. Members apply it like
//! any commit, checking the leaf it adds as they check an Add. It does not
//! move the room's seal ([`super::sealed`]).
//!
//! Saved rooms are sealed under the snapshot key
//! ([`Photon::snapshot_key`]): derived from the user's self-signing key
//! where every device has a leaf of its own, and from the key the user's
//! leaf signs with where their devices share one
//! (`docs/hadron/INVARIANTS.md` R5).
//!
//! Sequenced (`vanilla_mls`) rooms keep boson's behaviour: an external
//! joiner cannot write the arbiter's log entry, which is encrypted under
//! the epoch it is joining.
//!
//! Enabled by the `experimental-hadron` feature.

use std::collections::{BTreeSet, HashMap};

use openmls::{
    group::dmls::dmls_group::DmlsGroup,
    prelude::{tls_codec::Deserialize as _, *},
};
use openmls_traits::{
    dmls_traits::{DmlsEpoch, DmlsStorageProvider as _},
    types::AeadType,
};
use ruma::{
    OwnedDeviceId, OwnedEventId, OwnedRoomId, RoomId, UserId,
    events::{GlobalAccountDataEventType, room::member::MembershipState},
    serde::{Base64, Raw},
    time::Instant,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use super::{
    arbiter::{COMMIT_TYPE, CommitContent},
    blob::{deflate, inflate},
    commit_name, group_id, join_config, mls_err,
};
use crate::{
    RoomState,
    photon::{
        Error, Ingested, Peer, Photon, Result,
        dag::RoomDag,
        event::{Pdu, PduWire},
        members,
        transport::{EpochHead, GroupTicket, PhotonSyncContent, SyncBody},
    },
};

/// The account data event listing the user's rooms, sealed.
const ROOMS_TYPE: &str = super::suite_name!("org.matrix.experimental.hadron", ".rooms");
/// The account data event holding our device group as saved (where a
/// user's devices share a leaf), sealed under the pointer key
/// ([`Photon::pointer_key`]). It is all a new device can open before a
/// device of ours has given it the leaf's key.
const DEVICES_SNAPSHOT_TYPE: &str =
    super::suite_name!("org.matrix.experimental.hadron", ".devices");
/// The account data event holding the snapshot key, wrapped for the
/// succession key ([`Wrapped`]): for a login with no device of ours to
/// ask.
const KEY_TYPE: &str = super::suite_name!("org.matrix.experimental.hadron", ".key");
/// HPKE's `info` for the wrapped snapshot key, and the label the
/// succession key's seal key pair is derived with ([`succession_seal`]).
const WRAP_LABEL: &[u8] = b"org.matrix.experimental.hadron.snapshot_key";

/// The snapshot key as account data keeps it.
#[derive(Serialize, Deserialize)]
struct Wrapped {
    /// The key, HPKE-sealed (encapsulation, ciphertext) to the succession
    /// key's seal key, so only the succession key opens it: the
    /// cross-signing keys do not. (A shared leaf has a succession key
    /// before it is in any room, [`Photon::require_pin`].)
    to_succession: (Base64, Base64),
    /// The identity of the leaf whose key signed this, which must be of a
    /// line pinned to that succession key. `None` if the succession key
    /// itself signed (a device that recovered with it and has no leaf
    /// yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    by: Option<String>,
    /// The signature over [`wrap_signable`]. It is needed because anyone
    /// with the account can write account data, and sealing to a public
    /// key does not say who sealed.
    #[serde(default)]
    signature: String,
}

/// The message signed for a [`Wrapped`] key.
fn wrap_signable(sealed: &(Base64, Base64)) -> String {
    format!("hadron.wrap|{}|{}", sealed.0.encode(), sealed.1.encode())
}

/// The HPKE key pair derived from a succession key's `seed`: what is
/// sealed to the succession key ([`Wrapped`]) is opened with it.
pub(super) fn succession_seal(seed: &[u8]) -> Option<HpkeKeyPair> {
    super::new_crypto()
        .derive_hpke_keypair(super::CIPHERSUITE.hpke_config(), &[WRAP_LABEL, seed].concat())
        .ok()
}

/// The prefix of the account data event type of a room's snapshot (its
/// state DAG and ticket, sealed). An HMAC of the room id under the
/// snapshot key follows ([`room_type`]), so the server holding it cannot
/// list our rooms.
const ROOM_TYPE_PREFIX: &str = super::suite_name!("org.matrix.experimental.hadron", ".room.");
/// The label the snapshot key is derived with.
const KEY_LABEL: &[u8] = b"org.matrix.experimental.hadron.snapshot";
/// The snapshot key is 32 bytes: the first 16 seal (AES-128-GCM), the
/// rest key the HMAC that names each room's account data
/// ([`room_type`]), so no key does both.
const SEAL_KEY_LEN: usize = 16;

/// Per-client hadron state.
#[derive(Default)]
pub(crate) struct State {
    /// The device we asked for a ticket, by room, and when. A ticket from
    /// any other device is dropped, and a room is asked about at most once
    /// per commit delay.
    asked: Mutex<HashMap<OwnedRoomId, (OwnedDeviceId, Instant)>>,
    /// Since when each room's group has looked out of our reach
    /// (`Photon::stranded`).
    stranded: Mutex<HashMap<OwnedRoomId, Instant>>,
    /// The rooms where a member was seen on an epoch we refused
    /// (`Photon::maybe_mend_refusal`).
    disputed: std::sync::Mutex<BTreeSet<OwnedRoomId>>,
    /// What we last wrote to account data: for each room, its epoch and
    /// state heads; and the room list.
    saved:
        Mutex<(HashMap<OwnedRoomId, (Vec<u8>, Vec<OwnedEventId>)>, Option<BTreeSet<OwnedRoomId>>)>,
    /// The key those were written under. When it changes, everything is
    /// written again.
    saved_under: std::sync::Mutex<Vec<u8>>,
    /// Whether this session has looked in account data for its rooms.
    restored: std::sync::atomic::AtomicBool,
    /// The snapshot key, if a test set one.
    #[cfg(any(test, feature = "testing"))]
    test_key: std::sync::Mutex<Option<Vec<u8>>>,
}

/// An account data event's content: deflated JSON under AES-128-GCM, the
/// event type as associated data.
#[derive(Serialize, Deserialize)]
struct Sealed {
    nonce: Base64,
    ciphertext: Base64,
}

/// A room as account data keeps it: enough for a new device of the user
/// to hold the room (its state DAG) and enter its group (the ticket),
/// both as of the same moment.
#[derive(Serialize, Deserialize)]
struct RoomSnapshot {
    room_id: OwnedRoomId,
    events: Vec<PduWire>,
    group: GroupTicket,
}

#[derive(Default, Serialize, Deserialize)]
struct RoomIndex {
    rooms: BTreeSet<OwnedRoomId>,
}

/// The account data event type of `room_id`'s snapshot, under the snapshot
/// key `key`.
fn room_type(key: &[u8], room_id: &RoomId) -> String {
    use hmac::{KeyInit as _, Mac as _};
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key[SEAL_KEY_LEN..])
        .expect("HMAC takes any key length");
    mac.update(ROOM_TYPE_PREFIX.as_bytes());
    mac.update(room_id.as_bytes());
    let name = Base64::<ruma::serde::base64::UrlSafe>::new(mac.finalize().into_bytes().to_vec());
    format!("{ROOM_TYPE_PREFIX}{}", name.encode())
}

/// The state store key of the ticket kept for `room_id`
/// ([`Photon::store_ticket`]).
pub(super) fn ticket_key(room_id: &RoomId) -> Vec<u8> {
    format!("hadron/ticket/{room_id}").into_bytes()
}

/// Seal `plaintext` under the snapshot key `key` as a [`Sealed`].
fn seal(key: &[u8], event_type: &str, plaintext: &[u8]) -> Result<Sealed> {
    let crypto = openmls_rust_crypto::RustCrypto::default();
    let nonce = crypto.random_vec(12).map_err(mls_err)?;
    let deflated = deflate(plaintext).map_err(crate::Error::from)?;
    let ciphertext = crypto
        .aead_encrypt(
            AeadType::Aes128Gcm,
            &key[..SEAL_KEY_LEN],
            &deflated,
            &nonce,
            event_type.as_bytes(),
        )
        .map_err(mls_err)?;
    Ok(Sealed { nonce: Base64::new(nonce), ciphertext: Base64::new(ciphertext) })
}

/// Open what [`seal`] sealed.
fn open(key: &[u8], event_type: &str, sealed: &Sealed) -> Result<Vec<u8>> {
    let deflated = openmls_rust_crypto::RustCrypto::default()
        .aead_decrypt(
            AeadType::Aes128Gcm,
            &key[..SEAL_KEY_LEN],
            sealed.ciphertext.as_bytes(),
            sealed.nonce.as_bytes(),
            event_type.as_bytes(),
        )
        .map_err(mls_err)?;
    Ok(inflate(&deflated).map_err(crate::Error::from)?)
}

impl Photon {
    /// Whether the room's devices add themselves (hadron), rather than
    /// being added by members (boson).
    pub(crate) async fn hadron(&self, room_id: &RoomId) -> bool {
        cfg!(feature = "experimental-hadron") && !self.vanilla_mls(room_id).await
    }

    /// A ticket for the room's group at the epoch we would commit on, if
    /// we are in it and the room is a hadron room.
    pub(crate) async fn ticket(&self, room_id: &RoomId) -> Result<Option<GroupTicket>> {
        if !self.hadron(room_id).await {
            return Ok(None);
        }
        let Some(held) = self.epochs(room_id).await? else { return Ok(None) };
        let base = held.winner().clone();
        let Some(name) = held.name_of(&base).map(str::to_owned) else { return Ok(None) };
        let info = self
            .with_group_at(room_id, &base, |group, provider, signer| {
                if !group.is_active() {
                    return Ok(None);
                }
                let info =
                    group.export_group_info(provider.crypto(), signer, true).map_err(mls_err)?;
                Ok(Some(info.to_bytes().map_err(mls_err)?))
            })
            .await?
            .flatten();
        Ok(info.map(|info| GroupTicket {
            group_info: Base64::new(info),
            epoch: Base64::new(base.0.clone()),
            name,
        }))
    }

    /// Keep an invite's ticket for the join, across restarts.
    pub(crate) async fn store_ticket(&self, room_id: &RoomId, ticket: &GroupTicket) -> Result<()> {
        let blob = serde_json::to_vec(ticket)?;
        self.client.state_store().set_custom_value_no_read(&ticket_key(room_id), blob).await?;
        Ok(())
    }

    /// The ticket [`Self::store_ticket`] kept for the room, if any.
    pub(crate) async fn stored_ticket(&self, room_id: &RoomId) -> Result<Option<GroupTicket>> {
        let blob = self.client.state_store().get_custom_value(&ticket_key(room_id)).await?;
        Ok(blob.and_then(|blob| serde_json::from_slice(&blob).ok()))
    }

    /// Accept an invite to a hadron room: author the join, add ourselves
    /// to the group on the invite's ticket, and send both to every member.
    /// If the ticket cannot be used (for example, it is for an epoch no
    /// member retains) the join still goes out, and we ask a peer for a
    /// fresh ticket when we next hear from one.
    pub(crate) async fn join_externally(&self, room_id: &RoomId) -> Result<()> {
        let me = self.my_member_in(room_id).await?;
        let Some(ticket) = self.stored_ticket(room_id).await? else {
            return Err(Error::Mls("no way into the room's group yet; try again".into()));
        };
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        let _one_epoch = self.state().sending.lock().await;
        let mut content = self.my_member_content(MembershipState::Join).await?;
        self.with_inbox(Some(room_id), &mut content).await?;
        let (join, _) =
            self.author_as(room_id, &me, "m.room.member", Some(me.as_str()), &content).await?;
        let all: Vec<Pdu> = self
            .with_dag(room_id, |dag| Ok(dag.linearize()?.into_iter().cloned().collect()))
            .await?
            .ok_or_else(|| Error::UnknownRoom(room_id.to_owned()))?;
        self.inject(room_id, &all.iter().collect::<Vec<_>>()).await?;
        if let Err(error) = self.external_join(room_id, &ticket, vec![join]).await {
            warn!(%room_id, ?error, "hadron: joined the room but not its group yet");
        }
        let _ = self.client.state_store().remove_custom_value(&ticket_key(room_id)).await;
        Ok(())
    }

    /// Add ourselves to the room's group on `ticket` and tell every member
    /// device, sending `lead` (our join event, if this is how we join the
    /// room) ahead of the commit; `lead` goes out even if the commit could
    /// not be made. The caller holds the reconcile and sending locks.
    async fn external_join(
        &self,
        room_id: &RoomId,
        ticket: &GroupTicket,
        lead: Vec<Pdu>,
    ) -> Result<()> {
        let commit = self.external_commit(room_id, ticket).await;
        let mut events: Vec<PduWire> = lead.into_iter().map(|pdu| pdu.wire).collect();
        if let Ok(pdu) = &commit {
            events.push(pdu.wire.clone());
        }
        if !events.is_empty() {
            let users = self
                .with_dag(room_id, |dag| {
                    members(dag, &[MembershipState::Join, MembershipState::Invite])
                })
                .await?
                .unwrap_or_default();
            // Shortcut: sent as one message; a commit past 64 KiB (a very
            // wide tree) needs `pack`.
            let content =
                PhotonSyncContent { room_id: room_id.to_owned(), body: SyncBody::Join { events } };
            self.send_sync_to_users(&users, &content).await?;
        }
        commit.map(|_| ())
    }

    /// Join the room's group by an external commit on `ticket`, starting
    /// over if we held a group, and author the commit event into our DAG.
    /// The GroupInfo must be for the room's group id, and every leaf of
    /// its tree must be bound to a device the room wants (as for a
    /// Welcome's tree): a ticket is only as trustworthy as whoever handed
    /// it over.
    async fn external_commit(&self, room_id: &RoomId, ticket: &GroupTicket) -> Result<Pdu> {
        let me = self.my_member_in(room_id).await?;
        let device_id =
            self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Some(wanted) = self.wanted_devices(room_id).await? else {
            return Err(Error::UnknownRoom(room_id.to_owned()));
        };
        let arbiter = self.arbiter(room_id).await?;
        let base = DmlsEpoch(ticket.epoch.as_bytes().to_vec());
        let devices = self.is_device_group(room_id).await;
        // Where a user's devices share a leaf, the tree may hold our leaf
        // under a key ours does not succeed (another device of ours made
        // it and none gave it to us). Members then accept only a line the
        // succession key vouches for (`succeeds`): the recovery credential
        // of `docs/hadron/VIRTUAL_CLIENTS.md` §4. That key is in secret
        // storage, so this fails until the user unlocks it
        // (`unlock_succession_key`).
        //
        // Our device group is joined only on the signature of a device
        // that is already in it (`shared::admitted`).
        let admit = match devices {
            true => Some(self.own_admit(room_id).await?),
            false => None,
        };
        let mut fresh = false;
        let built = loop {
            let built = self
                .external_commit_with(room_id, ticket, &wanted, &me, &base, admit.as_ref())
                .await?;
            match built {
                Some(built) => break built,
                None if !fresh => {
                    info!(%room_id, "hadron: our leaf is under a key ours does not follow; vouching for a new one");
                    let (signer, identity) = self.shared_signer(super::now_ms()).await?;
                    fresh = true;
                    self.with_loaded(|mls| Ok(mls.adopt_leaf_key(signer, identity))).await?;
                }
                None => return Err(mls_err("could not make a leaf the room would take")),
            }
        };
        let (commit, number, epoch) = built;
        if !devices {
            self.require_pin().await?;
        }
        let names = (ticket.name.clone(), commit_name(&commit));
        let admit = admit.flatten();
        self.external_commit_send(
            room_id, ticket, arbiter, device_id, commit, number, epoch, names, admit,
        )
        .await
    }

    /// Build the external commit: its bytes and its epoch number and id.
    /// `None` if our leaf would replace one it does not succeed.
    #[allow(clippy::too_many_arguments)]
    async fn external_commit_with(
        &self,
        room_id: &RoomId,
        ticket: &GroupTicket,
        wanted: &super::Wanted,
        me: &UserId,
        base: &DmlsEpoch,
        admit: Option<&Option<super::shared::Admit>>,
    ) -> Result<Option<(Vec<u8>, u64, DmlsEpoch)>> {
        let devices = admit.is_some();
        let usurper = self.state().fermion.usurper.load(std::sync::atomic::Ordering::Relaxed);
        let unvetted = self.state().fermion.unvetted.load(std::sync::atomic::Ordering::Relaxed);
        self.with_loaded(|mls| {
            let usurps = std::cell::Cell::new(false);
            let message = MlsMessageIn::tls_deserialize_exact(ticket.group_info.as_bytes())
                .map_err(mls_err)?;
            let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
                return Err(mls_err("not a group info"));
            };
            if *group_info.group_id() != group_id(room_id) {
                return Err(mls_err("a ticket for another room's group"));
            }
            let (signer, credential) = mls.leaf_as(devices);
            // Where a user's devices share a leaf, the tree may already
            // hold our user's leaf (made by another device of ours): our
            // commit replaces it.
            let ours =
                super::device_of(&credential.credential).filter(|(_, d)| *d == super::SHARED);
            let own = credential.credential.clone();
            let there = std::cell::RefCell::new(BTreeSet::new());
            let (group, commit) = DmlsGroup::join_by_external_commit_as(
                &mls.provider,
                signer,
                group_info,
                &join_config(),
                credential,
                Some(super::capabilities(false)),
                &|member| {
                    there.borrow_mut().extend(super::device_of(&member.credential));
                    let replaced = ours.is_some() && super::device_of(&member.credential) == ours;
                    if replaced && !super::succeeds(&member.credential, &own) {
                        usurps.set(true);
                    }
                    replaced
                },
            )
            .map_err(mls_err)?;
            let epoch = group.derive_epoch_id(mls.provider.crypto()).map_err(mls_err)?;
            if usurps.get() && !usurper {
                let _ = mls
                    .provider
                    .storage
                    .storage_provider_for_epoch(epoch.clone())
                    .delete_epoch_data();
                return Ok(None);
            }
            // Joining our device group: its members refuse the commit
            // unless a device with a leaf in this tree signed for us,
            // and a refused commit would leave us alone on an epoch of
            // our own. So none is made until we are admitted.
            let there = there.into_inner();
            if let (Some(admit), Some(joiner)) = (admit, super::device_of(&own))
                && !unvetted
                && !there.contains(&joiner)
                && !super::shared::admits(admit.as_ref(), &joiner, room_id, wanted, |by| {
                    there.contains(&(joiner.0.clone(), by.to_owned()))
                })
            {
                let _ = mls
                    .provider
                    .storage
                    .storage_provider_for_epoch(epoch.clone())
                    .delete_epoch_data();
                return Err(Error::NotAuthorized(
                    "no device of ours has let this one in (`admit_device`)".into(),
                ));
            }
            if let Err(error) = super::Mls::right_suite(&group) {
                let _ = mls
                    .provider
                    .storage
                    .storage_provider_for_epoch(epoch.clone())
                    .delete_epoch_data();
                return Err(error);
            }
            if !group.members().all(|m| wanted.accepts_in_tree(&m.credential, &m.signature_key)) {
                let _ = mls
                    .provider
                    .storage
                    .storage_provider_for_epoch(epoch.clone())
                    .delete_epoch_data();
                return Err(mls_err("a ticket whose tree holds a leaf the room does not want"));
            }
            let commit = commit.to_bytes().map_err(mls_err)?;
            let number = group.epoch().as_u64();
            // Only now do we give up the group we held for this one, so
            // a ticket that fails a check above costs us nothing.
            let old = mls.untrack(room_id);
            mls.track(room_id, group, me, &commit_name(&commit), None)?;
            mls.forget(old);
            // Record what the members know of the epoch we built on
            // (its name), so we weigh forks as they do. Its seal came
            // with the group's context.
            let held = mls.epochs.get_mut(room_id).expect("just tracked");
            held.note_external(epoch.clone());
            held.parents.push((epoch.clone(), base.clone()));
            held.started.push((base.clone(), me.to_owned(), ticket.name.clone()));
            Ok(Some((commit, number, epoch)))
        })
        .await
    }

    /// Report the external commit we built to the arbiter (if the room has
    /// one), author its event into our DAG, and record the new epoch.
    #[allow(clippy::too_many_arguments)]
    async fn external_commit_send(
        &self,
        room_id: &RoomId,
        ticket: &GroupTicket,
        arbiter: Option<super::arbiter::ArbiterContent>,
        device_id: OwnedDeviceId,
        commit: Vec<u8>,
        number: u64,
        epoch: DmlsEpoch,
        names: (String, String),
        admit: Option<super::shared::Admit>,
    ) -> Result<Pdu> {
        let ruling = match &arbiter {
            Some(arbiter) => match self.report(room_id, arbiter, &names, &[], None).await {
                Ok(response) => response.ruling,
                Err(error) => {
                    warn!(%room_id, ?error, "hadron: could not ask the arbiter");
                    None
                }
            },
            None => None,
        };
        let (commit, packed) = self.commit_parts(commit).await?;
        let content = CommitContent {
            epoch: number,
            commit,
            packed,
            base: ticket.epoch.clone(),
            resolves: Vec::new(),
            ruling: ruling.clone(),
            joiner: Some(device_id),
            admit,
        };
        let pdu = self.build_event(room_id, COMMIT_TYPE, None, &content).await?;
        self.stamp_own(room_id, &pdu.event_id, Some(&epoch)).await?;
        self.accept_built(room_id, &pdu).await?;
        self.with_loaded(|mls| {
            mls.note_applied(room_id, &pdu.event_id);
            if let Some(held) = mls.epochs.get_mut(room_id) {
                held.opened.push((epoch.clone(), pdu.event_id.clone()));
            }
            Ok(())
        })
        .await?;
        self.inject(room_id, &[&pdu]).await?;
        if let (Some(arbiter), Some(ruling)) = (&arbiter, &ruling)
            && self.verified(room_id, arbiter, ruling).await
        {
            self.note_ruling(room_id, ruling).await?;
        }
        self.reseal(room_id).await?;
        self.state().fermion.hadron.stranded.lock().await.remove(room_id);
        self.retry_future_later(room_id);
        info!(%room_id, epoch = number, "hadron: joined the group by an external commit");
        Ok(pdu)
    }

    /// Test access: join the room's group by an external commit on a
    /// ticket of `giver`'s, replacing our user's leaf with one under the
    /// key we hold whether or not that leaf may give way to it, as a
    /// device that was logged out and kept its keys would.
    #[cfg(any(test, feature = "testing"))]
    pub async fn usurp_leaf_for_testing(&self, giver: &crate::Client, room_id: &RoomId) {
        let ticket = giver.photon().ticket(room_id).await.unwrap().expect("a ticket");
        self.state().fermion.usurper.store(true, std::sync::atomic::Ordering::Relaxed);
        self.rejoin(room_id, ticket).await;
    }

    /// Test access: try to join the room's group on a ticket of `giver`'s
    /// whose GroupInfo no longer verifies.
    #[cfg(any(test, feature = "testing"))]
    pub async fn rejoin_on_a_bad_ticket_for_testing(
        &self,
        giver: &crate::Client,
        room_id: &RoomId,
    ) {
        let mut ticket = giver.photon().ticket(room_id).await.unwrap().expect("a ticket");
        let mut bytes = ticket.group_info.as_bytes().to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        ticket.group_info = Base64::new(bytes);
        self.rejoin(room_id, ticket).await;
    }

    /// Test access: whether our commits name a seal their events do not
    /// have.
    #[cfg(any(test, feature = "testing"))]
    pub fn misseal_for_testing(&self, on: bool) {
        self.state().fermion.misseal.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Test access: the state heads the room is sealed at here, if any.
    #[cfg(any(test, feature = "testing"))]
    pub async fn seal_for_testing(&self, room_id: &RoomId) -> Option<Vec<ruma::OwnedEventId>> {
        self.with_dag(room_id, |dag| Ok(dag.seal().cloned())).await.unwrap().flatten()
    }

    /// [`Self::external_join`] with nothing to send ahead, taking the
    /// locks. A failure is logged, and mended at the next heads exchange
    /// ([`Self::maybe_ask_group`]).
    pub(crate) async fn rejoin(&self, room_id: &RoomId, ticket: GroupTicket) {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        let _one_epoch = self.state().sending.lock().await;
        if let Err(error) = self.external_join(room_id, &ticket, Vec::new()).await {
            warn!(%room_id, ?error, "hadron: could not join the room's group");
        }
    }

    /// A device added itself to the room's group (and perhaps joined the
    /// room): take its events like any others from it, then tell it our
    /// heads, which it is likely behind.
    pub(crate) async fn on_join(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        device: &Peer,
        events: Vec<PduWire>,
    ) -> Result<Ingested> {
        let Some(mine) = self.with_dag(room_id, |dag| Ok(heads_of(dag))).await? else {
            self.request_room(room_id, device).await?;
            return Ok(Ingested::Dropped("unknown room".into()));
        };
        let mut outcome = Ingested::Ignored("nothing in it".into());
        for wire in events {
            let Ok(pdu) = Pdu::from_wire(wire) else { continue };
            if pdu.room_id() != room_id {
                continue;
            }
            let event_id = pdu.event_id.clone();
            outcome = self.ingest(sender, pdu).await?;
            if outcome == Ingested::Parked {
                self.state()
                    .parked_from
                    .lock()
                    .await
                    .insert(event_id, device.asked_as().to_owned());
                self.request_parents(room_id, device).await?;
            }
        }
        let epochs = self.extremity_heads(room_id).await;
        self.send_sync(device, room_id, SyncBody::Heads { heads: mine, epochs, reply: true })
            .await?;
        Ok(outcome)
    }

    /// A peer announced its epoch extremities, `unheld` of which we hold no
    /// partition for. Ask it for a ticket if we need one: invited, and the
    /// ticket we hold is for none of its epochs; joined, and we hold no
    /// group, or its group has been out of our reach for a commit delay
    /// ([`Self::stranded`]).
    pub(crate) async fn maybe_ask_group(
        &self,
        room_id: &RoomId,
        device: &Peer,
        epochs: &[EpochHead],
        unheld: &[EpochHead],
    ) -> Result<()> {
        if epochs.is_empty() || !self.hadron(room_id).await {
            return Ok(());
        }
        let delay = std::time::Duration::from_millis(
            self.state().fermion.commit_delay_ms.load(std::sync::atomic::Ordering::Relaxed),
        );
        let hadron = &self.state().fermion.hadron;
        let ask = match self.client.get_room(room_id).map(|room| room.state()) {
            Some(RoomState::Invited) => self
                .stored_ticket(room_id)
                .await?
                .is_none_or(|ticket| !epochs.iter().any(|head| head.epoch == ticket.epoch)),
            Some(RoomState::Joined) if !self.in_group(room_id).await? => true,
            Some(RoomState::Joined) => {
                let stranded =
                    unheld.len() == epochs.len() && self.stranded(room_id, unheld).await?;
                let mut since = hadron.stranded.lock().await;
                if stranded {
                    since.entry(room_id.to_owned()).or_insert_with(Instant::now).elapsed() >= delay
                } else {
                    since.remove(room_id);
                    false
                }
            }
            _ => false,
        };
        if !ask {
            return Ok(());
        }
        // Where a user's devices share a leaf, ask our own devices for it
        // first. A peer is asked for a ticket (which leads to an external
        // commit, visible to the room) only once they have had a commit
        // delay to answer.
        if self.shared_in(room_id).await && !self.in_group(room_id).await? {
            match self.leaf_asked(room_id).await {
                Some(at) if at.elapsed() < delay => return Ok(()),
                Some(_) => {}
                None if self.ask_leaf(room_id).await? => return Ok(()),
                None => {}
            }
        }
        self.ask_group(room_id, device).await
    }

    /// A member announced its epoch extremities. If one is an epoch whose
    /// commit we refused a commit delay ago or more (long enough for the
    /// state it wanted to have reached us) and have not resolved, the
    /// room is in two parts that no fork shows: they are on it, and we
    /// hold it only to read. The tree is a copy of the room's state, so
    /// that is ours to mend as a fork is: our next commit resolves the
    /// epoch and adds whoever our branch lacks.
    pub(crate) async fn maybe_mend_refusal(
        &self,
        room_id: &RoomId,
        epochs: &[EpochHead],
    ) -> Result<()> {
        if epochs.is_empty() || !self.hadron(room_id).await {
            return Ok(());
        }
        let delay = self.state().fermion.commit_delay_ms.load(std::sync::atomic::Ordering::Relaxed);
        let cutoff = super::now_ms().saturating_sub(delay);
        let refused = self.epochs(room_id).await?.is_some_and(|held| {
            held.refused_among(epochs.iter().map(|head| head.epoch.as_bytes()), cutoff)
        });
        if refused
            && self.state().fermion.hadron.disputed.lock().unwrap().insert(room_id.to_owned())
        {
            info!(%room_id, "hadron: a member is on an epoch we refused; mending as for a fork");
            self.reconcile_later(room_id);
        }
        Ok(())
    }

    /// Whether [`Self::maybe_mend_refusal`] found the room in two parts,
    /// and we still hold the refusal.
    pub(crate) async fn disputed(&self, room_id: &RoomId) -> Result<bool> {
        let unresolved = self
            .epochs(room_id)
            .await?
            .is_some_and(|held| held.refused.iter().any(|r| r.epoch.is_some()));
        let mut disputed = self.state().fermion.hadron.disputed.lock().unwrap();
        if !unresolved {
            disputed.remove(room_id);
        }
        Ok(disputed.contains(room_id))
    }

    /// Ask `device` for a ticket, at most once per room per commit delay.
    pub(crate) async fn ask_group(&self, room_id: &RoomId, device: &Peer) -> Result<()> {
        let delay = std::time::Duration::from_millis(
            self.state().fermion.commit_delay_ms.load(std::sync::atomic::Ordering::Relaxed),
        );
        {
            let mut asked = self.state().fermion.hadron.asked.lock().await;
            if asked.get(room_id).is_some_and(|(_, at)| at.elapsed() < delay) {
                return Ok(());
            }
            asked.insert(room_id.to_owned(), (device.device_id().to_owned(), Instant::now()));
        }
        debug!(%room_id, peer = %device.user_id(), "hadron: asking for a way into the group");
        self.send_sync(device, room_id, SyncBody::GetGroup).await
    }

    /// Whether a peer's epochs, none of which we hold, are ones we cannot
    /// reach. That is so if, for each of them, we hold the commit that
    /// opened it (so the epoch is not merely on its way to us), and that
    /// commit was built on an epoch we never held (one we never knew, or
    /// the one our ticket was for; had we held it, either the peer is
    /// the one behind or we refused its commit) and is numbered higher
    /// than our own epoch, or the same with a lower epoch id.
    async fn stranded(&self, room_id: &RoomId, unheld: &[EpochHead]) -> Result<bool> {
        let Some(held) = self.epochs(room_id).await? else { return Ok(true) };
        let number =
            self.with_group(room_id, |group, _, _| Ok(group.epoch().as_u64())).await?.unwrap_or(0);
        for head in unheld {
            let Some(commit) = &head.commit else { return Ok(false) };
            let content = self
                .with_dag(room_id, |dag| {
                    Ok(dag.get(commit)?.and_then(|pdu| {
                        serde_json::from_str::<CommitContent>(pdu.wire.content.get()).ok()
                    }))
                })
                .await?
                .flatten();
            let Some(content) = content else { return Ok(false) };
            let base = DmlsEpoch(content.base.into_inner());
            // Commits are authored under the id the room knows us by.
            let me = self.member_id().await?;
            if (held.knows(&base) && !held.joined_from(&base, &me)) || content.epoch < number {
                return Ok(false);
            }
            // On an equal footing the peer cannot reach ours either (two
            // devices that each added themselves with nobody to follow):
            // the lower epoch id stays where it is, as a fork goes to it,
            // and the other asks. Both asking would only swap them.
            if content.epoch == number && head.epoch.as_bytes() > held.current.0.as_slice() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The ticket we asked a peer for arrived.
    pub(crate) async fn on_group(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        device: &Peer,
        ticket: GroupTicket,
    ) -> Result<Ingested> {
        let asked = self
            .state()
            .fermion
            .hadron
            .asked
            .lock()
            .await
            .get(room_id)
            .is_some_and(|(asked, _)| asked == device.device_id());
        if !asked {
            return Ok(Ingested::Dropped("a ticket nobody asked for".into()));
        }
        if !self.is_member(room_id, sender).await? || !self.hadron(room_id).await {
            return Ok(Ingested::Dropped("not a member".into()));
        }
        match self.client.get_room(room_id).map(|room| room.state()) {
            Some(RoomState::Invited) => {
                self.store_ticket(room_id, &ticket).await?;
                Ok(Ingested::Accepted)
            }
            Some(RoomState::Joined) => {
                let epoch = DmlsEpoch(ticket.epoch.as_bytes().to_vec());
                if self.in_group(room_id).await?
                    && self.epochs(room_id).await?.is_some_and(|held| held.holds(&epoch))
                {
                    return Ok(Ingested::Ignored("we hold that epoch by now".into()));
                }
                self.rejoin(room_id, ticket).await;
                Ok(Ingested::Accepted)
            }
            _ => Ok(Ingested::Dropped("not in the room".into())),
        }
    }

    /// The pointer key: derived from the self-signing key's seed, so every
    /// device the user has recovered or verified holds it, it never
    /// changes, and no server has it. `None` until this device has the
    /// seed. Where each device has a leaf of its own it seals everything
    /// saved; where a user's devices share a leaf, only our device group
    /// ([`DEVICES_SNAPSHOT_TYPE`]).
    // Shortcut: a signing key's seed is used as a KDF input
    // (domain-separated by `KEY_LABEL`).
    pub(crate) async fn pointer_key(&self) -> Result<Option<Vec<u8>>> {
        use hmac::{KeyInit as _, Mac as _};
        #[cfg(any(test, feature = "testing"))]
        if let Some(key) = self.state().fermion.hadron.test_key.lock().unwrap().clone() {
            return Ok(Some(key));
        }
        let olm = self.client.olm_machine().await;
        let Some(olm) = olm.as_ref() else { return Ok(None) };
        let keys = olm.export_cross_signing_keys().await.map_err(mls_err)?;
        let Some(seed) = keys.and_then(|keys| keys.self_signing_key.clone()) else {
            return Ok(None);
        };
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(seed.as_bytes())
            .expect("HMAC takes any key length");
        mac.update(KEY_LABEL);
        Ok(Some(mac.finalize().into_bytes().to_vec()))
    }

    /// Whether our rooms are saved under a key derived from the leaf's
    /// key, and our device group separately under the pointer key: so
    /// where a user's devices share a leaf, unless a test set the key.
    fn two_keys(&self) -> bool {
        #[cfg(any(test, feature = "testing"))]
        if self.state().fermion.hadron.test_key.lock().unwrap().is_some() {
            return false;
        }
        self.shared_leaf()
    }

    /// The snapshot key: the key we save our rooms under. Where a user's
    /// devices share a leaf it is derived from the key our leaf signs
    /// with, so it changes when a device leaves the account, and a device
    /// has it once a device of ours has given it the leaf's key
    /// (`docs/hadron/INVARIANTS.md` R5). Otherwise it is the pointer key.
    pub(crate) async fn snapshot_key(&self) -> Result<Option<Vec<u8>>> {
        if !self.two_keys() {
            return self.pointer_key().await;
        }
        Ok(self.with_loaded(|mls| mls.leaf_secrets(KEY_LABEL)).await?.into_iter().next())
    }

    /// Every key that may open what our devices saved: the snapshot key,
    /// those derived from the keys our leaf signed with earlier, and the
    /// one account data keeps wrapped, if we can unwrap it.
    async fn snapshot_keys(&self) -> Result<Vec<Vec<u8>>> {
        if !self.two_keys() {
            return Ok(self.pointer_key().await?.into_iter().collect());
        }
        let mut keys = self.with_loaded(|mls| mls.leaf_secrets(KEY_LABEL)).await?;
        keys.extend(self.unwrap_snapshot_key().await?);
        Ok(keys)
    }

    /// The key account data keeps wrapped ([`Wrapped`]), if the succession
    /// key is unlocked.
    async fn unwrap_snapshot_key(&self) -> Result<Option<Vec<u8>>> {
        let event_type = GlobalAccountDataEventType::from(KEY_TYPE);
        let Some(raw) = self.saved_get(event_type).await? else {
            return Ok(None);
        };
        let Ok(wrapped) = raw.deserialize_as_unchecked::<Wrapped>() else { return Ok(None) };
        let secret = self.state().fermion.succession.lock().unwrap().clone();
        // The wrap must be signed by a leaf of the line secret storage
        // names, pinned to our succession key, or by that key itself: a
        // key anybody else wrapped is not one we save under. (Whoever
        // holds the self-signing key can make a line and pin it to our
        // succession key, which is public, but not one that starts at
        // that key: `docs/hadron/INVARIANTS.md` R6.)
        // Shortcut: a device since removed still holds such a leaf (as
        // with `on_entered`, S14).
        let line = self.state().fermion.line.lock().unwrap().clone();
        let Some(given) = secret.as_deref().and_then(crate::photon::identity::succession_public)
        else {
            return Ok(None);
        };
        let word = wrap_signable(&wrapped.to_succession);
        let signed = match &wrapped.by {
            Some(identity) => {
                let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
                let theirs: Credential = BasicCredential::new(identity.clone().into_bytes()).into();
                let signature = Base64::<ruma::serde::base64::Standard>::parse(&wrapped.signature);
                match (super::shared::identity_of(&theirs), self.master_key(me).await?, signature) {
                    (Some(leaf), Some(master), Ok(signature)) => {
                        let key = leaf.key.clone().into_inner();
                        leaf.pin().is_some_and(|pin| pin.key == given.key)
                            && line.is_some()
                            && leaf.cert.as_ref().map(|cert| &cert.key) == line.as_ref()
                            && super::verify_shared(&theirs, &key, &master).is_some()
                            && super::shared::verifies_raw(&key, &word, signature.as_bytes())
                    }
                    _ => false,
                }
            }
            None => vodozemac::Ed25519PublicKey::from_base64(&given.key).is_ok_and(|key| {
                crate::photon::identity::verifies(&key, &word, &wrapped.signature)
            }),
        };
        if !signed {
            warn!("hadron: a wrapped snapshot key no leaf of ours signed");
            return Ok(None);
        }
        let (kem, ciphertext) = wrapped.to_succession;
        let pair = secret
            .as_deref()
            .and_then(crate::photon::identity::succession_seed)
            .and_then(|seed| succession_seal(&seed));
        let Some(pair) = pair else { return Ok(None) };
        let input = HpkeCiphertext {
            kem_output: kem.into_inner().into(),
            ciphertext: ciphertext.into_inner().into(),
        };
        Ok(super::new_crypto()
            .hpke_open(super::CIPHERSUITE.hpke_config(), &input, &pair.private, WRAP_LABEL, &[])
            .ok()
            // A snapshot key is split at `SEAL_KEY_LEN`, where a short
            // one would panic.
            .filter(|key| key.len() == 32))
    }

    /// Whether the wrapped key in account data was signed by the leaf we
    /// make leaves with. Also true if that leaf names no succession key,
    /// so we could not wrap one ourselves.
    async fn wrap_is_ours(&self) -> Result<bool> {
        let ours = self
            .with_loaded(|mls| {
                Ok(mls
                    .succession_seal()
                    .map(|_| String::from_utf8_lossy(&mls.identity).into_owned()))
            })
            .await?;
        let Some(ours) = ours else { return Ok(true) };
        let event_type = GlobalAccountDataEventType::from(KEY_TYPE);
        let kept = self.saved_get(event_type).await?;
        Ok(kept
            .and_then(|raw| raw.deserialize_as_unchecked::<Wrapped>().ok())
            .is_some_and(|wrapped| wrapped.by.as_deref() == Some(&ours)))
    }

    /// Keep `key` in account data, sealed to the succession key and signed
    /// by our leaf (or by the succession key, for a device with no leaf
    /// yet). Nothing is written for a user with no succession key.
    async fn wrap_snapshot_key(&self, key: &[u8]) -> Result<()> {
        // Seal to the succession key our leaf's line names. A device that
        // has only just recovered with the succession key has no such leaf
        // yet, but holds the key unlocked.
        let unlocked = self.state().fermion.succession.lock().unwrap().clone();
        let to = match self.with_loaded(|mls| Ok(mls.succession_seal())).await? {
            Some(to) => Some(to),
            None => unlocked
                .as_deref()
                .and_then(crate::photon::identity::succession_seed)
                .and_then(|seed| succession_seal(&seed))
                .map(|pair| pair.public),
        };
        // Without a succession key we have no leaf in any room
        // (`require_pin`), so nothing is saved to wrap a key for.
        let Some(to) = to else { return Ok(()) };
        let sealed = super::new_crypto()
            .hpke_seal(super::CIPHERSUITE.hpke_config(), &to, WRAP_LABEL, &[], key)
            .map_err(mls_err)?;
        let to_succession =
            (Base64::new(sealed.kem_output.into()), Base64::new(sealed.ciphertext.into()));
        let word = wrap_signable(&to_succession);
        let by_leaf = self
            .with_loaded(|mls| {
                use openmls_traits::signatures::Signer as _;
                if mls.succession_seal().is_none() {
                    return Ok(None);
                }
                let signature =
                    mls.signer.sign(word.as_bytes()).map_err(|e| mls_err(format!("{e:?}")))?;
                let identity = String::from_utf8_lossy(&mls.identity).into_owned();
                Ok(Some((
                    Some(identity),
                    Base64::<ruma::serde::base64::Standard>::new(signature).encode(),
                )))
            })
            .await?;
        let by_key = || {
            let signature = crate::photon::identity::succession_sign(unlocked.as_deref()?, &word)?;
            Some((None, signature))
        };
        let Some((by, signature)) = by_leaf.or_else(by_key) else { return Ok(()) };
        let wrapped = Wrapped { to_succession, by, signature };
        let content = Raw::new(&wrapped).map_err(crate::Error::from)?.cast_unchecked();
        self.saved_put(GlobalAccountDataEventType::from(KEY_TYPE), content).await?;
        Ok(())
    }

    /// The list of our saved rooms and the key it opened under. `None`:
    /// nothing is saved. `Some(None)`: it is, under a key we do not have.
    async fn open_index(&self) -> Result<Option<Option<(Vec<u8>, RoomIndex)>>> {
        // Look for each key's own copy (where the server has lockers,
        // each key has a locker of its own: `saved_get_under`), starting
        // with the key we save under. So what a device left on an older
        // key wrote is read only while nothing is saved under a later one.
        let mut found = false;
        for key in self.snapshot_keys().await? {
            let event_type = GlobalAccountDataEventType::from(ROOMS_TYPE);
            let Some(raw) = self.saved_get_under(event_type, Some(&key)).await? else {
                continue;
            };
            found = true;
            let sealed: Sealed = raw.deserialize_as_unchecked().map_err(crate::Error::from)?;
            if let Ok(plain) = open(&key, ROOMS_TYPE, &sealed) {
                return Ok(Some(Some((key, serde_json::from_slice(&plain)?))));
            }
        }
        if !found {
            let event_type = GlobalAccountDataEventType::from(ROOMS_TYPE);
            found = self.saved_get(event_type).await?.is_some();
        }
        Ok(found.then_some(None))
    }

    /// Test access: save under the keys a client outside tests would.
    #[cfg(any(test, feature = "testing"))]
    pub fn clear_snapshot_key_for_testing(&self) {
        *self.state().fermion.hadron.test_key.lock().unwrap() = None;
    }

    /// Whether account data holds a device group of ours.
    pub(crate) async fn device_group_is_saved(&self) -> Result<bool> {
        if !self.two_keys() {
            return Ok(false);
        }
        let event_type = GlobalAccountDataEventType::from(DEVICES_SNAPSHOT_TYPE);
        Ok(self.saved_get(event_type).await?.is_some())
    }

    /// Save our rooms now rather than at the next resync: we just joined
    /// or made one, and a device of ours that logs in before then would
    /// not find it (one that logs in with the recovery key and has no
    /// device to ask would not be told of it later either).
    pub(crate) fn save_snapshots_later(&self) {
        if !cfg!(feature = "experimental-hadron") {
            return;
        }
        let client = self.client.downgrade();
        matrix_sdk_common::executor::spawn(async move {
            let Some(client) = client.get() else { return };
            if let Err(error) = client.photon().save_snapshots().await {
                warn!(?error, "hadron: could not save our rooms");
            }
        });
    }

    /// Look in account data for our rooms again at the next resync: we
    /// were given a key that may open them.
    pub(crate) fn restore_rooms_again(&self) {
        self.state().fermion.hadron.restored.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Look in account data for our rooms now: a device of ours just let us
    /// in or gave us our leaf's key, and the user is waiting for the rooms
    /// (the next resync may be a minute away).
    pub(crate) fn restore_rooms_soon(&self) {
        self.restore_rooms_again();
        let client = self.client.downgrade();
        matrix_sdk_common::executor::spawn(async move {
            if let Some(client) = client.get() {
                client.photon().restore_rooms_once().await;
            }
        });
    }

    /// Test access: seal snapshots under `key` (32 bytes), for clients
    /// with no cross-signing keys to derive it from.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_snapshot_key_for_testing(&self, key: Vec<u8>) {
        *self.state().fermion.hadron.test_key.lock().unwrap() = Some(key);
    }

    async fn put_sealed(&self, key: &[u8], event_type: &str, value: &impl Serialize) -> Result<()> {
        let sealed = seal(key, event_type, &serde_json::to_vec(value)?)?;
        let content = Raw::new(&sealed).map_err(crate::Error::from)?.cast_unchecked();
        self.saved_put_under(GlobalAccountDataEventType::from(event_type), Some(key), content)
            .await?;
        Ok(())
    }

    async fn get_sealed<T: serde::de::DeserializeOwned>(
        &self,
        key: &[u8],
        event_type: &str,
    ) -> Result<Option<T>> {
        let event_type_id = GlobalAccountDataEventType::from(event_type);
        let Some(raw) = self.saved_get_under(event_type_id, Some(key)).await? else {
            return Ok(None);
        };
        let sealed: Sealed = raw.deserialize_as_unchecked().map_err(crate::Error::from)?;
        Ok(Some(serde_json::from_slice(&open(key, event_type, &sealed)?)?))
    }

    /// Write each joined hadron room whose epoch or state moved since we
    /// last wrote it to the user's account data, sealed: its state DAG and
    /// a ticket for the epoch we would commit on. A device of ours that
    /// logs in later holds the room and enters its group from that alone
    /// ([`Self::restore_rooms`]). Called on every [`Self::resync`].
    // Shortcut: the whole state DAG and ratchet tree per write, last writer
    // wins among our devices; split the two and send deltas if rooms grow.
    pub async fn save_snapshots(&self) -> Result<()> {
        self.save_snapshots_over(false).await
    }

    /// [`Self::save_snapshots`]; with `over`, also where the list saved is
    /// under a key we do not hold. That is for a device that has just
    /// pinned our leaf to a new succession key: what was saved under the
    /// line before can be opened by nobody the new recovery key lets in,
    /// and left in place it stopped this device from ever saving its rooms.
    pub(crate) async fn save_snapshots_over(&self, over: bool) -> Result<()> {
        if !cfg!(feature = "experimental-hadron") {
            return Ok(());
        }
        let Some(key) = self.snapshot_key().await? else { return Ok(()) };
        self.ensure_device_group().await?;
        let two_keys = self.two_keys();
        let listed = match self.open_index().await? {
            None => RoomIndex::default(),
            Some(Some((_, listed))) => listed,
            // Saved under a key we do not hold (we are a new device, or
            // behind our other devices): do not write over it.
            Some(None) if !over => {
                debug!("hadron: the saved list of rooms is under a key we do not hold; not saving");
                return Ok(());
            }
            Some(None) => RoomIndex::default(),
        };
        let changed = {
            let mut under = self.state().fermion.hadron.saved_under.lock().unwrap();
            let changed = *under != key;
            *under = key.clone();
            changed
        };
        if changed {
            *self.state().fermion.hadron.saved.lock().await = Default::default();
        }
        // Anyone who can write our account data (or, where the server
        // has lockers, holds the pointer key) can overwrite the wrapped
        // copy: a device behind on the leaf's key, or one since removed.
        // So write ours again whenever it is not the one there.
        if two_keys && (changed || !self.wrap_is_ours().await?) {
            self.wrap_snapshot_key(&key).await?;
        }
        let mut rooms = BTreeSet::new();
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            let room_id = room.room_id();
            let Some(ticket) = self.ticket(room_id).await? else { continue };
            // Our device group is saved separately, under the pointer key,
            // so a device with only the self-signing key can find it.
            let apart = two_keys && self.is_device_group(room_id).await;
            if !apart {
                rooms.insert(room_id.to_owned());
            }
            let Some(heads) = self.with_dag(room_id, |dag| Ok(dag.state_extremities())).await?
            else {
                continue;
            };
            let mark = (ticket.epoch.as_bytes().to_vec(), heads);
            if self.state().fermion.hadron.saved.lock().await.0.get(room_id) == Some(&mark) {
                continue;
            }
            let snapshot = RoomSnapshot {
                room_id: room_id.to_owned(),
                events: self.state_wires(room_id).await?,
                group: ticket,
            };
            if apart {
                let Some(pointer) = self.pointer_key().await? else { continue };
                self.put_sealed(&pointer, DEVICES_SNAPSHOT_TYPE, &snapshot).await?;
            } else {
                self.put_sealed(&key, &room_type(&key, room_id), &snapshot).await?;
            }
            debug!(%room_id, events = snapshot.events.len(), "hadron: saved the room to account data");
            self.state().fermion.hadron.saved.lock().await.0.insert(room_id.to_owned(), mark);
        }
        // The list is our joined rooms plus whatever another device of
        // ours listed that we do not hold yet. (A listed room we hold but
        // are not joined to is one we left, so it is dropped.)
        if self.state().fermion.hadron.saved.lock().await.1.as_ref() != Some(&rooms) {
            let mut all = rooms.clone();
            for room_id in listed.rooms {
                if self.with_dag(&room_id, |_| Ok(())).await?.is_none() {
                    all.insert(room_id);
                }
            }
            self.put_sealed(&key, ROOMS_TYPE, &RoomIndex { rooms: all }).await?;
            self.state().fermion.hadron.saved.lock().await.1 = Some(rooms);
        }
        Ok(())
    }

    /// Take up the rooms the user's account data lists that this device
    /// does not hold, or holds without their group: adopt each room's state
    /// DAG as saved and join its group by an external commit on the saved
    /// ticket. Needs the user's cross-signing keys (recover or verify
    /// first); nobody else has to be online. Returns how many rooms were
    /// taken up.
    pub async fn restore_rooms(&self) -> Result<usize> {
        if !cfg!(feature = "experimental-hadron") {
            return Ok(0);
        }
        let keys = self.snapshot_keys().await?;
        if keys.is_empty() {
            return Err(Error::Mls("no cross-signing keys to open the saved rooms with".into()));
        }
        let mut restored = 0;
        let mut shared = Vec::new();
        // Our device group first, opened with the pointer key (the one
        // key a new device has). The rooms open once a device of ours
        // there has given us the leaf's key, or with the succession key.
        // We try again if we hold the device group's room but are not in
        // its MLS group: no device of ours had admitted us when we first
        // looked.
        let outside = match self.device_group().await {
            Some(group) => !self.in_group(&group).await?,
            None => true,
        };
        if self.two_keys()
            && outside
            && let Some(pointer) = self.pointer_key().await?
        {
            match self.get_sealed::<RoomSnapshot>(&pointer, DEVICES_SNAPSHOT_TYPE).await {
                // Take it up only if a device of ours that we trust
                // admitted us to this very group (`own_admit`): the saved
                // copy is whatever was written last, by anyone able to.
                Ok(Some(snapshot)) if self.own_admit(&snapshot.room_id).await?.is_none() => {
                    info!("hadron: no device of ours has let this one into our device group yet");
                }
                Ok(Some(snapshot)) => {
                    let room_id = snapshot.room_id.clone();
                    restored += usize::from(self.take_up(&room_id, snapshot, &mut shared).await?);
                }
                Ok(None) => {}
                Err(error) => warn!(?error, "hadron: could not open our saved device group"),
            }
        }
        let listed = match self.open_index().await? {
            Some(Some((_, listed))) => listed,
            _ => RoomIndex::default(),
        };
        for room_id in listed.rooms {
            let held = self.with_dag(&room_id, |_| Ok(())).await?.is_some();
            if held && self.in_group(&room_id).await? {
                continue;
            }
            // Whichever of our devices wrote it last, under its key.
            let mut snapshot: Option<RoomSnapshot> = None;
            for key in &keys {
                if let Ok(Some(saved)) = self.get_sealed(key, &room_type(key, &room_id)).await {
                    snapshot = Some(saved);
                    break;
                }
            }
            let Some(snapshot) = snapshot.filter(|s| s.room_id == room_id) else {
                warn!(%room_id, "hadron: could not open a saved room");
                continue;
            };
            restored += usize::from(self.take_up(&room_id, snapshot, &mut shared).await?);
        }
        // Rooms where we share a leaf: ask our devices for it, which the
        // room never sees. The saved ticket is kept for when none answers
        // (`maybe_ask_group`, after a commit delay), and used at once when
        // there is none to ask.
        for (room_id, ticket) in shared {
            self.store_ticket(&room_id, &ticket).await?;
            if !self.ask_leaf(&room_id).await? {
                self.rejoin(&room_id, ticket).await;
            }
            restored += 1;
        }
        // A recovery that found no room to replace our leaf in (`rejoin`)
        // still has to: the leaf this login started with is pinned to no
        // succession key, so it would publish no KeyPackages and nobody
        // could invite us.
        if self.state().fermion.succession.lock().unwrap().is_some()
            && self.require_pin().await.is_err()
        {
            info!("hadron: no room to replace our leaf in; vouching for a new one");
            let (signer, identity) = self.shared_signer(super::now_ms()).await?;
            self.with_loaded(|mls| Ok(mls.adopt_leaf_key(signer, identity))).await?;
            // At once, not at the next resync: nothing else of ours is
            // there to be invited by.
            if let Err(error) = self.top_up_key_packages().await {
                warn!(?error, "hadron: could not publish our key packages");
            }
        }
        // A device group we just started (a recovery with nobody to ask)
        // is saved at once, while we still hold the key that opens the
        // saved rooms.
        if self.ensure_device_group().await? {
            self.save_snapshots().await?;
        }
        Ok(restored)
    }

    /// Take up the device group `room_id` as a device of ours gave it.
    pub(crate) async fn take_up_device_group(
        &self,
        room_id: &RoomId,
        events: Vec<PduWire>,
        group: GroupTicket,
    ) -> Result<()> {
        let snapshot = RoomSnapshot { room_id: room_id.to_owned(), events, group };
        self.take_up(room_id, snapshot, &mut Vec::new()).await?;
        Ok(())
    }

    /// Take up a room as saved: adopt its state DAG if we do not hold it,
    /// then enter its group. A room where we share a leaf is pushed onto
    /// `shared` instead, for the caller to ask our devices for the leaf.
    /// Returns whether we went on to join by an external commit.
    async fn take_up(
        &self,
        room_id: &RoomId,
        snapshot: RoomSnapshot,
        shared: &mut Vec<(OwnedRoomId, GroupTicket)>,
    ) -> Result<bool> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let member = self.member_id().await?;
        let held = self.with_dag(room_id, |_| Ok(())).await?.is_some();
        if !held {
            let (mut dag, _) = RoomDag::from_wires(snapshot.events)?;
            let state = dag.current_state()?;
            let joined = state
                .get(&("m.room.member".to_owned(), member.to_string()))
                .or_else(|| state.get(&("m.room.member".to_owned(), me.to_string())))
                .map(|id| dag.get(id))
                .transpose()?
                .flatten()
                .and_then(|pdu| crate::photon::membership_of(&pdu.wire.content))
                == Some(MembershipState::Join);
            if dag.room_id() != room_id || !joined {
                warn!(%room_id, "hadron: a saved room that is not ours to take up");
                return Ok(false);
            }
            let all: Vec<Pdu> = dag.linearize()?.into_iter().cloned().collect();
            self.insert_dag(dag).await?;
            self.inject(room_id, &all.iter().collect::<Vec<_>>()).await?;
        } else if self.client.get_room(room_id).map(|r| r.state()) != Some(RoomState::Joined) {
            return Ok(false);
        }
        info!(%room_id, "hadron: took up a room from account data");
        // Our device group is not a room with a shared leaf: this device
        // joins it below, with a leaf of its own.
        if self.shared_in(room_id).await {
            shared.push((room_id.to_owned(), snapshot.group));
            return Ok(false);
        }
        self.rejoin(room_id, snapshot.group).await;
        Ok(true)
    }

    /// [`Self::restore_rooms`] once per session, as soon as the keys are
    /// here: on the first resync that finds them.
    pub(crate) async fn restore_rooms_once(&self) {
        use std::sync::atomic::Ordering;
        if !cfg!(feature = "experimental-hadron") {
            return;
        }
        let restored = &self.state().fermion.hadron.restored;
        if restored.load(Ordering::SeqCst) || !matches!(self.snapshot_key().await, Ok(Some(_))) {
            return;
        }
        if restored.swap(true, Ordering::SeqCst) {
            return;
        }
        match self.restore_rooms().await {
            Ok(0) => {}
            Ok(count) => info!(count, "hadron: restored rooms from account data"),
            Err(error) => {
                warn!(?error, "hadron: could not restore rooms from account data");
                restored.store(false, Ordering::SeqCst);
            }
        }
    }
}

/// Event and state extremities.
fn heads_of(dag: &mut RoomDag) -> Vec<OwnedEventId> {
    let mut heads = dag.event_extremities();
    for id in dag.state_extremities() {
        if !heads.contains(&id) {
            heads.push(id);
        }
    }
    heads
}
