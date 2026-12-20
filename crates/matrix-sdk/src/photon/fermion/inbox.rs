//! Hadron with one leaf per user (`docs/hadron/VIRTUAL_CLIENTS.md` §3.7):
//! control traffic sealed to a user, instead of Olm-encrypted to each of
//! their devices.
//!
//! A member's join event carries an **inbox key** ([`INBOX`]): an HPKE
//! public key derived from the key their leaf signs with, so whichever of
//! their devices holds the leaf holds its private half. A repair message
//! for them is sealed to it once and sent to-device to `*` (all of their
//! devices); nobody's device list is consulted. The room's state names the
//! key, so it can be found whatever epoch either side is on (repair is for
//! members whose groups diverged).
//!
//! The sender signs with its leaf's signing key and encloses the identity
//! that chains that key to its master key, which is how the receiver knows
//! which user sent it. It also encloses a key to seal the answer to (a
//! joiner has no member event yet to name one).
//!
//! An answer (events, a room's state, a ticket for its group) is not
//! sealed to the asker's inbox key but to that enclosed **reply key**: a
//! fresh one is made every hour, each is kept for a day, and none is ever
//! written to storage. So the key a room's content was sealed to is gone
//! within a day, or when the asker's process stops; an answer that arrives
//! later than that is asked for again.
//!
//! A user's own devices also talk outside any leaf (a device not yet in
//! their device group holds none). Those messages are sealed to a key
//! derived from the self-signing key's seed and signed by the sending
//! device ([`Photon::seal_to_devices`]).
// Shortcut: what is sealed to the inbox key itself (heads, requests, a
// joiner's commit: ids and control, no message content) has no forward
// secrecy: the leaf's signing key opens it until that key is dropped
// (`Photon::age_leaf_keys`).
//
// A message is never refused for its age (a netsplit of days is normal,
// `docs/hadron/INVARIANTS.md` T5). A replay costs only a repeat of what it
// asks for, sealed to keys that were entitled to it; a message signed with
// a key the sender's leaf has moved on from is dropped.
// Shortcut: the last `SEEN` signatures are kept in memory to damp
// duplicates; nothing is kept across a restart.

use std::{collections::BTreeMap, sync::atomic::Ordering};

use openmls::prelude::BasicCredential;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{
    OpenMlsProvider as _,
    crypto::OpenMlsCrypto as _,
    signatures::Signer as _,
    types::{HpkeCiphertext, HpkeKeyPair},
};
use ruma::{
    DeviceId, OwnedDeviceId, OwnedUserId, RoomId, UserId,
    events::{
        StaticEventContent as _, ToDeviceEvent, macros::EventContent, room::member::MembershipState,
    },
    serde::Base64,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tracing::debug;

use super::{
    CIPHERSUITE, Identity, SHARED,
    blob::{deflate, inflate},
    mls_err, now_ms, verify_shared,
};
use crate::photon::{
    Ingested, Peer, Photon, Result, identity::locators_in, membership_of,
    transport::PhotonSyncContent,
};

/// The member content field holding the member's inbox key (base64).
pub(crate) const INBOX: &str = "io.element.hadron.inbox";

/// HPKE's `info` for a sealed message.
const LABEL: &[u8] = b"io.element.hadron.sealed";

/// What prefixes the bytes a [`MovedContent`] signs.
const MOVED_LABEL: &[u8] = b"io.element.hadron.moved";

/// How long before a user is told again that a key of ours has moved.
const MOVED_AGAIN_MS: u64 = 10 * 1000;

/// HPKE's `info` for a message sealed between a user's own devices.
const DEVICES_LABEL: &[u8] = b"io.element.hadron.sealed.devices";

/// How long a reply key is given out for.
const REPLY_FRESH_MS: u64 = 60 * 60 * 1000;
/// How long a reply key is kept after it was made.
const REPLY_KEPT_MS: u64 = 24 * REPLY_FRESH_MS;
/// How long a device of ours is answered at the reply key it last gave.
const DEVICE_REPLY_MS: u64 = 10 * 60 * 1000;

/// How many sealed messages back a duplicate is noticed.
const SEEN: usize = 1024;

/// A control message sealed to an HPKE key of a user's (their inbox key, a
/// reply key they gave, or the init key of a KeyPackage of their leaf).
/// Sent as a plain to-device event to every device of theirs, or written
/// to their mailbox.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "io.element.hadron.sealed", kind = ToDevice)]
pub struct SealedContent {
    /// The inbox key it is sealed to.
    pub to: Base64,
    /// HPKE's encapsulated key.
    pub kem: Base64,
    /// The deflated [`Envelope`], encrypted.
    pub ciphertext: Base64,
}

/// What a device answers when it is sent something sealed to an inbox key
/// its user's leaf was replaced away from (a recovery with no device of
/// theirs to ask): the key to seal to instead. The event that says so in
/// the room may not have reached the sender, who may itself be reachable
/// only by a key we have not heard of, so this goes unsealed. It moves no
/// state: the receiver only seals to `inbox` while the user's member event
/// still names `from`.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "io.element.hadron.moved", kind = ToDevice)]
pub struct MovedContent {
    /// The inbox key the receiver sealed to.
    pub from: Base64,
    /// The inbox key to seal to instead.
    pub inbox: Base64,
    /// The sender's shared leaf identity, as in a sealed message.
    pub identity: Base64,
    /// That identity's key's signature over [`moved_message`].
    pub signature: Base64,
}

/// What a [`MovedContent`] signs: who it is for and the two keys.
fn moved_message(to: &UserId, from: &[u8], inbox: &[u8]) -> Vec<u8> {
    [MOVED_LABEL, to.as_bytes(), &[0], from, inbox].concat()
}

/// The plaintext of a [`SealedContent`] from a user's shared leaf.
#[derive(Deserialize, Serialize)]
struct Envelope {
    /// The sender's shared leaf identity: its signing key, chained to its
    /// master key.
    identity: Base64,
    /// That key's signature over `signed`, byte for byte.
    signature: Base64,
    /// A [`Signed`].
    signed: Box<RawValue>,
}

/// The plaintext of a [`SealedContent`] between a user's own devices. No
/// shared leaf signs these (their device group has a leaf per device, and
/// a device not yet in it has none), so the sending device signs.
#[derive(Deserialize, Serialize)]
struct DeviceEnvelope {
    /// The sending device's signature, by its ed25519 device key, over
    /// `signed`, byte for byte.
    signature: String,
    /// A [`Signed`], whose `inbox` is the key it was sealed to (the key
    /// the user's devices share, or a reply key the target device gave).
    signed: Box<RawValue>,
}

/// What the sender signs.
#[derive(Deserialize, Serialize)]
struct Signed {
    /// Who it is for.
    to: OwnedUserId,
    /// The key it was sealed to. Signing `to` and `inbox` stops a receiver
    /// from sealing the message on to somebody else as the sender's.
    inbox: Base64,
    /// The sending device, as it names itself: used to address the answer
    /// and for bookkeeping, never for trust.
    device: OwnedDeviceId,
    /// The one device of `to` it is for, if it answers that device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    for_device: Option<OwnedDeviceId>,
    /// The sender's reply key: the key to seal an answer to.
    reply_to: Base64,
    /// When it was sealed. It only makes two otherwise identical messages
    /// differ; nothing is judged by it.
    ts: u64,
    content: PhotonSyncContent,
}

/// The inbox key pair of a key a shared leaf signs with.
fn inbox_pair(
    crypto: &impl openmls_traits::crypto::OpenMlsCrypto,
    key: &SignatureKeyPair,
) -> Result<HpkeKeyPair> {
    // Shortcut: the input is the key pair as it serialises (its private
    // half has no accessor outside the OpenMLS fork's test builds). A
    // change to that encoding changes every inbox key, so give the fork an
    // accessor before making one.
    let ikm = [LABEL, &rmp_serde::to_vec(key).map_err(mls_err)?].concat();
    crypto.derive_hpke_keypair(CIPHERSUITE.hpke_config(), &ikm).map_err(mls_err)
}

impl Photon {
    /// The signer of our events in a room where a user's devices share a
    /// leaf (`room_id` is `None` for a room about to be made): a key
    /// derived from the key our leaf signs with there, with a delegation
    /// that key signed. `None` where leaves are not shared.
    pub(crate) async fn leaf_signer(
        &self,
        room_id: Option<&RoomId>,
        member: &UserId,
    ) -> Result<Option<crate::photon::identity::Signer>> {
        use sha2::Digest as _;
        match room_id {
            Some(room_id) if !self.shared_in(room_id).await => return Ok(None),
            None if !self.shared_leaf() => return Ok(None),
            _ => {}
        }
        self.with_loaded(|mls| {
            let group = room_id.and_then(|room_id| mls.groups.get(room_id));
            let (key, identity) = mls.leaf_key_with_identity(group);
            // Shortcut: derived from the key pair as it serialises, as in
            // `inbox_pair`.
            let secret: [u8; 32] = sha2::Sha256::new()
                .chain_update(b"photon.signing_key")
                .chain_update(rmp_serde::to_vec(key).map_err(mls_err)?)
                .finalize()
                .into();
            let public = vodozemac::Ed25519SecretKey::from_slice(&secret).public_key().to_base64();
            let signed = crate::photon::identity::signing_message(member, &public);
            let signature = key.sign(signed.as_bytes()).map_err(|e| mls_err(format!("{e:?}")))?;
            let signature =
                vodozemac::Ed25519Signature::from_slice(&signature).map_err(mls_err)?.to_base64();
            let delegation = crate::photon::identity::Delegation {
                key: public,
                self_signing_key: serde_json::Value::Null,
                signature,
                leaf: Some(String::from_utf8(identity.to_vec()).map_err(mls_err)?),
            };
            Ok(Some(crate::photon::identity::Signer::with(&secret, delegation)))
        })
        .await
    }

    /// The public half of the reply key to enclose in what we seal now: a
    /// fresh one if the latest is more than an hour old. Reply keys are
    /// held in memory only.
    pub(crate) async fn reply_key(&self) -> Result<Vec<u8>> {
        let now = now_ms();
        {
            let mut keys = self.state().fermion.reply_keys.lock().unwrap();
            keys.retain(|(_, at)| now.saturating_sub(*at) < REPLY_KEPT_MS);
            if let Some((pair, at)) = keys.back()
                && now.saturating_sub(*at) < REPLY_FRESH_MS
            {
                return Ok(pair.public.clone());
            }
        }
        // The key is random, so no MLS state is needed to make it.
        let crypto = super::new_crypto();
        let ikm = {
            use openmls_traits::random::OpenMlsRand as _;
            crypto.random_vec(32).map_err(mls_err)?
        };
        let pair = crypto.derive_hpke_keypair(CIPHERSUITE.hpke_config(), &ikm).map_err(mls_err)?;
        let public = pair.public.clone();
        self.state().fermion.reply_keys.lock().unwrap().push_back((pair, now));
        Ok(public)
    }

    /// The private half of a reply key of ours, while we keep it.
    fn reply_private(&self, public: &[u8]) -> Option<openmls_traits::types::HpkePrivateKey> {
        let now = now_ms();
        let keys = self.state().fermion.reply_keys.lock().unwrap();
        keys.iter()
            .find(|(pair, at)| pair.public == public && now.saturating_sub(*at) < REPLY_KEPT_MS)
            .map(|(pair, _)| pair.private.clone())
    }

    /// Test access: forget our reply keys, as a restart does.
    #[cfg(any(test, feature = "testing"))]
    pub fn forget_reply_keys_for_testing(&self) {
        self.state().fermion.reply_keys.lock().unwrap().clear();
    }

    /// Test access: whether `public` is a reply key we hold.
    #[cfg(any(test, feature = "testing"))]
    pub fn holds_reply_key_for_testing(&self, public: &[u8]) -> bool {
        self.reply_private(public).is_some()
    }

    /// Our inbox key in a room: that of the key our leaf signs with in its
    /// group, or would on joining. None unless users share a leaf there.
    pub(crate) async fn inbox_key(&self, room_id: Option<&RoomId>) -> Result<Option<Vec<u8>>> {
        match room_id {
            Some(room_id) if !self.shared_in(room_id).await => return Ok(None),
            None if !self.shared_leaf() => return Ok(None),
            _ => {}
        }
        self.with_loaded(|mls| {
            let key = room_id
                .and_then(|room_id| mls.groups.get(room_id))
                .and_then(|group| mls.leaf_key_of(group))
                .unwrap_or(&mls.signer);
            Ok(Some(inbox_pair(mls.provider.crypto(), key)?.public))
        })
        .await
    }

    /// Add our inbox key to our member content for a room (`None`: one we
    /// are creating), and our mailbox if we have one. Fails for a room
    /// reached by mailbox only if we have none.
    pub(crate) async fn with_inbox(
        &self,
        room_id: Option<&RoomId>,
        content: &mut serde_json::Value,
    ) -> Result<()> {
        if let Some(key) = self.inbox_key(room_id).await? {
            content[INBOX] = Base64::<ruma::serde::base64::Standard>::new(key).encode().into();
            // And our mailbox, if our server has mailboxes.
            self.with_mailbox(room_id, content).await;
        }
        if let Some(room_id) = room_id
            && content.get(crate::photon::axion::MAILBOX).is_none()
            && self.axion_only(room_id).await
        {
            return Err(crate::photon::axion::not_by_name("we have no mailbox to be reached at"));
        }
        Ok(())
    }

    /// The inbox key `user`'s own member event names in the room, where
    /// leaves are shared.
    pub(crate) async fn inbox_of(
        &self,
        room_id: &RoomId,
        user: &UserId,
    ) -> Result<Option<Vec<u8>>> {
        if !self.shared_in(room_id).await {
            return Ok(None);
        }
        let said = self.inbox_said(room_id, user).await?;
        // They told us the key the room names has moved, and the room has
        // yet to say so.
        let key = (room_id.to_owned(), user.to_owned());
        let mut moved = self.state().fermion.moved.lock().unwrap();
        match moved.get(&key) {
            Some((from, inbox)) if said.as_ref() == Some(from) => return Ok(Some(inbox.clone())),
            Some(_) => drop(moved.remove(&key)),
            None => {}
        }
        Ok(said)
    }

    /// We were sent something sealed to `to`, which we cannot open. If it
    /// is an inbox key an earlier member event of ours named, in a room
    /// where our leaf is now under another key, tell the sender ours.
    async fn say_moved(&self, asker: &UserId, to: &[u8]) -> Result<()> {
        let member = self.member_id().await?;
        // Looking takes a read of every room's member events, and anyone
        // can send us what we cannot open: once per sender in a while.
        // ponytail: per sender only, so many accounts still make us look
        // often; keep the inbox keys we have named in a set if it shows.
        {
            let mut told = self.state().fermion.moved_said.lock().unwrap();
            if told.len() > 1024 {
                told.clear();
            }
            let last = told.entry((asker.to_owned(), Vec::new())).or_default();
            if now_ms() < *last + MOVED_AGAIN_MS {
                return Ok(());
            }
            *last = now_ms();
        }
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            let room_id = room.room_id();
            if !self.shared_in(room_id).await || !self.in_group(room_id).await? {
                continue;
            }
            let Some(ours) = self.inbox_key(Some(room_id)).await? else { continue };
            if ours == to {
                continue;
            }
            let said = self
                .with_dag(room_id, |dag| {
                    Ok(dag.all_events()?.into_iter().any(|pdu| {
                        #[derive(Deserialize)]
                        struct Content {
                            #[serde(rename = "io.element.hadron.inbox")]
                            inbox: Base64,
                        }
                        pdu.wire.event_type == "m.room.member"
                            && pdu.wire.sender.as_str() == member.as_str()
                            && pdu.wire.state_key.as_deref() == Some(member.as_str())
                            && serde_json::from_str::<Content>(pdu.wire.content.get())
                                .is_ok_and(|content| content.inbox.as_bytes() == to)
                    }))
                })
                .await?;
            if said != Some(true) {
                continue;
            }
            {
                let mut told = self.state().fermion.moved_said.lock().unwrap();
                let last = told.entry((asker.to_owned(), to.to_vec())).or_default();
                if now_ms() < *last + MOVED_AGAIN_MS {
                    return Ok(());
                }
                *last = now_ms();
            }
            let message = moved_message(asker, to, &ours);
            let (identity, signature) = self
                .with_loaded(|mls| {
                    let (key, identity) = mls.leaf_key_with_identity(mls.groups.get(room_id));
                    let signature = key.sign(&message).map_err(|e| mls_err(format!("{e:?}")))?;
                    // Without its slots: this goes unsealed, and which of
                    // our devices send in a room is nobody else's to know.
                    let mut identity: Identity =
                        serde_json::from_slice(identity).map_err(mls_err)?;
                    identity.slots.clear();
                    Ok((serde_json::to_vec(&identity).map_err(mls_err)?, signature))
                })
                .await?;
            let content = MovedContent {
                from: Base64::new(to.to_vec()),
                inbox: Base64::new(ours),
                identity: Base64::new(identity),
                signature: Base64::new(signature),
            };
            debug!(%room_id, %asker, "hadron: sealed to a key our leaf was replaced away from; saying ours");
            let all = [(asker.to_owned(), OwnedDeviceId::from(SHARED))].into();
            return self.send_plain(all, MovedContent::TYPE, &content).await;
        }
        Ok(())
    }

    /// A user says the inbox key we sealed to has moved. Where a room's
    /// state names that key for them, and the leaf we know them by there
    /// gives way to the one that signed this, seal to the new key until
    /// the room names another, and tell them where we are (which is what
    /// they could not read).
    pub(crate) async fn receive_moved(
        &self,
        event: ToDeviceEvent<MovedContent>,
    ) -> Result<Ingested> {
        let sender = &event.sender;
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let MovedContent { from, inbox, identity, signature } = event.content;
        let Ok(parsed) = serde_json::from_slice::<Identity>(identity.as_bytes()) else {
            return Ok(Ingested::Dropped("no identity".into()));
        };
        if parsed.user_id != *sender || sender == me {
            return Ok(Ingested::Dropped("not the sender's identity".into()));
        }
        let credential: openmls::prelude::Credential =
            BasicCredential::new(identity.as_bytes().to_vec()).into();
        let message = moved_message(me, from.as_bytes(), inbox.as_bytes());
        let signed = self
            .with_loaded(|mls| {
                Ok(mls
                    .provider
                    .crypto()
                    .verify_signature(
                        CIPHERSUITE.signature_algorithm(),
                        &message,
                        parsed.key.as_bytes(),
                        signature.as_bytes(),
                    )
                    .is_ok())
            })
            .await?;
        if !signed {
            return Ok(Ingested::Dropped("not signed by the sender's key".into()));
        }
        let mut taken = false;
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            let room_id = room.room_id();
            if !self.shared_in(room_id).await
                || self.inbox_said(room_id, sender).await?.as_deref() != Some(from.as_bytes())
            {
                continue;
            }
            let Some(master) = self.master_in(room_id, sender).await? else { continue };
            if verify_shared(&credential, parsed.key.as_bytes(), &master).is_none() {
                continue;
            }
            // As for a sealed message: held to the leaf the room's group
            // has for them, else to the one we know them by.
            let follows = self
                .with_group(room_id, |group, _, _| {
                    Ok(group.members().any(|member| {
                        super::device_of(&member.credential)
                            .is_some_and(|(user, device)| user == *sender && device == SHARED)
                            && super::succeeds(&member.credential, &credential)
                    }))
                })
                .await?;
            let follows = match follows {
                Some(follows) => follows,
                None => {
                    let member = self.member_in(room_id, sender).await?;
                    self.known_leaf(&member, sender).await?.is_some_and(|known| {
                        let known = BasicCredential::new(known.into_bytes()).into();
                        super::succeeds(&known, &credential)
                    })
                }
            };
            if !follows {
                continue;
            }
            let key = (room_id.to_owned(), sender.clone());
            let moved = (from.as_bytes().to_vec(), inbox.as_bytes().to_vec());
            if self.state().fermion.moved.lock().unwrap().insert(key, moved.clone()) == Some(moved)
            {
                continue;
            }
            debug!(%room_id, %sender, "hadron: a member's inbox key moved; sealing to the new one");
            taken = true;
            self.say_heads_to(room_id, sender).await?;
        }
        Ok(if taken {
            Ingested::Accepted
        } else {
            Ingested::Dropped("names no key we seal to".into())
        })
    }

    /// The inbox keys to seal to so that every device of `user` can read:
    /// the one their member event names and, for ourselves, also that of
    /// the key our leaf signs with now. (A device of ours that replaced
    /// our leaf holds only the latter; one still on the old leaf only the
    /// former.)
    pub(crate) async fn inboxes_of(&self, room_id: &RoomId, user: &UserId) -> Result<Vec<Vec<u8>>> {
        let mut keys: Vec<_> = self.inbox_of(room_id, user).await?.into_iter().collect();
        if Some(user) == self.client.user_id()
            && self.shared_in(room_id).await
            && self.in_group(room_id).await?
            && let Some(ours) = self.inbox_key(Some(room_id)).await?
            && !keys.contains(&ours)
        {
            keys.push(ours);
        }
        Ok(keys)
    }

    /// The inbox key `user`'s member event in the room names.
    async fn inbox_said(&self, room_id: &RoomId, user: &UserId) -> Result<Option<Vec<u8>>> {
        let found = self
            .with_dag(room_id, |dag| {
                let state = dag.current_state()?;
                let ids: Vec<_> = state
                    .iter()
                    .filter(|((event_type, _), _)| event_type == "m.room.member")
                    .map(|(_, id)| id.clone())
                    .collect();
                for pdu in dag.get_all(ids.iter())? {
                    let content = pdu.wire.content.get();
                    // Only their own join counts: an invite or a kick is
                    // somebody else's event.
                    if pdu.wire.state_key.as_deref() != Some(pdu.wire.sender.as_str())
                        || membership_of(&pdu.wire.content) != Some(MembershipState::Join)
                        || !(pdu.wire.sender == user
                            || locators_in(content).iter().any(|l| l == user))
                    {
                        continue;
                    }
                    #[derive(Deserialize)]
                    struct Content {
                        #[serde(rename = "io.element.hadron.inbox")]
                        inbox: Base64,
                    }
                    if let Ok(content) = serde_json::from_str::<Content>(content) {
                        return Ok(Some(content.inbox.into_inner()));
                    }
                }
                Ok(None)
            })
            .await?;
        Ok(found.flatten())
    }

    /// Send a new member event if our current one names another inbox key
    /// than ours ([`Self::refresh_inbox`]): our leaf moved to a new key,
    /// or a device of ours replaced the leaf with one under its own key.
    // Shortcut: every device of ours that sees the difference sends a
    // member event.
    pub(crate) fn refresh_inbox_later(&self, room_id: &RoomId) {
        // One at a time per room, on a task of its own: it sends an event
        // like any the user sends, and whoever calls may hold a lock that
        // sending wants.
        if !self.shared_leaf()
            || !self.state().fermion.inbox_refreshing.lock().unwrap().insert(room_id.to_owned())
        {
            return;
        }
        let client = self.client.downgrade();
        let room_id = room_id.to_owned();
        matrix_sdk_common::executor::spawn(async move {
            let Some(client) = client.get() else { return };
            let photon = client.photon();
            if let Err(error) = photon.refresh_inbox(&room_id).await {
                tracing::warn!(%room_id, ?error, "hadron: could not say our inbox key");
            }
            photon.state().fermion.inbox_refreshing.lock().unwrap().remove(&room_id);
        });
    }

    /// Send a new member event of ours if the current one names another
    /// inbox key than ours, or no mailbox we can read with our leaf's
    /// current key.
    pub(crate) async fn refresh_inbox(&self, room_id: &RoomId) -> Result<()> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        if self.client.get_room(room_id).map(|room| room.state()) != Some(crate::RoomState::Joined)
            || !self.in_group(room_id).await?
        {
            return Ok(());
        }
        let Some(ours) = self.inbox_key(Some(room_id)).await? else { return Ok(()) };
        // Likewise for our mailbox: our member event names none, or one
        // of a key our leaf has moved on from.
        let same_key = self.inbox_said(room_id, me).await?.as_ref() == Some(&ours);
        if same_key && !self.mailbox_is_stale(room_id).await? {
            return Ok(());
        }
        let member = self.member_id().await?;
        // Only a join of our own is replaced: sent over an invite or a
        // kick (which may be the latest we have seen of the room), this
        // event would be a join.
        let key = ("m.room.member".to_owned(), member.to_string());
        let joined = self
            .with_dag(room_id, |dag| {
                let Some(id) = dag.current_state()?.get(&key).cloned() else { return Ok(false) };
                Ok(dag.get(&id)?.is_some_and(|pdu| {
                    pdu.wire.sender.as_str() == member.as_str()
                        && membership_of(&pdu.wire.content) == Some(MembershipState::Join)
                }))
            })
            .await?;
        if joined != Some(true) {
            return Ok(());
        }
        let mut content = self.my_member_content(MembershipState::Join).await?;
        self.with_inbox(Some(room_id), &mut content).await?;
        // Only the mailbox would change, and we could not get one.
        if same_key && content.get(crate::photon::axion::MAILBOX).is_none() {
            return Ok(());
        }
        debug!(%room_id, same_key, "hadron: our member event gives another inbox key or mailbox; saying ours");
        self.send_event(room_id, "m.room.member", Some(member.as_str()), &content).await?;
        Ok(())
    }

    /// The user as a peer to ask things of in the room, if their member
    /// event gives them an inbox key.
    pub(crate) async fn user_peer(&self, room_id: &RoomId, user: &UserId) -> Result<Option<Peer>> {
        Ok(self.inbox_of(room_id, user).await?.map(|inbox| Peer::User {
            user: user.to_owned(),
            device: SHARED.into(),
            inbox,
        }))
    }

    /// Seal an invite bundle to the init key of `package`, a KeyPackage of
    /// the invitee's leaf: whichever of their devices holds its private
    /// half reads it (they share them, [`super::shared::LeafBody::Packages`]).
    // Shortcut: a device of theirs not yet given that half drops it and
    // is not told again; park what is sealed to a key we do not hold if
    // invites go missing on second devices.
    pub(crate) async fn seal_invite(
        &self,
        user: &UserId,
        package: &openmls::prelude::KeyPackage,
        bundle: &crate::photon::transport::PhotonInviteContent,
    ) -> Result<()> {
        let body = crate::photon::transport::SyncBody::Invite {
            bundle: self.pack(&serde_json::to_vec(bundle)?).await?,
        };
        let content = PhotonSyncContent { room_id: bundle.room_id.clone(), body };
        self.seal(user, package.hpke_init_key().as_slice(), None, &content).await
    }

    /// Seal a control message to an HPKE key of `user`'s (their inbox key,
    /// or the init key of a KeyPackage of their leaf) and send it to all
    /// of their devices; `for_device` names the one it answers.
    pub(crate) async fn seal(
        &self,
        user: &UserId,
        inbox: &[u8],
        for_device: Option<&DeviceId>,
        content: &PhotonSyncContent,
    ) -> Result<()> {
        let device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let room_id = &content.room_id;
        let by_name = matches!(
            content.body,
            crate::photon::transport::SyncBody::Invite { .. }
                | crate::photon::transport::SyncBody::Welcome { .. }
        );
        if self.inbox_key(Some(room_id)).await?.is_none() {
            return Err(mls_err("no inbox key of ours in the room").into());
        }
        let reply_to = self.reply_key().await?;
        let signed = Signed {
            to: user.to_owned(),
            inbox: Base64::new(inbox.to_vec()),
            device: device.to_owned(),
            for_device: for_device.filter(|d| *d != SHARED).map(ToOwned::to_owned),
            reply_to: Base64::new(reply_to.clone()),
            ts: now_ms(),
            content: content.clone(),
        };
        let signed = serde_json::value::to_raw_value(&signed)?;
        let sealed = self
            .with_loaded(|mls| {
                // The key our leaf signs with there.
                let key = mls
                    .groups
                    .get(room_id)
                    .and_then(|group| mls.leaf_key_of(group))
                    .unwrap_or(&mls.signer);
                let identity = match key.public() == mls.signer.public() {
                    true => mls.identity.clone(),
                    false => mls
                        .leaf_keys
                        .iter()
                        .find(|(held, _)| held.public() == key.public())
                        .map(|(_, identity)| identity.clone())
                        .ok_or_else(|| mls_err("no identity for our leaf's key"))?,
                };
                let envelope = Envelope {
                    identity: Base64::new(identity),
                    signature: Base64::new(
                        key.sign(signed.get().as_bytes()).map_err(|e| mls_err(format!("{e:?}")))?,
                    ),
                    signed,
                };
                let plain = deflate(&serde_json::to_vec(&envelope).map_err(mls_err)?)
                    .map_err(crate::Error::from)?;
                mls.provider
                    .crypto()
                    .hpke_seal(CIPHERSUITE.hpke_config(), inbox, LABEL, &[], &plain)
                    .map_err(mls_err)
            })
            .await?;
        let kind = content.body.kind();
        let content = SealedContent {
            to: Base64::new(inbox.to_vec()),
            kem: Base64::new(sealed.kem_output.into()),
            ciphertext: Base64::new(sealed.ciphertext.into()),
        };
        debug!(kind, kem = %content.kem.encode().chars().take(12).collect::<String>(), "hadron: sealing");
        let all = [(user.to_owned(), OwnedDeviceId::from(SHARED))].into();
        let raw = ruma::serde::Raw::new(&content).map_err(crate::Error::from)?.cast_unchecked();
        // An invite or a Welcome is addressed to a user by name: with
        // axion it is left for them anonymously, for a token
        // (`ask_as_nobody`). It is not written to the mailbox their invite
        // may name: a device of theirs that takes that mailbox up later
        // starts reading where its log is by then, and would miss it.
        let all = match by_name {
            true => all,
            false => self.deliver(room_id, all, SealedContent::TYPE, &raw, false).await?,
        };
        if all.is_empty() {
            return Ok(());
        }
        let body =
            serde_json::json!({ "user_id": user, "type": SealedContent::TYPE, "content": raw });
        if by_name && self.ask_as_nobody("invite", body).await.is_some() {
            return Ok(());
        }
        if self.axion_only(room_id).await {
            return Err(crate::photon::axion::not_by_name(
                "the server would not leave an invite as nobody",
            ));
        }
        self.send_plain(all, SealedContent::TYPE, &content).await
    }

    /// The HPKE key pair that what our devices say to each other is sealed
    /// to: derived from the pointer key (`Photon::pointer_key`), which
    /// every device the user has recovered or verified holds and no server
    /// does. `None` until this device has it.
    // Shortcut: one static key, so no forward secrecy, and a device that
    // was logged out could still read what it is handed (the server hands
    // it nothing: to-device goes to the devices the account has now).
    async fn devices_pair(&self) -> Result<Option<HpkeKeyPair>> {
        let Some(pointer) = self.pointer_key().await? else { return Ok(None) };
        let ikm = [DEVICES_LABEL, &pointer].concat();
        self.with_loaded(|mls| {
            let crypto = mls.provider.crypto();
            crypto.derive_hpke_keypair(CIPHERSUITE.hpke_config(), &ikm).map(Some).map_err(mls_err)
        })
        .await
    }

    /// Seal `content` to our own devices (`for_device`: the one it is
    /// for), signed by this device's key. This takes the place of Olm
    /// between them (`docs/hadron/INVARIANTS.md` S16). Returns false if
    /// this device cannot yet (it does not hold the key they share).
    pub(crate) async fn seal_to_devices(
        &self,
        for_device: Option<&DeviceId>,
        content: &PhotonSyncContent,
    ) -> Result<bool> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some(pair) = self.devices_pair().await? else { return Ok(false) };
        // Seal to the reply key that device gave recently, if it did: the
        // answer may hold a room's content.
        let now = now_ms();
        let target = for_device
            .and_then(|device| {
                let replies = self.state().fermion.device_replies.lock().unwrap();
                replies
                    .get(device)
                    .filter(|(_, at)| now.saturating_sub(*at) < DEVICE_REPLY_MS)
                    .map(|(key, _)| key.clone())
            })
            .unwrap_or(pair.public);
        let signed = Signed {
            to: me.clone(),
            inbox: Base64::new(target.clone()),
            device: device.to_owned(),
            for_device: for_device.map(ToOwned::to_owned),
            reply_to: Base64::new(self.reply_key().await?),
            ts: now_ms(),
            content: content.clone(),
        };
        let signed = serde_json::value::to_raw_value(&signed)?;
        let signature = self
            .sign(signed.get())
            .await?
            .into_values()
            .flat_map(BTreeMap::into_values)
            .next()
            .ok_or_else(|| mls_err("no device key to sign with"))?;
        let envelope = DeviceEnvelope { signature, signed };
        let plain = deflate(&serde_json::to_vec(&envelope)?).map_err(crate::Error::from)?;
        let sealed = self
            .with_loaded(|mls| {
                mls.provider
                    .crypto()
                    .hpke_seal(CIPHERSUITE.hpke_config(), &target, DEVICES_LABEL, &[], &plain)
                    .map_err(mls_err)
            })
            .await?;
        let content = SealedContent {
            to: Base64::new(target),
            kem: Base64::new(sealed.kem_output.into()),
            ciphertext: Base64::new(sealed.ciphertext.into()),
        };
        let to = for_device.map_or_else(|| OwnedDeviceId::from(SHARED), ToOwned::to_owned);
        self.send_plain([(me, to)].into(), SealedContent::TYPE, &content).await?;
        Ok(true)
    }

    /// Whether a sealed message with this signature was taken in among the
    /// last [`SEEN`]; it is noted if not.
    fn seen_before(&self, signature: &[u8]) -> bool {
        let mut seen = self.state().fermion.sealed_seen.lock().unwrap();
        if seen.iter().any(|sig| sig == signature) {
            return true;
        }
        if seen.len() == SEEN {
            seen.pop_front();
        }
        seen.push_back(signature.to_vec());
        false
    }

    /// A message sealed to our devices' key (or to a reply key of ours, by
    /// a device of ours): accepted on the signature of a device our
    /// account lists.
    async fn receive_from_device(
        &self,
        sender: &UserId,
        to: &Base64,
        plain: Vec<u8>,
    ) -> Result<Ingested> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let own_device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        if sender != me {
            return Ok(Ingested::Dropped("not from a device of ours".into()));
        }
        let envelope: DeviceEnvelope =
            serde_json::from_slice(&inflate(&plain).map_err(crate::Error::from)?)?;
        let signed: Signed = serde_json::from_str(envelope.signed.get())?;
        if signed.to != me || signed.inbox != *to {
            return Ok(Ingested::Dropped("sealed for somebody else".into()));
        }
        if signed.device == own_device
            || signed.for_device.as_deref().is_some_and(|device| device != own_device)
        {
            return Ok(Ingested::Dropped("for another device of ours".into()));
        }
        // The device, as our account lists it: one that logged in a
        // moment ago, or was cross-signed since, is looked up again.
        let encryption = self.client.encryption();
        let good = |device: &crate::encryption::identities::Device| {
            !self.require_cross_signed() || device.is_cross_signed_by_owner()
        };
        let mut device =
            encryption.get_device(me, &signed.device).await.map_err(crate::Error::from)?;
        if !device.as_ref().is_some_and(good) {
            self.forget_queried(me).await;
            let _ = encryption.track_and_query_users(&[me.to_owned()]).await;
            device = encryption.get_device(me, &signed.device).await.map_err(crate::Error::from)?;
        }
        let Some(device) = device.filter(good) else {
            return Ok(Ingested::Dropped("not a device of ours we trust".into()));
        };
        let verified = vodozemac::Ed25519Signature::from_base64(&envelope.signature)
            .ok()
            .zip(device.ed25519_key())
            .is_some_and(|(signature, key)| {
                key.verify(envelope.signed.get().as_bytes(), &signature).is_ok()
            });
        if !verified {
            return Ok(Ingested::Dropped("not signed by the device's key".into()));
        }
        if self.seen_before(envelope.signature.as_bytes()) {
            return Ok(Ingested::Dropped("seen before".into()));
        }
        self.state()
            .fermion
            .device_replies
            .lock()
            .unwrap()
            .insert(signed.device.clone(), (signed.reply_to.into_inner(), now_ms()));
        self.state().fermion.sealed.fetch_add(1, Ordering::Relaxed);
        debug!(device = %signed.device, kind = signed.content.body.kind(), "hadron: sealed message from a device of ours");
        self.on_sync(&me.to_owned(), Peer::Device(device), signed.content).await
    }

    /// A sealed message arrived as a to-device event.
    pub(crate) async fn receive_sealed(
        &self,
        event: ToDeviceEvent<SealedContent>,
    ) -> Result<Ingested> {
        let from = Some(&*event.sender).filter(|from| !crate::photon::axion::is_nobody(from));
        self.receive_sealed_content(event.content, from).await
    }

    /// Take in a sealed message. `from` is who the server says sent it;
    /// `None` if it came by a mailbox or was left anonymously, in which
    /// case only the signature inside says who sent it
    /// (`docs/axion/INVARIANTS.md` U9).
    pub(crate) async fn receive_sealed_content(
        &self,
        content: SealedContent,
        from: Option<&UserId>,
    ) -> Result<Ingested> {
        let SealedContent { to, kem, ciphertext } = content;
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let own_device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        if !self.shared_leaf() {
            return Ok(Ingested::Dropped("no inbox here".into()));
        }
        let sealed = HpkeCiphertext {
            kem_output: kem.into_inner().into(),
            ciphertext: ciphertext.into_inner().into(),
        };
        // A reply key of ours: an answer, from another user's leaf or
        // from a device of ours.
        let reply = self.reply_private(to.as_bytes());
        let devices = self.devices_pair().await?.filter(|pair| pair.public == to.as_bytes());
        if let Some(private) = devices.map(|pair| pair.private).or(reply.clone())
            && let Some(plain) = self
                .with_loaded(|mls| {
                    let crypto = mls.provider.crypto();
                    Ok(crypto
                        .hpke_open(CIPHERSUITE.hpke_config(), &sealed, &private, DEVICES_LABEL, &[])
                        .ok())
                })
                .await?
        {
            // With no sender named (it came by a mailbox), the device's
            // signature says who sent it.
            return self.receive_from_device(from.unwrap_or(me), &to, plain).await;
        }
        let plain = self
            .with_loaded(|mls| {
                let crypto = mls.provider.crypto();
                if let Some(private) = &reply {
                    return Ok(crypto
                        .hpke_open(CIPHERSUITE.hpke_config(), &sealed, private, LABEL, &[])
                        .ok());
                }
                for key in mls.leaf_keys.iter().map(|(key, _)| key).chain([&mls.signer]) {
                    let pair = inbox_pair(crypto, key)?;
                    if pair.public == to.as_bytes() {
                        return Ok(crypto
                            .hpke_open(
                                CIPHERSUITE.hpke_config(),
                                &sealed,
                                &pair.private,
                                LABEL,
                                &[],
                            )
                            .ok());
                    }
                }
                // An invite or a Welcome: sealed to the init key of a
                // KeyPackage of our leaf.
                Ok(mls.init_private(to.as_bytes())?.and_then(|private| {
                    crypto.hpke_open(CIPHERSUITE.hpke_config(), &sealed, &private, LABEL, &[]).ok()
                }))
            })
            .await?;
        let Some(plain) = plain else {
            if let Some(from) = from.filter(|from| *from != me) {
                self.say_moved(from, to.as_bytes()).await?;
            }
            return Ok(Ingested::Dropped("sealed to a key we do not hold".into()));
        };
        let envelope: Envelope =
            serde_json::from_slice(&inflate(&plain).map_err(crate::Error::from)?)?;
        let Ok(identity) = serde_json::from_slice::<Identity>(envelope.identity.as_bytes()) else {
            return Ok(Ingested::Dropped("no identity".into()));
        };
        let sender = identity.user_id.clone();
        if from.is_some_and(|from| from != sender) {
            return Ok(Ingested::Dropped("sealed by another user than sent it".into()));
        }
        let credential = BasicCredential::new(envelope.identity.as_bytes().to_vec()).into();
        let signature = envelope.signature.as_bytes();
        let verified = self
            .with_loaded(|mls| {
                Ok(mls
                    .provider
                    .crypto()
                    .verify_signature(
                        CIPHERSUITE.signature_algorithm(),
                        envelope.signed.get().as_bytes(),
                        identity.key.as_bytes(),
                        signature,
                    )
                    .is_ok())
            })
            .await?;
        if !verified {
            return Ok(Ingested::Dropped("not signed by the sender's key".into()));
        }
        let signed: Signed = serde_json::from_str(envelope.signed.get())?;
        // Check against the user's master key, not their devices: the
        // one the room names for them, where we hold the room.
        let mut master = self.master_in(&signed.content.room_id, &sender).await?;
        if master.is_none() {
            // An inviter we share no room with: nothing has asked for
            // their keys yet.
            let _ = self.query_keys(std::slice::from_ref(&sender), false).await;
            master = self.master_in(&signed.content.room_id, &sender).await?;
        }
        let Some(master) = master else {
            return Ok(Ingested::Dropped("no master key of the sender's".into()));
        };
        if verify_shared(&credential, identity.key.as_bytes(), &master).is_none() {
            return Ok(Ingested::Dropped("the sender's key is not their master key's".into()));
        }
        if signed.to != me || signed.inbox != to {
            return Ok(Ingested::Dropped("sealed for somebody else".into()));
        }
        if signed.for_device.as_deref().is_some_and(|device| device != own_device)
            || (sender == me && signed.device == own_device)
        {
            return Ok(Ingested::Dropped("for another device of ours".into()));
        }
        // Whether the sender's leaf in the room has moved on from this
        // key: a device of theirs that was logged out still holds such a
        // key (`docs/hadron/INVARIANTS.md` S4).
        let stale = self
            .with_group(&signed.content.room_id, |group, _, _| {
                Ok(group.members().any(|member| {
                    super::device_of(&member.credential)
                        .is_some_and(|(user, device)| user == sender && device == SHARED)
                        && !super::succeeds(&member.credential, &credential)
                }))
            })
            .await?;
        // With no group for the room (an invite, a Welcome, a room or a
        // ticket we asked for) there is no leaf there to look at: the
        // sender is held to the leaf we know them by in the rooms we do
        // hold, as an invitee is (`known_leaf`). A leaf moves in every
        // room when a device is removed (S3).
        let stale = match stale {
            Some(stale) => stale,
            None => {
                let member = self.member_in(&signed.content.room_id, &sender).await?;
                self.known_leaf(&member, &sender).await?.is_some_and(|known| {
                    let known = BasicCredential::new(known.into_bytes()).into();
                    !super::succeeds(&known, &credential)
                })
            }
        };
        // The exception is a device of ours still in our device group
        // that has yet to be given the leaf's new key: it is answered as
        // that device (sealed to our devices, not to the key it named),
        // which a device that was logged out no longer is.
        let behind = if stale
            && sender == me
            && let Some(group) = self.device_group().await
        {
            let ours = self
                .with_group(&group, |group, _, _| {
                    Ok(group.is_active()
                        && group.members().any(|member| {
                            super::device_of(&member.credential)
                                .is_some_and(|(_, device)| device == signed.device)
                        }))
                })
                .await?
                .unwrap_or(false);
            // And only one that gave us a reply key lately, under its own
            // device key: the device named here is the word of whoever
            // holds the old leaf key, which a device that was removed
            // does, and the answer would else be sealed to the key all our
            // devices ever shared, which it holds too.
            let spoke = self
                .state()
                .fermion
                .device_replies
                .lock()
                .unwrap()
                .get(&signed.device)
                .is_some_and(|(_, at)| now_ms().saturating_sub(*at) < DEVICE_REPLY_MS);
            let device = self.client.encryption().get_device(me, &signed.device).await;
            device.map_err(crate::Error::from)?.filter(|_| ours && spoke)
        } else {
            None
        };
        if stale && behind.is_none() {
            return Ok(Ingested::Dropped("a key the sender's leaf moved on from".into()));
        }
        if self.seen_before(signature) {
            return Ok(Ingested::Dropped("seen before".into()));
        }
        self.state().fermion.sealed.fetch_add(1, Ordering::Relaxed);
        debug!(%sender, device = %signed.device, kind = signed.content.body.kind(), "hadron: sealed message");
        let peer = match behind {
            Some(device) => Peer::Device(device),
            None => Peer::User {
                user: sender.clone(),
                device: signed.device,
                inbox: signed.reply_to.into_inner(),
            },
        };
        self.on_sync(&sender, peer, signed.content).await
    }

    /// Test access: how many sync messages we Olm-encrypted to devices of
    /// our own.
    #[cfg(any(test, feature = "testing"))]
    pub fn olm_to_own_for_testing(&self) -> usize {
        self.state().fermion.olm_to_own.load(Ordering::Relaxed)
    }

    /// Test access: how many sealed messages we took in.
    #[cfg(any(test, feature = "testing"))]
    pub fn sealed_for_testing(&self) -> usize {
        self.state().fermion.sealed.load(Ordering::Relaxed)
    }
}
