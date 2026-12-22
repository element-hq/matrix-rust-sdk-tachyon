//! Hadron with one leaf per user (`docs/hadron/VIRTUAL_CLIENTS.md` §3):
//! what a user's devices say to each other so that they share a leaf.
//!
//! - A device with no group for a room asks the user's other devices for the
//!   leaf's state ([`LeafBody::Get`], [`LeafBody::State`]) and takes the group
//!   up from it; the room sees nothing. It only listens until a commit of the
//!   leaf (its own, when it first sends) gives it a slot to send from.
//! - A device that commits tells the others the leaf's new private key
//!   ([`LeafBody::Key`]), with which they follow the commit.
//! - A device that publishes KeyPackages for the leaf gives the others their
//!   private halves ([`LeafBody::Packages`]).
//!
//! All of this is sent as messages of the user's **device group** (§3.1):
//! a room the user made with nobody else in it, whose MLS group holds one
//! leaf per device, each a device the user's self-signing key signed. A
//! device joins it by an external commit, as devices join any hadron room,
//! but only once a device already in it has signed for it ([`Admit`]).
//!
//! The module also holds what keeps a shared leaf the user's: moving the
//! leaf to a new signing key when a device leaves or the key is old
//! ([`Photon::rekey_leaves`], [`Photon::age_leaf_keys`]), and the
//! succession key, kept only in secret storage, which alone can replace
//! the leaf when no device hands it over ([`Photon::recover_with`]).
// The room list service (`matrix-sdk-ui`) leaves rooms of `DEVICES_TYPE` out;
// a client listing `Client::rooms` itself has to do the same.
// Shortcut: first devices starting at once each make a device group and the
// lowest room id is used; a device in only the other is not heard.

use std::{collections::BTreeMap, sync::atomic::Ordering};

use openmls::{
    group::dmls::{LISTEN, SLOTS, dmls_group::DmlsGroup},
    prelude::{BasicCredential, Credential},
};
use openmls_traits::{
    OpenMlsProvider as _,
    dmls_traits::{DmlsEpoch, DmlsStorageProvider as _},
    signatures::Signer as _,
};
use ruma::{
    DeviceId, OwnedDeviceId, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId,
    serde::{Base64, Raw},
    time::Instant,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use vodozemac::Ed25519PublicKey;

use super::{Identity, Provider, blob::Blob, group_id, mls_err};
use crate::photon::{Ingested, Peer, Photon, Result, transport::SyncBody};

/// Whether `signature` is a valid signature over `message` by the ed25519
/// public key `key` (both as raw bytes).
pub(super) fn verifies_raw(key: &[u8], message: &str, signature: &[u8]) -> bool {
    let key = <[u8; 32]>::try_from(key).ok().and_then(|k| Ed25519PublicKey::from_slice(&k).ok());
    let signature = vodozemac::Ed25519Signature::from_slice(signature).ok();
    matches!((key, signature), (Some(key), Some(signature)) if key.verify(message.as_bytes(), &signature).is_ok())
}

/// The room type of a user's device group.
pub(crate) const DEVICES_TYPE: &str = "io.element.hadron.devices";

/// State store key: the devices seen in our device group since our leaf's
/// key was last changed, with that key's generation.
const DEVICES_SEEN_KEY: &[u8] = b"hadron/devices_seen";

/// State store key: when we first held the key our leaf signs with, and
/// when we first saw each key it no longer signs with. These are times on
/// this device's own clock, which decides what this device does and never
/// what it accepts.
const LEAF_KEY_AGES_KEY: &[u8] = b"hadron/leaf_key_ages";

/// How long our leaf signs with one key before it is moved to the next,
/// which bounds how long a copy of the key that somebody took stays the
/// current one (`docs/hadron/INVARIANTS.md` S19).
pub(super) const LEAF_KEY_LIFE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// How long a key our leaf no longer signs with in any room is kept.
/// Until then we can open what a member who has not yet seen our member
/// event naming the new key still seals to the old inbox key.
// Shortcut: two members cut off from each other for longer than this,
// whose leaves both moved meanwhile, hold no key the other seals to and
// cannot repair between them (a third member, or a new invite, can);
// seal heads to a claimed KeyPackage of theirs when nothing sealed to
// their inbox key is answered.
pub(super) const LEAF_KEY_GRACE_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// The message type of [`LeafContent`].
pub(crate) const LEAF_TYPE: &str = "io.element.hadron.leaf";

/// What a user's devices say to each other, in their device group, about
/// the leaf they share in a room's group.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LeafContent {
    /// The room whose group the leaf is in.
    pub room_id: OwnedRoomId,
    /// What is said.
    #[serde(flatten)]
    pub body: LeafBody,
}

/// See [`LeafContent`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LeafBody {
    /// "Send me our leaf's state in the room's group."
    Get,
    /// The answer: the answerer's winning epoch, as its leaf holds it.
    State {
        /// The state.
        leaf: LeafState,
    },
    /// "I committed; this is our leaf's new private key."
    Key {
        /// The TLS-serialised HPKE key pair.
        key: Base64,
        /// The key the leaf signs with from that commit on and its
        /// identity (MessagePack), if the commit changed it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signer: Option<Base64>,
    },
    /// "I published these KeyPackages for our leaf; these are their private
    /// halves." Whichever device a Welcome reaches can then open it.
    /// `room_id` is set to the device group's own id and means nothing.
    Packages {
        /// MessagePack of the bundles, each with its lifetime in seconds,
        /// and of the key their leaves sign with and its identity; packed.
        packages: Blob,
    },
}

/// The account data event type under which a device's [`Admit`] is left
/// for it: this prefix, then its device id. Not sealed: it is a signature
/// over public values.
const ADMIT_TYPE_PREFIX: &str = super::suite_name!("org.matrix.experimental.hadron", ".admit.");

/// What admits a device to its user's device group (where it is then given
/// their leaf in every room): the signature of a device already in the
/// group (`docs/hadron/INVARIANTS.md` S7). Holding the cross-signing keys
/// admits no device: every device holds them, so a stolen copy could sign
/// for a device of the thief's. Nor does holding the succession key by
/// itself: a device with it asks a device in the group to sign for it
/// ([`SyncBody::Enter`]), and if none answers it starts a device group of
/// its own ([`Photon::ensure_device_group`]) and admits the others to that
/// ([`SyncBody::Return`]).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Admit {
    /// Signatures by devices of the user's over [`admit_signable`]:
    /// `{user: {"ed25519:DEVICE": sig}}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signatures: BTreeMap<OwnedUserId, BTreeMap<ruma::OwnedDeviceKeyId, String>>,
}

/// What is signed to admit `user`'s `device`, whose ed25519 key is `key`,
/// to their device group `group`.
pub(crate) fn admit_signable(
    user: &UserId,
    device: &DeviceId,
    key: &Ed25519PublicKey,
    group: &RoomId,
) -> String {
    format!("hadron.admit|{user}|{device}|{}|{group}", key.to_base64())
}

/// Whether `admit` admits `user`'s `device` (with ed25519 key `key`) to
/// their device group `group`: it must carry the signature of another
/// device that has a leaf in the group at the epoch the joiner's commit is
/// built on. `sibling` returns the ed25519 key of such a device, and
/// `None` for any other.
pub(crate) fn admitted(
    admit: &Admit,
    user: &UserId,
    device: &DeviceId,
    key: &Ed25519PublicKey,
    group: &RoomId,
    sibling: impl Fn(&DeviceId) -> Option<Ed25519PublicKey>,
) -> bool {
    let signed = admit_signable(user, device, key, group);
    admit.signatures.get(user).into_iter().flatten().any(|(id, signature)| {
        let by: &DeviceId = id.key_name();
        by != device
            && sibling(by)
                .is_some_and(|key| crate::photon::identity::verifies(&key, &signed, signature))
    })
}

/// [`admitted`] for `joiner`, taking the devices' keys from `wanted`;
/// `present` says which devices have a leaf in the group being joined.
pub(crate) fn admits(
    admit: Option<&Admit>,
    joiner: &(OwnedUserId, OwnedDeviceId),
    group: &RoomId,
    wanted: &super::Wanted,
    present: impl Fn(&DeviceId) -> bool,
) -> bool {
    let key_of = |device: &DeviceId| {
        wanted.devices.get(&(joiner.0.clone(), device.to_owned()))?.device()?.ed25519_key()
    };
    let (Some(admit), Some(key)) = (admit, key_of(&joiner.1)) else { return false };
    let sibling = |by: &DeviceId| present(by).then(|| key_of(by)).flatten();
    admitted(admit, &joiner.0, &joiner.1, &key, group, sibling)
}

/// State store key: the device group we were last admitted to by a device
/// that proved it holds our leaf (`on_entered`, `on_returned`).
const DEVICE_GROUP_KEY: &[u8] = b"hadron/device_group";

/// How long a login with the recovery key asks the user's devices to admit
/// it before it concludes that nobody will answer and replaces their leaf
/// instead.
pub(crate) const ENTER_WAIT_MS: u64 = 10_000;

/// A login with the recovery key that is asking to be admitted
/// ([`SyncBody::Enter`]). Held in memory only, like the succession key it
/// holds.
#[derive(Clone)]
pub(crate) struct Entering {
    /// The succession key (the secret from secret storage).
    secret: String,
    /// The secret storage key, to open secret storage again and record
    /// there which device group is ours if we end up starting one.
    storage_key: String,
    /// Our device group as secret storage names it: the only one this
    /// device will enter.
    group: OwnedRoomId,
    /// The first key of our leaf's line as secret storage names it: the
    /// only line whose leaf may answer.
    line: String,
    /// When to stop asking (ms, on the clock of `now_ms`).
    deadline: u64,
}

/// What the succession key signs to ask a device group to let `device` in.
fn enter_signable(user: &UserId, device: &DeviceId, key: &Ed25519PublicKey) -> String {
    format!("hadron.enter|{user}|{device}|{}", key.to_base64())
}

/// A shared leaf's state in a room's group at one epoch, from one of its
/// user's devices to another.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LeafState {
    /// The DMLS epoch id.
    pub epoch: Base64,
    /// The epoch's name to the arbiter.
    pub name: String,
    /// Who committed it.
    pub author: OwnedUserId,
    /// The commit event that opened it, if the giver remembers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_by: Option<OwnedEventId>,
    /// The epoch's storage rows, the arbiter's rulings the giver holds (so
    /// the taker knows which ruled commits are behind it and which are on
    /// their way) and the key the leaf signs with, as MessagePack, packed.
    pub rows: Blob,
}

/// The [`Identity`] a leaf's credential carries.
pub(super) fn identity_of(credential: &Credential) -> Option<Identity> {
    let basic = BasicCredential::try_from(credential.clone()).ok()?;
    serde_json::from_slice(basic.identity()).ok()
}

/// Make the group send from the slot its leaf gives `device`, or only
/// listen if it gives none. Slots change by commit only, so never within
/// an epoch.
pub(super) fn sync_slot(provider: &Provider, group: &mut DmlsGroup, device: Option<&DeviceId>) {
    let Some(device) = device else { return };
    let Some(leaf) = group.own_leaf_node() else { return };
    // In our device group every device has a leaf of its own, so there
    // are no slots to assign.
    let Some(identity) = identity_of(leaf.credential()).filter(|i| i.device_id == super::SHARED)
    else {
        return;
    };
    let slot = identity.slots.get(device).copied().unwrap_or(LISTEN);
    if group.configuration().sibling_slot() != Some(slot)
        && group.set_sibling_slot(provider, slot).is_err()
    {
        warn!("hadron: could not set our slot in a shared leaf");
    }
}

/// Our leaf's credential with `device` given the lowest free slot, if it
/// has none: what a commit of ours carries to start sending.
// Shortcut: slots are never freed; a 17th device only listens. Drop the
// slots of devices gone from the user's list when it matters.
pub(super) fn with_slot(group: &DmlsGroup, device: &DeviceId) -> Option<Credential> {
    let leaf = group.own_leaf_node()?;
    let mut identity = identity_of(leaf.credential())?;
    if identity.slots.contains_key(device) {
        return None;
    }
    let slot = (0..SLOTS).find(|slot| !identity.slots.values().any(|taken| taken == slot))?;
    identity.slots.insert(device.to_owned(), slot);
    Some(BasicCredential::new(serde_json::to_vec(&identity).ok()?).into())
}

/// Our leaf's credential moved to the key `identity` is for (a later one,
/// see [`Identity::generation`]), its devices keeping their slots and
/// `device` given one if it has none.
pub(super) fn rekeyed(group: &DmlsGroup, device: &DeviceId, identity: &[u8]) -> Option<Credential> {
    let old = identity_of(group.own_leaf_node()?.credential())?;
    let mut new: Identity = serde_json::from_slice(identity).ok()?;
    new.slots = old.slots;
    if !new.slots.contains_key(device) {
        let slot = (0..SLOTS).find(|slot| !new.slots.values().any(|taken| taken == slot))?;
        new.slots.insert(device.to_owned(), slot);
    }
    Some(BasicCredential::new(serde_json::to_vec(&new).ok()?).into())
}

/// Whether our leaf in `group` is under an earlier key than `identity`'s.
pub(super) fn is_behind(group: &DmlsGroup, identity: &[u8]) -> bool {
    group.own_leaf_node().and_then(|leaf| identity_of(leaf.credential())).is_some_and(|own| {
        own.device_id == super::SHARED && (own.recovery, own.generation) < super::rank_of(identity)
    })
}

/// A shared leaf's identity as this device would make a new leaf with it:
/// `device` its only sender.
fn own_identity(identity: &[u8], device: &DeviceId) -> Option<Vec<u8>> {
    let mut identity: Identity = serde_json::from_slice(identity).ok()?;
    identity.slots = [(device.to_owned(), 0)].into();
    serde_json::to_vec(&identity).ok()
}

impl Photon {
    /// The name in secret storage under which our device group's room id
    /// is kept. The id is not secret; it is kept there because only a
    /// holder of the recovery key can write it.
    // Not the name of the saved device group itself (`hadron.rs:
    // DEVICES_SNAPSHOT_TYPE`): secret storage keeps a secret in the
    // account data of its name, and each wrote over the other.
    pub const DEVICES_SECRET: &'static str =
        super::suite_name!("org.matrix.experimental.hadron", ".device_group");
    /// The secret storage name under which the first key of our leaf's
    /// line is recorded (base64), beside [`Self::DEVICES_SECRET`]: a login
    /// with the recovery key takes the answer only of a leaf of that line
    /// ([`Self::on_entered`]). Whoever holds the self-signing key can make
    /// a line and pin it to our succession key; none but a device that
    /// held our leaf can sign with a key of this one.
    pub const LEAF_SECRET: &'static str =
        super::suite_name!("org.matrix.experimental.hadron", ".leaf");

    /// Test access: how long a login with the recovery key asks our
    /// devices to let it in before it replaces our leaf (0: not at all).
    #[cfg(any(test, feature = "testing"))]
    pub fn set_enter_wait_ms(&self, ms: u64) {
        self.state().fermion.enter_wait_ms.store(ms, Ordering::Relaxed);
    }

    /// Test access: [`Self::rekey_leaves`], as a device that was logged
    /// out and kept its keys might.
    #[cfg(any(test, feature = "testing"))]
    pub async fn rekey_leaves_for_testing(&self) -> Result<()> {
        self.rekey_leaves().await
    }

    /// Test access: forget the MLS state held in memory (it is read back
    /// from the store when next used), for measuring what it takes up.
    #[cfg(any(test, feature = "testing"))]
    pub async fn unload_mls_for_testing(&self) {
        *self.state().fermion.mls.lock().await = None;
    }

    /// Test access: forget every room's DAG working set, as
    /// [`Self::unload_mls_for_testing`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn unload_dags_for_testing(&self) {
        self.state().dags.lock().await.clear();
    }

    /// Test access: change our leaf's key and move no room's leaf to it,
    /// as a device that stopped half way through [`Self::rekey_leaves`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn move_leaf_key_only_for_testing(&self) -> Result<()> {
        let (signer, identity) = self.with_loaded(|mls| mls.next_leaf_key(None)).await?;
        self.with_loaded(|mls| Ok(mls.adopt_leaf_key(signer, identity))).await?;
        Ok(())
    }

    /// Test access: tell our device group that the key we make leaves
    /// with is our leaf's in `room_id`, as after a commit of ours.
    #[cfg(any(test, feature = "testing"))]
    pub async fn tell_leaf_key_for_testing(&self, room_id: &RoomId) -> Result<bool> {
        let signer = self
            .with_loaded(|mls| rmp_serde::to_vec(&(&mls.signer, &mls.identity)).map_err(mls_err))
            .await?;
        let body =
            LeafBody::Key { key: Base64::new(Vec::new()), signer: Some(Base64::new(signer)) };
        self.tell_devices(room_id, body).await
    }

    /// Test access: how long our leaf signs with one key, and how long a
    /// key it left is kept.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_leaf_key_ages_ms(&self, life: u64, grace: u64) {
        self.state().fermion.leaf_key_life_ms.store(life, Ordering::Relaxed);
        self.state().fermion.leaf_key_grace_ms.store(grace, Ordering::Relaxed);
    }

    /// Test access: how many keys our leaf signed with before are held.
    #[cfg(any(test, feature = "testing"))]
    pub async fn old_leaf_keys_for_testing(&self) -> usize {
        self.with_loaded(|mls| Ok(mls.leaf_keys.len())).await.unwrap_or(0)
    }

    /// Change our leaf's key, on a task of its own, unless that is under
    /// way.
    fn rekey_leaves_later(&self) {
        if self.state().fermion.rekeying.swap(true, Ordering::SeqCst) {
            return;
        }
        let client = self.client.downgrade();
        matrix_sdk_common::executor::spawn(async move {
            let Some(client) = client.get() else { return };
            let photon = client.photon();
            if let Err(error) = photon.rekey_leaves().await {
                warn!(?error, "hadron: could not change our leaf's key");
            }
            photon.state().fermion.rekeying.store(false, Ordering::SeqCst);
        });
    }

    /// Whether this is the device of the lowest id in our device group:
    /// the one that changes our leaf's key.
    async fn lowest_of_ours(&self) -> Result<bool> {
        let own = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some(group) = self.device_group().await else { return Ok(false) };
        let lowest = self
            .with_group(&group, |group, _, _| {
                Ok(group
                    .is_active()
                    .then(|| {
                        group
                            .members()
                            .filter_map(|m| super::device_of(&m.credential))
                            .map(|(_, d)| d)
                            .min()
                    })
                    .flatten())
            })
            .await?
            .flatten();
        Ok(lowest.as_deref() == Some(own))
    }

    /// Limit how long a copy of our leaf's key is of use (it reads our
    /// mailboxes and opens what is sealed to our inbox key): drop each key
    /// our leaf has signed with in no room for [`LEAF_KEY_GRACE_MS`], and
    /// move our leaf to a new key once it has signed with one for
    /// [`LEAF_KEY_LIFE_MS`]. Called periodically.
    // Shortcut: only the device of the lowest id moves the key, as when a
    // device leaves; while it is away the key stays. Let any device do it
    // after a longer wait, if that leaves keys in place too long.
    pub(crate) async fn age_leaf_keys(&self) -> Result<()> {
        if !self.shared_leaf() {
            return Ok(());
        }
        let fermion = &self.state().fermion;
        let life = fermion.leaf_key_life_ms.load(Ordering::Relaxed);
        let grace = fermion.leaf_key_grace_ms.load(Ordering::Relaxed);
        let (current, old) = self
            .with_loaded(|mls| {
                let old: Vec<Vec<u8>> =
                    mls.leaf_keys.iter().map(|(key, _)| key.public().to_vec()).collect();
                Ok((mls.signer.public().to_vec(), old))
            })
            .await?;
        let now = super::now_ms();
        type Ages = ((Vec<u8>, u64), BTreeMap<Vec<u8>, u64>);
        let store = self.client.state_store();
        let stored: Option<Ages> = match store.get_custom_value(LEAF_KEY_AGES_KEY).await? {
            Some(blob) => rmp_serde::from_slice(&blob).ok(),
            None => None,
        };
        let mut ages = stored.clone().unwrap_or_default();
        if ages.0.0 != current {
            ages.0 = (current, now);
        }
        ages.1.retain(|key, _| old.contains(key));
        for key in old {
            ages.1.entry(key).or_insert(now);
        }
        let mut due: Vec<Vec<u8>> = ages
            .1
            .iter()
            .filter(|(_, since)| now.saturating_sub(**since) >= grace)
            .map(|(key, _)| key.clone())
            .collect();
        if !due.is_empty() {
            // Never drop a key a leaf of ours still signs with (in a room
            // the move has not reached yet).
            for room in self.client.rooms().into_iter().filter(|r| r.is_photon()) {
                let own = self
                    .with_group(room.room_id(), |group, _, _| {
                        Ok(group
                            .own_leaf_node()
                            .map(|leaf| leaf.signature_key().as_slice().to_vec()))
                    })
                    .await?
                    .flatten();
                due.retain(|key| Some(key) != own.as_ref());
            }
            self.with_loaded(|mls| {
                mls.drop_leaf_keys(&due);
                Ok(())
            })
            .await?;
            info!(dropped = due.len(), "hadron: dropped keys our leaf no longer signs with");
            ages.1.retain(|key, _| !due.contains(key));
        }
        let since = ages.0.1;
        if stored.as_ref() != Some(&ages) {
            let blob = rmp_serde::to_vec(&ages).map_err(mls_err)?;
            store.set_custom_value_no_read(LEAF_KEY_AGES_KEY, blob).await?;
        }
        if now.saturating_sub(since) >= life && self.lowest_of_ours().await? {
            info!("hadron: our leaf has signed with one key long enough");
            self.rekey_leaves_later();
        }
        Ok(())
    }

    /// Change the key our leaf signs with and move every room's leaf to
    /// it: done when a device leaves our device group, and when the key is
    /// old ([`Self::age_leaf_keys`]). A device that left holds neither the
    /// new key nor anything our device group says afterwards.
    // Shortcut: one device does all of it, at once; if it stops half way
    // the rest is left to whichever device of ours next reconciles each
    // room (`reconcile_as`: `behind`). Rate-limit and order by activity
    // for many rooms.
    pub(crate) async fn rekey_leaves(&self) -> Result<()> {
        // The key we hold signs for the next one, so no long-lived secret
        // of the user's is needed.
        let grace_ms = self.key_package_grace_ms();
        let (signer, identity) = self.with_loaded(|mls| mls.next_leaf_key(None)).await?;
        // Have our homeserver witness that a session still logged in made
        // the move: a device that was logged out cannot get that for a
        // move of its own (`docs/hadron/INVARIANTS.md` S15).
        let identity = self.witnessed(identity).await;
        self.with_loaded(|mls| {
            mls.adopt_leaf_key(signer, identity);
            mls.retire_key_packages(grace_ms);
            Ok(())
        })
        .await?;
        info!("hadron: changing our leaf's key");
        self.rotate_leaves().await?;
        self.republish_key_packages();
        Ok(())
    }

    /// Where a user's devices share a leaf: fail unless our leaf's line
    /// names a succession key (the user set recovery up). Until it does,
    /// our leaf goes into no room and no KeyPackage is published for it.
    /// Members accept no leaf without one ([`super::verify_shared`]), so
    /// every leaf has one key that can replace it, and the cross-signing
    /// keys never can (`docs/hadron/INVARIANTS.md` S6).
    /// Whether this device holds a leaf of ours pinned to the succession key
    /// (so can create, join and be invited to hadron rooms). If not,
    /// recovery has to be set up, or the recovery key given.
    pub async fn ready(&self) -> bool {
        self.require_pin().await.is_ok()
    }

    pub(crate) async fn require_pin(&self) -> Result<()> {
        if !self.shared_leaf() || self.with_loaded(|mls| Ok(mls.succession_seal())).await?.is_some()
        {
            return Ok(());
        }
        Err(crate::photon::Error::NotAuthorized(
            "our leaf has no succession key: set recovery up (`Recovery::enable`), or verify this device with one that has"
                .into(),
        ))
    }

    /// The shared leaf we know `member` (whose address is `user`) by: the
    /// latest that their own member events name, or that a group's tree
    /// holds, in the rooms we hold. An invite of ours names it
    /// ([`crate::photon::identity::INVITED_LEAF`]), so that a room they
    /// have no leaf in yet accepts only a leaf that one may give way to
    /// (`docs/hadron/INVARIANTS.md` G6).
    // Shortcut: every room's state is looked at for each invite; keep a
    // table by member if invites get slow.
    pub(crate) async fn known_leaf(
        &self,
        member: &UserId,
        user: &UserId,
    ) -> Result<Option<String>> {
        let mut known: Option<String> = None;
        let leaf = (user.to_owned(), OwnedDeviceId::from(super::SHARED));
        for room in self.client.rooms().into_iter().filter(|r| r.is_photon()) {
            let named = self
                .with_dag(room.room_id(), |dag| {
                    // Only the leaf they named themselves, not what another
                    // invite says of them.
                    Ok(dag
                        .delegated(member)?
                        .and(crate::photon::identity::named_leaf(dag, member)?))
                })
                .await?
                .flatten();
            // Also the leaf itself, where we hold the group: their member
            // event names a new key only some time after the leaf moves.
            let held = self
                .with_group(room.room_id(), |group, _, _| {
                    Ok(group
                        .members()
                        .find(|m| super::device_of(&m.credential).as_ref() == Some(&leaf))
                        .and_then(|m| BasicCredential::try_from(m.credential).ok())
                        .and_then(|basic| String::from_utf8(basic.identity().to_vec()).ok()))
                })
                .await?
                .flatten();
            for named in named.into_iter().chain(held) {
                if known.as_ref().is_none_or(|known| super::leaf_follows(known, &named)) {
                    known = Some(named);
                }
            }
        }
        Ok(known)
    }

    /// Move our leaf in every room to the key we now make leaves with.
    async fn rotate_leaves(&self) -> Result<()> {
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            let room_id = room.room_id();
            if self.shared_in(room_id).await
                && self.in_group(room_id).await?
                && let Err(error) = self.rotate_leaf(room_id).await
            {
                warn!(%room_id, ?error, "hadron: could not move our leaf to its new key");
            }
        }
        Ok(())
    }

    /// The secret storage name of the succession key.
    pub const SUCCESSION_SECRET: &str =
        super::suite_name!("org.matrix.experimental.hadron", ".succession");

    /// Make a succession key for our user (signed by the master key,
    /// which this device has to hold) and pin our leaves to it: the leaf's
    /// line moves to a new key that names it, so only it can replace them
    /// from now on, whatever they were pinned to. Returns the secret, for
    /// secret storage under [`Self::SUCCESSION_SECRET`]: it is kept
    /// nowhere else.
    // Called by `store_succession_key`, which `Recovery::enable` and
    // `reset_key` call and which stores the secret.
    pub async fn make_succession_key(&self) -> Result<String> {
        let user_id = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(crate::Error::AuthenticationRequired)?;
        let keys = olm.export_cross_signing_keys().await.map_err(crate::Error::from)?;
        let secret = keys
            .and_then(|keys| keys.master_key.clone())
            .and_then(|seed| {
                let seal_of =
                    |seed: &[u8]| super::hadron::succession_seal(seed).map(|pair| pair.public);
                crate::photon::identity::new_succession_secret(user_id, &seed, seal_of)
            })
            .ok_or_else(|| {
                crate::photon::Error::NotAuthorized(
                    "this device does not hold the master key".into(),
                )
            })?;
        let pin = crate::photon::identity::succession_public(&secret)
            .ok_or_else(|| mls_err("a succession key we cannot read back"))?;
        let (signer, identity) = self.with_loaded(|mls| mls.next_leaf_key(Some(pin))).await?;
        let identity = self.witnessed(identity).await;
        let grace_ms = self.key_package_grace_ms();
        self.with_loaded(|mls| {
            mls.adopt_leaf_key(signer, identity);
            mls.retire_key_packages(grace_ms);
            Ok(())
        })
        .await?;
        info!("hadron: pinning our leaf to a new succession key");
        self.rotate_leaves().await?;
        // The packages on the server are of the line we just left: an
        // inviter who took one would add a leaf no room of ours accepts.
        // (Here and now, not in the background as when the key merely
        // ages: until it is done we cannot be invited.)
        if let Err(error) = self.republish().await {
            warn!(?error, "hadron: could not replace our key packages");
        }
        // A recovery is judged against our member event at its position
        // in the DAG (`RoomDag::authentic`). So each room, and each room
        // as saved, has to hold a member event of ours naming the new
        // succession key before the secret is of any use.
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            if let Err(error) = self.refresh_inbox(room.room_id()).await {
                warn!(room_id = %room.room_id(), ?error, "hadron: could not say our leaf's new key");
            }
        }
        if let Err(error) = self.save_snapshots_over(true).await {
            warn!(?error, "hadron: could not save our rooms under the new succession key");
        }
        Ok(secret)
    }

    /// Called when recovery is set up, or its key changed, on this device:
    /// put our succession key in `store`. If one is unlocked (the old
    /// recovery key was given) it is carried over, then locked again.
    /// Otherwise one is made now and our leaves are pinned to it: for a
    /// user who had none (so setting recovery up is what pins their
    /// leaves, `docs/hadron/INVARIANTS.md` S6), and for one whose old
    /// succession key was lost with the old recovery key (R9).
    #[doc(hidden)]
    pub async fn store_succession_key(
        &self,
        store: &crate::encryption::secret_storage::SecretStore,
    ) {
        if !self.shared_leaf() {
            return;
        }
        let held = self.state().fermion.succession.lock().unwrap().clone();
        let secret = match held {
            Some(secret) => Ok(secret),
            None => self.make_succession_key().await,
        };
        // Held until it is stored: our leaves are pinned to it already, and
        // a key nobody has is the account lost at the next recovery.
        if let Ok(secret) = &secret {
            let line = self.with_loaded(|mls| Ok(mls.line_key())).await.ok().flatten();
            self.unlock_succession_key(secret, line.as_deref());
        }
        self.say_device_group(store).await;
        let stored = match secret {
            Ok(secret) => store
                .put_secret(Self::SUCCESSION_SECRET, &secret)
                .await
                .map_err(|e| mls_err(format!("{e:?}"))),
            Err(error) => Err(error),
        };
        match stored {
            Ok(()) => self.lock_succession_key(),
            Err(error) => {
                warn!(?error, "hadron: could not keep a succession key in secret storage")
            }
        }
    }

    /// Record in secret storage which device group is ours, and which
    /// line our leaf is on. A later login with the recovery key goes by
    /// these ([`Self::recover_with`]): nothing else that names them is
    /// written by the user alone.
    async fn say_device_group(&self, store: &crate::encryption::secret_storage::SecretStore) {
        if let Err(error) = self.ensure_device_group().await {
            warn!(?error, "hadron: no device group to name in secret storage");
        }
        let Some(group) = self.device_group().await else { return };
        if let Err(error) = store.put_secret(Self::DEVICES_SECRET, group.as_str()).await {
            warn!(?error, "hadron: could not name our device group in secret storage");
        }
        let line = self.with_loaded(|mls| Ok(mls.line_key())).await.ok().flatten();
        let Some(line) = line else { return };
        if let Err(error) = store.put_secret(Self::LEAF_SECRET, &line).await {
            warn!(?error, "hadron: could not name our leaf's line in secret storage");
        }
    }

    /// One step for a login with the recovery key that is asking to be
    /// admitted ([`Entering`]). If it is in the device group, it is done.
    /// If there is time left, it asks again. Otherwise nobody answered:
    /// it replaces our leaf and starts a device group of its own, as
    /// [`Self::recover_with`] does when there is nobody to ask.
    pub(crate) async fn enter_step(&self) {
        let slot = || self.state().fermion.entering.lock().unwrap();
        let Some(entering) = slot().clone() else { return };
        if self.in_group(&entering.group).await.unwrap_or(false) {
            info!(group = %entering.group, "hadron: a device of ours let this one in");
            slot().take();
            return;
        }
        if super::now_ms() < entering.deadline {
            if let Err(error) = self.ask_in(&entering).await {
                warn!(?error, "hadron: could not ask our devices to let this one in");
            }
            return;
        }
        // Take the request, so that this runs once however many callers
        // get here, and an answer that arrives later is dropped as
        // unasked for.
        if slot().take().is_none() {
            return;
        }
        info!("hadron: no device of ours answered; replacing our leaf");
        self.unlock_succession_key(&entering.secret, Some(&entering.line));
        let storage = self.client.encryption().secret_storage();
        match self.restore_rooms().await {
            Ok(_) => match storage.open_secret_store(&entering.storage_key).await {
                Ok(store) => self.say_device_group(&store).await,
                Err(error) => warn!(?error, "hadron: could not open secret storage again"),
            },
            Err(error) => {
                warn!(?error, "hadron: could not take up our rooms with the succession key")
            }
        }
        self.lock_succession_key();
    }

    /// Ask each of our other devices to admit this one
    /// ([`SyncBody::Enter`]), with the succession key's signature over
    /// this device's id and key.
    async fn ask_in(&self, entering: &Entering) -> Result<()> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let own = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Some(key) = self.own_ed25519().await else { return Ok(()) };
        let signed = enter_signable(&me, &own, &key);
        let signature = crate::photon::identity::succession_sign(&entering.secret, &signed)
            .ok_or_else(|| mls_err("a succession key that does not sign"))?;
        self.forget_queried(&me).await;
        self.devices(std::slice::from_ref(&me)).await?;
        let devices =
            self.client.encryption().get_user_devices(&me).await.map_err(crate::Error::from)?;
        for device in devices.devices().filter(|d| d.device_id() != own && self.ours(d)) {
            let body = SyncBody::Enter { signature: signature.clone() };
            self.send_sync(&Peer::Device(device), &entering.group, body).await?;
        }
        Ok(())
    }

    /// A device of ours says the user gave it the recovery key
    /// ([`SyncBody::Enter`]). We believe it if its request is signed by
    /// the succession key our leaf is pinned to: then we admit it to our
    /// device group and send it a ticket.
    pub(crate) async fn on_enter(
        &self,
        sender: &UserId,
        device: &Peer,
        signature: String,
    ) -> Result<Ingested> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Peer::Device(peer) = device else {
            return Ok(Ingested::Dropped("not from a device".into()));
        };
        let (Some(key), true) = (peer.ed25519_key(), sender == me && self.shared_leaf()) else {
            return Ok(Ingested::Dropped("not from a device of ours".into()));
        };
        let pin = self.with_loaded(|mls| Ok(mls.pin_key())).await?;
        let pin = pin.and_then(|pin| Ed25519PublicKey::from_base64(&pin).ok());
        let signed = enter_signable(&me, peer.device_id(), &key);
        if !pin.is_some_and(|pin| crate::photon::identity::verifies(&pin, &signed, &signature)) {
            return Ok(Ingested::Dropped("not by the succession key our leaf is pinned to".into()));
        }
        let Some(group) = self.device_group().await else {
            return Ok(Ingested::Dropped("no device group to let it into".into()));
        };
        if !self.in_group(&group).await? {
            return Ok(Ingested::Dropped("not in our device group ourselves".into()));
        }
        let Some(ticket) = self.ticket(&group).await? else {
            return Ok(Ingested::Dropped("no device group to let it into".into()));
        };
        self.admit_device(peer.device_id()).await?;
        info!(device = %peer.device_id(), "hadron: let in a device that was given the recovery key");
        // It takes our rooms up from account data next: have them current.
        if let Err(error) = self.save_snapshots().await {
            warn!(?error, "hadron: could not save our rooms");
        }
        let word = admit_signable(&me, peer.device_id(), &key, &group);
        let (identity, signature) = self
            .with_loaded(|mls| {
                let signature =
                    mls.signer.sign(word.as_bytes()).map_err(|e| mls_err(format!("{e:?}")))?;
                Ok((String::from_utf8_lossy(&mls.identity).into_owned(), Base64::new(signature)))
            })
            .await?;
        let events = self.state_wires(&group).await?;
        let body = SyncBody::Entered { identity, signature, events, group: ticket };
        self.send_sync(device, &group, body).await?;
        Ok(Ingested::Accepted)
    }

    /// The answer to our [`Self::ask_in`]: a ticket for `group`. It is
    /// taken only if `group` is the device group secret storage named, and
    /// the answering device shows that it holds a leaf of ours pinned to
    /// the succession key we were given, by signing for us with that
    /// leaf's key, and that the leaf is of the line secret storage named
    /// ([`Photon::LEAF_SECRET`]): whoever holds the self-signing key can
    /// make a line and pin it to our succession key, which is public, but
    /// not one that starts at that key. We trust that device from then
    /// on, as in [`Self::on_returned`].
    // Shortcut: a device since removed still holds such a leaf (an old
    // key of the same line) and can answer with the group as it was
    // (`docs/hadron/INVARIANTS.md` S14).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn on_entered(
        &self,
        group: &RoomId,
        sender: &UserId,
        device: &Peer,
        identity: String,
        signature: Base64,
        events: Vec<crate::photon::event::PduWire>,
        ticket: crate::photon::transport::GroupTicket,
    ) -> Result<Ingested> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let own = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Peer::Device(peer) = device else {
            return Ok(Ingested::Dropped("not from a device".into()));
        };
        if sender != me {
            return Ok(Ingested::Dropped("not from a device of ours".into()));
        }
        let slot = || self.state().fermion.entering.lock().unwrap();
        let Some(entering) = slot().clone().filter(|entering| entering.group == group) else {
            return Ok(Ingested::Dropped("not the device group we asked to enter".into()));
        };
        if self.in_group(group).await? {
            return Ok(Ingested::Ignored("we are in already".into()));
        }
        let (Some(key), Some(master)) = (self.own_ed25519().await, self.master_key(&me).await?)
        else {
            return Ok(Ingested::Dropped("no keys to judge it by".into()));
        };
        let theirs: Credential = BasicCredential::new(identity.into_bytes()).into();
        let Some(leaf) = identity_of(&theirs) else {
            return Ok(Ingested::Dropped("no identity".into()));
        };
        let leaf_key = leaf.key.clone().into_inner();
        let given = crate::photon::identity::succession_public(&entering.secret);
        let word = admit_signable(&me, &own, &key, group);
        if given.is_none()
            || leaf.cert.as_ref().map(|cert| &cert.key) != Some(&entering.line)
            || leaf.pin().map(|pin| &pin.key) != given.as_ref().map(|given| &given.key)
            || super::verify_shared(&theirs, &leaf_key, &master).is_none()
            || !verifies_raw(&leaf_key, &word, signature.as_bytes())
        {
            return Ok(Ingested::Dropped(
                "not by a leaf of our line that our succession key is pinned on".into(),
            ));
        }
        // Take the request, so that we act on it once: if the timer
        // (`enter_step`) took it first, we have stopped asking.
        if slot().take().is_none() {
            return Ok(Ingested::Ignored("we stopped asking".into()));
        }
        let vouched = || self.state().fermion.vouched.lock().unwrap();
        vouched().insert(peer.device_id().to_owned());
        self.client
            .state_store()
            .set_custom_value_no_read(DEVICE_GROUP_KEY, group.as_bytes().to_vec())
            .await?;
        let taken = self.take_up_device_group(group, events, ticket).await;
        // No good (a join that fails is only logged): go on asking (and,
        // in time, replace our leaf). An answer that lets us into nothing
        // must not stop the asking, or whoever holds an old key of the
        // line could.
        if taken.is_err() || !self.in_group(group).await? {
            vouched().remove(peer.device_id());
            slot().get_or_insert(entering);
            taken?;
            return Ok(Ingested::Dropped("it let us into nothing".into()));
        }
        info!(%group, "hadron: a device of ours let this one in");
        self.restore_rooms_soon();
        Ok(Ingested::Accepted)
    }

    /// The user gave the recovery key on this device: with our succession
    /// key from `store`, take up our rooms, replacing our leaf where no
    /// device of ours gives it to us. The succession key is left unlocked
    /// if `keep` (the recovery key is about to be changed).
    ///
    /// If `store` holds no succession key (recovery was set up by a client
    /// without hadron), one is made and stored, as
    /// [`Self::store_succession_key`] does when recovery is set up.
    #[doc(hidden)]
    pub async fn recover_with(
        &self,
        store: &crate::encryption::secret_storage::SecretStore,
        keep: bool,
    ) {
        if !self.shared_leaf() {
            return;
        }
        match store.get_secret(Self::SUCCESSION_SECRET).await {
            Ok(Some(secret)) => {
                // Ask our devices first, if secret storage names their
                // device group: if one admits us, nothing changes in any
                // room. Our leaf is replaced only if none answers.
                // Shortcut: not when the recovery key is being changed
                // (`keep`): then the leaf is replaced at once, unasked.
                if keep {
                    self.state().fermion.entering.lock().unwrap().take();
                }
                let group = store.get_secret(Self::DEVICES_SECRET).await.ok().flatten();
                let group = group.and_then(|group| OwnedRoomId::try_from(group).ok());
                let wait = self.state().fermion.enter_wait_ms.load(Ordering::Relaxed);
                // (With no line named, nobody's answer could be told from
                // a thief's: there is nobody to ask.)
                let line = store.get_secret(Self::LEAF_SECRET).await.ok().flatten();
                if let (Some(group), Some(line), false, true) =
                    (group, line.clone(), keep, wait > 0)
                {
                    *self.state().fermion.entering.lock().unwrap() = Some(Entering {
                        secret,
                        storage_key: store.secret_storage_key(),
                        group,
                        line,
                        deadline: super::now_ms().saturating_add(wait),
                    });
                    self.enter_step().await;
                    let client = self.client.downgrade();
                    matrix_sdk_common::executor::spawn(async move {
                        matrix_sdk_common::sleep::sleep(std::time::Duration::from_millis(wait))
                            .await;
                        if let Some(client) = client.get() {
                            client.photon().enter_step().await;
                        }
                    });
                    return;
                }
                self.unlock_succession_key(&secret, line.as_deref());
                match self.restore_rooms().await {
                    Ok(_) => self.say_device_group(store).await,
                    Err(error) => {
                        warn!(?error, "hadron: could not take up our rooms with the succession key")
                    }
                }
                if !keep {
                    self.lock_succession_key();
                }
            }
            // Recovery was set up by a client that knows nothing of
            // hadron (or holds another ciphersuite): there is no
            // succession key, so no leaf of the user's is pinned and
            // nothing is there to replace. This device now holds the
            // master key, which is all that making one takes, so it does
            // what setting recovery up here would have done.
            Ok(None) if !keep => {
                info!("hadron: no succession key in secret storage: making one");
                self.store_succession_key(store).await;
            }
            // (The recovery key is being changed: whoever changes it
            // stores one in the new secret storage.)
            Ok(None) => debug!("hadron: no succession key in secret storage"),
            Err(error) => warn!(?error, "hadron: could not read our succession key"),
        }
    }

    /// Admit to our device group the devices of ours that the user
    /// verified from this one, each at most once a session.
    // Shortcut: local trust is taken as "verified from here"; an app that
    // sets it for another reason lets that device in.
    pub(crate) async fn admit_verified(&self) -> Result<()> {
        if !self.shared_leaf() {
            return Ok(());
        }
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let own = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Some(group) = self.device_group().await else { return Ok(()) };
        let Some(there) = self
            .with_group(&group, |g, _, _| {
                Ok(g.is_active().then(|| {
                    g.members().filter_map(|m| super::device_of(&m.credential)).collect::<Vec<_>>()
                }))
            })
            .await?
            .flatten()
        else {
            return Ok(());
        };
        let devices =
            self.client.encryption().get_user_devices(&me).await.map_err(crate::Error::from)?;
        for device in devices.devices() {
            let id = device.device_id().to_owned();
            if id == own
                || !self.ours(&device)
                || !device.is_locally_trusted()
                || there.contains(&(me.clone(), id.clone()))
                || !self.state().fermion.admitted.lock().unwrap().insert(id.clone())
            {
                continue;
            }
            self.admit_device(&id).await?;
        }
        Ok(())
    }

    /// Hold the succession key (the secret under
    /// [`Self::SUCCESSION_SECRET`]) so this device can replace a leaf of
    /// ours it was not given the key of. In memory only: call
    /// [`Self::lock_succession_key`] when the rooms have been taken up.
    ///
    /// `line` is the first key of our leaf's line as secret storage names
    /// it ([`Self::LEAF_SECRET`]). The key of our saved rooms is taken only
    /// from a leaf of that line; with none named, only from the succession
    /// key itself (`docs/hadron/INVARIANTS.md` R6).
    pub fn unlock_succession_key(&self, secret: &str, line: Option<&str>) {
        *self.state().fermion.line.lock().unwrap() = line.map(ToOwned::to_owned);
        *self.state().fermion.succession.lock().unwrap() = Some(secret.to_owned());
        // It also unwraps the key of our saved rooms: look for them again.
        self.restore_rooms_again();
    }

    /// Forget the succession key.
    pub fn lock_succession_key(&self) {
        *self.state().fermion.succession.lock().unwrap() = None;
        *self.state().fermion.line.lock().unwrap() = None;
    }

    /// If `room_id` is our device group: notice a device gone from it
    /// since our leaf's key was last changed, whoever removed it, and if
    /// this is the device of the lowest id still in it, change the key
    /// ([`Self::rekey_leaves`], on a task of its own). The devices seen
    /// are stored with the key's generation, so a device that left while
    /// we were offline is noticed too. Also sends a device new to the
    /// group the KeyPackages published for our leaf.
    pub(crate) async fn watch_devices_leave(&self, room_id: &RoomId) -> Result<()> {
        if !self.is_device_group(room_id).await {
            return Ok(());
        }
        let own = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some(Some(now)) = self
            .with_group(room_id, |group, _, _| {
                Ok(group.is_active().then(|| {
                    group
                        .members()
                        .filter_map(|m| super::device_of(&m.credential))
                        .map(|(_, device)| device)
                        .collect::<std::collections::BTreeSet<_>>()
                }))
            })
            .await?
        else {
            return Ok(());
        };
        let generation = self.with_loaded(|mls| Ok(super::generation_of(&mls.identity))).await?;
        let store = self.client.state_store();
        type Seen = (u32, std::collections::BTreeSet<OwnedDeviceId>);
        let stored: Option<Seen> = match store.get_custom_value(DEVICES_SEEN_KEY).await? {
            Some(blob) => rmp_serde::from_slice(&blob).ok(),
            None => None,
        };
        let mut seen = stored.clone().filter(|(at, _)| *at == generation).unwrap_or_default().1;
        let left = seen.iter().any(|device| !now.contains(device));
        // A device new to the group has seen nothing said in it earlier,
        // so the device of the lowest id among those already there sends
        // it the KeyPackages published for our leaf, with the key they
        // sign with. (On our first look, we count ourselves as already
        // there.)
        if stored.is_none() {
            seen.insert(own.to_owned());
        }
        let joined = now.iter().any(|device| !seen.contains(device));
        let greets = now.iter().find(|device| seen.contains(*device)).map(|d| &**d) == Some(own);
        seen.extend(now.iter().cloned());
        if stored != Some((generation, seen.clone())) {
            let blob = rmp_serde::to_vec(&(generation, seen)).map_err(mls_err)?;
            store.set_custom_value_no_read(DEVICES_SEEN_KEY, blob).await?;
        }
        if joined && greets {
            let packed = self.with_loaded(|mls| mls.held_key_packages()).await?;
            if let Err(error) = self.share_key_packages(&packed).await {
                warn!(?error, "hadron: could not give a new device of ours our key packages");
            }
        }
        if left && now.first().map(|lowest| &**lowest) == Some(own) {
            self.rekey_leaves_later();
        }
        Ok(())
    }

    /// Admit another device of ours to our device group, where it is given
    /// our leaf in every room: sign for it and leave the signature where
    /// it will look ([`Admit`]). For the app to call when the user has
    /// verified `device` from this one, and only then.
    // Shortcut: the new device picks it up on its next `restore_rooms`;
    // send it to the device directly if that is too slow.
    pub async fn admit_device(&self, device: &DeviceId) -> Result<()> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        if Some(device) == self.client.device_id() {
            return Err(mls_err("a device does not let itself in"));
        }
        self.ensure_device_group().await?;
        let group = self.device_group().await.ok_or_else(|| mls_err("no device group"))?;
        let key = self
            .client
            .encryption()
            .get_device(me, device)
            .await
            .map_err(crate::Error::from)?
            .filter(|d| self.ours(d))
            .and_then(|d| d.ed25519_key())
            .ok_or_else(|| mls_err("no such device of ours"))?;
        let admit =
            Admit { signatures: self.sign(&admit_signable(me, device, &key, &group)).await? };
        let content = Raw::new(&admit).map_err(crate::Error::from)?.cast_unchecked();
        let event_type = format!("{ADMIT_TYPE_PREFIX}{device}");
        self.saved_put(event_type.into(), content).await?;
        info!(%device, "hadron: admitted a device of ours");
        Ok(())
    }

    /// The [`Admit`] that lets this device into the device group `group`,
    /// if there is one yet: signed for that group by a device of ours that
    /// this one trusts. (So we join the group that device is in, not
    /// whichever the saved device group points at: anyone holding the
    /// self-signing key can write that.) A trusted device is one the user
    /// verified from here, or one that proved it holds our leaf under a
    /// line our succession key vouches for (`on_returned`, `on_entered`).
    /// See `docs/hadron/INVARIANTS.md` S10.
    pub(crate) async fn own_admit(&self, group: &RoomId) -> Result<Option<Admit>> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some(key) = self.own_ed25519().await else { return Ok(None) };
        let signed = admit_signable(me, device, &key, group);
        let event_type = format!("{ADMIT_TYPE_PREFIX}{device}");
        let left = self.saved_get(event_type.into()).await?;
        let Some(mut admit) = left.and_then(|raw| raw.deserialize_as_unchecked::<Admit>().ok())
        else {
            return Ok(None);
        };
        let mut verified = BTreeMap::new();
        for (id, signature) in admit.signatures.remove(me).unwrap_or_default() {
            let by = self.client.encryption().get_device(me, id.key_name()).await;
            let vouched = self.state().fermion.vouched.lock().unwrap().contains(id.key_name());
            if by.ok().flatten().is_some_and(|by| {
                (by.is_locally_trusted() || vouched)
                    && by.ed25519_key().is_some_and(|key| {
                        crate::photon::identity::verifies(&key, &signed, &signature)
                    })
            }) {
                verified.insert(id, signature);
            }
        }
        if verified.is_empty() {
            return Ok(None);
        }
        Ok(Some(Admit { signatures: BTreeMap::from([(me.to_owned(), verified)]) }))
    }

    /// Whether a device in our own list is one we talk to: cross-signed
    /// by our self-signing key, where that is required (MSC4153).
    fn ours(&self, device: &crate::encryption::identities::Device) -> bool {
        !self.require_cross_signed() || device.is_cross_signed_by_owner()
    }

    /// This device's ed25519 key.
    async fn own_ed25519(&self) -> Option<Ed25519PublicKey> {
        let key = self.client.encryption().ed25519_key().await?;
        Ed25519PublicKey::from_base64(&key).ok()
    }

    /// Our leaf in `room_id` was replaced by a device of ours we share no
    /// device group with (a recovery with nobody to ask): ask our devices
    /// to let us into theirs. The one that replaced the leaf does so once
    /// the user has verified this device from it ([`Self::on_return`]).
    // Shortcut: to every device of ours (the others drop it).
    pub(crate) async fn ask_back_in(&self, room_id: &RoomId) -> Result<()> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let own = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        // The device that replaced our leaf logged in only recently:
        // fetch our device list again.
        self.forget_queried(&me).await;
        self.devices(std::slice::from_ref(&me)).await?;
        let devices =
            self.client.encryption().get_user_devices(&me).await.map_err(crate::Error::from)?;
        debug!(%room_id, "hadron: asking our devices to let us back in");
        for device in devices.devices().filter(|d| d.device_id() != own && self.ours(d)) {
            self.send_sync(&Peer::Device(device), room_id, SyncBody::Return).await?;
        }
        Ok(())
    }

    /// Ask again to be let back in, for every room whose leaf is ours and
    /// held by a device of ours that has not given it to us: the first
    /// asking may have gone before we knew of that device, or been lost.
    // Shortcut: every resync, for as long as it lasts (until the user
    // verifies us from that device), and also by a device that is simply
    // new.
    pub(crate) async fn ask_back_in_again(&self) -> Result<()> {
        if !self.shared_leaf() {
            return Ok(());
        }
        let mut asked = false;
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            let room_id = room.room_id();
            if self.shared_in(room_id).await && !self.in_group(room_id).await? {
                self.ask_leaf(room_id).await?;
                // It is the same for every room: send it once.
                if !std::mem::replace(&mut asked, true) {
                    self.ask_back_in(room_id).await?;
                }
            }
        }
        Ok(())
    }

    /// Test access: [`Self::ask_back_in`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn ask_back_in_for_testing(&self, room_id: &RoomId) {
        self.ask_back_in(room_id).await.unwrap();
    }

    /// A device of ours asks to be let into our device group
    /// ([`SyncBody::Return`]: we replaced the leaf it held, by a recovery
    /// with nobody to ask). It is let in only if the user verified it from
    /// this device: we admit it and send it a ticket, signed with the
    /// leaf's current key, by which it recognises us. Holding a key we
    /// replaced proves nothing: a device removed before the recovery may
    /// hold one (rooms are moved to a new key one by one, and the server
    /// can roll a saved room back, R8). See `docs/hadron/INVARIANTS.md`
    /// S11.
    // Shortcut: local trust is taken as "verified from here", as in
    // `admit_verified`.
    pub(crate) async fn on_return(&self, sender: &UserId, device: &Peer) -> Result<Ingested> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Peer::Device(peer) = device else {
            return Ok(Ingested::Dropped("not from a device".into()));
        };
        let (Some(key), true) = (peer.ed25519_key(), sender == me && self.shared_leaf()) else {
            return Ok(Ingested::Dropped("not from a device of ours".into()));
        };
        if !self.ours(peer) || !peer.is_locally_trusted() {
            return Ok(Ingested::Dropped("not a device the user verified from here".into()));
        }
        let Some(group) = self.device_group().await else {
            return Ok(Ingested::Dropped("no device group to let it into".into()));
        };
        let Some(ticket) = self.ticket(&group).await? else {
            return Ok(Ingested::Dropped("no device group to let it into".into()));
        };
        self.admit_device(peer.device_id()).await?;
        let word = admit_signable(&me, peer.device_id(), &key, &group);
        let (identity, signature) = self
            .with_loaded(|mls| {
                let signature =
                    mls.signer.sign(word.as_bytes()).map_err(|e| mls_err(format!("{e:?}")))?;
                Ok((String::from_utf8_lossy(&mls.identity).into_owned(), Base64::new(signature)))
            })
            .await?;
        info!(device = %peer.device_id(), "hadron: let a device that held our leaf back in");
        let events = self.state_wires(&group).await?;
        let body = SyncBody::Returned { identity, signature, events, group: ticket };
        self.send_sync(device, &group, body).await?;
        Ok(Ingested::Accepted)
    }

    /// The answer to our [`Self::ask_back_in`]: a ticket for `group`, the
    /// device group of a device that holds our leaf under a line ours
    /// gives way to by recovery (so our succession key vouched for it, and
    /// it is the user's), and that signed for us with that leaf's key. We
    /// trust that device from then on and join its group.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn on_returned(
        &self,
        group: &RoomId,
        sender: &UserId,
        device: &Peer,
        identity: String,
        signature: Base64,
        events: Vec<crate::photon::event::PduWire>,
        ticket: crate::photon::transport::GroupTicket,
    ) -> Result<Ingested> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let own = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Peer::Device(peer) = device else {
            return Ok(Ingested::Dropped("not from a device".into()));
        };
        if sender != me || !self.shared_leaf() {
            return Ok(Ingested::Dropped("not from a device of ours".into()));
        }
        let (Some(key), Some(master)) = (self.own_ed25519().await, self.master_key(&me).await?)
        else {
            return Ok(Ingested::Dropped("no keys to judge it by".into()));
        };
        let theirs: Credential = BasicCredential::new(identity.into_bytes()).into();
        let Some(leaf_key) = identity_of(&theirs).map(|i| i.key.into_inner()) else {
            return Ok(Ingested::Dropped("no identity".into()));
        };
        let ours = self.with_loaded(|mls| Ok(mls.identity.clone())).await?;
        let ours: Credential = BasicCredential::new(ours).into();
        // A leaf with no pin gives way to any succession key (`recovers`):
        // that is for a user who never set recovery up. A device in no
        // device group yet makes its leaves with no pin whatever its user
        // set up, and there the master key alone would lead it into a
        // group of its holder's making. So it takes this only from a line
        // the succession key it was given vouched for.
        if identity_of(&ours).is_none_or(|ours| ours.pin().is_none()) {
            let settled = match self.device_group().await {
                Some(ours) => self.in_group(&ours).await?,
                None => false,
            };
            let given =
                self.state().fermion.entering.lock().unwrap().clone().and_then(|entering| {
                    crate::photon::identity::succession_public(&entering.secret)
                });
            let by = identity_of(&theirs).and_then(|theirs| theirs.succession_key);
            if !settled && (given.is_none() || given.map(|k| k.key) != by.map(|k| k.key)) {
                return Ok(Ingested::Dropped("not by our succession key".into()));
            }
        }
        let word = admit_signable(&me, &own, &key, group);
        if identity_of(&ours).is_some_and(|i| i.key.as_bytes() == leaf_key)
            || !super::recovered(&ours, &theirs)
            || super::verify_shared(&theirs, &leaf_key, &master).is_none()
            || !verifies_raw(&leaf_key, &word, signature.as_bytes())
        {
            return Ok(Ingested::Dropped("not by a leaf ours gives way to".into()));
        }
        self.state().fermion.vouched.lock().unwrap().insert(peer.device_id().to_owned());
        info!(%group, device = %peer.device_id(), "hadron: let back in after a recovery");
        self.client
            .state_store()
            .set_custom_value_no_read(DEVICE_GROUP_KEY, group.as_bytes().to_vec())
            .await?;
        if let Err(error) = self.take_up_device_group(group, events, ticket).await {
            self.state().fermion.vouched.lock().unwrap().remove(peer.device_id());
            return Err(error);
        }
        // Ask for our leaf in each room: the other device holds it.
        for room in self.client.joined_rooms() {
            let room_id = room.room_id();
            if self.shared_in(room_id).await && !self.in_group(room_id).await? {
                self.ask_leaf(room_id).await?;
            }
        }
        Ok(Ingested::Accepted)
    }

    /// Our device group, if this device knows of one. Of the device groups
    /// it holds, it prefers one whose MLS group it is in over one it is
    /// not (anyone can send us a room), then the one it was last admitted
    /// to by a device holding our leaf (`DEVICE_GROUP_KEY`), then the
    /// lowest room id.
    pub(crate) async fn device_group(&self) -> Option<OwnedRoomId> {
        let last = self.client.state_store().get_custom_value(DEVICE_GROUP_KEY).await;
        let last = last.ok().flatten();
        let mut found = None;
        for room in self.client.joined_rooms() {
            let room_id = room.room_id();
            if !self.is_device_group(room_id).await {
                continue;
            }
            let outside = !self.in_group(room_id).await.unwrap_or(false);
            let other = last.as_deref() != Some(room_id.as_bytes());
            let rank = (outside, other, room_id.to_owned());
            if found.as_ref().is_none_or(|lowest| rank < *lowest) {
                found = Some(rank);
            }
        }
        found.map(|(.., room_id)| room_id)
    }

    /// Test access: the first key of our leaf's line.
    #[cfg(any(test, feature = "testing"))]
    pub async fn line_for_testing(&self) -> Option<String> {
        self.with_loaded(|mls| Ok(mls.line_key())).await.ok().flatten()
    }

    /// Debugging: the room whose group holds our user's devices, for a
    /// playground to draw beside the rooms'.
    pub async fn export_device_group(&self) -> Option<OwnedRoomId> {
        self.device_group().await
    }

    /// Test access: [`Self::device_group`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn device_group_for_testing(&self) -> Option<OwnedRoomId> {
        self.device_group().await
    }

    /// Make our device group if this device knows of none. Called once the
    /// account's saved rooms have been looked through, and before saving
    /// them. None is made while one is saved that we have not been
    /// admitted to, unless the succession key is unlocked: a recovery with
    /// no device to say which device group is ours starts one, and the
    /// devices that held the leaf it replaces are admitted to it as the
    /// user verifies them ([`Self::on_return`]). Returns whether one was made.
    // Shortcut: a device that is only out of its device group for a while
    // (its branch lost) and has the succession key unlocked starts one too.
    pub(crate) async fn ensure_device_group(&self) -> Result<bool> {
        if !self.shared_leaf() {
            return Ok(false);
        }
        // A transport that carries rooms has no leaf for devices to share.
        #[cfg(feature = "experimental-portable")]
        if self.carrier().is_some() {
            return Ok(false);
        }
        let found = self.device_group().await;
        let recovering = self.state().fermion.succession.lock().unwrap().is_some();
        let make = match &found {
            Some(group) => recovering && !self.in_group(group).await?,
            None => recovering || !self.device_group_is_saved().await?,
        };
        if make {
            let room_id = self.create_room_as(None, false, true, false).await?;
            info!(%room_id, "hadron: made our device group");
        }
        Ok(make)
    }

    /// Send `body` about `room_id`'s leaf to our other devices, in our
    /// device group. Returns whether there are any to hear it.
    async fn tell_devices(&self, room_id: &RoomId, body: LeafBody) -> Result<bool> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let Some(group) = self.device_group().await else { return Ok(false) };
        // Every leaf of the epoch can read this, so every one must be a
        // device we accept (a commit we refused still leaves an epoch
        // behind).
        let Some(wanted) = self.wanted_devices(&group).await? else { return Ok(false) };
        let others = self
            .with_group(&group, |g, _, _| {
                Ok(g.is_active()
                    && g.members().count() > 1
                    && g.members().all(|m| wanted.bound(&m.credential, &m.signature_key).is_some()))
            })
            .await?
            .unwrap_or(false);
        if !others {
            return Ok(false);
        }
        let content = LeafContent { room_id: room_id.to_owned(), body };
        let plaintext = Raw::new(&content).map_err(crate::Error::from)?.cast_unchecked();
        self.fan_out_payload(&[me], &group, LEAF_TYPE, plaintext, false).await?;
        Ok(true)
    }

    /// Whether `device` of ours is in our device group in the epoch we
    /// hold: a device of the user's admitted it (`admitted`). Signing it
    /// with the self-signing key is not enough to be told anything.
    pub(crate) async fn in_device_group(&self, device: &DeviceId) -> Result<bool> {
        let Some(me) = self.client.user_id() else { return Ok(false) };
        let Some(group) = self.device_group().await else { return Ok(false) };
        Ok(self
            .with_group(&group, |g, _, _| {
                Ok(g.members()
                    .filter_map(|m| super::device_of(&m.credential))
                    .any(|(user, id)| user == me && id == device))
            })
            .await?
            .unwrap_or(false))
    }

    /// A message in our device group. MLS has authenticated which leaf
    /// sent it; we act on it only if that leaf is a device of ours that
    /// our self-signing key signed (`wanted_devices`) and that is in the
    /// group in the epoch we are on.
    pub(crate) async fn on_devices(
        &self,
        group: &RoomId,
        sender: &UserId,
        device: &DeviceId,
        content: LeafContent,
    ) -> Result<Ingested> {
        // Only the device group we use: one we were in before a recovery
        // may still hold a device that left.
        if Some(sender) != self.client.user_id()
            || self.device_group().await.as_deref() != Some(group)
        {
            return Ok(Ingested::Dropped("not from our device group".into()));
        }
        // A commit we refused leaves an epoch its leaves can still speak in.
        let vetted = self
            .wanted_devices(group)
            .await?
            .is_some_and(|w| w.devices.contains_key(&(sender.to_owned(), device.to_owned())));
        if !vetted {
            return Ok(Ingested::Dropped("not a device of ours we take".into()));
        }
        // And only a device in the group as we hold it: one that committed
        // itself in without being admitted (`admitted`) is in an epoch we
        // refused, where it can still speak, and our self-signing key
        // signed it if it holds that key.
        if !self.in_device_group(device).await? {
            return Ok(Ingested::Dropped("not a device in our device group".into()));
        }
        let room_id = &*content.room_id;
        if let LeafBody::Packages { packages } = content.body {
            return self.on_key_packages(packages).await;
        }
        if !self.shared_in(room_id).await {
            return Ok(Ingested::Dropped("not a room with a leaf to share".into()));
        }
        match content.body {
            LeafBody::Get => self.on_get_leaf(room_id, device).await,
            LeafBody::State { leaf } => self.on_leaf(room_id, device, leaf).await,
            LeafBody::Key { key, signer } => self.on_leaf_key(room_id, &key, signer).await,
            LeafBody::Packages { .. } => unreachable!("handled above"),
        }
    }

    /// Ask our other devices for our leaf's state in the room's group.
    /// Whether there was anyone to ask.
    pub(crate) async fn ask_leaf(&self, room_id: &RoomId) -> Result<bool> {
        if !self.shared_in(room_id).await {
            return Ok(false);
        }
        self.state().fermion.leaf_asked.lock().await.insert(room_id.to_owned(), Instant::now());
        let asked = self.tell_devices(room_id, LeafBody::Get).await?;
        if asked {
            debug!(%room_id, "hadron: asked our devices for our leaf");
        } else {
            self.state().fermion.leaf_asked.lock().await.remove(room_id);
        }
        Ok(asked)
    }

    /// When we last asked our devices for the room's leaf, if we are still
    /// waiting.
    pub(crate) async fn leaf_asked(&self, room_id: &RoomId) -> Option<Instant> {
        self.state().fermion.leaf_asked.lock().await.get(room_id).copied()
    }

    /// A device of ours asked for our leaf's state: send the winning
    /// epoch's storage rows.
    // Shortcut: answered to the whole device group (16 devices at most);
    // the ones that did not ask drop it.
    async fn on_get_leaf(&self, room_id: &RoomId, device: &DeviceId) -> Result<Ingested> {
        let Some(held) = self.epochs(room_id).await? else {
            return Ok(Ingested::Dropped("no group to give".into()));
        };
        let epoch = held.winner().clone();
        let active = self.with_group_at(room_id, &epoch, |g, _, _| Ok(g.is_active())).await?;
        let (Some(true), Some(name), Some(author)) =
            (active, held.name_of(&epoch), held.author_of(&epoch))
        else {
            return Ok(Ingested::Dropped("no group to give".into()));
        };
        let Some(signer) = self
            .with_loaded(|mls| {
                let group = mls.groups.get(room_id);
                Ok(group.and_then(|group| mls.leaf_key_of(group)).map(rmp_serde::to_vec))
            })
            .await?
        else {
            return Ok(Ingested::Dropped("no key of our leaf's to give".into()));
        };
        let signer = signer.map_err(mls_err)?;
        let rows = self.with_loaded(|mls| Ok(mls.provider.storage.export_epoch(&epoch))).await?;
        let rows = rmp_serde::to_vec(&(rows, &held.rulings, signer)).map_err(mls_err)?;
        let leaf = LeafState {
            epoch: Base64::new(epoch.0.clone()),
            name: name.to_owned(),
            author,
            opened_by: held.opened_by(&epoch).cloned(),
            rows: self.pack(&rows).await?,
        };
        info!(%room_id, to = %device, bytes = rows.len(), "hadron: handing our leaf to a device of ours");
        self.tell_devices(room_id, LeafBody::State { leaf }).await?;
        Ok(Ingested::Accepted)
    }

    /// Our leaf's state, from a device of ours we asked: take the room's
    /// group up from it. The tree is checked like a Welcome's, and our
    /// leaf in it must be our user's and signed by the key we were given.
    async fn on_leaf(
        &self,
        room_id: &RoomId,
        device: &DeviceId,
        leaf: LeafState,
    ) -> Result<Ingested> {
        if self.leaf_asked(room_id).await.is_none() {
            return Ok(Ingested::Ignored("a leaf we did not ask for".into()));
        }
        // We went in by an external commit meanwhile: ours is the newer.
        if self.in_group(room_id).await? {
            self.state().fermion.leaf_asked.lock().await.remove(room_id);
            return Ok(Ingested::Ignored("we hold the room's group by now".into()));
        }
        let epoch = DmlsEpoch(leaf.epoch.into_inner());
        if self.epochs(room_id).await?.is_some_and(|held| held.holds(&epoch)) {
            return Ok(Ingested::Ignored("we hold that epoch by now".into()));
        }
        let Some(wanted) = self.wanted_devices(room_id).await? else {
            return Ok(Ingested::Dropped("no room".into()));
        };
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let device_id =
            self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        type Given = (Vec<(Vec<u8>, Vec<u8>)>, Vec<super::Ruled>, Vec<u8>);
        let (rows, rulings, signer): Given =
            rmp_serde::from_slice(&self.unpack(leaf.rows).await?).map_err(mls_err)?;
        let signer: openmls_basic_credential::SignatureKeyPair =
            rmp_serde::from_slice(&signer).map_err(mls_err)?;
        let taken = self
            .with_loaded(|mls| {
                mls.drop_group(room_id);
                mls.provider.storage.import_epoch(&epoch, rows);
                let storage = mls.provider.storage.storage_provider_for_epoch(epoch.clone());
                let group = DmlsGroup::load_for_epoch(&storage, epoch.clone(), &group_id(room_id))
                    .filter(|group| {
                        group.derive_epoch_id(mls.provider.crypto()).ok().as_ref() == Some(&epoch)
                            && group.own_leaf_node().is_some_and(|leaf| {
                                leaf.signature_key().as_slice() == signer.public()
                                    && super::device_of(leaf.credential())
                                        .is_some_and(|(user, _)| user == me)
                            })
                            && group
                                .members()
                                .all(|m| wanted.accepts_in_tree(&m.credential, &m.signature_key))
                    });
                let Some(group) = group else {
                    let _ = storage.delete_epoch_data();
                    return Ok(false);
                };
                let identity = group
                    .own_leaf_node()
                    .and_then(|leaf| BasicCredential::try_from(leaf.credential().clone()).ok())
                    .and_then(|basic| own_identity(basic.identity(), &device_id))
                    .unwrap_or_default();
                mls.adopt_leaf_key(signer, identity);
                mls.track(room_id, group, &leaf.author, &leaf.name, leaf.opened_by.as_deref())?;
                // Shortcut: the rulings are taken unverified, from a device
                // that proved it is ours; they only say which commits not
                // to wait for.
                mls.epochs.get_mut(room_id).expect("just tracked").rulings = rulings;
                Ok(true)
            })
            .await?;
        if !taken {
            return Ok(Ingested::Dropped("not our leaf in the room's group".into()));
        }
        self.state().fermion.leaf_asked.lock().await.remove(room_id);
        info!(%room_id, from = %device, "hadron: took up our leaf from a device of ours");
        self.catch_up(room_id).await?;
        self.retry_future_later(room_id);
        Ok(Ingested::Accepted)
    }

    /// A device of ours committed: our leaf's new private key, with which
    /// its commit can be followed.
    async fn on_leaf_key(
        &self,
        room_id: &RoomId,
        key: &Base64,
        signer: Option<Base64>,
    ) -> Result<Ingested> {
        let device_id =
            self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let grace_ms = self.key_package_grace_ms();
        let moved = self
            .with_loaded(|mls| {
                let mut moved = false;
                if let Some(signer) = signer {
                    type Signer = (openmls_basic_credential::SignatureKeyPair, Vec<u8>);
                    let (signer, identity): Signer =
                        rmp_serde::from_slice(signer.as_bytes()).map_err(mls_err)?;
                    let identity = own_identity(&identity, &device_id)
                        .ok_or_else(|| mls_err("not a leaf's identity"))?;
                    moved = mls.adopt_leaf_key(signer, identity);
                    if moved {
                        mls.retire_key_packages(grace_ms);
                    }
                }
                DmlsGroup::import_leaf_key(&mls.provider, key.as_bytes()).map_err(mls_err)?;
                Ok(moved)
            })
            .await?;
        if moved {
            self.republish_key_packages();
        }
        self.catch_up(room_id).await?;
        self.retry_future_later(room_id);
        Ok(Ingested::Accepted)
    }

    /// Tell our other devices our leaf's new private key, after a commit
    /// of ours.
    pub(crate) async fn share_leaf_key(
        &self,
        room_id: &RoomId,
        key: Vec<u8>,
        signer: Option<Vec<u8>>,
    ) -> Result<()> {
        let body = LeafBody::Key { key: Base64::new(key), signer: signer.map(Base64::new) };
        self.tell_devices(room_id, body).await?;
        Ok(())
    }

    /// Give our other devices the private halves of KeyPackages we published
    /// for our leaf (`packed`, see [`LeafBody::Packages`]).
    // Shortcut: said to the whole device group, also when it is for one
    // device that just joined (`watch_devices_leave`); the rest hold them.
    pub(crate) async fn share_key_packages(&self, packed: &[u8]) -> Result<()> {
        let Some(group) = self.device_group().await else { return Ok(()) };
        let body = LeafBody::Packages { packages: self.pack(packed).await? };
        self.tell_devices(&group, body).await?;
        Ok(())
    }

    /// A device of ours published KeyPackages for our leaf: keep their
    /// private halves, and the key their leaves sign with.
    // Shortcut: a one-time package is deleted by the device that opens its
    // Welcome only; the others keep the private half until it expires
    // (twelve weeks), a fallback's for its whole year whatever replaces it.
    async fn on_key_packages(&self, packages: Blob) -> Result<Ingested> {
        use openmls::prelude::KeyPackageBundle;
        use openmls_traits::storage::StorageProvider as _;
        type Signer = (openmls_basic_credential::SignatureKeyPair, Vec<u8>);
        let packed = self.unpack(packages).await?;
        let (bundles, (signer, identity)): (Vec<(KeyPackageBundle, u64)>, Signer) =
            rmp_serde::from_slice(&packed).map_err(mls_err)?;
        let device_id =
            self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let grace_ms = self.key_package_grace_ms();
        let count = bundles.len();
        let mut moved = false;
        self.with_loaded(|mls| {
            let identity = own_identity(&identity, &device_id)
                .ok_or_else(|| mls_err("not a leaf's identity"))?;
            // A key new to us (its packages came before its commit did):
            // the ones we held are the old key's.
            if mls.adopt_leaf_key(signer, identity) {
                mls.retire_key_packages(grace_ms);
                moved = true;
            }
            for (bundle, lifetime) in bundles {
                let id = bundle.key_package().hash_ref(mls.provider.crypto()).map_err(mls_err)?;
                if mls.tracks_key_package(&id) {
                    continue;
                }
                mls.provider.storage.write_key_package(&id, &bundle).map_err(mls_err)?;
                mls.track_key_package(id, false, lifetime.saturating_mul(1000), grace_ms);
            }
            Ok(())
        })
        .await?;
        debug!(count, "hadron: took key packages from a device of ours");
        if moved {
            self.republish_key_packages();
        }
        // The leaf's key also gives the key of our saved rooms: look for
        // them.
        self.restore_rooms_soon();
        Ok(Ingested::Accepted)
    }

    /// Whether we hold the room's group with no slot to send from.
    pub(crate) async fn listening(&self, room_id: &RoomId) -> Result<bool> {
        Ok(self
            .with_group(room_id, |g, _, _| Ok(g.configuration().sibling_slot() == Some(LISTEN)))
            .await?
            .unwrap_or(false))
    }

    /// Called before we send. A device that took the leaf up from another
    /// of ours only listens until a commit of the leaf gives it a slot, so
    /// it commits. A device that holds no group (no device of ours
    /// answered) joins by an external commit on the ticket it has,
    /// replacing the leaf: the user acted, and the room has to hear of it
    /// (`docs/hadron/VIRTUAL_CLIENTS.md` §4).
    pub(crate) async fn ensure_slot(&self, room_id: &RoomId) -> Result<()> {
        if !self.shared_in(room_id).await {
            return Ok(());
        }
        if !self.in_group(room_id).await?
            && self.client.get_room(room_id).map(|room| room.state())
                == Some(crate::RoomState::Joined)
            && let Some(ticket) = self.stored_ticket(room_id).await?
        {
            info!(%room_id, "hadron: no device of ours gave us our leaf; replacing it");
            self.rejoin(room_id, ticket).await;
            // The ticket is kept if the join failed (for example, the
            // succession key was not unlocked), for the next send to try
            // again with.
            if self.in_group(room_id).await? {
                self.state().fermion.leaf_asked.lock().await.remove(room_id);
                let _ = self
                    .client
                    .state_store()
                    .remove_custom_value(&super::hadron::ticket_key(room_id))
                    .await;
            }
        }
        // One at a time: a second send that found us listening while the
        // first's commit was on its way would commit again.
        let _one_at_a_time = self.state().fermion.slot_taking.lock().await;
        if self.listening(room_id).await? {
            debug!(%room_id, "hadron: taking a slot in our leaf");
            self.rotate_leaf(room_id).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ruma::{device_id, user_id};
    use vodozemac::Ed25519SecretKey;

    use super::*;

    #[test]
    fn a_device_is_let_in_by_a_sibling_there() {
        let user = user_id!("@bob:example.org");
        let (new, old) = (device_id!("NEW"), device_id!("OLD"));
        let (new_key, old_key) = (Ed25519SecretKey::new(), Ed25519SecretKey::new());
        let key = new_key.public_key();
        let group = ruma::room_id!("!devices:example.org");
        let signed = admit_signable(user, new, &key, group);
        let by = |device: &DeviceId, key: &Ed25519SecretKey| Admit {
            signatures: BTreeMap::from([(
                user.to_owned(),
                BTreeMap::from([(
                    ruma::DeviceKeyId::from_parts(ruma::DeviceKeyAlgorithm::Ed25519, device),
                    key.sign(signed.as_bytes()).to_base64(),
                )]),
            )]),
        };
        let there = |device: &DeviceId| (device == old).then(|| old_key.public_key());
        let nobody = |_: &DeviceId| None;
        // A device with a leaf in the group signed for it.
        assert!(admitted(&by(old, &old_key), user, new, &key, group, there));
        // Not one that has none (it left, or never was), nor itself, nor
        // for another device or key.
        assert!(!admitted(&by(old, &old_key), user, new, &key, group, nobody));
        let itself = |device: &DeviceId| (device == new).then_some(key);
        assert!(!admitted(&by(new, &new_key), user, new, &key, group, itself));
        assert!(!admitted(&by(old, &old_key), user, old, &key, group, there));
        assert!(!admitted(&by(old, &new_key), user, new, &key, group, there));
        // Nor into another group than the one it signed for.
        let other = ruma::room_id!("!other:example.org");
        assert!(!admitted(&by(old, &old_key), user, new, &key, other, there));
    }
}
