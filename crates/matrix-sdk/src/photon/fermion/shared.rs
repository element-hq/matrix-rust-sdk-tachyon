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
// Shortcut: the room shows in the room list like any other; filter rooms
// of `DEVICES_TYPE` in the client.
// Shortcut: first devices starting at once each make a device group and the
// lowest room id is used; a device in only the other is not heard.

use std::collections::BTreeMap;

use openmls::{
    group::dmls::{LISTEN, SLOTS, dmls_group::DmlsGroup},
    prelude::{BasicCredential, Credential},
};
use ruma::{DeviceId, OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, UserId};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use vodozemac::Ed25519PublicKey;

use super::{Identity, Provider, mls_err};
use crate::photon::{Photon, Result};

/// The room type of a user's device group.
pub(crate) const DEVICES_TYPE: &str = "io.element.hadron.devices";

/// The account data event type under which a device's [`Admit`] is left
/// for it: this prefix, then its device id. Not sealed: it is a signature
/// over public values.
const ADMIT_TYPE_PREFIX: &str = "org.matrix.experimental.hadron.admit.";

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

impl Photon {

    /// Where a user's devices share a leaf: fail unless our leaf's line
    /// names a succession key (the user set recovery up). Until it does,
    /// our leaf goes into no room and no KeyPackage is published for it.
    /// Members accept no leaf without one ([`super::verify_shared`]), so
    /// every leaf has one key that can replace it, and the cross-signing
    /// keys never can (`docs/hadron/INVARIANTS.md` S6).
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
            let said = self
                .with_dag(room.room_id(), |dag| {
                    // Only what they said themselves, not what another
                    // invite says of them.
                    Ok(dag.delegated(member)?.and(crate::photon::identity::leaf_said(dag, member)?))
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
            for said in said.into_iter().chain(held) {
                if known.as_ref().is_none_or(|known| super::leaf_follows(known, &said)) {
                    known = Some(said);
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
        self.with_loaded(|mls| {
            mls.adopt_leaf_key(signer, identity);
            Ok(())
        })
        .await?;
        info!("hadron: pinning our leaf to a new succession key");
        self.rotate_leaves().await?;
        // A recovery is judged against our member event at its position
        // in the DAG (`RoomDag::authentic`). So each room, and each room
        // as saved, has to hold a member event of ours naming the new
        // succession key before the secret is of any use.
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            if let Err(error) = self.refresh_inbox(room.room_id()).await {
                warn!(room_id = %room.room_id(), ?error, "hadron: could not say our leaf's new key");
            }
        }
        if let Err(error) = self.save_snapshots().await {
            warn!(?error, "hadron: could not save our rooms under the new succession key");
        }
        Ok(secret)
    }

    /// Hold the succession key (the secret under
    /// [`Self::SUCCESSION_SECRET`]) so this device can replace a leaf of
    /// ours it was not given the key of. In memory only: call
    /// [`Self::lock_succession_key`] when the rooms have been taken up.
    pub fn unlock_succession_key(&self, secret: &str) {
        *self.state().fermion.succession.lock().unwrap() = Some(secret.to_owned());
        // It also unwraps the key of our saved rooms: look for them again.
        self.restore_rooms_again();
    }

    /// Forget the succession key.
    pub fn lock_succession_key(&self) {
        *self.state().fermion.succession.lock().unwrap() = None;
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
        let left = self.client.account().fetch_account_data(event_type.into()).await?;
        let Some(mut admit) = left.and_then(|raw| raw.deserialize_as_unchecked::<Admit>().ok())
        else {
            return Ok(None);
        };
        let mut verified = BTreeMap::new();
        for (id, signature) in admit.signatures.remove(me).unwrap_or_default() {
            let by = self.client.encryption().get_device(me, id.key_name()).await;
            if by.ok().flatten().is_some_and(|by| {
                by.is_locally_trusted()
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

    /// This device's ed25519 key.
    async fn own_ed25519(&self) -> Option<Ed25519PublicKey> {
        let key = self.client.encryption().ed25519_key().await?;
        Ed25519PublicKey::from_base64(&key).ok()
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

    /// Make our device group if this device knows of none. Called once the
    /// account's saved rooms have been looked through, and before saving
    /// them. None is made while one is saved that we have not been
    /// admitted to, unless the succession key is unlocked: a recovery with
    /// no device to say which device group is ours starts one, and the
    /// devices that held the leaf it replaces are admitted to it as they
    /// come back ([`Self::on_return`]). Returns whether one was made.
    // Shortcut: a device that is only out of its device group for a while
    // (its branch lost) and has the succession key unlocked starts one too.
    pub(crate) async fn ensure_device_group(&self) -> Result<bool> {
        if !self.shared_leaf() {
            return Ok(false);
        }
        let found = self.device_group().await;
        let recovering = self.state().fermion.succession.lock().unwrap().is_some();
        let make = match &found {
            Some(group) => recovering && !self.in_group(group).await?,
            None => recovering || !self.device_group_is_saved().await?,
        };
        if make {
            let room_id = self.create_room_as(None, false, true).await?;
            info!(%room_id, "hadron: made our device group");
        }
        Ok(make)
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
