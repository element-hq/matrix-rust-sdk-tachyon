//! Fermion: photon rooms encrypted with MLS (RFC 9420) instead of Megolm.
//!
//! Each room has one MLS group whose leaves are the eligible devices of the
//! room's joined and invited members. There is no central Delivery Service:
//! the group is a decentralised MLS (DMLS) group, on a fork of OpenMLS that
//! keeps one storage partition per epoch and names an epoch by an exporter
//! secret. Any member may commit, and every receiver validates every commit
//! against the room's state. Concurrent commits open sibling epochs (a
//! fork), which a later commit resolves. An arbiter (a homeserver named in
//! the room's state) signs a ruling for each commit it is told of, and the
//! order of the rulings decides which branch a fork is resolved on. A room
//! may instead be sequenced for vanilla MLS: its members hold one epoch and
//! apply commits in the order of the arbiter's log. See
//! `docs/boson/DESIGN.md`.
//!
//! This module holds what every other part needs: the OpenMLS provider
//! (crypto plus the partitioned store, written back to the state store
//! after every use), this device's MLS signing key and credential, the
//! loaded groups and the epochs each room holds ([`Epochs`]: its
//! extremities, the partitions it retains, the rulings it verified), the
//! checks that bind a leaf to a Matrix device or user ([`verify_identity`],
//! [`verify_shared`]), and the group configuration.
//!
//! The submodules: [`keys`] publishes and claims KeyPackages, [`arbiter`]
//! builds commits and reports them to the arbiter, [`member`] joins from a
//! Welcome and validates and applies commits, [`transport`] carries room
//! traffic as MLS application messages, and [`blob`] packs payloads too big
//! to send inline. [`hadron`], [`shared`] and [`inbox`] add joins by
//! external commit, one leaf per user and the sealed inbox
//! (`docs/hadron/DESIGN.md`).

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

use openmls::{group::dmls::dmls_group::DmlsGroup, prelude::*};
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::DmlsMemoryStorage;
#[cfg(not(feature = "experimental-hadron-pq"))]
use openmls_rust_crypto::RustCrypto;
use openmls_traits::{
    OpenMlsProvider,
    dmls_traits::{DmlsEpoch, DmlsStorageProvider, OpenDmlsProvider},
    types::SignatureScheme,
};
use ruma::{
    DeviceId, EventId, OwnedDeviceId, OwnedEventId, OwnedRoomId, OwnedServerName, OwnedUserId,
    RoomId, UserId,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::warn;

use super::{Error, Photon, Result};

/// A name for something an account keeps or publishes on its server by
/// name (KeyPackages, account data, secrets): `head` then `tail`, with the
/// ciphersuite between them where it is not the first one. A build speaks
/// one ciphersuite and what it keeps is of no use to a build of another, so
/// each has its own names and neither is ever handed the other's.
#[cfg(not(feature = "experimental-hadron-pq"))]
macro_rules! suite_name {
    ($head:literal, $tail:literal) => {
        concat!($head, $tail)
    };
}
#[cfg(feature = "experimental-hadron-pq")]
macro_rules! suite_name {
    ($head:literal, $tail:literal) => {
        concat!($head, ".xwing", $tail)
    };
}
pub(crate) use suite_name;

/// The one ciphersuite fermion speaks.
#[cfg(not(feature = "experimental-hadron-pq"))]
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// X-Wing: ML-KEM-768 with X25519 for key agreement. Signatures stay
/// Ed25519, so this guards past traffic against a later quantum computer,
/// not authentication against a present one.
#[cfg(feature = "experimental-hadron-pq")]
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;

/// OpenMLS's own count of past epochs kept inside a group state. Zero: under
/// DMLS a past epoch is a retained partition, and a copy of its message
/// secrets carried into every later partition would outlive the deletion of
/// that partition.
const PAST_EPOCHS: usize = 0;

/// How long a partition is kept after its epoch leaves the extremity set,
/// for traffic that arrives late. A wall-clock bound, not one that waits
/// for every member to move on: one silent device must not make everyone
/// keep old secrets.
const RETIRE_MS: u64 = 60 * 60 * 1000;

/// How many applied commit events a room remembers, so each DAG walk after
/// an acceptance (or a repair, or the Welcome that carries one) moves the
/// group once per commit.
pub(crate) const APPLIED: usize = 256;

/// State store custom values: the MLS store's row index and the epochs each
/// room holds (one value), its rows (one value each, keyed by partition and
/// key, see [`row_key`]), and our signing key.
const INDEX_KEY: &[u8] = b"fermion/mls";
const SIGNER_KEY: &[u8] = b"fermion/signer";
const IDENTITY_KEY: &[u8] = b"fermion/identity";
const KEY_PACKAGES_KEY: &[u8] = b"fermion/key_packages";
/// One leaf per user: the signing keys our user's shared leaf uses or used
/// in some room, with their identities. The key new leaves are made with is
/// stored last.
const LEAF_KEYS_KEY: &[u8] = b"hadron/leaf_keys";

/// How long a fallback KeyPackage's private keys outlive the upload of
/// its successor: long enough for a Welcome encrypted to it on the way to
/// arrive. After that a stored Welcome to it can no longer be opened by a
/// compromise of this device.
const KEY_PACKAGE_GRACE_MS: u64 = 24 * 60 * 60 * 1000;

/// A KeyPackage we published: the id of its stored bundle (private keys
/// included), whether it is a fallback, and when the bundle goes. A
/// one-time package goes with its lifetime (its bundle went already if it
/// was claimed and its Welcome arrived); a fallback a grace period after
/// the next one is uploaded.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct TrackedKeyPackage {
    pub(crate) id: KeyPackageRef,
    pub(crate) fallback: bool,
    pub(crate) expires_at: u64,
}

/// The state store key of one MLS store row: UTF-8, since the IndexedDB
/// store takes custom-value keys as strings.
fn row_key(partition: &[u8], key: &[u8]) -> Vec<u8> {
    use ruma::serde::{Base64, base64::UrlSafe};
    let encode = |bytes: &[u8]| Base64::<UrlSafe>::new(bytes.to_vec()).encode();
    format!("fermion/mls/{}/{}", encode(partition), encode(key)).into_bytes()
}

#[cfg(feature = "experimental-hadron-pq")]
use self::guard::Crypto as RustCrypto;

/// The backend of [`CIPHERSUITE`]: RustCrypto has no X-Wing.
pub(crate) fn new_crypto() -> RustCrypto {
    #[cfg(feature = "experimental-hadron-pq")]
    return guard::Crypto(
        openmls_libcrux_crypto::CryptoProvider::new().expect("the system has randomness"),
    );
    #[cfg(not(feature = "experimental-hadron-pq"))]
    RustCrypto::default()
}

/// OpenMLS's RustCrypto backend over the fork's in-memory store, which
/// keeps each DMLS epoch's group state in its own partition. A provider
/// handle is bound to one epoch; group operations go through a handle for
/// the group's epoch (see [`Photon::with_group`]), keys and KeyPackages are
/// global.
pub(crate) struct Provider {
    crypto: RustCrypto,
    storage: DmlsMemoryStorage,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = DmlsMemoryStorage;

    fn storage(&self) -> &DmlsMemoryStorage {
        &self.storage
    }

    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }

    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
}

impl OpenDmlsProvider for Provider {
    fn provider_for_epoch(&self, epoch: DmlsEpoch) -> Self {
        Provider { crypto: new_crypto(), storage: self.storage.storage_provider_for_epoch(epoch) }
    }
}

/// The epochs a room's group holds: the extremities (the current one, which
/// the live group is at and we send from, and the siblings that forks
/// opened), and the partitions that left the set, kept a while for late
/// traffic. Every held epoch has a storage partition.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Epochs {
    pub(crate) current: DmlsEpoch,
    pub(crate) siblings: Vec<DmlsEpoch>,
    /// With when (ms since the Unix epoch) each left the set.
    past: Vec<(DmlsEpoch, u64)>,
    /// Epochs started by commits we refused, merged into partitions we
    /// never send from or build on, so a commit continuing the branch can
    /// be processed and the branch's traffic read. Never extremities;
    /// resolved by our next commit; retired like the past.
    #[serde(default)]
    tainted: Vec<(DmlsEpoch, u64)>,
    /// Why each tainted epoch's branch was refused, as far as a later
    /// commit's mending it goes ([`member::judge`]). None kept: a branch
    /// refused only on what the room's state said then.
    // Added here, in the middle, on 2026-12-17: what was saved before
    // that is read as [`EpochsBefore`] (the fields are kept as
    // MessagePack, by position). The next new field goes last.
    #[serde(default)]
    taints: Vec<(DmlsEpoch, member::Taint)>,
    applied: Vec<OwnedEventId>,
    /// Who authored the commit that started each recent epoch (a fork is
    /// resolved by the author of its lowest extremity) and the epoch's name
    /// to the arbiter (see [`commit_name`]; [`arbiter_room`] for genesis).
    #[serde(default)]
    started: Vec<(DmlsEpoch, OwnedUserId, String)>,
    /// Each recent epoch's parent: the epoch its commit was built on.
    #[serde(default)]
    parents: Vec<(DmlsEpoch, DmlsEpoch)>,
    /// The commit event that opened each recent epoch: its state heads are
    /// the room's seal while the epoch is the winner (see `photon::dag`).
    #[serde(default)]
    opened: Vec<(DmlsEpoch, OwnedEventId)>,
    /// Commits we refused. Our next commit lists the epochs they started
    /// in its `resolves` (and names them to the arbiter as resolved), so
    /// whoever holds one as an extremity moves to our commit.
    #[serde(default)]
    pub(crate) refused: Vec<Refused>,
    /// Epochs a commit we followed resolved before their own commit
    /// reached us. A resolution holds whichever of the two arrives first:
    /// such an epoch is past from the moment we hold it.
    #[serde(default)]
    pub(crate) resolved: Vec<DmlsEpoch>,
    /// The arbiter's rulings we verified, by index: each one's name
    /// ([`arbiter::ruling_name`]), the commit it names and its `prev`. The
    /// arbiter's receipt log, as far as we have seen it: a fork's winner is
    /// the extremity whose commit it received first.
    #[serde(default)]
    pub(crate) rulings: Vec<Ruled>,
    /// Whether the arbiter equivocated: two rulings with one index naming
    /// different commits, or one whose `prev` is not the ruling before it.
    /// Its rulings are ignored from then on and forks are resolved as
    /// without it.
    #[serde(default)]
    pub(crate) equivocated: bool,
    /// Whether we are waiting one delay for a commit the arbiter's latest
    /// rulings named that we do not hold. Cleared when a commit is
    /// applied: each wait is paid for by a commit that arrived, so an
    /// arbiter naming phantoms costs one delay per real commit, not a
    /// delay per name.
    #[serde(default)]
    pub(crate) waited: bool,
    /// Sequenced rooms: a commit the arbiter's log holds whose event is
    /// parked here (its parents have not arrived). The room has moved on
    /// by it and we have not, so we commit nothing until a commit is
    /// applied.
    // Shortcut: cleared by any commit applied, as `waited` is; a parked
    // entry that then fails to apply keeps this device from committing
    // until another's commit lands.
    #[serde(default)]
    pub(crate) log_parked: bool,
    /// Whether the room is sequenced for vanilla MLS (see
    /// `arbiter::ArbiterContent::vanilla_mls`): we hold the current epoch
    /// only, as a vanilla client would, so a commit on any other epoch is
    /// not ours to apply and a second Welcome starts us over.
    #[serde(default)]
    pub(crate) vanilla: bool,
    /// Sequenced rooms: the MLS signature keys of leaves added by commits
    /// we refused. The group is followed all the same (every member must
    /// end in one state, and whether a leaf is wanted is not something
    /// every member can decide alike at once), the leaf's messages are
    /// dropped, and the next reconcile removes it.
    #[serde(default)]
    pub(crate) unaccepted: Vec<Vec<u8>>,
    /// Hadron: the recent epochs that external commits started. A device
    /// adding itself changes nothing else and may know little of the room,
    /// so its commit does not move the seal: an external commit cannot
    /// change the group's context, which holds it (see [`sealed`]).
    #[serde(default)]
    pub(crate) external: Vec<DmlsEpoch>,
    /// Hadron, one leaf per user: the recent epochs whose commit moved its
    /// author's leaf to another key, with the leaf's identity after. Where
    /// branches differ in how lately a user's homeserver witnessed their
    /// leaf's move, the fork goes to the later (see [`Epochs::winner`]).
    #[serde(default)]
    pub(crate) moved: Vec<(DmlsEpoch, Vec<u8>)>,
}

/// [`Epochs`] as builds before 2026-12-17 saved it: without `taints`.
#[derive(Serialize, Deserialize)]
struct EpochsBefore {
    current: DmlsEpoch,
    siblings: Vec<DmlsEpoch>,
    past: Vec<(DmlsEpoch, u64)>,
    #[serde(default)]
    tainted: Vec<(DmlsEpoch, u64)>,
    applied: Vec<OwnedEventId>,
    #[serde(default)]
    started: Vec<(DmlsEpoch, OwnedUserId, String)>,
    #[serde(default)]
    parents: Vec<(DmlsEpoch, DmlsEpoch)>,
    #[serde(default)]
    opened: Vec<(DmlsEpoch, OwnedEventId)>,
    #[serde(default)]
    refused: Vec<Refused>,
    #[serde(default)]
    resolved: Vec<DmlsEpoch>,
    #[serde(default)]
    rulings: Vec<Ruled>,
    #[serde(default)]
    equivocated: bool,
    #[serde(default)]
    waited: bool,
    #[serde(default)]
    log_parked: bool,
    #[serde(default)]
    vanilla: bool,
    #[serde(default)]
    unaccepted: Vec<Vec<u8>>,
    #[serde(default)]
    external: Vec<DmlsEpoch>,
    #[serde(default)]
    moved: Vec<(DmlsEpoch, Vec<u8>)>,
}

impl From<EpochsBefore> for Epochs {
    fn from(b: EpochsBefore) -> Self {
        Epochs {
            current: b.current,
            siblings: b.siblings,
            past: b.past,
            tainted: b.tainted,
            taints: Vec::new(),
            applied: b.applied,
            started: b.started,
            parents: b.parents,
            opened: b.opened,
            refused: b.refused,
            resolved: b.resolved,
            rulings: b.rulings,
            equivocated: b.equivocated,
            waited: b.waited,
            log_parked: b.log_parked,
            vanilla: b.vanilla,
            unaccepted: b.unaccepted,
            external: b.external,
            moved: b.moved,
        }
    }
}

/// The storage index and every room's epochs, as saved: by this build, or
/// by one from before `taints` (whose `started`, never empty, does not
/// read as the list of event ids this build has in its place).
type Index = Vec<(Vec<u8>, Vec<u8>)>;
fn read_index(blob: &[u8]) -> Result<(Index, Vec<(OwnedRoomId, Epochs)>)> {
    rmp_serde::from_slice(blob).or_else(|error| {
        let (index, held): (Index, Vec<(OwnedRoomId, EpochsBefore)>) =
            rmp_serde::from_slice(blob).map_err(|_| Error::Mls(error.to_string()))?;
        Ok((index, held.into_iter().map(|(room, epochs)| (room, epochs.into())).collect()))
    })
}

/// A verified ruling, as [`Epochs::rulings`] keeps it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Ruled {
    pub(crate) index: u64,
    pub(crate) name: String,
    pub(crate) canonical: String,
    pub(crate) prev: Option<String>,
}

/// A commit we refused: its event id, its name to the arbiter, its sender,
/// the epoch it started (tainted) if we could stage it, and when.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Refused {
    pub(crate) event_id: OwnedEventId,
    #[serde(default)]
    pub(crate) name: String,
    sender: OwnedUserId,
    pub(crate) epoch: Option<DmlsEpoch>,
    pub(crate) at: u64,
}

/// How many refused commits a room remembers.
const REFUSED: usize = 16;

impl Epochs {
    fn new(current: DmlsEpoch, author: &UserId, name: &str, opened: Option<&EventId>) -> Self {
        Epochs {
            started: vec![(current.clone(), author.to_owned(), name.to_owned())],
            parents: Vec::new(),
            opened: opened.map(|id| (current.clone(), id.to_owned())).into_iter().collect(),
            vanilla: false,
            unaccepted: Vec::new(),
            external: Vec::new(),
            moved: Vec::new(),
            current,
            siblings: Vec::new(),
            past: Vec::new(),
            tainted: Vec::new(),
            taints: Vec::new(),
            applied: Vec::new(),
            refused: Vec::new(),
            resolved: Vec::new(),
            rulings: Vec::new(),
            equivocated: false,
            waited: false,
            log_parked: false,
        }
    }

    /// Whether we hold the epoch the arbiter calls `name` (as an
    /// extremity, in the past, or tainted).
    pub(crate) fn holds_named(&self, name: &str) -> bool {
        self.started.iter().any(|(e, _, n)| n == name && self.holds(e))
    }

    /// The index of the ruling naming `epoch`'s commit, if we hold one and
    /// still trust the arbiter.
    fn ruling_index(&self, epoch: &DmlsEpoch) -> Option<u64> {
        if self.equivocated {
            return None;
        }
        let name = self.name_of(epoch)?;
        self.rulings.iter().find(|r| r.canonical == name).map(|r| r.index)
    }

    /// The extremity a fork is resolved on: the one on the branch the
    /// arbiter heard of first, by the lowest ruling index of any commit on
    /// the branch since the fork point (so a late commit on an old epoch
    /// cannot unseat a branch ruled long before it); a branch without a
    /// ruling loses to any with one. Between those, a branch on which some
    /// user's leaf was moved with their homeserver's witness beats one
    /// where it was not, or was witnessed earlier: the witnessed move is by
    /// a device that was still logged in, and the other branch is where
    /// one that was removed can still write. Then the lowest epoch id.
    pub(crate) fn winner(&self) -> &DmlsEpoch {
        let chains: Vec<Vec<&DmlsEpoch>> = std::iter::once(&self.current)
            .chain(&self.siblings)
            .map(|e| self.ancestry(e))
            .collect();
        let shared = |e: &DmlsEpoch| chains.iter().all(|c| c.contains(&e));
        // Each branch's latest witness, by user, of the moves made on it
        // since the fork.
        let witnessed: Vec<BTreeMap<OwnedUserId, u64>> = match self.moved.is_empty() {
            true => Vec::new(),
            false => chains
                .iter()
                .map(|chain| {
                    let mut latest = BTreeMap::new();
                    for (epoch, identity) in &self.moved {
                        if chain.contains(&epoch)
                            && !shared(epoch)
                            && let Some((user, index)) = witnessed(identity)
                        {
                            let held = latest.entry(user).or_insert(index);
                            *held = (*held).max(index);
                        }
                    }
                    latest
                })
                .collect(),
        };
        let outranked = |own: usize| {
            witnessed.iter().enumerate().any(|(other, theirs)| {
                other != own
                    && theirs.iter().any(|(user, index)| witnessed[own].get(user) < Some(index))
            })
        };
        chains
            .iter()
            .enumerate()
            .min_by_key(|(at, chain)| {
                let first = chain
                    .iter()
                    .take_while(|e| !shared(e))
                    .filter_map(|e| self.ruling_index(e))
                    .min();
                (
                    first.unwrap_or(u64::MAX),
                    !witnessed.is_empty() && outranked(*at),
                    chain[0].clone(),
                )
            })
            .map(|(_, chain)| chain[0])
            .expect("the current epoch is always an extremity")
    }

    /// What a commit of ours on `base` resolves, and the names the arbiter
    /// knows it by: every other extremity, and the epochs of the commits
    /// we refused at or before `cutoff` (ms since the Unix epoch), named
    /// even where we could not stage them.
    pub(crate) fn resolved_from(
        &self,
        base: &DmlsEpoch,
        cutoff: u64,
    ) -> (Vec<DmlsEpoch>, Vec<String>) {
        let mut resolves: Vec<DmlsEpoch> = std::iter::once(&self.current)
            .chain(&self.siblings)
            .filter(|e| *e != base)
            .cloned()
            .collect();
        let refused: Vec<_> = self.refused.iter().filter(|r| r.at <= cutoff).collect();
        resolves.extend(refused.iter().filter_map(|r| r.epoch.clone()));
        let mut names: Vec<String> =
            resolves.iter().filter_map(|e| self.name_of(e).map(str::to_owned)).collect();
        names.extend(refused.iter().map(|r| r.name.clone()).filter(|n| !n.is_empty()));
        (resolves, names)
    }

    /// `epoch` and its ancestors, nearest first, as far as we remember.
    fn ancestry<'a>(&'a self, mut epoch: &'a DmlsEpoch) -> Vec<&'a DmlsEpoch> {
        let mut out = vec![epoch];
        while let Some((_, parent)) = self.parents.iter().find(|(e, _)| e == epoch) {
            if out.len() > APPLIED {
                break;
            }
            epoch = parent;
            out.push(epoch);
        }
        out
    }

    /// The commit event that opened `epoch`, if we remember it (not for
    /// genesis, nor the epoch a Welcome brought us into).
    pub(crate) fn opened_by(&self, epoch: &DmlsEpoch) -> Option<&OwnedEventId> {
        self.opened.iter().find(|(e, _)| e == epoch).map(|(_, id)| id)
    }

    /// The models' stand-in for the seal a group's context holds at `epoch`
    /// ([`sealed`]; they have no MLS group): the commit event that opened
    /// it, or, past any external commits (which cannot change the
    /// context), its nearest ancestor a member's commit opened.
    #[cfg(test)]
    pub(crate) fn sealed_by<'a>(&'a self, mut epoch: &'a DmlsEpoch) -> Option<&'a OwnedEventId> {
        for _ in 0..APPLIED {
            if !self.external.contains(epoch) {
                return self.opened_by(epoch);
            }
            epoch = &self.parents.iter().find(|(e, _)| e == epoch)?.1;
        }
        None
    }

    /// Whether `epoch` is one we hold or remember (ours once, or the base
    /// of one of ours).
    pub(crate) fn knows(&self, epoch: &DmlsEpoch) -> bool {
        self.holds(epoch) || self.started.iter().any(|(e, _, _)| e == epoch)
    }

    /// Whether `base` is the epoch a ticket of ours was for: we added
    /// ourselves on it by an external commit and never held it, so a
    /// commit of another's built on it is one we cannot follow.
    pub(crate) fn joined_from(&self, base: &DmlsEpoch, me: &UserId) -> bool {
        !self.holds(base)
            && self.external.iter().any(|ours| {
                self.author_of(ours).as_deref() == Some(me)
                    && self.parents.iter().any(|(epoch, parent)| epoch == ours && parent == base)
            })
    }

    /// Whether one of `epochs` was opened by a commit we refused at or
    /// before `cutoff` (ms since the Unix epoch) and have not resolved.
    pub(crate) fn refused_among<'a>(
        &self,
        mut epochs: impl Iterator<Item = &'a [u8]>,
        cutoff: u64,
    ) -> bool {
        epochs.any(|epoch| {
            self.refused
                .iter()
                .any(|r| r.at <= cutoff && r.epoch.as_ref().is_some_and(|e| e.0 == epoch))
        })
    }

    /// The epoch the commit `event_id` started, if we remember it.
    pub(crate) fn epoch_opened_by(&self, event_id: &EventId) -> Option<DmlsEpoch> {
        self.opened.iter().find(|(_, id)| id == event_id).map(|(epoch, _)| epoch.clone())
    }

    /// Hadron: record that the commit that started `epoch` left its
    /// author's shared leaf under another key, as `identity`.
    pub(crate) fn note_moved(&mut self, epoch: DmlsEpoch, identity: Vec<u8>) {
        if self.moved.len() >= APPLIED {
            self.moved.remove(0);
        }
        self.moved.push((epoch, identity));
    }

    /// Hadron: record that an external commit started `epoch`.
    pub(crate) fn note_external(&mut self, epoch: DmlsEpoch) {
        if self.external.len() >= APPLIED {
            self.external.remove(0);
        }
        self.external.push(epoch);
    }

    /// What a Welcome whose commit resolves `resolves` resolves for us:
    /// those, and our current epoch if we (`me`) opened it by an external
    /// commit (see [`Mls::track_sibling`]).
    fn welcomed_over(&self, resolves: &[DmlsEpoch], me: &UserId) -> Vec<DmlsEpoch> {
        let own = self.on_own_external(me);
        resolves.iter().chain(own.then_some(&self.current)).cloned().collect()
    }

    /// Whether our current epoch is one we (`me`) opened by an external
    /// commit: a branch of our own until a member builds on it.
    pub(crate) fn on_own_external(&self, me: &UserId) -> bool {
        self.external.contains(&self.current)
            && self.author_of(&self.current).as_deref() == Some(me)
    }

    pub(crate) fn author_of(&self, epoch: &DmlsEpoch) -> Option<OwnedUserId> {
        self.started.iter().find(|(e, _, _)| e == epoch).map(|(_, a, _)| a.clone())
    }

    /// The epoch's name to the arbiter.
    pub(crate) fn name_of(&self, epoch: &DmlsEpoch) -> Option<&str> {
        self.started.iter().find(|(e, _, _)| e == epoch).map(|(_, _, n)| n.as_str())
    }

    pub(crate) fn is_tainted(&self, epoch: &DmlsEpoch) -> bool {
        self.tainted.iter().any(|(t, _)| t == epoch)
    }

    /// Why the branch of the tainted `epoch` was refused.
    pub(crate) fn taint_of(&self, epoch: &DmlsEpoch) -> member::Taint {
        self.taints.iter().find(|(t, _)| t == epoch).map(|(_, why)| why.clone()).unwrap_or_default()
    }

    /// Record why the branch of the tainted `epoch` was refused.
    pub(crate) fn note_taint(&mut self, epoch: DmlsEpoch, why: member::Taint) {
        let tainted = &self.tainted;
        self.taints.retain(|(t, _)| *t != epoch && tainted.iter().any(|(held, _)| held == t));
        if why != member::Taint::default() {
            self.taints.push((epoch, why));
        }
    }

    pub(crate) fn note_refused(
        &mut self,
        event_id: &EventId,
        name: &str,
        sender: &UserId,
        epoch: Option<DmlsEpoch>,
    ) {
        if self.refused.iter().any(|r| r.event_id == event_id) {
            return;
        }
        if self.refused.len() >= REFUSED {
            self.refused.remove(0);
        }
        self.refused.push(Refused {
            event_id: event_id.to_owned(),
            name: name.to_owned(),
            sender: sender.to_owned(),
            epoch,
            at: now_ms(),
        });
    }

    pub(crate) fn is_extremity(&self, epoch: &DmlsEpoch) -> bool {
        self.current == *epoch || self.siblings.contains(epoch)
    }

    pub(crate) fn holds(&self, epoch: &DmlsEpoch) -> bool {
        self.is_extremity(epoch)
            || self.past.iter().any(|(p, _)| p == epoch)
            || self.is_tainted(epoch)
    }

    /// Whether `epoch` is one we do not hold and know the room to have
    /// left: we knew it and retired it, or we know of an epoch whose
    /// commit was built on it. (As far back as `started` and `parents`
    /// go.)
    pub(crate) fn left(&self, epoch: &DmlsEpoch) -> bool {
        !self.holds(epoch)
            && (self.started.iter().any(|(e, _, _)| e == epoch)
                || self.parents.iter().any(|(_, parent)| parent == epoch))
    }

    pub(crate) fn all(&self) -> impl Iterator<Item = &DmlsEpoch> {
        std::iter::once(&self.current)
            .chain(&self.siblings)
            .chain(self.past.iter().map(|(p, _)| p))
            .chain(self.tainted.iter().map(|(t, _)| t))
    }

    /// A commit on `base` produced `new`, resolving `resolves`: `base` and
    /// whichever of `resolves` we hold as extremities leave the set (the
    /// rest we remember, and hold as past if their commit reaches us
    /// later, so that members who receive a branch and its resolution in
    /// either order hold the same extremities) and `new` joins it.
    /// Returns whether the current epoch left, so `new` is current now. A
    /// `tainted` commit (one we refused) moves nothing: `new` is held as
    /// tainted, and its `resolves` are a claim we do not honour.
    #[allow(clippy::too_many_arguments)]
    fn advance(
        &mut self,
        base: &DmlsEpoch,
        resolves: &[DmlsEpoch],
        new: DmlsEpoch,
        author: &UserId,
        name: &str,
        event_id: Option<&EventId>,
        tainted: bool,
    ) -> bool {
        let now = now_ms();
        if let Some(event_id) = event_id {
            if self.opened.len() >= APPLIED {
                self.opened.remove(0);
            }
            self.opened.push((new.clone(), event_id.to_owned()));
        }
        if self.started.len() >= APPLIED {
            self.started.remove(0);
        }
        self.started.push((new.clone(), author.to_owned(), name.to_owned()));
        if self.parents.len() >= APPLIED {
            self.parents.remove(0);
        }
        self.parents.push((new.clone(), base.clone()));
        if tainted {
            self.tainted.push((new, now));
            return false;
        }
        self.refused.retain(|r| r.epoch.as_ref().is_none_or(|e| !resolves.contains(e)));
        for unseen in resolves {
            if self.holds(unseen) {
                continue;
            }
            if self.resolved.len() >= APPLIED {
                self.resolved.remove(0);
            }
            self.resolved.push(unseen.clone());
        }
        // Resolved before it reached us: never an extremity. Its base
        // stays as it was (if that is an extremity still, the fork between
        // it and the resolution is mended as any other).
        if let Some(at) = self.resolved.iter().position(|e| *e == new) {
            self.resolved.remove(at);
            self.past.push((new, now));
            return false;
        }
        let gone = |e: &DmlsEpoch| e == base || resolves.contains(e);
        let moved = gone(&self.current);
        for sibling in std::mem::take(&mut self.siblings) {
            if gone(&sibling) {
                self.past.push((sibling, now));
            } else {
                self.siblings.push(sibling);
            }
        }
        if moved {
            self.past.push((std::mem::replace(&mut self.current, new), now));
        } else {
            self.siblings.push(new);
        }
        moved
    }

    pub(crate) fn was_applied(&self, event_id: &EventId) -> bool {
        self.applied.iter().any(|e| e == event_id)
    }

    /// Record a commit event as applied; whether it already was.
    pub(crate) fn note_applied(&mut self, event_id: &EventId) -> bool {
        if self.was_applied(event_id) {
            return true;
        }
        self.refused.retain(|r| r.event_id != event_id);
        self.waited = false;
        self.log_parked = false;
        // Never forget a commit whose base we still hold: the DAG walk
        // would apply it again, onto a past epoch, and open a fork of the
        // room as it was then. Each applied commit opened one epoch, which
        // is held for longer than its base, so keeping one entry per held
        // epoch (when that is more than `APPLIED`) covers them all.
        if self.applied.len() >= APPLIED.max(self.all().count() + 1) {
            self.applied.remove(0);
        }
        self.applied.push(event_id.to_owned());
        false
    }
}

/// Drop the secret tree of the epoch `group` just entered, keeping each
/// sender's ratchet: a stored partition then yields only the keys its
/// ratchets have reached, not every key of the epoch.
fn compact(provider: &Provider, group: &mut DmlsGroup, epoch: &DmlsEpoch) -> Result<()> {
    group.compact_message_secrets(&provider.provider_for_epoch(epoch.clone())).map_err(mls_err)
}

pub(crate) fn now_ms() -> u64 {
    ruma::MilliSecondsSinceUnixEpoch::now().0.into()
}

/// The provider, our signing key, the live groups and the epochs each room
/// holds. Loaded on first use; the groups write through to the provider's
/// store.
pub(crate) struct Mls {
    pub(crate) provider: Provider,
    pub(crate) signer: SignatureKeyPair,
    /// Our credential's identity: the device, the signer's public key and
    /// the device's signature over both (see [`verify_identity`]).
    identity: Vec<u8>,
    /// The KeyPackages we published whose bundles the store still holds.
    key_packages: Vec<TrackedKeyPackage>,
    key_packages_dirty: bool,
    /// Each room's group at its current epoch.
    pub(crate) groups: HashMap<OwnedRoomId, DmlsGroup>,
    /// A live group displaced by a peer's commit while a commit of ours was
    /// pending on it (built, sent, not yet merged), kept until the merge:
    /// merging the peer's commit on a copy of the same base cleared the
    /// pending commit from that epoch's storage, so a copy loaded from it
    /// would merge nothing and our commit would be lost to us alone.
    pending: HashMap<OwnedRoomId, DmlsGroup>,
    pub(crate) epochs: HashMap<OwnedRoomId, Epochs>,
    /// Whether `epochs` changed since it was last written.
    epochs_dirty: bool,
    /// When the ratchets' expired message keys were last swept.
    swept_at: u64,
    /// One leaf per user: this device, to find its slot in our leaf by.
    shared: Option<OwnedDeviceId>,
    /// One leaf per user: this device's own signing key and identity, for
    /// its leaf in our device group (the one group where devices show).
    device: Option<(SignatureKeyPair, Vec<u8>)>,
    /// One leaf per user: keys our shared leaf signs with in some room,
    /// other than `signer`: a leaf taken from a device of ours that made
    /// its own key comes with it. Each with the identity that binds it.
    pub(crate) leaf_keys: Vec<(SignatureKeyPair, Vec<u8>)>,
    leaf_keys_dirty: bool,
}

impl Mls {
    /// Keep a key our shared leaf signs with, from a device of ours (with
    /// a leaf it signs, or because the key was changed): the one we make
    /// new leaves with from now on, if it is a later one than ours.
    /// Returns whether the key we make leaves with changed.
    pub(crate) fn adopt_leaf_key(
        &mut self,
        mut signer: SignatureKeyPair,
        mut identity: Vec<u8>,
    ) -> bool {
        let held = |key: &SignatureKeyPair| key.public() == signer.public();
        if held(&self.signer) || self.leaf_keys.iter().any(|(key, _)| held(key)) {
            return false;
        }
        let moved = outranks(&identity, &self.identity);
        if moved {
            std::mem::swap(&mut self.signer, &mut signer);
            std::mem::swap(&mut self.identity, &mut identity);
        }
        self.leaf_keys.push((signer, identity));
        self.leaf_keys_dirty = true;
        moved
    }

    /// Forget keys our leaf signed with (by their public halves): what
    /// was sealed to their inbox keys is opened by nobody from here on.
    pub(crate) fn drop_leaf_keys(&mut self, keys: &[Vec<u8>]) {
        self.leaf_keys.retain(|(key, _)| !keys.iter().any(|gone| gone == key.public()));
        self.leaf_keys_dirty = true;
    }

    /// Our leaf's key changed, so a device that left may hold the private
    /// halves of every KeyPackage published so far: they go a grace period
    /// from now (a Welcome on its way still opens), not with their
    /// lifetimes.
    pub(crate) fn retire_key_packages(&mut self, grace_ms: u64) {
        let soon = now_ms().saturating_add(grace_ms);
        for package in &mut self.key_packages {
            package.expires_at = package.expires_at.min(soon);
        }
        self.key_packages_dirty = true;
    }

    /// A new key for our shared leaf, next in the line of the one we make
    /// leaves with: that one signs for it, and no other secret is needed.
    /// With `pin`, the line is that succession key's to replace from the
    /// new key on, whatever it was pinned to before ([`Link::pin`]).
    pub(crate) fn next_leaf_key(
        &self,
        pin: Option<crate::photon::identity::SuccessionKey>,
    ) -> Result<(SignatureKeyPair, Vec<u8>)> {
        use openmls_traits::signatures::Signer as _;
        let mut identity: Identity = serde_json::from_slice(&self.identity)?;
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(mls_err)?;
        let key = ruma::serde::Base64::new(signer.public().to_vec());
        identity.generation += 1;
        let signed = crate::photon::identity::leaf_link_pinning(
            &identity.user_id,
            identity.recovery,
            identity.generation,
            &key.encode(),
            pin.as_ref(),
        );
        let signature =
            self.signer.sign(signed.as_bytes()).map_err(|e| mls_err(format!("{e:?}")))?;
        let signature = ruma::serde::Base64::new(signature);
        identity.chain.push(Link { key: key.clone(), signature, pin, witness: None });
        identity.key = key;
        Ok((signer, serde_json::to_vec(&identity)?))
    }

    /// The key we make new shared leaves with and its identity, copied.
    pub(crate) fn current_leaf_key(&self) -> Result<(SignatureKeyPair, Vec<u8>)> {
        Ok((copy_key(&self.signer)?, self.identity.clone()))
    }

    /// A secret under `label` from each key our leaf signs or signed
    /// with, the one we make leaves with first: what every device that
    /// holds that key can derive, and none that was not given it.
    // Shortcut: from the key pair as it serialises, as `inbox_pair`.
    pub(crate) fn leaf_secrets(&self, label: &[u8]) -> Result<Vec<Vec<u8>>> {
        use sha2::Digest as _;
        [&self.signer]
            .into_iter()
            .chain(self.leaf_keys.iter().map(|(key, _)| key))
            .map(|key| {
                let key = rmp_serde::to_vec(key).map_err(mls_err)?;
                Ok(sha2::Sha256::new().chain_update(label).chain_update(key).finalize().to_vec())
            })
            .collect()
    }

    /// The first key of our leaf's line (base64): what names the line,
    /// whatever key it has moved on to.
    pub(crate) fn line_key(&self) -> Option<String> {
        let identity: Identity = serde_json::from_slice(&self.identity).ok()?;
        Some(identity.cert?.key)
    }

    /// The succession key our leaf's line is pinned to (its key, base64).
    pub(crate) fn pin_key(&self) -> Option<String> {
        let identity: Identity = serde_json::from_slice(&self.identity).ok()?;
        Some(identity.pin()?.key.clone())
    }

    /// The seal key of the succession key our leaf's line is pinned to, if
    /// any (`identity::SuccessionKey::seal`).
    pub(crate) fn succession_seal(&self) -> Option<Vec<u8>> {
        let identity: Identity = serde_json::from_slice(&self.identity).ok()?;
        let seal = identity.pin()?.seal.clone();
        ruma::serde::Base64::<ruma::serde::base64::Standard>::parse(seal)
            .ok()
            .map(ruma::serde::Base64::into_inner)
            .filter(|seal| !seal.is_empty())
    }

    /// The key our events in a room are signed by, and the identity that
    /// goes with it: the one our leaf in `group` has, unless ours has
    /// moved on from it, then ours. A fork can leave the tree under a key
    /// the room's state has seen us leave (the branch our move was on
    /// lost), and the state, not the tree, says which key signs: under
    /// the tree's key we could write nothing, the commit that moves the
    /// leaf again included.
    pub(crate) fn leaf_key_with_identity(
        &self,
        group: Option<&DmlsGroup>,
    ) -> (&SignatureKeyPair, &[u8]) {
        let own = group.and_then(|group| group.own_leaf_node()).map(|leaf| leaf.signature_key());
        let ours = std::str::from_utf8(&self.identity).unwrap_or_default();
        let behind = |identity: &[u8]| {
            std::str::from_utf8(identity)
                .is_ok_and(|theirs| leaf_follows(theirs, ours) && !leaf_follows(ours, theirs))
        };
        self.leaf_keys
            .iter()
            .find(|(key, _)| own.is_some_and(|own| own.as_slice() == key.public()))
            .filter(|(_, identity)| !behind(identity))
            .map_or((&self.signer, &self.identity), |(key, identity)| (key, identity))
    }

    /// The key our leaf in `group` signs with, if we hold it.
    pub(crate) fn leaf_key_of(&self, group: &DmlsGroup) -> Option<&SignatureKeyPair> {
        let own = group.own_leaf_node()?.signature_key().as_slice();
        self.leaf_keys.iter().map(|(key, _)| key).chain([&self.signer]).find(|k| k.public() == own)
    }

    /// Our credential: this device's signed identity, with the signing key's
    /// public half.
    pub(crate) fn credential(&self) -> CredentialWithKey {
        self.leaf_as(false).1
    }

    /// The key and credential of the leaf we make in a room's group: this
    /// device's own if the room is our device group (`devices`).
    pub(crate) fn leaf_as(&self, devices: bool) -> (&SignatureKeyPair, CredentialWithKey) {
        let (signer, identity) = match &self.device {
            Some((signer, identity)) if devices => (signer, identity),
            _ => (&self.signer, &self.identity),
        };
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.clone()).into(),
            signature_key: signer.public().into(),
        };
        (signer, credential)
    }

    /// Remember a published KeyPackage's bundle, to delete it when it
    /// expires; a new fallback starts the grace period of the old ones.
    pub(crate) fn track_key_package(
        &mut self,
        id: KeyPackageRef,
        fallback: bool,
        lifetime_ms: u64,
        grace_ms: u64,
    ) {
        let now = now_ms();
        if fallback {
            for old in self.key_packages.iter_mut().filter(|p| p.fallback) {
                old.expires_at = old.expires_at.min(now.saturating_add(grace_ms));
            }
        }
        self.key_packages.push(TrackedKeyPackage {
            id,
            fallback,
            expires_at: now.saturating_add(lifetime_ms),
        });
        self.key_packages_dirty = true;
    }

    /// The published KeyPackages whose bundles we hold, each with the time
    /// it has left in seconds, and the key their leaves sign with: packed
    /// as [`shared::LeafBody::Packages`] carries them.
    pub(crate) fn held_key_packages(&self) -> Result<Vec<u8>> {
        use openmls::prelude::KeyPackageBundle;
        use openmls_traits::storage::StorageProvider as _;
        let now = now_ms();
        let mut bundles = Vec::new();
        for tracked in &self.key_packages {
            let bundle: Option<KeyPackageBundle> =
                self.provider.storage.key_package(&tracked.id).map_err(mls_err)?;
            if let Some(bundle) = bundle {
                bundles.push((bundle, tracked.expires_at.saturating_sub(now) / 1000));
            }
        }
        rmp_serde::to_vec(&(bundles, self.current_leaf_key()?)).map_err(mls_err)
    }

    /// The private half of `init_key`, if it is the init key of a
    /// published KeyPackage whose bundle we hold: what an invite to our
    /// leaf is sealed to.
    pub(crate) fn init_private(&self, init_key: &[u8]) -> Result<Option<Vec<u8>>> {
        use openmls::prelude::KeyPackageBundle;
        use openmls_traits::storage::StorageProvider as _;
        for tracked in &self.key_packages {
            let bundle: Option<KeyPackageBundle> =
                self.provider.storage.key_package(&tracked.id).map_err(mls_err)?;
            if let Some(bundle) =
                bundle.filter(|b| b.key_package().hpke_init_key().as_slice() == init_key)
            {
                return Ok(Some(bundle.init_private_key().to_vec()));
            }
        }
        Ok(None)
    }

    /// Whether we track the published KeyPackage `id`.
    pub(crate) fn tracks_key_package(&self, id: &KeyPackageRef) -> bool {
        self.key_packages.iter().any(|tracked| &tracked.id == id)
    }

    /// Delete the bundles of the published KeyPackages that expired.
    fn prune_key_packages(&mut self) {
        use openmls_traits::storage::StorageProvider as _;
        let now = now_ms();
        let (gone, keep): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.key_packages).into_iter().partition(|p| p.expires_at <= now);
        self.key_packages = keep;
        for package in gone {
            self.key_packages_dirty = true;
            let _ = self.provider.storage.delete_key_package(&package.id);
        }
    }

    /// A group is held only in the ciphersuite this build makes its own
    /// in: a ticket, a Welcome or a sibling's rows for another would have
    /// us in a room weaker (or other) than the one we tell the user of,
    /// under names that say otherwise (`suite_name!`).
    pub(crate) fn right_suite(group: &DmlsGroup) -> Result<()> {
        if group.ciphersuite() == CIPHERSUITE {
            Ok(())
        } else {
            Err(mls_err("a group of another ciphersuite than this build's"))
        }
    }

    /// Keep a group we just created or joined, at the epoch it is in.
    pub(crate) fn track(
        &mut self,
        room_id: &RoomId,
        mut group: DmlsGroup,
        author: &UserId,
        name: &str,
        opened: Option<&EventId>,
    ) -> Result<()> {
        let epoch = group.derive_epoch_id(self.provider.crypto()).map_err(mls_err)?;
        if let Err(error) = Self::right_suite(&group) {
            let _ = self.provider.storage.storage_provider_for_epoch(epoch).delete_epoch_data();
            return Err(error);
        }
        compact(&self.provider, &mut group, &epoch)?;
        shared::sync_slot(&self.provider, &mut group, self.shared.as_deref());
        self.epochs.insert(room_id.to_owned(), Epochs::new(epoch, author, name, opened));
        self.groups.insert(room_id.to_owned(), group);
        self.epochs_dirty = true;
        Ok(())
    }

    /// Keep a group a Welcome put us in while we already hold the room's
    /// group: a second add of us, on a fork of the branch that added us
    /// first (each adder's Welcome carries its own branch). Its epoch joins
    /// the extremities like a commit's would, resolving what its commit
    /// says it resolves (the commit itself we cannot apply, its base being
    /// one we never held), and the fork rule picks the branch like any
    /// other. Whether the epoch was already held, or is one the room has
    /// left behind: the Welcome is then dropped.
    ///
    /// A Welcome can come late or twice (whoever carries it can hold it
    /// back, and a fallback KeyPackage or a sibling's copy of a one-time
    /// one still opens it). Taken then, its epoch would be an extremity
    /// again and our next commit might be built on it, undoing what the
    /// room did since: a leaf moved off a key would be back under it. So
    /// it is not taken if we know the room to have left the epoch
    /// ([`Epochs::left`]), or if our group is further on than the
    /// Welcome's (a second add of us on a
    /// fork is made on the epoch the first was, or a later one).
    // Shortcut: a Welcome onto a fork that started before our branch
    // moved on is dropped too. If that fork wins we are left behind and
    // come back by a ticket (`docs/hadron/DESIGN.md` §5).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn track_sibling(
        &mut self,
        room_id: &RoomId,
        mut group: DmlsGroup,
        base: &DmlsEpoch,
        resolves: &[DmlsEpoch],
        author: &UserId,
        name: &str,
        event_id: &EventId,
        me: &UserId,
    ) -> Result<bool> {
        let epoch = group.derive_epoch_id(self.provider.crypto()).map_err(mls_err)?;
        let held = self.epochs.get_mut(room_id).expect("held");
        if held.holds(&epoch) {
            return Ok(true);
        }
        let behind = self.groups.get(room_id).is_some_and(|ours| ours.epoch() > group.epoch());
        if held.left(&epoch) || behind || Self::right_suite(&group).is_err() {
            let _ = self.provider.storage.storage_provider_for_epoch(epoch).delete_epoch_data();
            return Ok(true);
        }
        compact(&self.provider, &mut group, &epoch)?;
        // Hadron: the epoch we opened by adding ourselves, which nobody has
        // built on, gives way to the branch a member welcomes us onto.
        // Devices that join at once each open such an epoch, which no other
        // joiner can read; were each to count its own as a branch of the
        // fork, each would take it for the winner (it holds no ruling for
        // the others) and add everyone else to it, one rival commit per
        // joiner.
        let resolves = &held.welcomed_over(resolves, me)[..];
        if held.advance(base, resolves, epoch, author, name, Some(event_id), false) {
            self.groups.insert(room_id.to_owned(), group);
        }
        self.epochs_dirty = true;
        Ok(false)
    }

    /// A commit on `base` removed us: that branch is over for us. If we
    /// hold another extremity (a Welcome's branch, see `track_sibling`),
    /// we go on there; with no other, the group is gone.
    pub(crate) fn leave_branch(&mut self, room_id: &RoomId, base: &DmlsEpoch) {
        let Some(held) = self.epochs.get_mut(room_id) else { return };
        let now = now_ms();
        if held.current == *base {
            let Some(next) = held.siblings.pop() else {
                self.drop_group(room_id);
                return;
            };
            let old = std::mem::replace(&mut held.current, next);
            held.past.push((old, now));
            // The live group is loaded from the new current's partition.
            self.groups.remove(room_id);
            self.pending.remove(room_id);
        } else if let Some(at) = held.siblings.iter().position(|s| s == base) {
            let gone = held.siblings.remove(at);
            held.past.push((gone, now));
        } else {
            return;
        }
        self.epochs_dirty = true;
    }

    /// Drop the HPKE key pairs of leaves we hold at no epoch. The store's
    /// global index keeps every key a commit path ever wrote; a commit on
    /// a held epoch needs only our leaf's key there (the rest of the path
    /// is in the partition), so retaining those sweeps the others.
    // Shortcut: loads every held partition's group; index them if the past
    // set gets long.
    fn gc_keys(&self) {
        let mut retain = Vec::new();
        for (room_id, held) in &self.epochs {
            for epoch in held.all() {
                let loaded = (*epoch != held.current || !self.groups.contains_key(room_id))
                    .then(|| {
                        DmlsGroup::load_for_epoch(
                            &self.provider.storage,
                            epoch.clone(),
                            &group_id(room_id),
                        )
                    })
                    .flatten();
                let Some(group) = loaded.as_ref().or_else(|| self.groups.get(room_id)) else {
                    continue;
                };
                let own = group.own_leaf_index();
                retain.extend(group.members().filter(|m| m.index == own).map(|m| m.encryption_key));
            }
        }
        let _ = self.provider.storage.gc_encryption_keys_except(&retain);
    }

    /// Record whether the room is sequenced (see `Epochs::vanilla`).
    pub(crate) fn set_vanilla(&mut self, room_id: &RoomId, vanilla: bool) {
        if let Some(held) = self.epochs.get_mut(room_id)
            && held.vanilla != vanilla
        {
            held.vanilla = vanilla;
            self.epochs_dirty = true;
        }
    }

    /// Forget a room's group and delete the partitions holding it.
    pub(crate) fn drop_group(&mut self, room_id: &RoomId) {
        let held = self.untrack(room_id);
        self.forget(held);
    }

    /// Stop following a room's group, its partitions kept until
    /// [`Self::forget`]: for a group about to be replaced by one tracked
    /// in between (whose keys the sweep then keeps).
    pub(crate) fn untrack(&mut self, room_id: &RoomId) -> Option<Epochs> {
        self.groups.remove(room_id);
        self.pending.remove(room_id);
        self.epochs_dirty = true;
        self.epochs.remove(room_id)
    }

    /// Delete the partitions of a group no longer followed.
    pub(crate) fn forget(&mut self, held: Option<Epochs>) {
        if let Some(held) = held {
            for epoch in held.all() {
                let _ = self
                    .provider
                    .storage
                    .storage_provider_for_epoch(epoch.clone())
                    .delete_epoch_data();
            }
            self.gc_keys();
        }
    }

    /// Record a commit event as applied in a room.
    pub(crate) fn note_applied(&mut self, room_id: &RoomId, event_id: &EventId) {
        if let Some(held) = self.epochs.get_mut(room_id) {
            held.note_applied(event_id);
            self.epochs_dirty = true;
        }
    }

    /// Delete the partitions that left the extremity set more than
    /// `retire_ms` ago, and the leaf keys that went with them.
    fn retire(&mut self, retire_ms: u64) {
        let cutoff = now_ms().saturating_sub(retire_ms);
        let mut retired = false;
        for held in self.epochs.values_mut() {
            for set in [&mut held.past, &mut held.tainted] {
                let (keep, gone): (Vec<_>, Vec<_>) =
                    std::mem::take(set).into_iter().partition(|(_, at)| *at > cutoff);
                *set = keep;
                for (epoch, _) in gone {
                    retired = true;
                    let _ =
                        self.provider.storage.storage_provider_for_epoch(epoch).delete_epoch_data();
                }
            }
        }
        if retired {
            self.epochs_dirty = true;
            self.gc_keys();
        }
        self.sweep();
    }

    /// Delete the message keys older than [`RATCHET_TTL_MS`] from every
    /// held epoch. A ratchet prunes itself only when its sender is next
    /// heard from, so without this a quiet sender's last keys would live
    /// as long as the epoch does.
    // Shortcut: runs when MLS state is next touched, at most every quarter
    // TTL, and loads every held partition; a client idle in every room
    // sweeps late. A timer if that matters.
    fn sweep(&mut self) {
        let now = now_ms();
        if now.saturating_sub(self.swept_at) < RATCHET_TTL_MS / 4 {
            return;
        }
        self.swept_at = now;
        for (room_id, held) in &self.epochs {
            for epoch in held.all() {
                let provider = self.provider.provider_for_epoch(epoch.clone());
                let live = (*epoch == held.current).then(|| self.groups.get_mut(room_id)).flatten();
                let result = match live {
                    Some(group) => group.prune_message_secrets(&provider),
                    None => DmlsGroup::load_for_epoch(
                        &self.provider.storage,
                        epoch.clone(),
                        &group_id(room_id),
                    )
                    .map_or(Ok(()), |mut group| group.prune_message_secrets(&provider)),
                };
                if let Err(error) = result {
                    warn!(%room_id, ?error, "fermion: could not sweep an epoch's message keys");
                }
            }
        }
    }

    /// Apply a commit event: run `f` (which processes and merges it, and
    /// says whether it refused it) on a copy of the group at `base`, the
    /// commit's epoch, then move the extremities, or hold the new epoch as
    /// tainted if `f` refused the commit but merged it anyway. `None` if we
    /// do not hold `base` (the commit's effect is already in our state, or
    /// its base has not reached us) or applied the event before; the caller
    /// records that with [`Epochs::note_applied`], so a commit `f` could
    /// not stage at all is tried again.
    pub(crate) fn apply<R>(
        &mut self,
        room_id: &RoomId,
        event_id: &EventId,
        name: &str,
        base: &DmlsEpoch,
        resolves: &[DmlsEpoch],
        author: &UserId,
        f: impl FnOnce(&mut DmlsGroup, &Provider, &SignatureKeyPair) -> Result<(R, bool)>,
    ) -> Result<Option<R>> {
        let Some(held) = self.epochs.get(room_id) else { return Ok(None) };
        if !held.holds(base) || held.was_applied(event_id) {
            return Ok(None);
        }
        self.at(room_id, base, resolves, author, name, Some(event_id), true, f)
    }

    /// Run `f` on the group as it is at `epoch`: the live group if that is
    /// its current epoch (unless `copy`: a commit from a peer runs on a
    /// loaded copy, since it may turn out tainted), else a copy loaded from
    /// the epoch's partition. If `f` merged a commit by `author`, the new
    /// epoch joins the extremities (resolving `resolves`) under `name`, or
    /// the tainted set if `f` says so, and the group it is at becomes the
    /// live one if the current epoch left the set. `None` if we do not
    /// hold `epoch`.
    #[allow(clippy::too_many_arguments)]
    fn at<R>(
        &mut self,
        room_id: &RoomId,
        epoch: &DmlsEpoch,
        resolves: &[DmlsEpoch],
        author: &UserId,
        name: &str,
        event_id: Option<&EventId>,
        copy: bool,
        f: impl FnOnce(&mut DmlsGroup, &Provider, &SignatureKeyPair) -> Result<(R, bool)>,
    ) -> Result<Option<R>> {
        let Some(held) = self.epochs.get(room_id) else { return Ok(None) };
        if !held.holds(epoch) || (held.vanilla && held.current != *epoch) {
            return Ok(None);
        }
        let is_current = held.current == *epoch;
        let provider = self.provider.provider_for_epoch(epoch.clone());
        let load =
            || DmlsGroup::load_for_epoch(provider.storage(), epoch.clone(), &group_id(room_id));
        let mut loaded = None;
        let group = if is_current && !copy {
            if !self.groups.contains_key(room_id) {
                let Some(group) = load() else { return Ok(None) };
                self.groups.insert(room_id.to_owned(), group);
            }
            self.groups.get_mut(room_id).expect("just loaded")
        } else {
            let displaced = self.pending.remove(room_id).filter(|g| {
                !copy && g.derive_epoch_id(provider.crypto()).ok().as_ref() == Some(epoch)
            });
            let Some(group) = displaced.or_else(load) else { return Ok(None) };
            loaded.insert(group)
        };
        // (One a build of the other ciphersuite left in this store.)
        Self::right_suite(group)?;
        // Our leaf in our device group is this device's own, and a
        // shared leaf may be under a key another device of ours made.
        let own = group.own_leaf_node().map(|leaf| leaf.signature_key().as_slice().to_vec());
        let signer = self
            .device
            .iter()
            .chain(&self.leaf_keys)
            .map(|(signer, _)| signer)
            .find(|signer| Some(signer.public()) == own.as_deref())
            .unwrap_or(&self.signer);
        let (result, tainted) = match f(group, &provider, signer) {
            Ok((result, tainted)) => (Ok(result), tainted),
            Err(error) => (Err(error), false),
        };
        if let Ok(now) = group.derive_epoch_id(provider.crypto())
            && now != *epoch
        {
            if let Err(error) = compact(&self.provider, group, &now) {
                warn!(%room_id, ?error, "fermion: could not compact the new epoch's secrets");
            }
            shared::sync_slot(&self.provider, group, self.shared.as_deref());
            self.epochs_dirty = true;
            let held = self.epochs.get_mut(room_id).expect("held");
            let moved = held.advance(epoch, resolves, now, author, name, event_id, tainted);
            if moved
                && let Some(group) = loaded
                && let Some(live) = self.groups.insert(room_id.to_owned(), group)
                && live.pending_commit().is_some()
            {
                self.pending.insert(room_id.to_owned(), live);
            }
        }
        result.map(Some)
    }
}

/// Per-client fermion state, inside [`super::PhotonState`].
pub(crate) struct State {
    mls: Mutex<Option<Mls>>,
    /// One reconcile at a time (see [`arbiter`]).
    reconciling: Mutex<()>,
    /// One way into a group at a time: a Welcome being applied, or a join
    /// deciding whether it needs an external commit. A join that decided
    /// while its Welcome was half applied would add itself a second time.
    pub(crate) joining: Mutex<()>,
    /// A test asked to take any device of ours into our device group, as a
    /// client that does not care to check would.
    pub(crate) unvetted: std::sync::atomic::AtomicBool,
    /// The devices we let into our device group this session.
    pub(crate) admitted: std::sync::Mutex<BTreeSet<OwnedDeviceId>>,
    /// Our leaf's key is being changed (`Photon::rekey_leaves`).
    pub(crate) rekeying: std::sync::atomic::AtomicBool,
    /// The rooms whose leaf we asked our other devices for, and when.
    leaf_asked: Mutex<HashMap<OwnedRoomId, ruma::time::Instant>>,
    /// The signatures of the sealed messages taken in of late: one is
    /// taken once (`inbox`).
    sealed_seen: std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>,
    /// Keys the answers to what we seal come back to, newest last, each
    /// with when it was made: in memory only, so what was sealed to one
    /// is read by nobody once it is dropped or we stop.
    pub(crate) reply_keys: std::sync::Mutex<std::collections::VecDeque<(HpkeKeyPair, u64)>>,
    /// The reply key each device of ours last gave, and when we heard it.
    pub(crate) device_replies: std::sync::Mutex<HashMap<OwnedDeviceId, (Vec<u8>, u64)>>,
    /// A test's: replace our user's leaf by external commit whatever key
    /// it is under.
    pub(crate) usurper: std::sync::atomic::AtomicBool,
    /// A test switch: our commits name a seal their events do not have.
    pub(crate) misseal: std::sync::atomic::AtomicBool,
    /// Our succession key as secret storage holds it, while it is
    /// unlocked ([`Photon::unlock_succession_key`]). Never stored.
    pub(crate) succession: std::sync::Mutex<Option<String>>,
    /// The first key of our leaf's line as secret storage names it
    /// ([`Photon::LEAF_SECRET`]), while the succession key is unlocked.
    pub(crate) line: std::sync::Mutex<Option<String>>,
    /// Held while a device takes a slot in its user's leaf
    /// (`Photon::ensure_slot`).
    slot_taking: Mutex<()>,
    /// The rooms whose member event of ours is being re-issued for its
    /// inbox key.
    inbox_refreshing: std::sync::Mutex<std::collections::HashSet<OwnedRoomId>>,
    /// The mailboxes we read and the tokens that pay for them.
    #[cfg(feature = "experimental-axion")]
    pub(crate) mailboxes: crate::photon::axion::Mailboxes,
    /// Where a user said their inbox key in a room has moved to
    /// ([`inbox::MovedContent`]): the key their member event names, and
    /// the key to seal to while it still names that one.
    #[allow(clippy::type_complexity)]
    moved: std::sync::Mutex<HashMap<(OwnedRoomId, OwnedUserId), (Vec<u8>, Vec<u8>)>>,
    /// When we last told a user that a key they sealed to has moved.
    moved_said: std::sync::Mutex<HashMap<(OwnedUserId, Vec<u8>), u64>>,
    /// How many sealed messages we took in, ever (a test probe).
    sealed: AtomicUsize,
    /// Sync messages Olm-encrypted to a device of our own (none, where
    /// our devices share a key to seal to).
    pub(crate) olm_to_own: AtomicUsize,
    /// How many commits we refused, ever (a test probe: a refusal is
    /// forgotten once the commit merges).
    refusals: AtomicUsize,
    /// How many rulings failed to verify, ever (a test probe).
    dropped_rulings: AtomicUsize,
    /// How many arbiter equivocations we saw, ever (a test probe).
    equivocations: AtomicUsize,
    /// How many commits we held that the arbiter would not rule when we
    /// reported them, ever (a test probe; see `Photon::rule_unruled`).
    unruled: AtomicUsize,
    parked: member::Parked,
    inline_limit: blob::InlineLimit,
    /// The room our Welcomes claim to be for, if a test says so.
    #[cfg(any(test, feature = "testing"))]
    welcome_room: std::sync::Mutex<Option<OwnedRoomId>>,
    /// How long a member other than the lowest leaf waits before committing.
    commit_delay_ms: AtomicU64,
    /// How long a partition outlives its epoch's place in the extremity set.
    retire_ms: AtomicU64,
    /// How long a fallback KeyPackage's bundle outlives its successor's
    /// upload.
    key_package_grace_ms: AtomicU64,
    /// How long our leaf signs with one key before it is changed, and how
    /// long a key it no longer signs with anywhere is kept
    /// (`Photon::age_leaf_keys`).
    pub(crate) leaf_key_life_ms: AtomicU64,
    pub(crate) leaf_key_grace_ms: AtomicU64,
    /// A login with the recovery key that is asking our devices to let it
    /// in, before it replaces our leaf ([`shared::Entering`]).
    pub(crate) entering: std::sync::Mutex<Option<shared::Entering>>,
    /// Devices of ours that showed this one our leaf under a line our
    /// succession key vouches for (`on_entered`, `on_returned`): their
    /// say-so lets this device into the device group they named
    /// (`own_admit`) and nothing else. Not local trust, which lets a
    /// device into ours (`admit_verified`): an old key of the line shows
    /// as much, and a removed device may hold one.
    // ponytail: in memory, so a join that fails is asked for again after
    // a restart; keep it with the device group's id if that shows.
    pub(crate) vouched: std::sync::Mutex<std::collections::HashSet<ruma::OwnedDeviceId>>,
    /// The homeservers whose keys we asked for this session, to judge
    /// their witnesses by ([`WITNESS_KEYS`]).
    pub(crate) witness_asked: std::sync::Mutex<BTreeSet<OwnedServerName>>,
    /// How long it asks for.
    pub(crate) enter_wait_ms: AtomicU64,
    /// Whether the account says our ciphersuite (`keys.rs: SUITES_TYPE`).
    pub(crate) suite_said: std::sync::atomic::AtomicBool,
    /// Rooms with a delayed reconcile pending: one at a time per room.
    delayed: Mutex<BTreeSet<OwnedRoomId>>,
    /// How many forks in a row we resolved in each room without seeing it
    /// whole in between: what the wait before the next doubles by.
    restless: std::sync::Mutex<BTreeMap<OwnedRoomId, (u32, ruma::time::Instant)>>,
    /// Each arbiter's verified signing keys (current and old) and when the
    /// key object said they stop being valid (ms since the Unix epoch).
    server_keys: Mutex<BTreeMap<OwnedServerName, (Vec<vodozemac::Ed25519PublicKey>, u64)>>,
    /// Sequenced rooms: the ruling that rode beside each commit event's
    /// ciphertext (see `transport::FermionEncryptedContent::ruling`), by
    /// event, until the commit is applied.
    pub(crate) logged: Mutex<Vec<(OwnedEventId, arbiter::Ruling)>>,
    /// Rooms whose arbiter log is being read (see `Photon::pull_log`).
    pub(crate) pulling: Mutex<BTreeSet<OwnedRoomId>>,
    pub(crate) hadron: hadron::State,
    /// Commit without reading the log first or after: what a member trying
    /// to clobber the tip with a stale commit does.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) ignore_log: std::sync::atomic::AtomicBool,
}

impl Default for State {
    fn default() -> Self {
        State {
            mls: Default::default(),
            reconciling: Default::default(),
            joining: Default::default(),
            unvetted: Default::default(),
            admitted: Default::default(),
            rekeying: Default::default(),
            leaf_asked: Default::default(),
            sealed_seen: Default::default(),
            reply_keys: Default::default(),
            device_replies: Default::default(),
            slot_taking: Default::default(),
            usurper: Default::default(),
            misseal: Default::default(),
            succession: Default::default(),
            line: Default::default(),
            inbox_refreshing: Default::default(),
            #[cfg(feature = "experimental-axion")]
            mailboxes: Default::default(),
            moved: Default::default(),
            moved_said: Default::default(),
            sealed: AtomicUsize::new(0),
            olm_to_own: AtomicUsize::new(0),
            refusals: AtomicUsize::new(0),
            dropped_rulings: AtomicUsize::new(0),
            equivocations: AtomicUsize::new(0),
            unruled: AtomicUsize::new(0),
            parked: Default::default(),
            inline_limit: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            welcome_room: Default::default(),
            commit_delay_ms: AtomicU64::new(10_000),
            retire_ms: AtomicU64::new(RETIRE_MS),
            key_package_grace_ms: AtomicU64::new(KEY_PACKAGE_GRACE_MS),
            leaf_key_life_ms: AtomicU64::new(shared::LEAF_KEY_LIFE_MS),
            leaf_key_grace_ms: AtomicU64::new(shared::LEAF_KEY_GRACE_MS),
            entering: Default::default(),
            vouched: Default::default(),
            witness_asked: Default::default(),
            enter_wait_ms: AtomicU64::new(shared::ENTER_WAIT_MS),
            suite_said: Default::default(),
            delayed: Default::default(),
            restless: Default::default(),
            server_keys: Default::default(),
            logged: Default::default(),
            pulling: Default::default(),
            hadron: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            ignore_log: Default::default(),
        }
    }
}

pub mod arbiter;
pub mod blob;
#[cfg(test)]
mod commit_model;
#[cfg(test)]
mod epochs_model;
#[cfg(feature = "experimental-hadron-pq")]
mod guard;
pub mod hadron;
pub mod inbox;
pub mod keys;
pub mod member;
#[cfg(test)]
mod membership_model;
pub mod shared;
pub mod transport;

/// An OpenMLS error, as a photon error.
pub(crate) fn mls_err(error: impl std::fmt::Display) -> Error {
    Error::Mls(error.to_string())
}

/// The MLS group id of a room.
pub(crate) fn group_id(room_id: &RoomId) -> GroupId {
    GroupId::from_slice(room_id.as_bytes())
}

/// The room's name to its arbiter, and so to the homeservers that relay to
/// it: a hash of the room id, which no server is ever shown. Every member
/// derives the same one. Shaped like a room id, as that is what the
/// arbiter's API takes.
pub fn arbiter_room(room_id: &RoomId) -> OwnedRoomId {
    use sha2::Digest as _;
    let hash = sha2::Sha256::new()
        .chain_update(b"org.matrix.experimental.hadron.arbiter_room")
        .chain_update(room_id.as_bytes())
        .finalize();
    let name = ruma::serde::Base64::<ruma::serde::base64::UrlSafe>::new(hash.to_vec()).encode();
    OwnedRoomId::try_from(format!("!{name}:arbiter.invalid")).expect("a room id")
}

/// An epoch's name to the arbiter: the SHA-256 of the MLS commit message
/// that started it, base64 ([`arbiter_room`] names genesis). Every receiver of
/// the commit knows it, whether or not it can merge the commit, and the
/// commit's event id does not: the event carries the ruling that names it.
pub fn commit_name(commit: &[u8]) -> String {
    use sha2::Digest as _;
    ruma::serde::Base64::<ruma::serde::base64::Standard>::new(sha2::Sha256::digest(commit).to_vec())
        .encode()
}

/// A credential's identity: the device, the MLS signature public key it
/// uses, and the device's ed25519 signature over the canonical JSON of the
/// two, which binds the leaf to a device in the Matrix device list. Nothing
/// else ties a leaf to a device: without the signature any member could add
/// a leaf naming another member's device under a key of its own.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Identity {
    /// The user.
    pub user_id: OwnedUserId,
    /// The device.
    pub device_id: OwnedDeviceId,
    /// The leaf's MLS signature public key (standard base64).
    pub key: ruma::serde::Base64,
    /// The device's signature, as `{user: {"ed25519:DEVICE": sig}}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signatures: BTreeMap<OwnedUserId, BTreeMap<ruma::OwnedDeviceKeyId, String>>,
    /// A shared leaf's (`device_id` is [`SHARED`]): the chain from the
    /// user's master key to `key`, in place of a device's signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<crate::photon::identity::Delegation>,
    /// A shared leaf's: the slot each of the user's devices sends from
    /// (the leaf's ratchet is split by slot, so they never share a key). A
    /// device not here only listens, until a commit of the leaf adds it.
    /// Vouched for by the leaf's own signature, like the rest of the node.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub slots: BTreeMap<OwnedDeviceId, u8>,
    /// A shared leaf's: how many times the user's devices have changed the
    /// key their leaf signs with (a device left them) before `key`. Theirs
    /// to keep count by: a commit of the leaf moves it to a later key.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u32,
    /// A shared leaf's: when the user's self-signing key vouched for the
    /// first key of this line (`cert`), in milliseconds. That takes the
    /// recovery key (`docs/hadron/VIRTUAL_CLIENTS.md` §4), so a later one
    /// outranks whatever key the leaf was under: see [`succeeds`].
    #[serde(default)]
    pub recovery: u64,
    /// A shared leaf's, where `recovery` is not 0: the user's succession
    /// key, which vouched for `cert` in place of the self-signing
    /// key. A later recovery replaces this line only under the same key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub succession_key: Option<crate::photon::identity::SuccessionKey>,
    /// A shared leaf's: the keys after `cert`'s, each signed by the one
    /// before it (`generation` of them, `key` the last).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<Link>,
}

/// A key a shared leaf moved to, see [`Identity::chain`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Link {
    /// The key (standard base64).
    pub key: ruma::serde::Base64,
    /// The signature of the key before it over
    /// [`crate::photon::identity::leaf_link_pinning`].
    pub signature: ruma::serde::Base64,
    /// From this key on, the succession key that alone may replace the
    /// line: the user's devices named it (they set recovery up, or changed
    /// the recovery key without the old one, which loses the succession
    /// key that was). Signed for by the key before, with the link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<crate::photon::identity::SuccessionKey>,
    /// The user's homeserver's word that a session of theirs, logged in
    /// then, moved the leaf to this key. Not signed for by the key before
    /// (it is asked for after): see [`Identity::outranks`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<Witness>,
}

/// A homeserver's signed word (its federation key, as a [`Ruling`]) that a
/// session of `user_id`'s, logged in at the time, said `statement`; the
/// `index` counts what it has witnessed for that user, so a later one is
/// by a session that was still logged in later. What a device that was
/// logged out, and kept its keys, cannot get.
///
/// [`Ruling`]: arbiter::Ruling
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Witness {
    /// The user whose session asked.
    pub user_id: OwnedUserId,
    /// What it said.
    pub statement: String,
    /// The server's count of what it witnessed for the user.
    pub index: u64,
    /// The signatures, by server and key id.
    pub signatures: BTreeMap<OwnedServerName, BTreeMap<String, String>>,
    /// The rest (`ts`), covered by the signatures.
    #[serde(flatten)]
    pub rest: BTreeMap<String, serde_json::Value>,
}

type ServerKeys = BTreeMap<OwnedServerName, Vec<vodozemac::Ed25519PublicKey>>;
/// Homeservers' keys, for judging witnesses where nothing can be fetched
/// (`Photon::note_witness_keys` adds to it, never takes away). Public,
/// and every client's in the process.
pub(crate) static WITNESS_KEYS: std::sync::LazyLock<std::sync::Mutex<ServerKeys>> =
    std::sync::LazyLock::new(Default::default);

impl Identity {
    /// The keys of a shared leaf's line, the self-signing key's first.
    fn lineage(&self) -> Vec<Vec<u8>> {
        use ruma::serde::{Base64, base64::Standard};
        let root = self
            .cert
            .as_ref()
            .and_then(|cert| Base64::<Standard>::parse(&cert.key).ok())
            .map(Base64::into_inner);
        root.into_iter().chain(self.chain.iter().map(|link| link.key.as_bytes().to_vec())).collect()
    }

    /// The succession key that alone may replace this line: the last its
    /// own keys named ([`Link::pin`]), else the one that vouched for it.
    pub(crate) fn pin(&self) -> Option<&crate::photon::identity::SuccessionKey> {
        self.chain.iter().rev().find_map(|link| link.pin.as_ref()).or(self.succession_key.as_ref())
    }

    /// What the user's homeserver signs for the link at `at` in the chain.
    pub(crate) fn link_statement(&self, at: usize) -> Option<String> {
        let link = self.chain.get(at)?;
        let generation = u32::try_from(at + 1).ok()?;
        let next = link.key.encode();
        Some(crate::photon::identity::leaf_link(&self.user_id, self.recovery, generation, &next))
    }

    /// The latest witness the user's homeserver gave any link from `from`
    /// on, by its count: only ones that verify, by keys we hold for it.
    fn witnessed_from(&self, from: usize) -> Option<u64> {
        let server = self.user_id.server_name();
        let keys = WITNESS_KEYS.lock().unwrap().get(server).cloned().unwrap_or_default();
        (from..self.chain.len())
            .filter_map(|at| {
                let witness = self.chain[at].witness.as_ref()?;
                (witness.user_id == self.user_id
                    && Some(&witness.statement) == self.link_statement(at).as_ref()
                    && arbiter::signed_by(witness, server, &keys))
                .then_some(witness.index)
            })
            .max()
    }

    /// Whether this line and `old` part ways at a key both come from, and
    /// the user's homeserver witnessed this one later than `old` (or `old`
    /// not at all) after that. Each side's first key after the parting was
    /// signed for by the key they share, so both were the user's devices
    /// once; the one still logged in later is the one that was not
    /// removed.
    // Shortcut: a homeserver that will witness for a removed device gives
    // it the leaf: it is trusted for this, as for its device list.
    fn outranks(&self, old: &Identity) -> bool {
        let (ours, theirs) = (self.lineage(), old.lineage());
        let shared = ours.iter().zip(&theirs).take_while(|(a, b)| a == b).count();
        if self.recovery != old.recovery
            || shared == 0
            || shared == ours.len()
            || shared == theirs.len()
        {
            return false;
        }
        // (The lineage starts with the line's first key: link `shared - 1`
        // is each side's first after the parting.)
        self.witnessed_from(shared - 1) > old.witnessed_from(shared - 1)
    }

    /// Whether `self`, of a later recovery than `old`, may replace it: the
    /// succession key `old`'s line is pinned to is the one that vouched
    /// for ours. So a succession key made later (anyone with the master
    /// key can make one) replaces nothing.
    // Shortcut: a line with no pin (a user who never set recovery up)
    // gives way to the first succession key to come along.
    // A device that holds the leaf's current key can pin the line to a
    // key of its own (`docs/hadron/INVARIANTS.md` S13): what a user who
    // lost the recovery key needs, and what a device not yet removed can
    // abuse.
    fn recovers(&self, old: &Identity) -> bool {
        let by = self.succession_key.as_ref().map(|by| &by.key);
        self.recovery > old.recovery && old.pin().is_none_or(|pin| Some(&pin.key) == by)
    }
}

/// The first key of the line a shared leaf's identity (JSON) is on: the
/// same however often the leaf's own devices move it to a new key, and
/// another's for a line a recovery started.
pub(crate) fn line_of(identity: &str) -> Option<String> {
    serde_json::from_str::<Identity>(identity).ok()?.cert.map(|cert| cert.key)
}

/// Whether a user's shared leaf may give way to `new` where the tree has
/// `old`: the same key; a key of a line `old`'s key is on (the leaf's own
/// devices moved it, and the old key signed for it); or a line the
/// user's succession key vouched for later (a recovery, see
/// [`Identity::recovers`]); or a line that parted from `old`'s and that
/// the user's homeserver witnessed later ([`Identity::outranks`]).
/// Anything else is a key the leaf was moved away from, or a line of some
/// device's own making: what a device that was logged out, and kept what
/// it had, can offer. Both credentials are taken to be verified already
/// ([`verify_shared`]). A leaf that is one device's own may always be
/// replaced: this rule constrains shared leaves only.
pub(crate) fn succeeds(old: &Credential, new: &Credential) -> bool {
    let (Some(old), Some(new)) = (Identity::parse(old), Identity::parse(new)) else {
        return false;
    };
    if old.device_id != SHARED || new.device_id != SHARED {
        return true;
    }
    old.key == new.key
        || new.lineage().iter().any(|key| key == old.key.as_bytes())
        || new.recovers(&old)
        || new.outranks(&old)
}

/// Whether `new` is a line the succession key `old` is pinned to vouched
/// for later: the recovery arm of [`succeeds`] alone (not a line `old`'s
/// own key extended, which any holder of that key can make).
pub(crate) fn recovered(old: &Credential, new: &Credential) -> bool {
    matches!(
        (Identity::parse(old), Identity::parse(new)),
        (Some(old), Some(new)) if new.recovers(&old)
    )
}

/// The user of the shared leaf `identity` (JSON) and the latest witness
/// their homeserver gave its line, if any that verifies.
fn witnessed(identity: &[u8]) -> Option<(OwnedUserId, u64)> {
    let identity: Identity = serde_json::from_slice(identity).ok()?;
    let index = identity.witnessed_from(0)?;
    Some((identity.user_id, index))
}

/// Whether a member whose events a shared leaf of identity `old` (JSON)
/// signed for may go on to one of identity `new`: [`succeeds`].
pub(crate) fn leaf_follows(old: &str, new: &str) -> bool {
    let credential = |identity: &str| BasicCredential::new(identity.as_bytes().to_vec()).into();
    succeeds(&credential(old), &credential(new))
}

/// The signing key `delegation` gives `member`, whose master key is
/// `master`, by the word of their shared leaf of identity `leaf` (JSON):
/// the identity chains the leaf's key to the master key, and that key
/// signed for the signing key.
pub(crate) fn leaf_delegated(
    member: &UserId,
    master: &vodozemac::Ed25519PublicKey,
    leaf: &str,
    delegation: &crate::photon::identity::Delegation,
) -> Option<vodozemac::Ed25519PublicKey> {
    let identity: Identity = serde_json::from_str(leaf).ok()?;
    let credential = BasicCredential::new(leaf.as_bytes().to_vec()).into();
    verify_shared(&credential, identity.key.as_bytes(), master)?;
    let key = <[u8; 32]>::try_from(identity.key.as_bytes()).ok()?;
    let key = vodozemac::Ed25519PublicKey::from_slice(&key).ok()?;
    let signed = crate::photon::identity::signing_message(member, &delegation.key);
    crate::photon::identity::verifies(&key, &signed, &delegation.signature).then_some(())?;
    vodozemac::Ed25519PublicKey::from_base64(&delegation.key).ok()
}

/// Whether a device should make leaves with the shared leaf identity
/// `new` in place of `old`: further along its line, or a recovery of it.
pub(crate) fn outranks(new: &[u8], old: &[u8]) -> bool {
    let identity = |bytes| serde_json::from_slice::<Identity>(bytes).ok();
    let (Some(new), Some(old)) = (identity(new), identity(old)) else { return false };
    new.recovers(&old) || (new.recovery == old.recovery && new.generation > old.generation)
}

/// A shared leaf identity's place among its user's: by recovery, then by
/// how far along its line.
pub(crate) fn rank_of(identity: &[u8]) -> (u64, u32) {
    serde_json::from_slice::<Identity>(identity).map_or((0, 0), |i| (i.recovery, i.generation))
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// [`Identity::generation`] of a shared leaf's identity.
pub(crate) fn generation_of(identity: &[u8]) -> u32 {
    serde_json::from_slice::<Identity>(identity).map_or(0, |identity| identity.generation)
}

/// A copy of a signing key.
// Shortcut: by way of its serialisation; the type is not `Clone`.
pub(crate) fn copy_key(key: &SignatureKeyPair) -> Result<SignatureKeyPair> {
    rmp_serde::from_slice(&rmp_serde::to_vec(key).map_err(mls_err)?).map_err(mls_err)
}

/// The device a leaf shared by all of a user's devices names (to-device's
/// own word for "all of them").
pub(crate) const SHARED: &str = "*";

impl Identity {
    /// The canonical JSON the device signs.
    pub(crate) fn signable(user_id: &UserId, device_id: &DeviceId, key: &[u8]) -> String {
        let object = serde_json::json!({
            "user_id": user_id,
            "device_id": device_id,
            "key": ruma::serde::Base64::<ruma::serde::base64::Standard>::new(key.to_vec()),
        });
        ruma::canonical_json::to_canonical_value(object)
            .expect("an object of strings is canonicalisable")
            .to_string()
    }

    fn parse(credential: &Credential) -> Option<Identity> {
        let basic = BasicCredential::try_from(credential.clone()).ok()?;
        serde_json::from_slice(basic.identity()).ok()
    }
}

/// The identity bytes of a credential naming `device` with signature key
/// `key`, carrying `signatures`.
pub(crate) fn identity(
    user_id: &UserId,
    device_id: &DeviceId,
    key: &[u8],
    signatures: BTreeMap<OwnedUserId, BTreeMap<ruma::OwnedDeviceKeyId, String>>,
    cert: Option<crate::photon::identity::Delegation>,
) -> Vec<u8> {
    serde_json::to_vec(&Identity {
        user_id: user_id.to_owned(),
        device_id: device_id.to_owned(),
        key: ruma::serde::Base64::new(key.to_vec()),
        signatures,
        cert,
        slots: BTreeMap::new(),
        generation: 0,
        recovery: 0,
        succession_key: None,
        chain: Vec::new(),
    })
    .expect("strings serialize")
}

/// The user a shared leaf with signature key `signature_key` belongs to,
/// as `(user, SHARED)`: its identity chains that key to `master`, the
/// user's master key.
pub(crate) fn verify_shared(
    credential: &Credential,
    signature_key: &[u8],
    master: &vodozemac::Ed25519PublicKey,
) -> Option<(OwnedUserId, OwnedDeviceId)> {
    // As in `verify_identity`: a chain that verified once always will, so
    // the result is cached.
    // Shortcut: never evicted.
    type Checked = (Vec<u8>, Vec<u8>, [u8; 32]);
    static VERIFIED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<Checked>>> =
        std::sync::LazyLock::new(Default::default);
    let basic = BasicCredential::try_from(credential.clone()).ok()?;
    let identity: Identity = serde_json::from_slice(basic.identity()).ok()?;
    if identity.device_id != SHARED || identity.key.as_bytes() != signature_key {
        return None;
    }
    // No leaf without a succession key to replace it by: a user sets
    // recovery up before they are in any room.
    identity.pin()?;
    let checked = (basic.identity().to_vec(), signature_key.to_vec(), *master.as_bytes());
    if !VERIFIED.lock().unwrap().contains(&checked) {
        let cert = identity.cert?;
        let user = &identity.user_id;
        // A device's own first line is the self-signing key's to vouch
        // for; one that replaces another, the succession key's.
        // (A first line names its succession key in a link, which its
        // key signs for: one it merely claims would be nobody's word.)
        let mut key = match (identity.recovery, &identity.succession_key) {
            (0, None) => crate::photon::identity::leaf_key_of(user, master, cert, 0)?,
            (0, Some(_)) => return None,
            (recovery, Some(by)) => {
                crate::photon::identity::succeeded_key_of(user, master, &cert, by, recovery)?
            }
            _ => return None,
        };
        if identity.chain.len() != identity.generation as usize {
            return None;
        }
        for (link, generation) in identity.chain.iter().zip(1u32..) {
            let next = link.key.encode();
            // A succession key a link names is one the master key signed.
            if let Some(pin) = &link.pin {
                crate::photon::identity::succession_key_of(user, master, pin)?;
            }
            let signed = crate::photon::identity::leaf_link_pinning(
                &identity.user_id,
                identity.recovery,
                generation,
                &next,
                link.pin.as_ref(),
            );
            let signature =
                vodozemac::Ed25519Signature::from_slice(link.signature.as_bytes()).ok()?;
            key.verify(signed.as_bytes(), &signature).ok()?;
            key = vodozemac::Ed25519PublicKey::from_slice(
                &<[u8; 32]>::try_from(link.key.as_bytes()).ok()?,
            )
            .ok()?;
        }
        if key.as_bytes() != signature_key {
            return None;
        }
        VERIFIED.lock().unwrap().insert(checked);
    }
    Some((identity.user_id, identity.device_id))
}

/// The device a credential claims to be. Unverified: use it to name a leaf
/// (recipients, removals, logs), never to admit one; that takes
/// [`verify_identity`] or [`bound_device`].
pub fn device_of(credential: &Credential) -> Option<(OwnedUserId, OwnedDeviceId)> {
    Identity::parse(credential).map(|i| (i.user_id, i.device_id))
}

/// The device a credential names, if the credential's identity carries
/// that device's ed25519 signature over the device and `signature_key`,
/// the leaf's MLS key: the device vouched for this leaf.
pub(crate) fn verify_identity(
    credential: &Credential,
    signature_key: &[u8],
    ed25519: &vodozemac::Ed25519PublicKey,
) -> Option<(OwnedUserId, OwnedDeviceId)> {
    let identity = Identity::parse(credential)?;
    if identity.key.as_bytes() != signature_key {
        return None;
    }
    let key_id =
        ruma::DeviceKeyId::from_parts(ruma::DeviceKeyAlgorithm::Ed25519, &identity.device_id);
    let signature = identity.signatures.get(&identity.user_id)?.get(&key_id)?;
    let signable = Identity::signable(&identity.user_id, &identity.device_id, signature_key);
    // A signature that verified once always will, and every reconcile asks
    // about every leaf, so the result is cached: uncached, verification
    // dominates an idle sync in a large room.
    // Shortcut: never evicted, one entry per leaf ever checked; cap it if a
    // long-lived process in huge rooms shows it.
    static VERIFIED: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashSet<(String, String, String)>>,
    > = std::sync::LazyLock::new(Default::default);
    let checked = (signable, signature.clone(), ed25519.to_base64());
    if !VERIFIED.lock().unwrap().contains(&checked) {
        let signature = vodozemac::Ed25519Signature::from_base64(signature).ok()?;
        ed25519.verify(checked.0.as_bytes(), &signature).ok()?;
        VERIFIED.lock().unwrap().insert(checked);
    }
    Some((identity.user_id, identity.device_id))
}

/// Whether a device's leaf carries the word of its user's self-signing
/// key for it, chained to one of `masters`
/// (`identity::device_leaf_cert`).
pub(crate) fn certified(
    credential: &Credential,
    signature_key: &[u8],
    masters: &[vodozemac::Ed25519PublicKey],
) -> bool {
    // As in `verify_identity`: cached, never evicted.
    type Checked = (Vec<u8>, [u8; 32]);
    static VERIFIED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<Checked>>> =
        std::sync::LazyLock::new(Default::default);
    let Ok(basic) = BasicCredential::try_from(credential.clone()) else { return false };
    let Ok(identity) = serde_json::from_slice::<Identity>(basic.identity()) else { return false };
    if identity.device_id == SHARED || identity.key.as_bytes() != signature_key {
        return false;
    }
    let Some(cert) = identity.cert else { return false };
    masters.iter().any(|master| {
        let checked = (basic.identity().to_vec(), *master.as_bytes());
        if VERIFIED.lock().unwrap().contains(&checked) {
            return true;
        }
        let key = crate::photon::identity::device_leaf_key_of(
            &identity.user_id,
            &identity.device_id,
            master,
            cert.clone(),
        );
        let holds = key.is_some_and(|key| key.as_bytes()[..] == *signature_key);
        if holds {
            VERIFIED.lock().unwrap().insert(checked);
        }
        holds
    })
}

/// Whose leaf is wanted in a group, and whose KeyPackage adds it: a
/// device's or, where a user's devices share a leaf, a user's (nobody's
/// device list is looked at: the package is any device of theirs',
/// claimed as `*`, and bound to their master key).
#[derive(Clone, Debug)]
pub(crate) enum Adding {
    Device(crate::encryption::identities::Device),
    User(OwnedUserId),
}

impl Adding {
    pub(crate) fn user_id(&self) -> &UserId {
        match self {
            Self::Device(device) => device.user_id(),
            Self::User(user) => user,
        }
    }

    pub(crate) fn device_id(&self) -> &DeviceId {
        match self {
            Self::Device(device) => device.device_id(),
            Self::User(_) => SHARED.into(),
        }
    }

    pub(crate) fn device(&self) -> Option<&crate::encryption::identities::Device> {
        match self {
            Self::Device(device) => Some(device),
            Self::User(_) => None,
        }
    }
}

/// The devices a room's group should hold leaves for, and the members
/// whose devices we could not see when we looked.
#[derive(Default)]
pub(crate) struct Wanted {
    pub(crate) devices: BTreeMap<(OwnedUserId, OwnedDeviceId), Adding>,
    /// Joined or invited members with no eligible device known to us: their
    /// server is unreachable (a partition) or they have no keys yet. Their
    /// leaves cannot be checked, so they are taken on trust from whoever
    /// signed the Welcome or commit, and checked once the list arrives
    /// (the next reconcile removes any that do not bind).
    pub(crate) unknown: BTreeSet<OwnedUserId>,
    /// One leaf per user: `devices` is keyed by `(user, SHARED)` and holds
    /// the user, and a leaf is bound by its chain to the user's master
    /// key, here.
    pub(crate) masters: Option<BTreeMap<OwnedUserId, vodozemac::Ed25519PublicKey>>,
    /// A leaf per device, cross-signing required: the master keys the
    /// room's state names each user by. A leaf of theirs is one their
    /// self-signing key certified under one of these ([`certified`]),
    /// whatever identity a homeserver serves for them and whether or not
    /// we can see their devices. Absent for a user the room names by no
    /// key.
    pub(crate) roots: BTreeMap<OwnedUserId, Vec<vodozemac::Ed25519PublicKey>>,
    /// Invited users whose invite names the leaf their inviter knew them
    /// by (its identity): no other leaf of theirs is wanted than one it
    /// may give way to.
    pub(crate) invited: BTreeMap<OwnedUserId, Vec<u8>>,
    /// Where leaves are shared: the leaves the member events of our
    /// state now name, by user (`identity::named_leaves_in`). What a tree
    /// we take whole is judged by ([`Self::accepts_in_tree`]); a commit
    /// is judged by the state where it sits instead.
    pub(crate) named: BTreeMap<OwnedUserId, Vec<String>>,
}

impl Wanted {
    /// The wanted device a leaf is bound to, see [`bound_device`].
    pub(crate) fn bound(
        &self,
        credential: &Credential,
        signature_key: &[u8],
    ) -> Option<(OwnedUserId, OwnedDeviceId)> {
        let Some(masters) = &self.masters else {
            return bound_device(credential, signature_key, &self.devices)
                .filter(|_| self.rooted(credential, signature_key));
        };
        self.devices.get(&device_of(credential)?)?;
        self.chained(masters, credential, signature_key)
    }

    /// Whether a device's leaf is under a master key the room names its
    /// user by, where it names one (`roots`).
    fn rooted(&self, credential: &Credential, signature_key: &[u8]) -> bool {
        device_of(credential)
            .and_then(|(user, _)| self.roots.get(&user))
            .is_none_or(|roots| certified(credential, signature_key, roots))
    }

    /// The shared leaf `credential` is, if it chains to the master key
    /// the room names its user by and may follow the leaf an invite named.
    fn chained(
        &self,
        masters: &BTreeMap<OwnedUserId, vodozemac::Ed25519PublicKey>,
        credential: &Credential,
        signature_key: &[u8],
    ) -> Option<(OwnedUserId, OwnedDeviceId)> {
        let user = device_of(credential)?.0;
        let master = masters.get(&user)?;
        let bound = verify_shared(credential, signature_key, master)?;
        let named = self.invited.get(&user).and_then(|identity| self.verified(master, identity));
        named.is_none_or(|named| succeeds(&named, credential)).then_some(bound)
    }

    /// A leaf identity as a credential, if it is the user's at all. One
    /// that is not says nothing (whoever named it was wrong, and is no
    /// worse than silent).
    fn verified(
        &self,
        master: &vodozemac::Ed25519PublicKey,
        identity: &[u8],
    ) -> Option<Credential> {
        let key = serde_json::from_slice::<Identity>(identity).ok()?.key;
        let named: Credential = BasicCredential::new(identity.to_vec()).into();
        verify_shared(&named, key.as_bytes(), master).map(|_| named)
    }

    /// Whether a leaf new to the group follows a leaf the room's member
    /// events name for its user where the commit sits (`named`: the leaf
    /// an invite names, the leaf their own event delegates by): one of
    /// them, if any is theirs. Judged there and not on our state now, so that every
    /// member judges it alike.
    pub(crate) fn follows_named_leaf(
        &self,
        named: &BTreeMap<OwnedUserId, Vec<String>>,
        credential: &Credential,
    ) -> bool {
        let (Some(masters), Some((user, _))) = (&self.masters, device_of(credential)) else {
            return true;
        };
        let Some(master) = masters.get(&user) else { return true };
        let mut verified = named
            .get(&user)
            .into_iter()
            .flatten()
            .filter_map(|identity| self.verified(master, identity.as_bytes()))
            .peekable();
        verified.peek().is_none() || verified.any(|leaf| succeeds(&leaf, credential))
    }

    /// The leaf that stands for `device` in `devices`.
    pub(crate) fn leaf_of(&self, user: &UserId, device: &DeviceId) -> (OwnedUserId, OwnedDeviceId) {
        match self.masters {
            Some(_) => (user.to_owned(), SHARED.into()),
            None => (user.to_owned(), device.to_owned()),
        }
    }

    /// Bound, or a leaf of a member whose devices we cannot see yet: a
    /// joined member's (on trust where the room names them by no key,
    /// else by their self-signing key's word for it), and anyone's that chains to the master
    /// key the room names them by (an invitee across a partition, whose
    /// leaf the inviter added; no device of theirs is needed to check it).
    pub(crate) fn accepts(&self, credential: &Credential, signature_key: &[u8]) -> bool {
        self.bound(credential, signature_key).is_some()
            || (device_of(credential).is_some_and(|(user, _)| self.unknown.contains(&user))
                && self.rooted(credential, signature_key))
            || self
                .masters
                .as_ref()
                .is_some_and(|masters| self.chained(masters, credential, signature_key).is_some())
    }
}

impl Wanted {
    /// [`Self::accepts`], for a leaf of a tree we take whole (a ticket's,
    /// a Welcome's, a sibling's): it must also follow the leaf our state
    /// names for its user, as a leaf a commit adds must
    /// ([`Self::follows_named_leaf`]). Else a line under the user's master
    /// key that their devices never made, or a key their leaf moved on
    /// from, would stand in the tree.
    pub(crate) fn accepts_in_tree(&self, credential: &Credential, signature_key: &[u8]) -> bool {
        self.accepts(credential, signature_key) && self.follows_named_leaf(&self.named, credential)
    }
}

/// [`verify_identity`] against the device the credential names among
/// `wanted`, the room's eligible devices: the leaf is one the room wants
/// and the device vouched for it.
pub(crate) fn bound_device(
    credential: &Credential,
    signature_key: &[u8],
    wanted: &BTreeMap<(OwnedUserId, OwnedDeviceId), Adding>,
) -> Option<(OwnedUserId, OwnedDeviceId)> {
    let claimed = device_of(credential)?;
    let ed25519 = wanted.get(&claimed)?.device()?.ed25519_key()?;
    verify_identity(credential, signature_key, &ed25519)
}

/// How far out of order, and how far ahead, a sender's messages may arrive
/// within an epoch. OpenMLS's defaults (5 behind, 1000 ahead) suit an
/// ordered channel; to-device delivery after a federation outage replays
/// a sender's backlog after its live messages, and with the defaults whole
/// batches are dropped as "generation too old". Each skipped generation
/// keeps one secret per sender until it is used.
// Shortcut: fixed window; derive from the parked-queue cap if it ever moves.
const RATCHET_WINDOW: u32 = 2048;

/// How long a skipped generation's key is kept. The fork prunes them by
/// age as well as by count, and keeps none at all unless told to (strict
/// forward secrecy, no reordering); an hour covers a federation outage's
/// replay, after which the message is lost like any undecryptable one.
const RATCHET_TTL_MS: u64 = 60 * 60 * 1000;

fn sender_ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(RATCHET_WINDOW, RATCHET_WINDOW)
        .with_past_secret_ttl_ms(RATCHET_TTL_MS)
}

/// The group context extension that holds the room's seal: the state heads
/// of the last commit a member made (`docs/hadron/INVARIANTS.md` G11).
/// The group agrees on it as on the rest of its context, an external
/// commit cannot change it, and a GroupInfo is signed over it, so whoever
/// is on an epoch, however it came there, seals the room where the others
/// on it do.
pub(crate) const SEAL: u16 = 0xf5ea;

/// What a leaf of ours says it supports: the seal, and for a last-resort
/// KeyPackage that extension too (the fork checks a KeyPackage's
/// extensions against its leaf's capabilities).
pub(crate) fn capabilities(last_resort: bool) -> Capabilities {
    let extensions = [ExtensionType::Unknown(SEAL), ExtensionType::LastResort];
    let extensions = &extensions[..if last_resort { 2 } else { 1 }];
    Capabilities::new(None, None, Some(extensions), None, None)
}

/// The group context's extensions after a member's commit whose event has
/// the state heads `heads`: all of them, so two members make the same.
pub(crate) fn seal_context(heads: &[OwnedEventId]) -> Extensions {
    let seal = serde_json::to_vec(heads).expect("event ids serialise");
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(SEAL)],
            &[],
            &[],
        )),
        Extension::Unknown(SEAL, UnknownExtension(seal)),
    ])
    .expect("two kinds of extension")
}

/// The seal the group's context holds: none before a member's first commit.
pub(crate) fn sealed(group: &MlsGroup) -> Option<Vec<OwnedEventId>> {
    serde_json::from_slice(&group.extensions().unknown(SEAL)?.0).ok()
}

/// Group settings: handshake messages in the clear (they ride inside
/// encrypted PDUs anyway, and a member past that epoch can still parse one),
/// the tree in Welcomes, no past epochs kept inside the group state (see
/// [`PAST_EPOCHS`]), and a wide reordering window.
pub(crate) fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities(false))
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(PAST_EPOCHS)
        .sender_ratchet_configuration(sender_ratchet())
        .build()
}

/// The same settings for a group joined from a Welcome.
pub(crate) fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(PAST_EPOCHS)
        .sender_ratchet_configuration(sender_ratchet())
        .build()
}

impl Photon {
    /// Run `f` on the MLS provider and our signing key, then write the rows
    /// `f` changed back. One caller at a time: OpenMLS group operations are
    /// not reentrant.
    pub(crate) async fn with_mls<R>(
        &self,
        f: impl FnOnce(&Provider, &SignatureKeyPair, &CredentialWithKey) -> Result<R>,
    ) -> Result<R> {
        self.with_loaded(|mls| f(&mls.provider, &mls.signer, &mls.credential())).await
    }

    /// Run `f` on a room's group (loading it from the store if this is the
    /// first use), a provider bound to the group's epoch and our signing
    /// key, then write the store back. `None` if we hold no group for the
    /// room. A commit merged by `f` moves the group to a new partition; the
    /// one it left is kept for late messages until it retires.
    pub(crate) async fn with_group<R>(
        &self,
        room_id: &RoomId,
        f: impl FnOnce(&mut DmlsGroup, &Provider, &SignatureKeyPair) -> Result<R>,
    ) -> Result<Option<R>> {
        let me = self.member_id().await?;
        self.with_group_resolving(room_id, &[], &me, f).await
    }

    /// [`Self::with_group`] for merging a commit by `author` on the current
    /// epoch, which `resolves` the given sibling extremities.
    pub(crate) async fn with_group_resolving<R>(
        &self,
        room_id: &RoomId,
        resolves: &[DmlsEpoch],
        author: &UserId,
        f: impl FnOnce(&mut DmlsGroup, &Provider, &SignatureKeyPair) -> Result<R>,
    ) -> Result<Option<R>> {
        self.with_loaded(|mls| {
            let Some(current) = mls.epochs.get(room_id).map(|e| e.current.clone()) else {
                return Ok(None);
            };
            mls.at(room_id, &current, resolves, author, "", None, false, |g, p, s| {
                f(g, p, s).map(|r| (r, false))
            })
        })
        .await
    }

    /// [`Self::with_group_resolving`] on the group at `epoch`, a held
    /// extremity that need not be the current one: a resolution is built on
    /// the canonical branch wherever we stand. The epoch a merge starts is
    /// named `name` to the arbiter.
    pub(crate) async fn with_group_at_resolving<R>(
        &self,
        room_id: &RoomId,
        epoch: &DmlsEpoch,
        resolves: &[DmlsEpoch],
        author: &UserId,
        name: &str,
        event_id: &EventId,
        f: impl FnOnce(&mut DmlsGroup, &Provider, &SignatureKeyPair) -> Result<R>,
    ) -> Result<Option<R>> {
        self.with_loaded(|mls| {
            mls.at(room_id, epoch, resolves, author, name, Some(event_id), false, |g, p, s| {
                f(g, p, s).map(|r| (r, false))
            })
        })
        .await
    }

    /// The epochs a room holds and the commits it refused.
    pub(crate) async fn epochs(&self, room_id: &RoomId) -> Result<Option<Epochs>> {
        self.with_loaded(|mls| Ok(mls.epochs.get(room_id).cloned())).await
    }

    /// Record the epoch one of our own events is sent under (`epoch`, else
    /// the room's current one), so its timeline item shows it like a
    /// received event's (`unsigned.fermion_epoch`).
    pub(crate) async fn stamp_own(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        epoch: Option<&DmlsEpoch>,
    ) -> Result<()> {
        let epoch = match epoch {
            Some(e) => Some(e.clone()),
            None => self.epochs(room_id).await?.map(|h| h.current),
        };
        if let Some(epoch) = epoch {
            let hex: String = epoch.iter().map(|b| format!("{b:02x}")).collect();
            self.state().set_epoch_of(event_id.to_owned(), hex);
        }
        Ok(())
    }

    /// Debugging: a room's MLS group as this device holds it, as JSON. The
    /// MLS epoch number, the DMLS epochs held (hex ids: current, sibling
    /// extremities, past, tainted), the refused commits, the latest arbiter
    /// ruling, and the leaves of the ratchet tree (leaf index, user, device),
    /// for a playground to draw. `None` if we hold no group for the room.
    pub async fn export_mls(&self, room_id: &RoomId) -> Result<Option<serde_json::Value>> {
        let Some(epochs) = self.epochs(room_id).await? else {
            return Ok(None);
        };
        let hex = |e: &DmlsEpoch| e.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let leaves_of = |group: &mut DmlsGroup| -> Vec<serde_json::Value> {
            group
                .members()
                .map(|m| {
                    let (user, device) = device_of(&m.credential)
                        .map(|(u, d)| (u.to_string(), d.to_string()))
                        .unwrap_or_default();
                    serde_json::json!({ "index": m.index.u32(), "user": user, "device": device })
                })
                .collect()
        };
        let Some((epoch, leaves)) = self
            .with_group(room_id, |group, _, _| Ok((group.epoch().as_u64(), leaves_of(group))))
            .await?
        else {
            return Ok(None);
        };
        // The tree of each fork we hold beside the current epoch.
        let mut forks = Vec::new();
        for sibling in &epochs.siblings {
            if let Some(leaves) =
                self.with_group_at(room_id, sibling, |group, _, _| Ok(leaves_of(group))).await?
            {
                forks.push(serde_json::json!({ "epoch": hex(sibling), "leaves": leaves }));
            }
        }
        Ok(Some(serde_json::json!({
            "epoch": epoch,
            "vanilla_mls": epochs.vanilla || self.vanilla_mls(room_id).await,
            "epochs": {
                "current": hex(&epochs.current),
                "siblings": epochs.siblings.iter().map(hex).collect::<Vec<_>>(),
                "past": epochs.past.iter().map(|(e, _)| hex(e)).collect::<Vec<_>>(),
                "tainted": epochs.tainted.iter().map(|(e, _)| hex(e)).collect::<Vec<_>>(),
                "refused": epochs.refused.iter().map(|r| r.event_id.to_string()).collect::<Vec<_>>(),
                "rulings": epochs.rulings,
                // Which commit (its hash, or the room id for genesis)
                // started each recent epoch, and who authored it: with the
                // commit events' `epoch` (the one they close) this is the
                // epoch DAG.
                "started": epochs.started.iter().map(|(e, author, name)| serde_json::json!({
                    "epoch": hex(e), "author": author, "name": name,
                    "event_id": epochs.opened_by(e),
                })).collect::<Vec<_>>(),
            },
            "leaves": leaves,
            "forks": forks,
        })))
    }

    /// Like [`Self::with_group`], on the group as it was at `epoch`: the
    /// live group if that is its epoch, else a copy loaded from that
    /// epoch's partition. `None` if we do not hold the epoch.
    pub(crate) async fn with_group_at<R>(
        &self,
        room_id: &RoomId,
        epoch: &DmlsEpoch,
        f: impl FnOnce(&mut DmlsGroup, &Provider, &SignatureKeyPair) -> Result<R>,
    ) -> Result<Option<R>> {
        let me = self.member_id().await?;
        self.with_loaded(|mls| {
            mls.at(room_id, epoch, &[], &me, "", None, false, |g, p, s| {
                f(g, p, s).map(|r| (r, false))
            })
        })
        .await
    }

    /// Create a room's group with us as its only member.
    pub(crate) async fn create_group(
        &self,
        room_id: &RoomId,
        vanilla_mls: bool,
        devices: bool,
    ) -> Result<()> {
        let me = self.member_id().await?;
        self.with_loaded(|mls| {
            let (signer, credential) = mls.leaf_as(devices);
            let group = DmlsGroup::new_with_group_id(
                &mls.provider,
                signer,
                &create_config(),
                credential,
                group_id(room_id),
            )
            .map_err(mls_err)?;
            mls.track(room_id, group, &me, arbiter_room(room_id).as_str(), None)?;
            mls.set_vanilla(room_id, vanilla_mls);
            Ok(())
        })
        .await
    }

    /// How long a partition is kept for late messages after its epoch left
    /// the extremity set, in ms. Its secrets and our leaf's HPKE key go
    /// with it.
    pub fn set_retire_ms(&self, ms: u64) {
        self.state().fermion.retire_ms.store(ms, Ordering::Relaxed);
    }

    /// How long a fallback KeyPackage's private keys are kept after its
    /// successor is uploaded, in ms.
    pub fn set_key_package_grace_ms(&self, ms: u64) {
        self.state().fermion.key_package_grace_ms.store(ms, Ordering::Relaxed);
    }

    pub(crate) fn key_package_grace_ms(&self) -> u64 {
        self.state().fermion.key_package_grace_ms.load(Ordering::Relaxed)
    }

    /// Test access to the published KeyPackages whose bundles we still
    /// hold.
    #[cfg(test)]
    pub(crate) async fn key_packages_for_testing(&self) -> Vec<TrackedKeyPackage> {
        self.with_loaded(|mls| Ok(mls.key_packages.clone())).await.unwrap()
    }

    /// Test access: whether the store still holds the bundle of the
    /// KeyPackage with this id.
    #[cfg(test)]
    pub(crate) async fn key_package_held_for_testing(&self, id: &KeyPackageRef) -> bool {
        use openmls_traits::storage::StorageProvider as _;
        self.with_loaded(|mls| {
            let held: Option<KeyPackageBundle> =
                mls.provider.storage.key_package(id).map_err(mls_err)?;
            Ok(held.is_some())
        })
        .await
        .unwrap()
    }

    /// Test access to how many HPKE key pairs the store's index holds.
    #[cfg(any(test, feature = "testing"))]
    pub async fn encryption_key_pair_count_for_testing(&self) -> usize {
        self.with_loaded(|mls| Ok(mls.provider.storage.encryption_key_pair_count())).await.unwrap()
    }

    /// A room's epoch extremities, the current first, each with the commit
    /// that opened it, for a heads announcement.
    pub(crate) async fn extremity_heads(
        &self,
        room_id: &RoomId,
    ) -> Vec<super::transport::EpochHead> {
        self.with_loaded(|mls| {
            Ok(mls.epochs.get(room_id).map_or_else(Vec::new, |held| {
                std::iter::once(&held.current)
                    .chain(&held.siblings)
                    .map(|e| super::transport::EpochHead {
                        epoch: ruma::serde::Base64::new(e.0.clone()),
                        commit: held.opened_by(e).cloned(),
                    })
                    .collect()
            }))
        })
        .await
        .unwrap_or_default()
    }

    /// Of a peer's announced epoch extremities, those we hold no partition
    /// for (every epoch, if we hold no group for the room).
    pub(crate) async fn unheld_heads(
        &self,
        room_id: &RoomId,
        theirs: &[super::transport::EpochHead],
    ) -> Vec<super::transport::EpochHead> {
        self.with_loaded(|mls| {
            Ok(theirs
                .iter()
                .filter(|h| {
                    mls.epochs
                        .get(room_id)
                        .is_none_or(|held| !held.holds(&DmlsEpoch(h.epoch.as_bytes().to_vec())))
                })
                .cloned()
                .collect())
        })
        .await
        .unwrap_or_default()
    }

    /// Test access to a room's extremities, the current epoch id first.
    #[cfg(any(test, feature = "testing"))]
    pub async fn extremities_for_testing(&self, room_id: &RoomId) -> Vec<Vec<u8>> {
        self.with_loaded(|mls| {
            Ok(mls.epochs.get(room_id).map_or_else(Vec::new, |e| {
                std::iter::once(&e.current).chain(&e.siblings).map(|e| e.0.clone()).collect()
            }))
        })
        .await
        .unwrap()
    }

    /// Test access to how many commits we have refused, ever.
    #[cfg(any(test, feature = "testing"))]
    pub fn refusals_for_testing(&self) -> usize {
        self.state().fermion.refusals.load(Ordering::Relaxed)
    }

    /// Test access to how many rulings failed to verify, ever.
    #[cfg(any(test, feature = "testing"))]
    pub fn dropped_rulings_for_testing(&self) -> usize {
        self.state().fermion.dropped_rulings.load(Ordering::Relaxed)
    }

    /// Test access to how many commits we held the arbiter would not rule.
    #[cfg(any(test, feature = "testing"))]
    pub fn unruled_for_testing(&self) -> usize {
        self.state().fermion.unruled.load(Ordering::Relaxed)
    }

    /// Test access to how many arbiter equivocations we saw, ever.
    #[cfg(any(test, feature = "testing"))]
    pub fn equivocations_for_testing(&self) -> usize {
        self.state().fermion.equivocations.load(Ordering::Relaxed)
    }

    /// Test access to a room's group.
    #[cfg(any(test, feature = "testing"))]
    pub async fn with_group_for_testing<R>(
        &self,
        room_id: &RoomId,
        f: impl FnOnce(&DmlsGroup) -> R,
    ) -> Option<R> {
        self.with_group(room_id, |group, _, _| Ok(f(group))).await.unwrap()
    }

    pub(crate) async fn with_loaded<R>(&self, f: impl FnOnce(&mut Mls) -> Result<R>) -> Result<R> {
        let mut guard = self.state().fermion.mls.lock().await;
        if guard.is_none() {
            *guard = Some(self.load_mls().await?);
        }
        let mls = guard.as_mut().expect("just loaded");
        let result = f(mls);
        mls.retire(self.state().fermion.retire_ms.load(Ordering::Relaxed));
        mls.prune_key_packages();
        if mls.leaf_keys_dirty {
            let all: Vec<_> = mls
                .leaf_keys
                .iter()
                .map(|(k, i)| (k, i))
                .chain([(&mls.signer, &mls.identity)])
                .collect();
            let blob = rmp_serde::to_vec(&all).map_err(|e| Error::Mls(e.to_string()))?;
            self.client.state_store().set_custom_value_no_read(LEAF_KEYS_KEY, blob).await?;
            mls.leaf_keys_dirty = false;
        }
        if mls.key_packages_dirty {
            let blob =
                rmp_serde::to_vec(&mls.key_packages).map_err(|e| Error::Mls(e.to_string()))?;
            self.client.state_store().set_custom_value_no_read(KEY_PACKAGES_KEY, blob).await?;
            mls.key_packages_dirty = false;
        }
        // The rows that changed, then the index (which names every row and
        // the epochs held) so a load after a crash mid-way reads a consistent
        // older set; the snapshot moves only once both are written.
        let batch = mls.provider.storage.compute_dirty();
        let store = self.client.state_store();
        for (partition, key, value) in &batch.rows {
            match value {
                Some(value) => {
                    store.set_custom_value_no_read(&row_key(partition, key), value.clone()).await?
                }
                None => {
                    store.remove_custom_value(&row_key(partition, key)).await?;
                }
            }
        }
        if batch.index_changed || mls.epochs_dirty {
            let epochs: Vec<(&RoomId, &Epochs)> =
                mls.epochs.iter().map(|(r, e)| (r.as_ref(), e)).collect();
            let blob = rmp_serde::to_vec(&(&batch.index, epochs))
                .map_err(|e| Error::Mls(e.to_string()))?;
            store.set_custom_value_no_read(INDEX_KEY, blob).await?;
            mls.epochs_dirty = false;
        }
        mls.provider.storage.commit_snapshot(&batch);
        result
    }

    async fn load_mls(&self) -> Result<Mls> {
        let store = self.client.state_store();
        let (storage, epochs) = match store.get_custom_value(INDEX_KEY).await? {
            Some(blob) => {
                let (index, held) = read_index(&blob)?;
                let mut rows = Vec::with_capacity(index.len());
                for (partition, key) in index {
                    if let Some(value) = store.get_custom_value(&row_key(&partition, &key)).await? {
                        rows.push((partition, key, value));
                    }
                }
                (DmlsMemoryStorage::hydrate(rows), held.into_iter().collect())
            }
            None => (DmlsMemoryStorage::new(), HashMap::new()),
        };
        let provider = Provider { crypto: new_crypto(), storage };
        let device = {
            let signer = match store.get_custom_value(SIGNER_KEY).await? {
                Some(blob) => {
                    rmp_serde::from_slice(&blob).map_err(|e| Error::Mls(e.to_string()))?
                }
                None => {
                    let signer =
                        SignatureKeyPair::new(SignatureScheme::ED25519).map_err(mls_err)?;
                    let blob = rmp_serde::to_vec(&signer).map_err(|e| Error::Mls(e.to_string()))?;
                    store.set_custom_value_no_read(SIGNER_KEY, blob).await?;
                    signer
                }
            };
            // One made before this device held the self-signing key has
            // no certificate: made again once it does.
            let uncertified = |identity: &Vec<u8>| {
                serde_json::from_slice::<Identity>(identity).is_ok_and(|i| i.cert.is_none())
            };
            let stored = store.get_custom_value(IDENTITY_KEY).await?;
            let stale = stored.as_ref().is_some_and(uncertified)
                && self.self_signing().await.ok().flatten().is_some();
            let identity = match stored.filter(|_| !stale) {
                Some(identity) => identity,
                None => {
                    let identity = self.signed_identity(signer.public()).await?;
                    store.set_custom_value_no_read(IDENTITY_KEY, identity.clone()).await?;
                    identity
                }
            };
            (signer, identity)
        };
        let mut leaf_keys: Vec<(SignatureKeyPair, Vec<u8>)> = Vec::new();
        let mut leaf_keys_dirty = false;
        let (signer, identity, device) = match self.shared_leaf() {
            true => {
                if let Some(blob) = store.get_custom_value(LEAF_KEYS_KEY).await? {
                    leaf_keys =
                        rmp_serde::from_slice(&blob).map_err(|e| Error::Mls(e.to_string()))?;
                }
                let (signer, identity) = match leaf_keys.pop() {
                    Some(current) => current,
                    None => {
                        leaf_keys_dirty = true;
                        self.shared_signer(0).await?
                    }
                };
                (signer, identity, Some(device))
            }
            false => (device.0, device.1, None),
        };
        let key_packages = match store.get_custom_value(KEY_PACKAGES_KEY).await? {
            Some(blob) => rmp_serde::from_slice(&blob).map_err(|e| Error::Mls(e.to_string()))?,
            None => Vec::new(),
        };
        Ok(Mls {
            provider,
            signer,
            identity,
            key_packages,
            key_packages_dirty: false,
            groups: HashMap::new(),
            pending: HashMap::new(),
            epochs,
            epochs_dirty: false,
            swept_at: 0,
            shared: self
                .shared_leaf()
                .then(|| self.client.device_id().map(ToOwned::to_owned))
                .flatten(),
            device,
            leaf_keys,
            leaf_keys_dirty,
        })
    }

    /// Whether a user's devices share one leaf in each room's group
    /// (`docs/hadron/VIRTUAL_CLIENTS.md`), rather than holding one each:
    /// with hadron, always; without it (fermion alone), never.
    pub(crate) fn shared_leaf(&self) -> bool {
        cfg!(feature = "experimental-hadron")
            && !self.state().off.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the room is our device group
    /// (`docs/hadron/VIRTUAL_CLIENTS.md` §3.1): a room of our making, typed
    /// [`shared::DEVICES_TYPE`], whose group holds one leaf per device.
    pub async fn is_device_group(&self, room_id: &RoomId) -> bool {
        if !self.shared_leaf() {
            return false;
        }
        let Some(room) = self.client.get_room(room_id) else { return false };
        // A photon room: its type and creator are then the DAG's, not a
        // server's word.
        if !room.is_photon()
            || room.room_type().is_none_or(|kind| kind.as_str() != shared::DEVICES_TYPE)
        {
            return false;
        }
        // Not one somebody else made and asked us into.
        let me = self.client.user_id().map(ToOwned::to_owned);
        let member = self.member_id().await.ok();
        room.creators().is_some_and(|creators| {
            creators.iter().any(|c| Some(c) == me.as_ref() || Some(c) == member.as_ref())
        })
    }

    /// Whether our user's devices share one leaf in this room's group:
    /// every room's but our device group's.
    pub(crate) async fn shared_in(&self, room_id: &RoomId) -> bool {
        self.shared_leaf() && !self.is_device_group(room_id).await
    }

    /// Test access: take any device of ours into our device group, signed
    /// by our self-signing key or not, as a client that does not care to
    /// check would.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_unvetted_device_group_for_testing(&self) {
        self.state().fermion.unvetted.store(true, Ordering::Relaxed);
    }

    /// A new key for our user's shared leaf to sign with, and the identity
    /// that binds it to our master key: the self-signing key's word for
    /// it, given once, here. The key is random and kept; our other devices
    /// get it with a leaf it signs (`shared::LeafState`).
    ///
    /// `recovery` is 0 for the key a device starts with (it outranks
    /// nothing, and gives way to the line its user's devices are on), and
    /// the time for one made to replace a leaf it does not follow: that
    /// one is the succession key's to vouch for, which has to have
    /// been unlocked ([`Self::unlock_succession_key`]).
    // Shortcut: every device makes one when it first loads, as each holds
    // the self-signing seed; a device a sibling admits (the seed kept off
    // devices, `docs/hadron/VIRTUAL_CLIENTS.md` §5) has to be given one
    // instead.
    // Shortcut: the clock is the counter (nothing to keep or look up); a
    // device whose clock is behind the last recovery's has to wait or have
    // it set.
    pub(crate) async fn shared_signer(&self, recovery: u64) -> Result<(SignatureKeyPair, Vec<u8>)> {
        let user_id = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(mls_err)?;
        let public = <[u8; 32]>::try_from(signer.public())
            .ok()
            .and_then(|key| vodozemac::Ed25519PublicKey::from_slice(&key).ok())
            .ok_or_else(|| mls_err("not an ed25519 key"))?;
        let (cert, succession_key) = if recovery == 0 {
            let cert = self.self_signing().await?.and_then(|(seed, published)| {
                crate::photon::identity::leaf_cert(user_id, &seed, published, &public, 0)
            });
            (cert, None)
        } else {
            let secret = self.state().fermion.succession.lock().unwrap().clone();
            secret
                .and_then(|secret| {
                    crate::photon::identity::succession_cert(user_id, &secret, &public, recovery)
                })
                .map_or((None, None), |(cert, by)| (Some(cert), Some(by)))
        };
        let cert = cert.ok_or_else(|| {
            Error::NotAuthorized(if recovery == 0 {
                "this device does not hold the self-signing key: verify or recover it".into()
            } else {
                "our leaf is on a line this device was not given: unlock the succession \
                 key (`Photon::unlock_succession_key`) to replace it"
                    .into()
            })
        })?;
        let device_id = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        // A leaf this device makes (a room's first, a KeyPackage's, an
        // external commit's) is one it sends from.
        let identity = serde_json::to_vec(&Identity {
            slots: [(device_id.to_owned(), 0)].into(),
            user_id: user_id.to_owned(),
            device_id: SHARED.into(),
            key: ruma::serde::Base64::new(public.as_bytes().to_vec()),
            signatures: BTreeMap::new(),
            cert: Some(cert),
            generation: 0,
            recovery,
            succession_key,
            chain: Vec::new(),
        })?;
        Ok((signer, identity))
    }

    /// Our identity for a leaf with MLS signature key `key`: the device,
    /// the key, and the device's signature over both.
    async fn signed_identity(&self, key: &[u8]) -> Result<Vec<u8>> {
        let user_id = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let device_id = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let signatures = self.sign(&Identity::signable(user_id, device_id, key)).await?;
        // And, if this device holds the self-signing key, that key's word
        // for the leaf: what binds it to our master key ([`certified`]).
        let public = <[u8; 32]>::try_from(key)
            .ok()
            .and_then(|key| vodozemac::Ed25519PublicKey::from_slice(&key).ok());
        let cert = self.self_signing().await?.zip(public).and_then(|((seed, published), key)| {
            crate::photon::identity::device_leaf_cert(user_id, device_id, &seed, published, &key)
        });
        Ok(identity(user_id, device_id, key, signatures, cert))
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    // Some of these are for a leaf per device, which hadron has not.
    #![cfg_attr(feature = "experimental-hadron", allow(unused_imports, dead_code))]

    use matrix_sdk_test::async_test;
    use ruma::{device_id, owned_room_id, user_id};

    use super::*;
    use crate::test_utils::logged_in_client;

    /// What a user's shared leaf gives way to ([`succeeds`]).
    #[test]
    fn a_shared_leaf_gives_way_to_its_line_or_its_recovery_key() {
        use ruma::serde::Base64;
        let key = |n: u8| -> Base64 { Base64::new(vec![n; 32]) };
        let leaf = |root: u8, moved: &[u8], recovery: u64, by: Option<&str>| -> Credential {
            let identity = serde_json::json!({
                "user_id": "@bob:example.org",
                "device_id": SHARED,
                "key": key(*moved.last().unwrap_or(&root)),
                "cert": {"key": key(root).encode(), "self_signing_key": null, "signature": ""},
                "recovery": recovery,
                "succession_key": by.map(|by| serde_json::json!({"key": by, "signature": ""})),
                "generation": moved.len(),
                "chain": moved.iter().map(|n| serde_json::json!({"key": key(*n), "signature": ""})).collect::<Vec<_>>(),
            });
            BasicCredential::new(serde_json::to_vec(&identity).unwrap()).into()
        };
        let old = leaf(1, &[2], 0, None);
        assert!(succeeds(&old, &old));
        assert!(succeeds(&old, &leaf(1, &[2, 3], 0, None)), "its line moved on");
        assert!(!succeeds(&old, &leaf(1, &[], 0, None)), "a key it moved on from");
        assert!(!succeeds(&old, &leaf(1, &[4], 0, None)), "another line from an earlier key");
        assert!(!succeeds(&old, &leaf(5, &[], 0, None)), "a device's own first key");
        // A recovery replaces a line no recovery made, and after that only
        // the same succession key does, later.
        let recovered = leaf(6, &[], 10, Some("ours"));
        assert!(succeeds(&old, &recovered));
        assert!(succeeds(&recovered, &leaf(7, &[], 11, Some("ours"))));
        assert!(!succeeds(&recovered, &leaf(7, &[], 9, Some("ours"))), "an earlier recovery");
        assert!(!succeeds(&recovered, &leaf(7, &[], 11, Some("theirs"))), "another's key");
        assert!(!succeeds(&recovered, &leaf(1, &[2], 0, None)), "what it replaced");
    }

    /// Two lines from one key: the one the user's homeserver witnessed
    /// later takes the leaf from the other ([`Identity::outranks`]).
    #[test]
    fn a_line_the_homeserver_witnessed_later_takes_the_leaf() {
        use ruma::serde::Base64;
        let server = ruma::server_name!("witness.test");
        let user = user_id!("@bob:witness.test");
        let signer = vodozemac::Ed25519SecretKey::new();
        WITNESS_KEYS.lock().unwrap().insert(server.to_owned(), vec![signer.public_key()]);
        let key = |n: u8| -> Base64 { Base64::new(vec![n; 32]) };
        let witness = |by: &vodozemac::Ed25519SecretKey, statement: String, index: u64| {
            let object =
                serde_json::json!({"user_id": user, "statement": statement, "index": index});
            let canonical = ruma::canonical_json::to_canonical_value(&object).unwrap().to_string();
            let signature = by.sign(canonical.as_bytes()).to_base64();
            serde_json::json!({
                "user_id": user, "statement": statement, "index": index,
                "signatures": {server.as_str(): {"ed25519:a": signature}},
            })
        };
        // A line of keys from key 1, each link with the witness `said`
        // gives it (by its place in the chain and its key).
        let leaf = |moved: &[u8], said: &dyn Fn(u32, &Base64) -> Option<serde_json::Value>| {
            let chain: Vec<_> = moved
                .iter()
                .zip(1u32..)
                .map(|(n, generation)| {
                    let mut link = serde_json::json!({"key": key(*n), "signature": ""});
                    if let Some(witness) = said(generation, &key(*n)) {
                        link["witness"] = witness;
                    }
                    link
                })
                .collect();
            let identity = serde_json::json!({
                "user_id": user,
                "device_id": SHARED,
                "key": key(*moved.last().unwrap()),
                "cert": {"key": key(1).encode(), "self_signing_key": null, "signature": ""},
                "generation": moved.len(),
                "chain": chain,
            });
            Credential::from(BasicCredential::new(serde_json::to_vec(&identity).unwrap()))
        };
        let statement = |generation: u32, key: &Base64| {
            crate::photon::identity::leaf_link(user, 0, generation, &key.encode())
        };
        let signer = &signer;
        let at = |index: u64| {
            move |generation: u32, key: &Base64| {
                (generation == 2).then(|| witness(signer, statement(generation, key), index))
            }
        };
        let none = |_: u32, _: &Base64| None;
        // The devices that stayed moved the leaf from key 2 to key 3, and
        // their homeserver saw it; the one that left moves it to key 4.
        let stayed = leaf(&[2, 3], &at(8));
        let left = leaf(&[2, 4], &none);
        assert!(succeeds(&left, &stayed), "the witnessed line takes the leaf");
        assert!(!succeeds(&stayed, &left), "and does not give it back");
        // A witness the device that left got while it was logged in is an
        // earlier one.
        let stashed = leaf(&[2, 4], &at(7));
        assert!(succeeds(&stashed, &stayed));
        assert!(!succeeds(&stayed, &stashed));
        // Neither witnessed: neither gives way.
        let unseen = leaf(&[2, 3], &none);
        assert!(!succeeds(&left, &unseen) && !succeeds(&unseen, &left));
        // A witness counts only for the link it was given for, by the
        // user's own homeserver.
        let borrowed = leaf(&[2, 4], &|generation, _| {
            (generation == 2).then(|| witness(signer, statement(2, &key(3)), 9))
        });
        assert!(!succeeds(&stayed, &borrowed), "a witness for another key");
        let forged = leaf(&[2, 4], &|generation, key| {
            let other = vodozemac::Ed25519SecretKey::new();
            (generation == 2).then(|| witness(&other, statement(generation, key), 9))
        });
        assert!(!succeeds(&stayed, &forged), "another server's signature");
        // Where the lines parted is what counts: a witness from before is
        // both sides'.
        let early = leaf(&[2, 4], &|generation, key| {
            (generation == 1).then(|| witness(signer, statement(generation, key), 9))
        });
        assert!(!succeeds(&stayed, &early), "a witness from before they parted");
    }

    #[test]
    fn test_a_welcome_takes_over_from_the_epoch_we_added_ourselves_by() {
        let ep = |b: u8| DmlsEpoch(vec![b]);
        let (alice, bob) = (user_id!("@alice:example.org"), user_id!("@bob:example.org"));
        let welcomed = |held: &mut Epochs| {
            let resolves = held.welcomed_over(&[], bob);
            held.advance(&ep(9), &resolves, ep(2), alice, "w", None, false);
            (held.current.clone(), held.siblings.clone())
        };
        // Bob's own external epoch gives way.
        let mut held = Epochs::new(ep(1), bob, "b", None);
        held.note_external(ep(1));
        assert_eq!(welcomed(&mut held), (ep(2), vec![]));
        // One a member's commit opened, or another device's external commit,
        // is a branch of the fork like any other.
        let mut held = Epochs::new(ep(1), bob, "b", None);
        assert_eq!(welcomed(&mut held), (ep(1), vec![ep(2)]));
        let mut held = Epochs::new(ep(1), alice, "a", None);
        held.note_external(ep(1));
        assert_eq!(welcomed(&mut held), (ep(1), vec![ep(2)]));
    }

    /// What a build from before `taints` saved is read, with what this
    /// one saves.
    #[test]
    fn test_epochs_saved_before_taints_are_read() {
        let alice = ruma::user_id!("@alice:example.org");
        let room = ruma::owned_room_id!("!r:example.org");
        let mut now = Epochs::new(DmlsEpoch(vec![1]), alice, "a", None);
        now.applied.push(ruma::owned_event_id!("$applied"));
        let before: EpochsBefore =
            serde_json::from_value(serde_json::to_value(&now).unwrap()).unwrap();
        let index: Index = vec![(vec![1], vec![2])];
        for blob in [
            rmp_serde::to_vec(&(&index, vec![(&room, &before)])).unwrap(),
            rmp_serde::to_vec(&(&index, vec![(&room, &now)])).unwrap(),
        ] {
            let (read, held) = read_index(&blob).unwrap();
            assert_eq!(read, index);
            assert_eq!((held.len(), &held[0].0), (1, &room));
            assert_eq!(held[0].1.applied, now.applied);
            assert_eq!(held[0].1.started, now.started);
        }
    }

    /// What a build before the last field was added saved still reads:
    /// the fields are kept by position, so only the last may be missing.
    #[test]
    fn test_epochs_saved_without_the_last_field_are_read() {
        let alice = ruma::user_id!("@alice:example.org");
        let ep = |id: u8| DmlsEpoch(vec![id]);
        let mut saved = rmp_serde::to_vec(&Epochs::new(ep(1), alice, "a", None)).unwrap();
        // An array of 16 fields or more (0xdc, its length), ending in an
        // empty list (0x90).
        assert_eq!((saved[0], saved.pop()), (0xdc, Some(0x90)));
        saved[2] -= 1;
        let read: Epochs = rmp_serde::from_slice(&saved).unwrap();
        assert_eq!(read.current, ep(1));
    }

    /// G9: a branch and the commit that resolves it leave the same
    /// extremities in whichever order they arrive.
    #[test]
    fn a_resolution_holds_in_either_order() {
        let ep = |b: u8| DmlsEpoch(vec![b]);
        let (alice, bob) = (user_id!("@alice:example.org"), user_id!("@bob:example.org"));
        // On genesis 0: bob's branch 1, and alice's 2, which resolves it.
        let branch = |held: &mut Epochs| held.advance(&ep(0), &[], ep(1), bob, "b", None, false);
        let resolution =
            |held: &mut Epochs| held.advance(&ep(0), &[ep(1)], ep(2), alice, "a", None, false);
        let mut first = Epochs::new(ep(0), alice, "g", None);
        branch(&mut first);
        resolution(&mut first);
        let mut second = Epochs::new(ep(0), alice, "g", None);
        resolution(&mut second);
        branch(&mut second);
        for held in [&first, &second] {
            assert_eq!((&held.current, &held.siblings), (&ep(2), &vec![]));
            assert!(held.holds(&ep(1)), "kept for what was sent on it");
        }
        // A commit built further on the resolved branch is a fork still.
        second.advance(&ep(1), &[], ep(3), bob, "b2", None, false);
        assert_eq!(second.siblings, vec![ep(3)]);
    }

    #[test]
    fn test_an_applied_commit_is_remembered_while_its_base_is_held() {
        let alice = user_id!("@alice:example.org");
        let mut held = Epochs::new(DmlsEpoch(vec![0]), alice, "g", None);
        let id = |i: u8, j: u8| EventId::parse(format!("$commit-{i}-{j}")).unwrap();
        // Two full windows of commits, each base still held as a past epoch.
        for j in 0..2 {
            for i in 0..=u8::MAX {
                let base = held.current.clone();
                let new = DmlsEpoch(vec![1, j, i]);
                held.advance(&base, &[], new, alice, "c", Some(&id(i, j)), false);
                held.note_applied(&id(i, j));
            }
        }
        assert!(held.was_applied(&id(0, 0)));
    }

    #[test]
    fn test_winner_is_the_branch_ruled_first_not_the_extremity() {
        let ep = |b: u8| DmlsEpoch(vec![b]);
        let alice = user_id!("@alice:example.org");
        let mut held = Epochs::new(ep(0), alice, "g", None);
        let adv = |held: &mut Epochs, base: u8, new: u8, name: &str| {
            let id = OwnedEventId::try_from(format!("${name}:example.org")).unwrap();
            held.advance(&ep(base), &[], ep(new), alice, name, Some(&id), false);
        };
        // Mainline g -> a -> b -> c, ruled 1, 2, 4; a stale fork g -> s ruled
        // 3.
        adv(&mut held, 0, 1, "a");
        adv(&mut held, 1, 2, "b");
        adv(&mut held, 0, 9, "s");
        adv(&mut held, 2, 3, "c");
        for (index, name) in [(1, "a"), (2, "b"), (3, "s"), (4, "c")] {
            held.rulings.push(Ruled {
                index,
                name: format!("r{index}"),
                canonical: name.to_owned(),
                prev: None,
            });
        }
        assert_eq!(held.siblings, vec![ep(9)]);
        assert_eq!(held.winner(), &ep(3));
        // Without the stale fork's ruling it loses outright.
        held.rulings.retain(|r| r.canonical != "s");
        assert_eq!(held.winner(), &ep(3));
        // A ruled fork beats an unruled mainline.
        held.rulings.clear();
        held.rulings.push(Ruled { index: 3, name: "r3".into(), canonical: "s".into(), prev: None });
        assert_eq!(held.winner(), &ep(9));
    }

    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_groups_and_signing_key_survive_a_reload() {
        let client = logged_in_client(None).await;
        let photon = client.photon();
        let room_id = owned_room_id!("!r:example.org");
        photon.create_group(&room_id, false, false).await.unwrap();
        let (public, credential) = photon
            .with_mls(|_, signer, credential| Ok((signer.public().to_vec(), credential.clone())))
            .await
            .unwrap();
        let me = (client.user_id().unwrap().to_owned(), client.device_id().unwrap().to_owned());
        assert_eq!(device_of(&credential.credential), Some(me.clone()));
        // The identity carries our device's signature over our MLS key.
        let ed25519 =
            client.encryption().get_own_device().await.unwrap().unwrap().ed25519_key().unwrap();
        assert_eq!(verify_identity(&credential.credential, &public, &ed25519), Some(me));
        assert_eq!(verify_identity(&credential.credential, b"other key", &ed25519), None);
        assert_eq!(
            verify_identity(
                &credential.credential,
                &public,
                &vodozemac::Ed25519Keypair::new().public_key()
            ),
            None
        );
        let extremities = photon.extremities_for_testing(&room_id).await;
        assert_eq!(extremities.len(), 1);

        // Forget everything in memory: the store brings it back.
        photon.state().fermion.mls.lock().await.take();
        photon.with_mls(|_, signer, _| Ok(assert_eq!(signer.public(), public))).await.unwrap();
        assert_eq!(photon.extremities_for_testing(&room_id).await, extremities);
        photon
            .with_group_for_testing(&room_id, |group| {
                assert_eq!(group.epoch().as_u64(), 0);
                assert_eq!(group.members().count(), 1);
            })
            .await
            .expect("group persisted");
    }

    /// G1, a leaf per device: the leaf of a member whose devices we cannot
    /// see is taken only by the word of their self-signing key, under the
    /// master key the room names them by. Where the room names no key it
    /// is taken on trust, as before.
    #[test]
    fn a_leaf_of_a_member_we_cannot_see_is_taken_by_the_rooms_key_for_them() {
        use vodozemac::Ed25519SecretKey;
        let user = user_id!("@bob:example.org");
        let device = device_id!("PLANTED");
        let mls_key = Ed25519SecretKey::from_slice(&[9; 32]).public_key();
        let certificate = |seed: u8| {
            let master = Ed25519SecretKey::from_slice(&[seed; 32]);
            let self_signing = Ed25519SecretKey::from_slice(&[seed + 1; 32]);
            let public = self_signing.public_key().to_base64();
            let mut published = serde_json::json!({
                "user_id": user,
                "usage": ["self_signing"],
                "keys": {format!("ed25519:{public}"): public},
            });
            let signed = ruma::canonical_json::to_canonical_value(&published).unwrap().to_string();
            published["signatures"] = serde_json::json!({user: {"ed25519:m": master.sign(signed.as_bytes()).to_base64()}});
            let cert = crate::photon::identity::device_leaf_cert(
                user,
                device,
                &self_signing.to_base64(),
                published,
                &mls_key,
            );
            (master.public_key(), cert)
        };
        let leaf = |cert| -> Credential {
            BasicCredential::new(identity(user, device, mls_key.as_bytes(), BTreeMap::new(), cert))
                .into()
        };
        let (bobs, by_bob) = certificate(1);
        let (_, by_another) = certificate(3);
        let mut wanted = Wanted { unknown: [user.to_owned()].into(), ..Default::default() };
        // No key named: on trust.
        assert!(wanted.accepts(&leaf(None), mls_key.as_bytes()));
        wanted.roots.insert(user.to_owned(), vec![bobs]);
        assert!(wanted.accepts(&leaf(by_bob.clone()), mls_key.as_bytes()));
        assert!(!wanted.accepts(&leaf(None), mls_key.as_bytes()));
        assert!(!wanted.accepts(&leaf(by_another), mls_key.as_bytes()));
        // The certificate is for this leaf key and this device.
        assert!(!wanted.accepts(&leaf(by_bob.clone()), &[7; 32]));
        let other: Credential = BasicCredential::new(identity(
            user,
            device_id!("OTHER"),
            mls_key.as_bytes(),
            BTreeMap::new(),
            by_bob,
        ))
        .into();
        assert!(!wanted.accepts(&other, mls_key.as_bytes()));
    }

    #[test]
    fn test_identity_round_trips_and_verifies_only_under_the_devices_key() {
        let user = user_id!("@a|b:example.org");
        let device = device_id!("D|E");
        let mls_key = b"an mls key";
        let keypair = vodozemac::Ed25519Keypair::new();
        let signature = keypair.sign(Identity::signable(user, device, mls_key).as_bytes());
        let key_id = ruma::DeviceKeyId::from_parts(ruma::DeviceKeyAlgorithm::Ed25519, device);
        let signatures =
            BTreeMap::from([(user.to_owned(), BTreeMap::from([(key_id, signature.to_base64())]))]);
        let credential: Credential =
            BasicCredential::new(identity(user, device, mls_key, signatures, None)).into();
        let me = Some((user.to_owned(), device.to_owned()));
        assert_eq!(device_of(&credential), me);
        assert_eq!(verify_identity(&credential, mls_key, &keypair.public_key()), me);
        // Another MLS key, another device key, or no signature: unbound.
        assert_eq!(verify_identity(&credential, b"other", &keypair.public_key()), None);
        let other = vodozemac::Ed25519Keypair::new();
        assert_eq!(verify_identity(&credential, mls_key, &other.public_key()), None);
        let unsigned: Credential =
            BasicCredential::new(identity(user, device, mls_key, BTreeMap::new(), None)).into();
        assert_eq!(device_of(&unsigned), me);
        assert_eq!(verify_identity(&unsigned, mls_key, &keypair.public_key()), None);
        let junk: Credential = BasicCredential::new(b"junk".to_vec()).into();
        assert_eq!(device_of(&junk), None);
    }
}
