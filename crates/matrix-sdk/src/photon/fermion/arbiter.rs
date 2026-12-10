//! Commits, and the arbiter that orders them.
//!
//! Nobody proposes: every member *reconciles*, diffing the group's leaves
//! against the eligible devices of the room's resolved joined and invited
//! members after every injection, device-list change and resync, and
//! commits the difference. The member at the lowest leaf commits at once,
//! the others a delay later if the difference is still there, so the
//! common case is one commit per change. Each commit is authored into the
//! DAG as `org.matrix.experimental.fermion.v1.commit` after the membership
//! and device changes it reacts to, and each added device is sent a
//! Welcome, Olm-encrypted.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
    time::Duration,
};

use matrix_sdk_common::{executor::spawn, sleep::sleep};
use openmls::prelude::*;
use openmls_traits::{dmls_traits::DmlsEpoch, types::SignatureScheme};
use ruma::{
    OwnedRoomId, OwnedUserId, RoomId,
    events::{StaticEventContent as _, macros::EventContent, room::member::MembershipState},
    serde::Base64,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, instrument, warn};

use super::{Wanted, blob::Blob, device_of, mls_err};
use crate::{
    encryption::identities::Device,
    photon::{Photon, Result, event::PduWire, members},
};

/// A commit, as a room event.
pub const COMMIT_TYPE: &str = "org.matrix.experimental.fermion.v1.commit";

/// How much of the commit's ancestry a Welcome carries (JSON bytes, before
/// packing): the same as one repair answer.
const WELCOME_HISTORY_BYTES: usize = 40 * 1024;

/// The content of [`COMMIT_TYPE`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitContent {
    /// The MLS epoch number this commit starts.
    pub epoch: u64,
    /// The TLS-serialised `MLSMessage` carrying the commit; empty if it
    /// is `packed`.
    pub commit: Base64,
    /// The commit instead, when it is too big for an event (it carries a
    /// ciphertext for every member under a node of the tree nobody has
    /// committed beneath): the event's hash covers the file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packed: Option<Blob>,
    /// The DMLS epoch id it is built on: the partition to apply it to.
    pub base: Base64,
    /// The extremities it closes besides `base` (a fork's other branches).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolves: Vec<Base64>,
}

/// A Welcome for a device just added to a room's group, Olm-encrypted from
/// the committer's device, whose leaf signed its GroupInfo. It carries the
/// commit event that added the device, which went out under the epoch
/// before, which the device never had, and the history the device may
/// read; Olm keeps both from the server. All of it travels as one
/// [`Blob`], since the Welcome carries the ratchet tree.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.fermion.v1.welcome", kind = ToDevice)]
pub struct FermionWelcomeContent {
    /// The room.
    pub room_id: OwnedRoomId,
    /// A [`WelcomePayload`], packed.
    pub payload: Blob,
}

/// What a [`FermionWelcomeContent`] carries.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WelcomePayload {
    /// The TLS-serialised `MLSMessage` carrying the Welcome.
    pub welcome: Base64,
    /// The [`COMMIT_TYPE`] event of the epoch the Welcome starts.
    pub commit: PduWire,
    /// The commit's ancestors, latest first, as many as
    /// [`WELCOME_HISTORY_BYTES`] hold: the joiner's invite bundle predates
    /// them and it cannot read what went out under epochs it never held.
    #[serde(default)]
    pub history: Vec<PduWire>,
    /// Whether `history` stopped short of what the committer holds.
    #[serde(default)]
    pub history_cut: bool,
}

impl Photon {
    /// How long a member other than the lowest leaf waits before committing
    /// a difference itself.
    pub fn set_commit_delay_ms(&self, ms: u64) {
        self.state().fermion.commit_delay_ms.store(ms, Ordering::Relaxed);
    }

    /// Reconcile on a fresh task, so an injection (which may itself be a
    /// reconcile's commit landing) never waits on one.
    pub(crate) fn reconcile_later(&self, room_id: &RoomId) {
        self.reconcile_after(room_id, Duration::ZERO, false);
    }

    fn reconcile_after(&self, room_id: &RoomId, delay: Duration, elected: bool) {
        let client = self.client.downgrade();
        let room_id = room_id.to_owned();
        spawn(async move {
            sleep(delay).await;
            let Some(client) = client.get() else { return };
            let photon = client.photon();
            if elected {
                photon.state().fermion.delayed.lock().await.remove(&room_id);
            }
            if let Err(error) = photon.reconcile_as(&room_id, elected).await {
                warn!(%room_id, ?error, "fermion: reconcile failed");
            }
        });
    }

    /// Reconcile as the elected committer after `rank` commit delays, unless
    /// one such is already pending for the room.
    async fn reconcile_delayed(&self, room_id: &RoomId, rank: u32) {
        if self.state().fermion.delayed.lock().await.insert(room_id.to_owned()) {
            let delay = self.state().fermion.commit_delay_ms.load(Ordering::Relaxed);
            // Where our resolutions keep crossing others' (they take longer
            // to arrive than we wait), wait twice as long each time.
            let restless = self.state().fermion.restless.lock().unwrap().get(room_id).copied();
            let delay = Duration::from_millis(delay)
                .saturating_mul(rank)
                .saturating_mul(1 << restless.unwrap_or(0).min(6));
            self.reconcile_after(room_id, delay, true);
        }
    }

    /// Reconcile every joined room (device-list changes, resync).
    pub(crate) fn reconcile_all_later(&self) {
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            self.reconcile_later(room.room_id());
        }
    }

    /// The devices the room's group should have: the eligible devices of
    /// its joined and invited members, querying the device lists of users we
    /// never did (a member who did not invite them knows nothing yet).
    pub(crate) async fn wanted_devices(&self, room_id: &RoomId) -> Result<Option<Wanted>> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some((users, joined)) = self
            .with_dag(room_id, |dag| {
                Ok((
                    members(dag, &[MembershipState::Join, MembershipState::Invite])?,
                    members(dag, &[MembershipState::Join])?,
                ))
            })
            .await?
        else {
            return Ok(None);
        };
        let others: Vec<OwnedUserId> = users.iter().filter(|u| *u != me).cloned().collect();
        self.devices(&others).await?;
        let mut wanted = Wanted::default();
        for user in &users {
            let eligible = self.eligible(user).await?;
            if eligible.devices.is_empty() && user != me {
                // Nothing known (their server is unreachable, or they have
                // not uploaded keys yet): their leaves are taken on trust
                // until the list arrives, and we ask again next time.
                // Only for a member who joined: an invite is any member's to
                // send, so trusting an invitee's leaves would let a member
                // plant one of their own under a user nobody can reach.
                self.forget_queried(user).await;
                if joined.contains(user) {
                    wanted.unknown.insert(user.clone());
                }
            }
            for device in eligible.devices(&self.client) {
                wanted
                    .devices
                    .insert((device.user_id().to_owned(), device.device_id().to_owned()), device);
            }
        }
        Ok(Some(wanted))
    }

    /// Make the group's leaves the eligible devices of the room's joined and
    /// invited members, and resolve any fork, in one commit, if we are the
    /// member elected to; see the module docs.
    pub async fn reconcile(&self, room_id: &RoomId) -> Result<()> {
        self.reconcile_as(room_id, false).await
    }

    #[instrument(skip(self), fields(me = ?self.client.user_id()))]
    async fn reconcile_as(&self, room_id: &RoomId, elected: bool) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        // A commit refused for want of state (an invite or a device list we
        // lacked) gets another look whenever the room moves.
        self.catch_up(room_id).await?;
        let own_device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some(wanted) = self.wanted_devices(room_id).await? else { return Ok(()) };
        // Membership is judged on the extremity the commit will build on.
        let Some(base) = self.epochs(room_id).await?.map(|h| h.winner().clone()) else {
            return Ok(());
        };
        let Some((present, removals, removed_users, rank, among_ours)) = self
            .with_group_at(room_id, &base, |group, _, _| {
                let own = group.own_leaf_index();
                let mut present = BTreeSet::new();
                let mut removals = Vec::new();
                let mut removed_users = Vec::new();
                let mut rank = 0u32;
                // Our place among our own user's devices here: how many of
                // their leaves come before ours. An election by user is every
                // device of that user's to win, and all would commit at once.
                let mut among_ours = 0u32;
                for member in group.members() {
                    rank += u32::from(member.index < own);
                    if member.index < own
                        && device_of(&member.credential).is_some_and(|(user, _)| user == me)
                    {
                        among_ours += 1;
                    }
                    if member.index == own {
                        continue;
                    }
                    // A leaf stays only if the device it names is wanted and
                    // vouched for it, or belongs to a member whose devices we
                    // cannot see yet; anything else (a kicked device, a leaf
                    // nobody's device signed) goes.
                    match wanted.bound(&member.credential, &member.signature_key) {
                        Some(device) => {
                            present.insert(device);
                        }
                        None if wanted.accepts(&member.credential, &member.signature_key) => {}
                        None => {
                            removals.push(member.index);
                            removed_users
                                .extend(device_of(&member.credential).map(|(user, _)| user));
                        }
                    }
                }
                Ok((present, removals, removed_users, rank, among_ours))
            })
            .await?
        else {
            return Ok(());
        };
        let missing: Vec<Device> = wanted
            .devices
            .iter()
            .filter(|(k, _)| **k != (me.to_owned(), own_device.to_owned()))
            .filter(|(k, _)| !present.contains(*k))
            .map(|(_, d)| d.clone())
            .collect();
        let forked = !self.siblings(room_id).await?.is_empty();
        let lowest = self
            .with_loaded(|mls| {
                Ok(mls.epochs.get(room_id).and_then(|h| {
                    h.author_of(h.siblings.iter().chain([&h.current]).min().expect("current"))
                }))
            })
            .await?;
        if !forked {
            self.state().fermion.restless.lock().unwrap().remove(room_id);
        }
        if missing.is_empty() && removals.is_empty() && !forked {
            return Ok(());
        }
        // Who commits: for a fork, the author of its lowest extremity (an
        // election every member makes alike, whatever rulings it holds),
        // now, whatever else it has to commit (its commit carries the
        // difference too), and everyone else after one commit delay more
        // than its rank, in case that author is gone (a dead resolver costs
        // the delay; a live one's resolution lands first and the fork is
        // gone when the delay is up); for a difference, the lowest leaf
        // now and the rest staggered by rank, so a dead leaf costs one
        // delay. The resolution is built on the winning extremity
        // ([`super::Epochs::winner`]).
        // The author is named as the room knows us.
        let member = self.member_id().await?;
        let ours = lowest.as_deref().is_some_and(|author| author == me || author == member);
        if !elected {
            if forked && ours && among_ours == 0 {
                // Resolve now.
            } else if forked && ours {
                self.reconcile_delayed(room_id, among_ours).await;
                return Ok(());
            } else if forked && missing.is_empty() && removals.is_empty() {
                self.reconcile_delayed(room_id, rank + 1).await;
                return Ok(());
            } else if rank > 0 {
                self.reconcile_delayed(room_id, rank).await;
                return Ok(());
            }
        }
        if forked {
            *self
                .state()
                .fermion
                .restless
                .lock()
                .unwrap()
                .entry(room_id.to_owned())
                .or_default() += 1;
        }
        let claimed = self.claim_key_packages(&missing).await?;
        if claimed.is_empty() && removals.is_empty() && !forked {
            return Ok(());
        }
        let added: Vec<Device> = claimed.iter().map(|(d, _)| d.clone()).collect();
        let packages: Vec<KeyPackage> = claimed.into_iter().map(|(_, p)| p).collect();
        self.commit(room_id, packages, removals, added, removed_users, true).await
    }

    /// The other extremities of a room's group: the branches of a fork we
    /// are not on.
    pub(crate) async fn siblings(&self, room_id: &RoomId) -> Result<Vec<DmlsEpoch>> {
        self.with_loaded(|mls| {
            Ok(mls.epochs.get(room_id).map(|e| e.siblings.clone()).unwrap_or_default())
        })
        .await
    }

    /// Test access: reconcile now as the elected committer, whatever our
    /// rank, as a member whose turn has come would.
    #[cfg(any(test, feature = "testing"))]
    pub async fn reconcile_now_for_testing(&self, room_id: &RoomId) -> Result<()> {
        self.reconcile_as(room_id, true).await
    }

    /// Test access: commit adding `device`, whatever the room's membership
    /// says, as a misbehaving member would.
    #[cfg(any(test, feature = "testing"))]
    pub async fn commit_add_for_testing(&self, room_id: &RoomId, device: &Device) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        let claimed = self.claim_key_packages(std::slice::from_ref(device)).await?;
        let packages = claimed.into_iter().map(|(_, p)| p).collect();
        self.commit(room_id, packages, Vec::new(), vec![device.clone()], Vec::new(), false).await
    }

    /// Test access: commit adding a leaf that claims `device` under a fresh
    /// MLS key of ours, its identity signed by our own device rather than
    /// the claimed one, as a member planting a leaf in someone else's name
    /// would.
    #[cfg(any(test, feature = "testing"))]
    pub async fn commit_forged_add_for_testing(
        &self,
        room_id: &RoomId,
        device: &Device,
    ) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        // A fresh MLS key, as a forger's would be (the group refuses a
        // duplicate of ours).
        let forged = openmls_basic_credential::SignatureKeyPair::new(SignatureScheme::ED25519)
            .map_err(mls_err)?;
        let key = forged.public().to_vec();
        let signable = super::Identity::signable(device.user_id(), device.device_id(), &key);
        let signatures = self.sign(&signable).await?;
        let identity = super::identity(device.user_id(), device.device_id(), &key, signatures);
        let package = self
            .with_mls(|provider, _, _| {
                let credential = CredentialWithKey {
                    credential: BasicCredential::new(identity).into(),
                    signature_key: forged.public().into(),
                };
                let bundle = KeyPackage::builder()
                    .build(super::CIPHERSUITE, provider, &forged, credential)
                    .map_err(mls_err)?;
                Ok(bundle.key_package().clone())
            })
            .await?;
        self.commit(room_id, vec![package], Vec::new(), vec![device.clone()], Vec::new(), false)
            .await
    }

    /// Test access: label the Welcomes we send as `room_id`'s, whatever
    /// room they are for, as a member relabelling a Welcome would.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_welcome_room_for_testing(&self, room_id: Option<OwnedRoomId>) {
        *self.state().fermion.welcome_room.lock().unwrap() = room_id;
    }

    /// A commit as its event carries it: inline, or packed if too big.
    pub(crate) async fn commit_parts(&self, commit: Vec<u8>) -> Result<(Base64, Option<Blob>)> {
        let limit = self.state().fermion.inline_limit.0.load(Ordering::Relaxed);
        Ok(match commit.len() > limit {
            true => (Base64::new(Vec::new()), Some(self.pack(&commit).await?)),
            false => (Base64::new(commit), None),
        })
    }

    /// The commit an event carries, fetched if it is packed.
    // Shortcut: fetched again by each caller (to name it, to apply it);
    // keep the last one if the downloads show.
    pub(crate) async fn commit_bytes(&self, content: &CommitContent) -> Result<Vec<u8>> {
        match &content.packed {
            Some(blob) => self.unpack(blob.clone()).await,
            None => Ok(content.commit.as_bytes().to_vec()),
        }
    }

    /// Rotate our leaf: a commit changing no membership.
    pub async fn rotate_leaf(&self, room_id: &RoomId) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        self.commit(room_id, Vec::new(), Vec::new(), Vec::new(), Vec::new(), false).await
    }

    /// Commit on the winning extremity ([`super::Epochs::winner`]),
    /// resolving every other extremity we hold: add `packages`, remove
    /// `removals`, and rotate our leaf. It is
    /// authored into the DAG and fanned out under the epoch it closes (so
    /// every current member can read it) before it is merged, whatever the
    /// fan-out did, since our DAG holds it now and peers can fetch it; then
    /// a Welcome to each added device. The removed get the commit too.
    async fn commit(
        &self,
        room_id: &RoomId,
        packages: Vec<KeyPackage>,
        removals: Vec<LeafNodeIndex>,
        added: Vec<Device>,
        removed_users: Vec<OwnedUserId>,
        weighed: bool,
    ) -> Result<()> {
        let me = self.member_id().await?;
        let Some(held) = self.epochs(room_id).await? else { return Ok(()) };
        let base = held.winner().clone();
        // Weigh the changes again (`weighed`: they came from a reconcile).
        // Choosing them, claiming key packages and asking the arbiter took a
        // while, and the commit seals the room at the state we hold when it
        // is sent. A device kicked meanwhile would be a leaf that state does
        // not want, added or left in, and whoever knows of the kick would
        // drop our Welcome and have to find another way into the group.
        // Shortcut: the window is down to the commit's build and send; hold
        // the room's send lock across both if it still shows.
        if weighed {
            let Some(wanted) = self.wanted_devices(room_id).await? else { return Ok(()) };
            let adds = added.iter().all(|d| {
                wanted.devices.contains_key(&(d.user_id().to_owned(), d.device_id().to_owned()))
            });
            let leaves = self
                .with_group_at(room_id, &base, |group, _, _| {
                    let own = group.own_leaf_index();
                    Ok(group.members().all(|m| {
                        m.index == own
                            || removals.contains(&m.index)
                            || wanted.accepts(&m.credential, &m.signature_key)
                    }))
                })
                .await?
                .unwrap_or(true);
            if !adds || !leaves {
                info!(%room_id, adds, leaves, "fermion: the room moved while we prepared a commit; starting over");
                self.reconcile_later(room_id);
                return Ok(());
            }
        }
        let mut resolves: Vec<DmlsEpoch> = std::iter::once(&held.current)
            .chain(&held.siblings)
            .filter(|e| **e != base)
            .cloned()
            .collect();
        // Commits we refused a while ago (long enough for the state they
        // wanted to have reached us): whoever holds one moves to us.
        let delay = self.state().fermion.commit_delay_ms.load(Ordering::Relaxed);
        let cutoff = u64::from(ruma::MilliSecondsSinceUnixEpoch::now().0).saturating_sub(delay);
        let refused: Vec<_> = held.refused.iter().filter(|r| r.at <= cutoff).collect();
        resolves.extend(refused.iter().filter_map(|r| r.epoch.clone()));
        let Some((epoch, commit, welcome)) = self
            .with_group_at(room_id, &base, |group, provider, signer| {
                let bundle = group
                    .commit_with_membership_changes(
                        provider,
                        signer,
                        packages,
                        removals.clone(),
                        Vec::new(),
                        LeafNodeParameters::default(),
                    )
                    .map_err(mls_err)?;
                let welcome = bundle
                    .welcome
                    .map(|w| MlsMessageOut::from_welcome(w, ProtocolVersion::Mls10).to_bytes())
                    .transpose()
                    .map_err(mls_err)?;
                let commit = bundle.dmls_message.to_bytes().map_err(mls_err)?;
                Ok((group.epoch().as_u64() + 1, commit, welcome))
            })
            .await?
        else {
            return Ok(());
        };
        let name = super::commit_name(&commit);
        let (commit, packed) = self.commit_parts(commit).await?;
        let content = CommitContent {
            epoch,
            commit,
            packed,
            base: Base64::new(base.0.clone()),
            resolves: resolves.iter().map(|e| Base64::new(e.0.clone())).collect(),
        };
        // No event of ours is built on the old epoch and encrypted under
        // the new one: receivers apply commits after their parents.
        let sending = self.state().sending.lock().await;
        let pdu = self.build_event(room_id, COMMIT_TYPE, None, &content).await?;
        info!(%room_id, epoch, added = added.len(), removed = removals.len(), resolves = resolves.len(), "fermion: committing");
        self.stamp_own(room_id, &pdu.event_id, Some(&base)).await?;
        let mut recipients = self.accept_built(room_id, &pdu).await?;
        // The removed get the commit too.
        for user in &removed_users {
            if !recipients.contains(user) {
                recipients.push(user.clone());
            }
        }
        self.with_loaded(|mls| Ok(mls.note_applied(room_id, &pdu.event_id))).await?;
        self.inject(room_id, &[&pdu]).await?;
        let sent = self.fan_out(&recipients, &pdu).await;
        self.with_group_at_resolving(
            room_id,
            &base,
            &resolves,
            &me,
            &name,
            &pdu.event_id,
            |group, provider, _| group.merge_pending_commit(provider).map_err(mls_err),
        )
        .await?;
        sent?;
        drop(sending);
        let Some(welcome) = welcome else { return Ok(()) };
        let want: Vec<_> = pdu.prev_events.iter().chain(&pdu.prev_state_events).cloned().collect();
        // The history is what each added user may read, so one payload per
        // user.
        let mut by_user: BTreeMap<OwnedUserId, Vec<Device>> = BTreeMap::new();
        for device in added {
            by_user.entry(device.user_id().to_owned()).or_default().push(device);
        }
        #[cfg(any(test, feature = "testing"))]
        let labelled = self.state().fermion.welcome_room.lock().unwrap().clone();
        #[cfg(not(any(test, feature = "testing")))]
        let labelled: Option<OwnedRoomId> = None;
        for (user, devices) in by_user {
            let (chunks, history_cut) = self
                .events_for(room_id, &want, &[], &[], WELCOME_HISTORY_BYTES, 1, Some(&user))
                .await?;
            let payload = WelcomePayload {
                welcome: Base64::new(welcome.clone()),
                commit: pdu.wire.clone(),
                history: chunks.into_iter().next().unwrap_or_default(),
                history_cut,
            };
            let to = labelled.clone().unwrap_or_else(|| room_id.to_owned());
            let payload = self.pack(&serde_json::to_vec(&payload)?).await?;
            debug!(%room_id, %user, devices = ?devices.iter().map(|d| d.device_id()).collect::<Vec<_>>(), "fermion: welcoming");
            let content = FermionWelcomeContent { room_id: to, payload };
            self.send_to_devices(&devices, FermionWelcomeContent::TYPE, &content).await?;
        }
        Ok(())
    }
}
