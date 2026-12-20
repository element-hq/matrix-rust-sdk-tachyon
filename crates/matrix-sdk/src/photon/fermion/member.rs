//! The member side: joining a room's group from a committer's Welcome and
//! following the room's commits.
//!
//! Commits are room events, so they arrive, park and get repaired like any
//! other, and are applied only once accepted, so after their DAG parents:
//! whenever one is accepted, every commit event of the room whose base
//! epoch we hold is applied, in canonical order, to that epoch's partition:
//! on the current epoch it moves the group, on another held epoch it opens
//! (or extends) a sibling branch. Any member may commit, and every receiver
//! validates the commit at the merge point against the room state its
//! parents gave: a leaf it adds must be an eligible device of a joined or
//! invited member, a leaf it removes must not be. A commit that fails the
//! check is refused: it is merged all the same, into a tainted partition we
//! never send from, and our next commit resolves it. (In a room sequenced
//! for vanilla MLS it is followed instead, and the leaves it added are not
//! accepted.) A Welcome that beats its room's invite bundle waits for it.

use std::{collections::HashMap, sync::atomic::Ordering};

use matrix_sdk_base::deserialized_responses::EncryptionInfo;
use openmls::{
    group::dmls::{dmls_group::DmlsGroup, dmls_message::DmlsMessageIn},
    prelude::{tls_codec::Deserialize as _, *},
};
use openmls_traits::dmls_traits::DmlsEpoch;
use ruma::{OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, events::ToDeviceEvent};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use super::{
    arbiter::{COMMIT_TYPE, CommitContent, FermionWelcomeContent, WelcomePayload},
    commit_name, device_of, group_id, join_config, mls_err,
};
use crate::photon::{
    Ingested, Peer, Photon, Result,
    event::{Pdu, PduWire},
    identity,
};

/// A Welcome as it came, and who sent it to us.
type Welcome = (WelcomePayload, Peer);

/// What waits on group state: Welcomes for rooms we hold no DAG for yet,
/// and messages of epochs (or groups) we have not reached.
#[derive(Default)]
pub(crate) struct Parked {
    welcomes: Mutex<HashMap<OwnedRoomId, Welcome>>,
    pub(super) future: Mutex<Vec<super::transport::Waiting>>,
}

/// Why a commit from our own leaf was left for later.
const AWAITS_LEAF_KEY: &str = "awaits our leaf's key from the device that committed";

impl Photon {
    /// A Welcome arrived over Olm. The Olm sender device must be the one
    /// whose leaf signed the Welcome ([`Self::join_group`]); nothing in the
    /// payload is read before the envelope is authenticated.
    pub(crate) async fn receive_welcome(
        &self,
        event: ToDeviceEvent<FermionWelcomeContent>,
        info: Option<EncryptionInfo>,
        claim: Option<String>,
    ) -> Result<Ingested> {
        let sender = match self.authenticate(&event.sender, info.as_ref()).await {
            Ok(sender) => sender,
            Err(reason) => return Ok(Ingested::Dropped(reason)),
        };
        self.check_devices(&sender, claim).await;
        let Some(device) = self.sender_device(info.as_ref().expect("authenticated")).await else {
            return Ok(Ingested::Dropped("unknown sender device".into()));
        };
        let FermionWelcomeContent { room_id, payload } = event.content;
        self.on_welcome(&room_id, device.into(), payload).await
    }

    /// A Welcome from `device`, which authenticated itself: by Olm, or (one
    /// leaf per user) by its leaf's key in what it sealed to our
    /// KeyPackage.
    pub(crate) async fn on_welcome(
        &self,
        room_id: &RoomId,
        device: Peer,
        payload: super::blob::Blob,
    ) -> Result<Ingested> {
        let room_id = room_id.to_owned();
        // From before the payload is fetched: a join that asks now waits
        // for us, and does not add itself as well.
        let _joining = self.state().fermion.joining.lock().await;
        let payload: WelcomePayload = serde_json::from_slice(&self.unpack(payload).await?)?;
        if self.with_dag(&room_id, |_| Ok(())).await?.is_none() {
            debug!(%room_id, "fermion: welcome before the room, parking it");
            {
                let mut welcomes = self.state().fermion.parked.welcomes.lock().await;
                if !welcomes.contains_key(&room_id)
                    && welcomes.len() >= crate::photon::MAX_PARKED_ROOMS
                {
                    return Ok(Ingested::Dropped("too many parked welcomes".into()));
                }
                welcomes.insert(room_id.clone(), (payload, device.clone()));
            }
            // Nothing else tells a new device about the room: ask the
            // committer, whose bundle brings the Welcome back out. Not a
            // Welcome sealed to our user's leaf: that is an invite's, sent
            // just ahead of the invite, which is the room.
            if matches!(device, Peer::Device(_)) {
                self.request_room(&room_id, &device).await?;
            }
            return Ok(Ingested::Parked);
        }
        self.join_group(&room_id, payload, device).await
    }

    /// Process a Welcome parked for `room_id`, now that we hold the room.
    pub(crate) async fn take_welcome(&self, room_id: &RoomId) -> Result<()> {
        let _joining = self.state().fermion.joining.lock().await;
        let parked = self.state().fermion.parked.welcomes.lock().await.remove(room_id);
        if let Some((payload, device)) = parked {
            let outcome = self.join_group(room_id, payload, device).await?;
            debug!(%room_id, ?outcome, "fermion: parked welcome");
        }
        Ok(())
    }

    /// Join the room's group from a Welcome, if a member's device signed its
    /// GroupInfo: OpenMLS checks that signature against the signer's leaf
    /// in the tree the Welcome carries, and we check that the group is the
    /// room's and that every leaf in the tree, the signer's included, is
    /// bound to an eligible device of a joined or invited member (its
    /// identity carries that device's signature over its MLS key). The
    /// tree is whatever the Welcome's author put in it, so an unbound leaf
    /// anywhere means the Welcome is not from the room's group. The signer
    /// must be `device`, the one that sent the Welcome to us, so a
    /// member cannot forward another's Welcome as its own.
    async fn join_group(
        &self,
        room_id: &RoomId,
        payload: WelcomePayload,
        device: Peer,
    ) -> Result<Ingested> {
        let WelcomePayload { welcome, commit, mut history, history_cut, ruling } = payload;
        // Hadron: a device that added itself is welcomed onto a branch it
        // could not read, whose members it may never have heard of (their
        // invites were encrypted to an epoch it does not hold). The history
        // is events like any a peer hands us, judged by the room's rules,
        // so it goes in first and the leaves are weighed against it.
        let early = self.hadron(room_id).await;
        if early {
            // The history is the commit's ancestry: its parents are what we
            // want of it (nothing else of ours points at it yet, and
            // unasked-for events are dropped).
            if let Ok(pdu) = Pdu::from_wire(commit.clone()) {
                let parents: Vec<_> =
                    pdu.prev_events.iter().chain(&pdu.prev_state_events).cloned().collect();
                let unknown = self.unknown(room_id, &parents).await?.unwrap_or_default();
                let mut wanted = self.state().wanted.lock().await;
                let wanted = wanted.entry(room_id.to_owned()).or_default();
                for id in unknown {
                    wanted.entry(id).or_insert_with(|| device.asked_as().to_owned());
                }
            }
            self.welcome_history(room_id, &device, std::mem::take(&mut history), history_cut)
                .await?;
        }
        let me = self.my_member_in(room_id).await?;
        let Some(wanted) = self.wanted_devices(room_id).await? else {
            return Ok(Ingested::Dropped("no room".into()));
        };
        let welcome = welcome.into_inner();
        let committer = commit.sender.clone();
        // The committer's addresses: the Welcome's signer must be one of
        // its devices.
        let committer_users = self
            .with_dag(room_id, |dag| identity::locators_of(dag, &committer))
            .await?
            .unwrap_or_default();
        // The commit event that added us, which our DAG otherwise lacks; it
        // names the epoch we start in.
        let commit = Pdu::from_wire(commit)?;
        let content: CommitContent = serde_json::from_str(commit.wire.content.get())?;
        // Our DAG may not hold the arbiter event yet: a device joining
        // from the Welcome alone has it in the history, injected below.
        let vanilla = self.vanilla_mls(room_id).await || history_says_vanilla(&history);
        // Sequenced: the epoch is named by its log entry (the ruling's
        // `canonical`), the hash of the ciphertext we never saw.
        let name = match (&ruling, vanilla) {
            (Some(ruling), true) => ruling.canonical.clone(),
            _ => commit_name(&self.commit_bytes(&content).await?),
        };
        let base = DmlsEpoch(content.base.into_inner());
        let resolves: Vec<DmlsEpoch> =
            content.resolves.into_iter().map(|e| DmlsEpoch(e.into_inner())).collect();
        let mut unwanted = false;
        let epoch = self
            .with_loaded(|mls| {
                let message = MlsMessageIn::tls_deserialize_exact(&welcome).map_err(mls_err)?;
                let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
                    return Err(mls_err("not a welcome"));
                };
                let staged =
                    StagedWelcome::new_from_welcome(&mls.provider, &join_config(), welcome, None)
                        .map_err(mls_err)?;
                if *staged.group_context().group_id() != group_id(room_id) {
                    debug!(%room_id, "fermion: dropping a welcome: another group");
                    return Ok(None);
                }
                if !staged.members().all(|m| wanted.accepts_in_tree(&m.credential, &m.signature_key)) {
                    debug!(%room_id, "fermion: dropping a welcome: a leaf the room does not want");
                    unwanted = true;
                    return Ok(None);
                }
                let signer = staged.welcome_sender().map_err(mls_err)?;
                let Some(signed_by) =
                    wanted.bound(signer.credential(), signer.signature_key().as_slice())
                else {
                    debug!(%room_id, "fermion: dropping a welcome: a signer the room does not want");
                    return Ok(None);
                };
                if !committer_users.contains(&signed_by.0)
                    || signed_by != wanted.leaf_of(device.user_id(), device.device_id())
                {
                    debug!(%room_id, "fermion: dropping a welcome: not signed by its sender");
                    return Ok(None);
                }
                let group =
                    DmlsGroup::from_staged_welcome(&mls.provider, staged).map_err(mls_err)?;
                let epoch = group.epoch().as_u64();
                // A live group of ours: a second adder's Welcome, on a fork
                // of the branch that added us first; held beside it, so
                // whichever branch wins we are on it (a Welcome arriving
                // after the losing branch's would otherwise start us over
                // on it). A group we were removed from, or an old copy,
                // starts over.
                let live = !vanilla
                    && mls.groups.get(room_id).is_some_and(|g| g.is_active())
                    && mls.epochs.contains_key(room_id);
                if live {
                    if mls.track_sibling(
                        room_id,
                        group,
                        &base,
                        &resolves,
                        &committer,
                        &name,
                        &commit.event_id,
                        &me,
                    )? {
                        debug!(%room_id, "fermion: dropping a welcome: an epoch we hold or left");
                        return Ok(None);
                    }
                } else {
                    mls.drop_group(room_id);
                    mls.track(room_id, group, &committer, &name, Some(&commit.event_id))?;
                    mls.set_vanilla(room_id, vanilla);
                }
                Ok(Some(epoch))
            })
            .await;
        let epoch = match epoch {
            // One leaf per user: a Welcome made with a KeyPackage of another
            // device of ours, whose private half we were not given. That
            // device opens it and has our leaf to give.
            Err(error) if self.shared_in(room_id).await && !self.in_group(room_id).await? => {
                debug!(%room_id, ?error, "hadron: a welcome we cannot open; asking our devices");
                self.ask_leaf(room_id).await?;
                return Ok(Ingested::Dropped("welcome for another device of ours".into()));
            }
            epoch => epoch?,
        };
        let Some(epoch) = epoch else {
            // OpenMLS has spent the key package, so this Welcome cannot be
            // retried: ask its sender for a way in by external commit now,
            // not at the next heads exchange. Only if we are outside the
            // group or on a branch of our own, which a joiner the Welcome
            // was meant to bring over is.
            let outside = !self.in_group(room_id).await?
                || self.epochs(room_id).await?.is_some_and(|held| held.on_own_external(&me));
            if unwanted && early && outside {
                debug!(%room_id, "hadron: asking the welcome's sender for a ticket instead");
                self.ask_group(room_id, &device).await?;
            }
            return Ok(Ingested::Dropped("welcome not from the room's group".into()));
        };
        info!(%room_id, epoch, "fermion: joined the group");
        if let (Some(ruling), true) = (&ruling, vanilla)
            && let Err(error) = self.on_ruling(room_id, ruling).await
        {
            warn!(%room_id, ?error, "fermion: reading the welcome's ruling failed");
        }
        if commit.room_id() == room_id {
            let outcome = self.ingest(&committer, commit).await?;
            debug!(%room_id, ?outcome, "fermion: the welcome's commit event");
        }
        // The commit's ancestry the Welcome brought: what our bundle lacks of
        // it is an answer to the parents we just found missing.
        if !early {
            self.welcome_history(room_id, &device, history, history_cut).await?;
        }
        self.catch_up(room_id).await?;
        // Sequenced: whatever the log holds past our Welcome.
        if vanilla {
            self.pull_log(room_id).await;
        }
        self.retry_future_later(room_id);
        Ok(Ingested::Accepted)
    }

    /// Take in what of a Welcome's history (its commit's ancestry) we lack.
    async fn welcome_history(
        &self,
        room_id: &RoomId,
        device: &Peer,
        history: Vec<PduWire>,
        history_cut: bool,
    ) -> Result<()> {
        let fresh: Vec<(PduWire, _)> = history
            .into_iter()
            .filter_map(|wire| Pdu::from_wire(wire.clone()).ok().map(|pdu| (wire, pdu.event_id)))
            .collect();
        let ids: Vec<_> = fresh.iter().map(|(_, id)| id.clone()).collect();
        let unknown = self.unknown(room_id, &ids).await?.unwrap_or_default();
        let fresh: Vec<_> =
            fresh.into_iter().filter(|(_, id)| unknown.contains(id)).map(|(w, _)| w).collect();
        if !fresh.is_empty() {
            debug!(%room_id, count = fresh.len(), "fermion: the welcome's history");
            self.on_events(room_id, device, fresh, history_cut, false).await?;
        }
        Ok(())
    }

    /// Apply the room's commit events whose base we hold and which we have
    /// not applied, in canonical order. Called whenever a commit is accepted
    /// or a group joined.
    pub(crate) async fn catch_up(&self, room_id: &RoomId) -> Result<()> {
        let Some(commits) = self
            .with_dag(room_id, |dag| {
                let mut commits = Vec::new();
                // Soft-failed ones too (a commit that raced its author's
                // kick): `judge` refuses them, and their epoch is held
                // tainted, since a member who had not heard may have
                // followed one and built on it.
                for pdu in dag.all_events()? {
                    if pdu.wire.event_type == COMMIT_TYPE && !pdu.rejected {
                        commits.push(pdu.clone());
                    }
                }
                Ok(commits)
            })
            .await?
        else {
            return Ok(());
        };
        let Some(held) = self.with_loaded(|mls| Ok(mls.epochs.get(room_id).cloned())).await? else {
            return Ok(());
        };
        for pdu in commits {
            let Ok(content) = serde_json::from_str::<CommitContent>(pdu.wire.content.get()) else {
                continue;
            };
            if held.holds(&DmlsEpoch(content.base.into_inner())) && !held.was_applied(&pdu.event_id)
            {
                self.apply_commit(room_id, &pdu).await?;
            }
        }
        self.reseal(room_id).await
    }

    /// Move the room's seal to the state heads the winning epoch's group
    /// context holds ([`super::sealed`]: those of the last commit a member
    /// made on its branch; see `photon::dag`): what that committer had not
    /// seen, was not built on it and the state there does not authorise is
    /// void.
    pub(crate) async fn reseal(&self, room_id: &RoomId) -> Result<()> {
        let Some(held) = self.epochs(room_id).await? else { return Ok(()) };
        let heads = self
            .with_group_at(room_id, held.winner(), |group, _, _| Ok(super::sealed(group)))
            .await?
            .flatten();
        let Some(heads) = heads else { return Ok(()) };
        // Heads we do not hold seal nothing: a member's commit names its
        // event's, which we held before we applied it, so these are of a
        // commit we refused (G11).
        let held = self
            .with_dag(room_id, |dag| {
                for head in &heads {
                    if dag.get(head)?.is_none() {
                        return Ok(false);
                    }
                }
                Ok(true)
            })
            .await?
            .unwrap_or(false);
        match held {
            true => self.seal_at(room_id, heads).await,
            false => Ok(()),
        }
    }

    /// Process one commit event on the partition of its base epoch, if we
    /// hold it and have not applied it, checking that the event's sender
    /// signed the commit and that its membership changes match the room's
    /// resolved state, and that its signer is a device the room wants (a
    /// kicked device keeps its leaf until the commit removing it lands,
    /// and must not move anyone meanwhile). A leaf it adds must be bound to
    /// the device it names (see [`super::verify_identity`]) and not already
    /// in the tree; so must the signer's. A commit that removes us ends
    /// the group. A commit we refuse, or one continuing a branch we
    /// refused, is merged all the same into a tainted partition (so the
    /// branch stays readable and resolvable at any depth) and remembered,
    /// so our next commit resolves it (see [`super::Epochs::refused`]).
    async fn apply_commit(&self, room_id: &RoomId, pdu: &Pdu) -> Result<()> {
        let Some(mut wanted) = self.wanted_devices(room_id).await? else { return Ok(()) };
        let content: CommitContent = serde_json::from_str(pdu.wire.content.get())?;
        // Shortcut: a packed commit that cannot be fetched is left for the
        // next look, one request each time; give up on it after a few if
        // members post ones that never resolve.
        let commit = match self.commit_bytes(&content).await {
            Ok(commit) => commit,
            Err(error) => {
                warn!(%room_id, event_id = %pdu.event_id, ?error, "fermion: could not fetch a packed commit");
                return Ok(());
            }
        };
        // Hadron: a device that added itself may be one we have not heard
        // of (its user just logged in): look again before judging.
        if let Some(joiner) = &content.joiner
            && !wanted.devices.contains_key(&(pdu.wire.sender.clone(), joiner.clone()))
        {
            self.forget_queried(&pdu.wire.sender).await;
            let users = [pdu.wire.sender.clone()];
            if let Err(error) = self.query_keys(&users, true).await {
                debug!(%room_id, ?error, "hadron: could not look up a joiner's devices");
            }
            self.forget_queried(&pdu.wire.sender).await;
            let Some(again) = self.wanted_devices(room_id).await? else { return Ok(()) };
            wanted = again;
        }
        // Sequenced: the ruling rode beside the ciphertext, not in the event.
        let logged = self
            .state()
            .fermion
            .logged
            .lock()
            .await
            .iter()
            .find(|(id, _)| *id == pdu.event_id)
            .map(|(_, r)| r.clone());
        let ruling = content.ruling.as_ref().or(logged.as_ref());
        // Sequenced: entries apply in log order. One that is not next
        // waits until the log has been read up to it (a commit that
        // applies to our epoch but was logged behind an entry we have not
        // seen may be stale for everyone else, if that entry applied).
        if let Some(ruling) = ruling
            && self.vanilla_mls(room_id).await
            && let Some(next) = self.next_index(room_id).await?
            && ruling.index > next
        {
            debug!(%room_id, index = ruling.index, next, "fermion: a commit logged past entries we have not read");
            self.pull_log_later(room_id);
            return Ok(());
        }
        // Its ruling first, so the fork it may open is weighed with it.
        if let Some(ruling) = ruling
            && let Err(error) = self.on_ruling(room_id, ruling).await
        {
            warn!(%room_id, ?error, "fermion: reading a commit's ruling failed");
        }
        let base = DmlsEpoch(content.base.into_inner());
        let resolves: Vec<DmlsEpoch> =
            content.resolves.into_iter().map(|e| DmlsEpoch(e.into_inner())).collect();
        let sender = &pdu.wire.sender;
        // The commit must be signed by a device of the event's sender: the
        // sender is a member id, the signer's leaf names a crypto user.
        let sender_users = self
            .with_dag(room_id, |dag| identity::locators_of(dag, sender))
            .await?
            .unwrap_or_default();
        // The members its committer saw (the state at the commit's heads,
        // which seal the room if its epoch wins). A removal is judged on
        // them as well as on ours: an invite the committer had not seen may
        // be void once the seal moves, and refusing the removal for it would
        // keep us off the very epoch that moves it (when a kick and a
        // re-invite cross, say). Whoever is removed wrongly this way is
        // added back by the next reconcile.
        // And the leaf their member events name there for each user: a
        // leaf new to the group must follow it.
        // And what its heads stand on: the seal only moves forward.
        // ponytail: walks the state DAG behind each commit, as moving the
        // seal does; keep the sealed set between commits if it shows.
        let (seen, named, behind_heads) = self
            .with_dag(room_id, |dag| {
                let state = dag.state_at(&pdu.prev_state_events)?;
                Ok((
                    identity::member_users_in(
                        dag,
                        &state,
                        &[
                            ruma::events::room::member::MembershipState::Join,
                            ruma::events::room::member::MembershipState::Invite,
                        ],
                    )?,
                    identity::named_leaves_in(dag, &state)?,
                    dag.state_ancestors(&pdu.prev_state_events)?,
                ))
            })
            .await?
            .unwrap_or_default();
        // Our device group: what a device new to it is let in by.
        let devices = self.is_device_group(room_id).await;
        let epoch = content.epoch;
        // A logged commit's epoch is named by its entry, the ciphertext's
        // hash (see `Epochs::vanilla`).
        let name = match &logged {
            Some(ruling) => ruling.canonical.clone(),
            None => commit_name(&commit),
        };
        // A ruling names the base it was reported on.
        let ruled_base = ruling.and_then(|r| r.rest.get("base")?.as_str().map(str::to_owned));
        let outcome = self
            .with_loaded(|mls| {
                let Some(held) = mls.epochs.get(room_id) else { return Ok(None) };
                // Sequenced: only a commit the arbiter ruled (`on_ruling`
                // above kept it if it verified) on our current epoch, so a
                // committer cannot get a receipt for a fork by calling the
                // room unsequenced.
                if held.vanilla
                    && (ruled_base.as_deref() != held.name_of(&held.current)
                        || !held.rulings.iter().any(|r| r.canonical == name))
                {
                    debug!(%room_id, epoch, "fermion: a commit the arbiter did not sequence on our epoch");
                    return Ok(None);
                }
                let tainted_base = held.is_tainted(&base);
                let base_taint = held.taint_of(&base);
                // Why we refused this commit, for those built on it.
                let mut taint = None;
                let vanilla = held.vanilla;
                // Hadron: the epoch an external commit started, if this is one.
                let mut joined = None;
                // One leaf per user: the identity the commit moved its
                // author's leaf to, if to another key.
                let mut moved = None;
                let outcome = mls.apply(
                    room_id,
                    &pdu.event_id,
                    &name,
                    &base,
                    &resolves,
                    sender,
                    |group, provider, _| {
                        let message =
                            MlsMessageIn::tls_deserialize_exact(&commit)
                                .map_err(mls_err)?;
                        let message = DmlsMessageIn { epoch: base.clone(), message };
                        let processed = match group.process_message(provider, message) {
                            Ok(processed) => processed,
                            // One leaf per user: a commit by another device
                            // of ours, whose leaf key has not reached us.
                            Err(dmls::wrappers::ProcessDmlsMessageError::ProcessMessageError(
                                ProcessMessageError::InvalidCommit(StageCommitError::OwnCommit),
                            )) => return Ok((Err((AWAITS_LEAF_KEY.into(), None, Vec::new())), false)),
                            Err(error) => {
                                return Ok((Err((error.to_string(), None, Vec::new())), false));
                            }
                        };
                        let signer = device_of(processed.credential());
                        let external = matches!(processed.sender(), Sender::NewMemberCommit);
                        let processed_sender = match processed.sender() {
                            Sender::Member(index) => Some(*index),
                            _ => None,
                        };
                        let bound = match processed.sender() {
                            Sender::Member(index) => group
                                .member_at(*index)
                                .and_then(|m| wanted.bound(&m.credential, &m.signature_key)),
                            _ => None,
                        };
                        if !signer.as_ref().is_some_and(|(user, _)| sender_users.contains(user)) {
                            return Ok((
                                Err((
                                    "commit not signed by the event's sender".into(),
                                    None,
                                    Vec::new(),
                                )),
                                false,
                            ));
                        }
                        let ProcessedMessageContent::StagedCommitMessage(staged) =
                            processed.into_content()
                        else {
                            return Ok((Err(("not a commit".into(), None, Vec::new())), false));
                        };
                        // Hadron: an external commit is signed by the leaf
                        // it adds, which must be bound to a wanted device
                        // like any leaf; it may remove that device's old
                        // leaf (a resync) and nothing else.
                        // A member's own path leaf must stay bound to the
                        // device it was.
                        let bound = match (external, staged.update_path_leaf_node()) {
                            (true, Some(leaf)) => {
                                wanted.bound(leaf.credential(), leaf.signature_key().as_slice())
                            }
                            (false, Some(leaf)) => bound.filter(|was| {
                                wanted
                                    .bound(leaf.credential(), leaf.signature_key().as_slice())
                                    .as_ref()
                                    == Some(was)
                            }),
                            _ => bound,
                        };
                        // Only what is inspected below may ride in a commit:
                        // an UpdateOther could roll a leaf back to an old
                        // key, extensions and PSKs are not ours to take.
                        // One leaf per user: the leaf this commit leaves
                        // its signer with must be one the leaf it had may
                        // give way to (`succeeds`).
                        let was = match processed_sender {
                            Some(index) => group.member_at(index),
                            None => group.members().find(|m| device_of(&m.credential) == signer),
                        };
                        let usurps = match (&was, staged.update_path_leaf_node()) {
                            (Some(was), Some(leaf)) => {
                                if was.signature_key != leaf.signature_key().as_slice()
                                    && device_of(leaf.credential())
                                        .is_some_and(|(_, device)| device == super::SHARED)
                                {
                                    moved = Some(leaf.credential().serialized_content().to_vec());
                                }
                                !super::succeeds(&was.credential, leaf.credential())
                            }
                            _ => false,
                        };
                        // Our device group: a device with no leaf there
                        // comes in by the say-so of one that has, as the
                        // commit found the group (`shared::admitted`).
                        let unadmitted = match &signer {
                            Some(joiner) if devices && external && was.is_none() => {
                                !super::shared::admits(
                                    content.admit.as_ref(),
                                    joiner,
                                    room_id,
                                    &wanted,
                                    |by| {
                                        let by = Some((joiner.0.clone(), by.to_owned()));
                                        group.members().any(|m| device_of(&m.credential) == by)
                                    },
                                )
                            }
                            _ => false,
                        };
                        // A member's commit moves the seal to its event's
                        // state heads, and says nothing else of the
                        // group's context (G11).
                        let seal = super::seal_context(&pdu.prev_state_events);
                        let mut seals = false;
                        let uninspected =
                            staged.queued_proposals().any(|queued| match queued.proposal() {
                                Proposal::Add(_)
                                | Proposal::Remove(_)
                                | Proposal::ExternalInit(_) => false,
                                Proposal::GroupContextExtensions(context) => {
                                    seals = *context.extensions() == seal;
                                    !seals
                                }
                                _ => true,
                            });
                        let uninspected = uninspected || seals == external;
                        // The seal it sets must stand on the one its base
                        // had: else any member could seal the room at
                        // state from before a ban or a demotion, and what
                        // came after would be void until someone sealed
                        // it again.
                        let unseals = !external
                            && super::sealed(group).is_some_and(|seal| {
                                !seal.iter().all(|head| behind_heads.contains(head))
                            });
                        let facts = CommitFacts {
                            tainted_base,
                            unseals,
                            unmendable_base: base_taint.fixed,
                            lost: base_taint
                                .lost
                                .iter()
                                .filter(|device| wanted.devices.contains_key(*device))
                                .cloned()
                                .collect(),
                            external,
                            bound: bound.is_some() && !pdu.soft_failed,
                            unadmitted,
                            usurps,
                            strays: was.is_none()
                                && staged.update_path_leaf_node().is_some_and(|leaf| {
                                    !wanted.follows_named_leaf(&named, leaf.credential())
                                }),
                            uninspected,
                            signer: signer.clone(),
                            leaves: group
                                .members()
                                .map(|m| {
                                    let device = device_of(&m.credential);
                                    let kept = device.as_ref().is_some_and(|d| {
                                        wanted.devices.contains_key(d) && seen.contains(&d.0)
                                    });
                                    let behind =
                                        !wanted.follows_named_leaf(&named, &m.credential);
                                    let wanted =
                                        wanted.bound(&m.credential, &m.signature_key).is_some();
                                    LeafFacts { index: m.index.u32(), device, kept, wanted, behind }
                                })
                                .collect(),
                            adds: staged
                                .add_proposals()
                                .map(|add| {
                                    let leaf = add.add_proposal().key_package().leaf_node();
                                    let key = leaf.signature_key().as_slice();
                                    AddFacts {
                                        device: device_of(leaf.credential()),
                                        wanted: wanted.accepts(leaf.credential(), key)
                                            && wanted.follows_named_leaf(&named, leaf.credential()),
                                    }
                                })
                                .collect(),
                            removes: staged
                                .remove_proposals()
                                .map(|remove| remove.remove_proposal().removed().u32())
                                .collect(),
                        };
                        let refusal = judge(&facts);
                        if let Some(reason) = refusal {
                            taint = Some(Taint::after(&base_taint, &facts, reason));
                        }
                        if tainted_base && refusal.is_none() {
                            info!(%room_id, epoch, "fermion: a commit mends a branch we refused");
                        }
                        // Merged either way: a refused commit's epoch is held
                        // tainted, never sent from, resolved by our next commit.
                        // Sequenced, it is followed instead (see
                        // `Epochs::unaccepted`): its leaves are not accepted
                        // and the next reconcile removes them.
                        let starts = staged.derive_epoch_id(provider.crypto()).and_then(Result::ok);
                        if external {
                            joined = starts.clone();
                        }
                        let added: Vec<Vec<u8>> = staged
                            .add_proposals()
                            .map(|add| {
                                add.add_proposal()
                                    .key_package()
                                    .leaf_node()
                                    .signature_key()
                                    .as_slice()
                                    .to_vec()
                            })
                            .collect();
                        group.merge_staged_commit(provider, *staged).map_err(mls_err)?;
                        match refusal {
                            Some(reason) => Ok((Err((reason.to_owned(), starts, added)), !vanilla)),
                            None => Ok((Ok(group.is_active()), false)),
                        }
                    },
                )?;
                // Not refused: tried again when the key arrives (`on_leaf_key`).
                let outcome = outcome
                    .filter(|o| !matches!(o, Err((reason, ..)) if reason == AWAITS_LEAF_KEY));
                if let (Some(Err((_, Some(epoch), _))), Some(why), Some(held)) =
                    (&outcome, taint, mls.epochs.get_mut(room_id))
                {
                    held.note_taint(epoch.clone(), why);
                    mls.epochs_dirty = true;
                }
                if let (Some(epoch), Some(held)) = (joined, mls.epochs.get_mut(room_id)) {
                    held.note_external(epoch);
                    mls.epochs_dirty = true;
                }
                if let (Some(identity), Some(Ok(_)), Some(held)) =
                    (moved, &outcome, mls.epochs.get_mut(room_id))
                    && let Some(epoch) = held.epoch_opened_by(&pdu.event_id)
                {
                    held.note_moved(epoch, identity);
                    mls.epochs_dirty = true;
                }
                match &outcome {
                    Some(Ok(_)) => {
                        mls.note_applied(room_id, &pdu.event_id);
                    }
                    Some(Err((_, starts, added))) => {
                        if starts.is_some() {
                            mls.note_applied(room_id, &pdu.event_id);
                        }
                        if let Some(held) = mls.epochs.get_mut(room_id) {
                            if held.vanilla {
                                for key in added {
                                    if held.unaccepted.len() >= 64 {
                                        held.unaccepted.remove(0);
                                    }
                                    held.unaccepted.push(key.clone());
                                }
                            } else {
                                held.note_refused(&pdu.event_id, &name, sender, starts.clone());
                            }
                            mls.epochs_dirty = true;
                        }
                    }
                    None => {}
                }
                Ok(outcome)
            })
            .await?;
        match outcome {
            Some(Ok(true)) => {
                debug!(%room_id, epoch, "fermion: merged commit");
                self.retry_future_later(room_id);
            }
            Some(Ok(false)) => {
                // Out on this branch. If the room's state still has us
                // (re-invited, and welcomed onto another branch), only
                // this branch is over for us; otherwise the group is.
                let me = self.client.user_id();
                let still_wanted = wanted.devices.keys().any(|(user, _)| Some(user.as_ref()) == me);
                info!(%room_id, epoch, still_wanted, "fermion: removed from the group");
                // One leaf per user: a device of ours replaced our leaf (it
                // went in by an external commit while we were away) and
                // holds its state now.
                if still_wanted && self.shared_in(room_id).await {
                    if let Err(error) = self.ask_leaf(room_id).await {
                        warn!(%room_id, ?error, "hadron: could not ask our devices for our leaf");
                    }
                    // It may be in no device group of ours (a recovery
                    // with nobody to ask): ask it to let us into its own.
                    if let Err(error) = self.ask_back_in(room_id).await {
                        warn!(%room_id, ?error, "hadron: could not ask to be let back in");
                    }
                }
                self.with_loaded(|mls| {
                    if still_wanted {
                        // And every branch the commit resolved: the room
                        // goes on from it, without us until we add
                        // ourselves again.
                        for epoch in std::iter::once(&base).chain(&resolves) {
                            mls.leave_branch(room_id, epoch);
                        }
                    } else {
                        mls.drop_group(room_id);
                    }
                    Ok(())
                })
                .await?;
            }
            Some(Err((reason, _, added))) => {
                self.state().fermion.refusals.fetch_add(1, Ordering::Relaxed);
                debug!(%room_id, epoch, reason, "fermion: commit refused");
                // Sequenced: followed; what it added goes at the next
                // reconcile.
                if !added.is_empty() && self.vanilla_mls(room_id).await {
                    warn!(%room_id, epoch, reason, "fermion: following a refused commit; its leaves are not accepted");
                    self.retry_future_later(room_id);
                    self.reconcile_later(room_id);
                }
            }
            None => {}
        }
        Ok(())
    }

    /// Follow commits among newly accepted events, and keep the rulings
    /// they carry (applying a commit keeps its own; this catches the ruling
    /// on a commit we cannot apply).
    pub(crate) async fn on_accepted(&self, room_id: &RoomId, pdus: &[Pdu]) {
        let commits: Vec<_> = pdus.iter().filter(|p| p.wire.event_type == COMMIT_TYPE).collect();
        if commits.is_empty() {
            return;
        }
        if let Err(error) = self.catch_up(room_id).await {
            warn!(%room_id, ?error, "fermion: following commits failed");
        }
        for pdu in commits {
            let Ok(content) = serde_json::from_str::<CommitContent>(pdu.wire.content.get()) else {
                continue;
            };
            match &content.ruling {
                Some(ruling) => {
                    if let Err(error) = self.on_ruling(room_id, ruling).await {
                        warn!(%room_id, ?error, "fermion: reading a commit's ruling failed");
                    }
                }
                // Unruled: its author was cut off, or the arbiter would
                // not. Report it ourselves (`docs/boson/MSC.md` §5.1).
                None => self.rule_unruled(room_id, &content).await,
            }
        }
    }

    /// Whether we hold the room's group and are a member of it still.
    pub(crate) async fn in_group(&self, room_id: &RoomId) -> Result<bool> {
        Ok(self.with_group(room_id, |g, _, _| Ok(g.is_active())).await?.unwrap_or(false))
    }
}

/// Whether a Welcome's history carries the creator's arbiter event naming
/// the room sequenced (see `ArbiterContent::vanilla_mls`).
/// A device, as a leaf's credential names it.
pub(crate) type LeafDevice = (OwnedUserId, OwnedDeviceId);

/// A leaf of the group a commit is built on: the device its credential
/// names, and whether that is a device the room wants whose user the
/// committer had seen as a member (so that removing it is refused), and
/// whether the leaf is bound to a device the room wants.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct LeafFacts {
    pub(crate) index: u32,
    pub(crate) device: Option<LeafDevice>,
    pub(crate) kept: bool,
    pub(crate) wanted: bool,
    /// It is under a key the room's state, where the commit sits, has
    /// seen its user leave.
    pub(crate) behind: bool,
}

/// A leaf a commit adds: the device its credential names, and whether it
/// is bound to a device the room wants and follows the leaf that user's
/// member events name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct AddFacts {
    pub(crate) device: Option<LeafDevice>,
    pub(crate) wanted: bool,
}

/// What a commit is and does, as far as [`judge`] needs: everything read
/// from the MLS group, the commit and the room's state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct CommitFacts {
    /// Its base is an epoch a commit we refused started, or one built on
    /// such an epoch that did not mend it.
    pub(crate) tainted_base: bool,
    /// It moves the seal to state that is not built on what its base
    /// sealed.
    pub(crate) unseals: bool,
    /// The refused branch it is on was refused for what no later commit
    /// undoes ([`mendable`]).
    pub(crate) unmendable_base: bool,
    /// Devices the room still wants whose leaves the refused branch it
    /// is on removed.
    pub(crate) lost: Vec<LeafDevice>,
    /// It is an external commit: its signer adds itself.
    pub(crate) external: bool,
    /// Its signer's leaf is bound to a device the room wants (the leaf it
    /// adds, if external), and a path that replaces the leaf keeps it bound
    /// to the same device.
    pub(crate) bound: bool,
    /// It joins our own device group on no device's say-so.
    pub(crate) unadmitted: bool,
    /// It moves its signer's leaf to a key that leaf may not give way to.
    pub(crate) usurps: bool,
    /// Its signer had no leaf, and the leaf its path gives it does not
    /// follow from the user's member event.
    pub(crate) strays: bool,
    /// It carries a proposal other than an add, a remove or an external
    /// init.
    pub(crate) uninspected: bool,
    pub(crate) signer: Option<LeafDevice>,
    pub(crate) leaves: Vec<LeafFacts>,
    pub(crate) adds: Vec<AddFacts>,
    /// The leaves it removes, by index.
    pub(crate) removes: Vec<u32>,
}

/// Why a tainted epoch's branch was refused, as far as mending it goes.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Taint {
    /// For something no later commit undoes.
    pub(crate) fixed: bool,
    /// The devices whose leaves it removed while the room wanted them.
    pub(crate) lost: Vec<LeafDevice>,
}

/// Whether a commit on a branch refused for `reason` can mend it: only
/// where members who read the room's state at different times may have
/// judged the commit differently, so that some followed it. What every
/// member refuses alike (a device let into our device group by nobody, a
/// leaf moved to a key it may not give way to) stays refused: a commit
/// built on it would otherwise stand with what was refused still in it.
fn mendable(reason: &str) -> bool {
    matches!(
        reason,
        "continues a branch we refused"
            | "from a device the room does not want"
            | "adds a leaf not bound to a device the room wants"
            | "removes a device the room wants"
    )
}

impl Taint {
    /// The taint of the epoch that a commit refused for `reason` opens on
    /// a base of taint `base`.
    pub(crate) fn after(base: &Taint, facts: &CommitFacts, reason: &str) -> Taint {
        let mut lost = base.lost.clone();
        lost.extend(facts.loses());
        Taint { fixed: base.fixed || !mendable(reason), lost }
    }
}

impl CommitFacts {
    /// The devices whose leaves the commit removes that [`judge`] would
    /// refuse it for removing.
    fn loses(&self) -> impl Iterator<Item = LeafDevice> + '_ {
        self.leaves
            .iter()
            .filter(|leaf| self.removes.contains(&leaf.index) && leaf.kept && !leaf.behind)
            .filter(|leaf| !(self.external && leaf.device == self.signer))
            .filter_map(|leaf| leaf.device.clone())
    }
}

/// Why a member refuses a commit, if it does. A function of the facts
/// alone, so that every member who reads the same facts decides the same.
pub(crate) fn judge(facts: &CommitFacts) -> Option<&'static str> {
    let CommitFacts { external, signer, leaves, adds, removes, .. } = facts;
    let leaf = |index: u32| leaves.iter().find(|leaf| leaf.index == index);
    // An external commit may remove its signer's old leaf (a resync).
    let own_old_leaf =
        |index: u32| *external && leaf(index).is_some_and(|leaf| leaf.device == *signer);
    // A commit on a branch we refused stands if it mends the branch: every
    // leaf it leaves is bound to a device the room wants, each to its own.
    // Members who refused the branch on what they knew then and members
    // who followed it come back together on such a commit, as a fork.
    let stay = || leaves.iter().filter(|leaf| !removes.contains(&leaf.index));
    // One leaf per user: a leaf behind the key the room's state has for
    // it is not a leaf the state wants, and may be removed (G8). Whoever
    // removes it adds it again where its user has a KeyPackage; where
    // not, their device adds itself.
    // Nor does it mend a branch refused for what a commit cannot undo,
    // or one that removed a wanted device's leaf, until that device has
    // a leaf again under the key the room's state has for it: else any
    // member could drop another by one refused commit and a second on it.
    let back = |device: &LeafDevice| {
        stay().any(|leaf| leaf.device.as_ref() == Some(device) && !leaf.behind)
            || adds.iter().any(|add| add.wanted && add.device.as_ref() == Some(device))
            || (*external && facts.bound && signer.as_ref() == Some(device))
    };
    let mends = !facts.unmendable_base
        && facts.lost.iter().all(back)
        && stay().all(|leaf| leaf.wanted)
        && stay().enumerate().all(|(at, leaf)| stay().take(at).all(|l| l.device != leaf.device));
    if facts.tainted_base && !mends {
        Some("continues a branch we refused")
    } else if !facts.bound {
        Some("from a device the room does not want")
    } else if facts.unadmitted {
        Some("joins our device group on no device's say-so")
    } else if facts.usurps {
        Some("moves a user's leaf to a key it may not give way to")
    } else if *external && facts.strays {
        Some("joins with a leaf the user's member event does not lead to")
    } else if facts.uninspected {
        Some("carries a proposal fermion does not use")
    } else if facts.unseals {
        Some("moves the seal off what its base sealed")
    } else if *external
        && leaves.iter().any(|leaf| leaf.device == *signer && !removes.contains(&leaf.index))
    {
        Some("joins as a device already in the group")
    } else if *external && !adds.is_empty() {
        // The MLS library refuses these too (ValSem242).
        Some("adds a device in an external commit")
    } else if adds.iter().any(|add| !add.wanted) {
        Some("adds a leaf not bound to a device the room wants")
    } else if adds.iter().any(|add| stay().any(|leaf| leaf.device == add.device)) {
        Some("adds a device already in the group")
    } else if removes
        .iter()
        .any(|&index| !own_old_leaf(index) && leaf(index).is_some_and(|l| l.kept && !l.behind))
    {
        Some("removes a device the room wants")
    } else {
        None
    }
}

fn history_says_vanilla(history: &[PduWire]) -> bool {
    let pdus: Vec<Pdu> = history.iter().filter_map(|w| Pdu::from_wire(w.clone()).ok()).collect();
    let Some(creator) =
        pdus.iter().find(|p| p.wire.event_type == "m.room.create").map(|p| &p.wire.sender)
    else {
        return false;
    };
    pdus.iter().any(|p| {
        p.wire.event_type == super::arbiter::ARBITER_TYPE
            && p.wire.state_key.as_deref() == Some("")
            && &p.wire.sender == creator
            && serde_json::from_str::<super::arbiter::ArbiterContent>(p.wire.content.get())
                .is_ok_and(|a| a.vanilla_mls)
    })
}
