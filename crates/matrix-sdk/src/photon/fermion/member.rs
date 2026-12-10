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

use std::collections::HashMap;

use matrix_sdk_base::deserialized_responses::EncryptionInfo;
use openmls::{
    group::dmls::dmls_group::DmlsGroup,
    prelude::{tls_codec::Deserialize as _, *},
};
use openmls_traits::dmls_traits::DmlsEpoch;
use ruma::{OwnedRoomId, RoomId, events::ToDeviceEvent};
use tokio::sync::Mutex;
use tracing::{debug, info};

use super::{
    arbiter::{CommitContent, FermionWelcomeContent, WelcomePayload},
    commit_name, group_id, join_config, mls_err,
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
        let device = Peer::from(device);
        let FermionWelcomeContent { room_id, payload } = event.content;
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
            // committer, whose bundle brings the Welcome back out.
            self.request_room(&room_id, &device).await?;
            return Ok(Ingested::Parked);
        }
        self.join_group(&room_id, payload, device).await
    }

    /// Process a Welcome parked for `room_id`, now that we hold the room.
    pub(crate) async fn take_welcome(&self, room_id: &RoomId) -> Result<()> {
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
        let WelcomePayload { welcome, commit, history, history_cut } = payload;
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
        let name = commit_name(&self.commit_bytes(&content).await?);
        let base = DmlsEpoch(content.base.into_inner());
        let resolves: Vec<DmlsEpoch> =
            content.resolves.into_iter().map(|e| DmlsEpoch(e.into_inner())).collect();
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
                if !staged.members().all(|m| wanted.accepts(&m.credential, &m.signature_key)) {
                    debug!(%room_id, "fermion: dropping a welcome: a leaf the room does not want");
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
                    || signed_by != (device.user_id().to_owned(), device.device_id().to_owned())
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
                let live = mls.groups.get(room_id).is_some_and(|g| g.is_active())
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
                    )? {
                        debug!(%room_id, "fermion: dropping a welcome: an epoch we hold");
                        return Ok(None);
                    }
                } else {
                    mls.drop_group(room_id);
                    mls.track(room_id, group, &committer, &name, Some(&commit.event_id))?;
                }
                Ok(Some(epoch))
            })
            .await?;
        let Some(epoch) = epoch else {
            return Ok(Ingested::Dropped("welcome not from the room's group".into()));
        };
        info!(%room_id, epoch, "fermion: joined the group");
        if commit.room_id() == room_id {
            let outcome = self.ingest(&committer, commit).await?;
            debug!(%room_id, ?outcome, "fermion: the welcome's commit event");
        }
        // The commit's ancestry the Welcome brought: what our bundle lacks of
        // it is an answer to the parents we just found missing.
        self.welcome_history(room_id, &device, history, history_cut).await?;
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

    /// Whether we hold the room's group and are a member of it still.
    pub(crate) async fn in_group(&self, room_id: &RoomId) -> Result<bool> {
        Ok(self.with_group(room_id, |g, _, _| Ok(g.is_active())).await?.unwrap_or(false))
    }
}
