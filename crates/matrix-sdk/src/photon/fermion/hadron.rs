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
//! move the room's seal ([`super::Epochs::sealed_by`]).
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

use std::collections::HashMap;

use openmls::{
    group::dmls::dmls_group::DmlsGroup,
    prelude::{tls_codec::Deserialize as _, *},
};
use openmls_traits::dmls_traits::{DmlsEpoch, DmlsStorageProvider as _};
use ruma::{
    OwnedDeviceId, OwnedEventId, OwnedRoomId, RoomId, UserId,
    events::room::member::MembershipState, serde::Base64, time::Instant,
};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use super::{
    arbiter::{COMMIT_TYPE, CommitContent},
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
}

/// The state store key of the ticket kept for `room_id`
/// ([`Photon::store_ticket`]).
pub(super) fn ticket_key(room_id: &RoomId) -> Vec<u8> {
    format!("hadron/ticket/{room_id}").into_bytes()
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
            sealed_by: held.sealed_by(&base).cloned(),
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
        let content = self.my_member_content(MembershipState::Join).await?;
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
        let (commit, number, epoch) =
            self.external_commit_with(room_id, ticket, &wanted, &me, &base).await?;
        let names = (ticket.name.clone(), commit_name(&commit));
        self.external_commit_send(room_id, ticket, arbiter, device_id, commit, number, epoch, names)
            .await
    }

    /// Build the external commit: its bytes, its epoch number and id.
    async fn external_commit_with(
        &self,
        room_id: &RoomId,
        ticket: &GroupTicket,
        wanted: &super::Wanted,
        me: &UserId,
        base: &DmlsEpoch,
    ) -> Result<(Vec<u8>, u64, DmlsEpoch)> {
        self.with_loaded(|mls| {
            let message = MlsMessageIn::tls_deserialize_exact(ticket.group_info.as_bytes())
                .map_err(mls_err)?;
            let MlsMessageBodyIn::GroupInfo(group_info) = message.extract() else {
                return Err(mls_err("not a group info"));
            };
            if *group_info.group_id() != group_id(room_id) {
                return Err(mls_err("a ticket for another room's group"));
            }
            let (group, commit) = DmlsGroup::join_by_external_commit_replacing(
                &mls.provider,
                &mls.signer,
                group_info,
                &join_config(),
                mls.credential(),
                &|_| false,
            )
            .map_err(mls_err)?;
            let epoch = group.derive_epoch_id(mls.provider.crypto()).map_err(mls_err)?;
            if !group.members().all(|m| wanted.accepts(&m.credential, &m.signature_key)) {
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
            // (its name and seal), so we weigh forks and seal state as
            // they do.
            let held = mls.epochs.get_mut(room_id).expect("just tracked");
            held.note_external(epoch.clone());
            held.parents.push((epoch.clone(), base.clone()));
            held.started.push((base.clone(), me.to_owned(), ticket.name.clone()));
            if let Some(sealed_by) = &ticket.sealed_by {
                held.opened.push((base.clone(), sealed_by.clone()));
            }
            Ok((commit, number, epoch))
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
                    .insert(event_id, device.device_id().to_owned());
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
        self.ask_group(room_id, device).await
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
    /// commit was built on an epoch we never knew (had we known it, either
    /// the peer is the one behind or we refused its commit) and is numbered
    /// no lower than our own epoch.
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
            if held.knows(&DmlsEpoch(content.base.into_inner())) || content.epoch < number {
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
