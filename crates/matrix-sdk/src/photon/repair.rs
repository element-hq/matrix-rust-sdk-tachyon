//! Repair: fetching events we missed and bootstrapping rooms on new devices.
//!
//! Devices announce their extremities to the room, and ask one peer at a time
//! for what they lack. Each message is Olm-encrypted to a device, or in a
//! hadron room with one leaf per user sealed to an inbox key. Events fetched
//! this way are not authenticated by their own sender; they are accepted only
//! if they are hash-reachable from ids we asked for, so they carry the same
//! trust as the authenticated event or heads announcement that cited them.

use std::{collections::HashSet, time::Duration};

use matrix_sdk_base::deserialized_responses::EncryptionInfo;
use ruma::{
    DeviceId, OwnedEventId, OwnedUserId, RoomId, UserId,
    events::{StaticEventContent as _, ToDeviceEvent, room::member::MembershipState},
    serde::Raw,
};
use tracing::{debug, info, instrument, warn};

use super::{
    Asking, Ingested, Peer, Photon, Result,
    dag::RoomDag,
    event::{Pdu, PduWire},
    members,
    transport::{EpochHead, PhotonInviteContent, PhotonSyncContent, SyncBody},
};

/// How long a room's outstanding `get_missing` holds off the next one to
/// the same peer.
pub(crate) const ASK_TIMEOUT_MS: u64 = 90_000;
/// How long it holds off asking any other peer. Shorter than the timeout,
/// so one peer that cannot answer (its server unreachable, say) does not
/// keep us from asking others whose heads show them ahead.
pub(crate) const ASK_PATIENCE_MS: u64 = 30_000;

/// Keeps an answer under the 64 KiB to-device limit after Olm overhead: the
/// ciphertext is base64, a third bigger than the JSON (a 48 KiB answer
/// encrypts to about 66 KB).
const MAX_ANSWER_BYTES: usize = 40 * 1024;
/// How many such messages one answer may span: the walk runs once and the
/// requester takes in each chunk while the next is in flight.
const MAX_ANSWER_CHUNKS: usize = 8;

impl Photon {
    /// Announce our extremities of every joined photon room to all its
    /// members' devices, so anyone behind fetches from us and anyone ahead
    /// tells us. Call on startup and every so often.
    #[instrument(skip(self), fields(me = ?self.client.user_id()))]
    pub async fn resync(&self) -> Result<()> {
        self.load_deliveries().await;
        #[cfg(feature = "experimental-fermion")]
        {
            // Publishing needs the server; the announcements below go to
            // whoever is reachable directly too, so they do not wait on it.
            if let Err(error) = self.top_up_key_packages().await {
                warn!(?error, "hadron: could not publish our key packages");
            }
            self.restore_rooms_once().await;
            self.reconcile_all_later();
        }
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            let room_id = room.room_id();
            let Some(found) = self
                .with_dag(room_id, |dag| {
                    Ok((
                        heads(dag),
                        members(dag, &[MembershipState::Join, MembershipState::Invite])?,
                    ))
                })
                .await?
            else {
                continue;
            };
            let (heads, users) = found;
            let content = PhotonSyncContent {
                room_id: room_id.to_owned(),
                body: SyncBody::Heads {
                    heads,
                    epochs: self.epoch_heads(room_id).await,
                    reply: false,
                },
            };
            // One room's members out of reach must not keep the heads of
            // the rest from being announced.
            if let Err(error) = self.send_sync_to_users(&users, &content).await {
                warn!(%room_id, ?error, "photon: could not announce our heads");
            }
        }
        #[cfg(feature = "experimental-fermion")]
        if let Err(error) = self.save_snapshots().await {
            warn!(?error, "hadron: could not save the rooms to account data");
        }
        #[cfg(feature = "experimental-fermion")]
        if let Err(error) = self.admit_verified().await {
            warn!(?error, "hadron: could not let our verified devices in");
        }
        #[cfg(feature = "experimental-fermion")]
        if let Err(error) = self.age_leaf_keys().await {
            warn!(?error, "hadron: could not age our leaf's keys");
        }
        #[cfg(feature = "experimental-fermion")]
        self.enter_step().await;
        #[cfg(feature = "experimental-fermion")]
        if let Err(error) = self.ask_back_in_again().await {
            warn!(?error, "hadron: could not ask to be let back in");
        }
        Ok(())
    }

    /// Send a chunk of the events a peer asked for, and say which of them
    /// went. Where users share a leaf, messages (events that are neither
    /// state nor commits) go only as an MLS message of an epoch the asker
    /// holds (`theirs`), as they first did: with no such epoch they are
    /// not sent, and the asker asks again once it shares one. State and
    /// commits, which are how it gets to share one, are sealed as before.
    async fn send_answer(
        &self,
        device: &Peer,
        asker: &UserId,
        room_id: &RoomId,
        theirs: &[ruma::serde::Base64],
        events: Vec<PduWire>,
        more: bool,
        continued: bool,
    ) -> Result<Vec<PduWire>> {
        #[cfg(feature = "experimental-fermion")]
        if self.shared_in(room_id).await {
            let (open, messages): (Vec<_>, Vec<_>) = events.into_iter().partition(|e| {
                e.state_key.is_some() || e.event_type == super::fermion::arbiter::COMMIT_TYPE
            });
            let mut sent = open.clone();
            if !messages.is_empty() {
                let body = SyncBody::Events { events: messages.clone(), more, continued: true };
                let content = PhotonSyncContent { room_id: room_id.to_owned(), body };
                match self.answer_by_ratchet(room_id, asker, theirs, &content).await {
                    Ok(true) => sent.extend(messages),
                    Ok(false) => {
                        warn!(%room_id, %asker, count = messages.len(), "photon: messages not re-sent: the asker holds no epoch we hold");
                    }
                    Err(error) => {
                        warn!(%room_id, %asker, count = messages.len(), %error, "photon: messages not re-sent: could not encrypt for an epoch the asker holds");
                    }
                }
            }
            // Last, and even if empty: it ends the chunk.
            self.send_sync(device, room_id, SyncBody::Events { events: open, more, continued })
                .await?;
            return Ok(sent);
        }
        let _ = (asker, theirs);
        self.send_sync(
            device,
            room_id,
            SyncBody::Events { events: events.clone(), more, continued },
        )
        .await?;
        Ok(events)
    }

    /// Our MLS epoch extremities for a heads announcement; none without
    /// fermion.
    async fn epoch_heads(&self, room_id: &RoomId) -> Vec<EpochHead> {
        #[cfg(feature = "experimental-fermion")]
        return self.extremity_heads(room_id).await;
        #[cfg(not(feature = "experimental-fermion"))]
        {
            let _ = room_id;
            Vec::new()
        }
    }

    /// Of a peer's epoch extremities, those we do not hold.
    async fn epochs_unheld(&self, room_id: &RoomId, theirs: &[EpochHead]) -> Vec<EpochHead> {
        #[cfg(feature = "experimental-fermion")]
        return self.unheld_heads(room_id, theirs).await;
        #[cfg(not(feature = "experimental-fermion"))]
        {
            let _ = room_id;
            theirs.to_vec()
        }
    }

    /// A repair message arrived.
    pub(crate) async fn receive_sync(
        &self,
        event: ToDeviceEvent<PhotonSyncContent>,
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
        self.on_sync(&sender, device.into(), event.content).await
    }

    /// A repair message from `sender`, whom its transport has vouched for.
    pub(crate) async fn on_sync(
        &self,
        sender: &UserId,
        device: Peer,
        content: PhotonSyncContent,
    ) -> Result<Ingested> {
        let sender = sender.to_owned();
        let PhotonSyncContent { room_id, body } = content;
        debug!(%sender, device = %device.device_id(), kind = body.kind(), "photon: sync message");
        // A device of ours that asks for a room, its events or its group
        // is answered only if it is in our device group: one that merely
        // holds the self-signing key is a member by our name and is to be
        // given no room (`docs/hadron/INVARIANTS.md` S7, R6).
        #[cfg(feature = "experimental-fermion")]
        if matches!(body, SyncBody::GetRoom | SyncBody::GetMissing { .. } | SyncBody::GetGroup)
            && self.shared_leaf()
            && Some(&*sender) == self.client.user_id()
            && !self.in_device_group(device.device_id()).await?
        {
            return Ok(Ingested::Dropped("a device of ours outside our device group".into()));
        }
        #[cfg(feature = "experimental-portable")]
        if !matches!(body, SyncBody::Direct { .. }) {
            self.greet_direct(&room_id, &sender).await;
        }
        match body {
            SyncBody::Heads { heads, epochs, reply } => {
                self.on_heads(&room_id, &sender, &device, heads, epochs, reply).await
            }
            SyncBody::GetMissing { mut want, have, parked, epochs } => {
                // The room knows the asker by its member id.
                let reader = self.member_in(&room_id, &sender).await?;
                if !self.is_member(&room_id, &sender).await? {
                    // Someone we removed may still fetch what led up to its
                    // removal, all of which it saw as a member, so its own
                    // kick or ban can land instead of parking forever.
                    let Some(removal) = self.removal(&room_id, &reader).await? else {
                        return Ok(Ingested::Dropped("not a member".into()));
                    };
                    let seen = self.ancestors_among(&room_id, &removal, &want).await?;
                    want.retain(|id| seen.contains(id));
                }
                if self.with_dag(&room_id, |_| Ok(())).await?.is_none() {
                    return Ok(Ingested::Dropped("unknown room".into()));
                }
                let (chunks, more) = self
                    .events_for(
                        &room_id,
                        &want,
                        &have,
                        &parked,
                        MAX_ANSWER_BYTES,
                        MAX_ANSWER_CHUNKS,
                        Some(&reader),
                    )
                    .await?;
                let count: usize = chunks.iter().map(Vec::len).sum();
                debug!(%room_id, to = %sender, count, chunks = chunks.len(), more, "photon: answering get_missing");
                let last = chunks.len().saturating_sub(1);
                if chunks.is_empty() {
                    self.send_answer(&device, &sender, &room_id, &epochs, Vec::new(), more, false)
                        .await?;
                }
                for (i, events) in chunks.into_iter().enumerate() {
                    let (sent, direct) = super::delivery::watch(self.send_answer(
                        &device,
                        &sender,
                        &room_id,
                        &epochs,
                        events,
                        more,
                        i < last,
                    ))
                    .await;
                    self.note_given(&sender, &sent?, direct.contains(&sender)).await;
                }
                Ok(Ingested::Accepted)
            }
            SyncBody::Events { events, more, continued } => {
                self.on_events(&room_id, &device, events, more, continued).await
            }
            SyncBody::GetRoom => {
                if !self.is_member(&room_id, &sender).await? {
                    return Ok(Ingested::Dropped("not a member".into()));
                }
                if self.with_dag(&room_id, |_| Ok(())).await?.is_none() {
                    return Ok(Ingested::Dropped("unknown room".into()));
                }
                let events = self.state_wires(&room_id).await?;
                #[cfg(feature = "experimental-fermion")]
                let group = self.ticket(&room_id).await?;
                #[cfg(not(feature = "experimental-fermion"))]
                let group = None;
                self.send_sync(&device, &room_id, SyncBody::Room { events, group }).await?;
                Ok(Ingested::Accepted)
            }
            SyncBody::Room { events, group } => {
                self.on_room(&room_id, &device, events, group).await
            }
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Join { events } => self.on_join(&room_id, &sender, &device, events).await,
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Invite { bundle } => {
                let bundle: PhotonInviteContent =
                    serde_json::from_slice(&self.unpack(bundle).await?)?;
                if bundle.room_id != room_id {
                    return Ok(Ingested::Dropped("an invite to another room".into()));
                }
                self.ingest_invite(&sender, bundle).await
            }
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Welcome { payload } => self.on_welcome(&room_id, device, payload).await,
            #[cfg(feature = "experimental-fermion")]
            SyncBody::GetGroup => {
                if !self.is_member(&room_id, &sender).await? {
                    return Ok(Ingested::Dropped("not a member".into()));
                }
                let Some(group) = self.ticket(&room_id).await? else {
                    return Ok(Ingested::Dropped("no group to give".into()));
                };
                self.send_sync(&device, &room_id, SyncBody::Group { group }).await?;
                Ok(Ingested::Accepted)
            }
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Group { group } => self.on_group(&room_id, &sender, &device, group).await,
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Return => self.on_return(&sender, &device).await,
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Returned { identity, signature, events, group } => {
                self.on_returned(&room_id, &sender, &device, identity, signature, events, group)
                    .await
            }
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Enter { signature } => self.on_enter(&sender, &device, signature).await,
            #[cfg(feature = "experimental-fermion")]
            SyncBody::Entered { identity, signature, events, group } => {
                self.on_entered(&room_id, &sender, &device, identity, signature, events, group)
                    .await
            }
            #[cfg(feature = "experimental-portable")]
            SyncBody::Direct { addr, signature, reply } => {
                self.on_direct(&room_id, &sender, &device, addr, signature, reply).await
            }
            #[cfg(not(feature = "experimental-portable"))]
            SyncBody::Direct { .. } => Ok(Ingested::Ignored("no route here".into())),
            #[cfg(not(feature = "experimental-fermion"))]
            _ => Ok(Ingested::Dropped("not spoken without MLS".into())),
        }
    }

    async fn on_heads(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        device: &Peer,
        theirs: Vec<OwnedEventId>,
        epochs: Vec<EpochHead>,
        reply: bool,
    ) -> Result<Ingested> {
        let found = self.with_dag(room_id, |dag| Ok(heads(dag))).await?;
        let (Some(mine), Some(unknown)) = (found, self.unknown(room_id, &theirs).await?) else {
            self.request_room(room_id, device).await?;
            return Ok(Ingested::Accepted);
        };
        if !self.is_member(room_id, sender).await? {
            // Hadron: we may be the one behind. A device that took the
            // room up from a copy saved before they joined, with no
            // device of ours to ask, knows nothing of them. What they
            // name is fetched and judged like any event; they are told
            // nothing else until the room says they are a member.
            #[cfg(feature = "experimental-fermion")]
            if !unknown.is_empty() && self.hadron(room_id).await {
                // A few at a time: they are not known to be anyone.
                let mut unknown = unknown;
                unknown.truncate(16);
                self.request_missing(room_id, device, unknown).await?;
                return Ok(Ingested::Accepted);
            }
            return Ok(Ingested::Dropped("not a member".into()));
        }
        self.note_held(room_id, sender, &theirs).await;
        // Heads exchanges are also the safety net for repair that stalled
        // (a parent asked of a peer that had nothing, or that went quiet
        // with the request deferred): ask this peer for every parent still
        // missing, whichever peer the event waiting on it came from.
        let mut want = unknown;
        want.extend(self.missing_parents(room_id, None).await?);
        // An epoch extremity of theirs we do not hold: fetch the commit
        // that opened it if we lack it; if we hold the commit, the groups
        // have diverged (we refused or failed to apply it), which only a
        // commit of theirs that resolves it, or a re-Welcome, can mend.
        let unheld = self.epochs_unheld(room_id, &epochs).await;
        for head in &unheld {
            match &head.commit {
                // (Already wanted: one of their heads, which we lack.)
                Some(id) if want.contains(id) => {}
                Some(id)
                    if self
                        .unknown(room_id, std::slice::from_ref(id))
                        .await?
                        .is_some_and(|u| !u.is_empty()) =>
                {
                    want.push(id.clone())
                }
                Some(id) => {
                    warn!(%room_id, %sender, commit = %id, "photon: a peer lives on an epoch we hold the commit of but not the epoch")
                }
                None => {
                    debug!(%room_id, %sender, "photon: a peer lives on an epoch we do not hold, with no commit to fetch")
                }
            }
        }
        if !want.is_empty() {
            self.request_missing(room_id, device, want).await?;
        }
        #[cfg(feature = "experimental-fermion")]
        self.maybe_ask_group(room_id, device, &epochs, &unheld).await?;
        #[cfg(feature = "experimental-fermion")]
        self.maybe_mend_refusal(room_id, &epochs).await?;
        if !reply && mine.iter().any(|id| !theirs.contains(id)) {
            let epochs = self.epoch_heads(room_id).await;
            self.send_sync(device, room_id, SyncBody::Heads { heads: mine, epochs, reply: true })
                .await?;
        }
        Ok(Ingested::Accepted)
    }

    /// Accept fetched events reachable from what we asked for, then retry
    /// everything parked. If the peer had nothing more to give, gaps in
    /// `prev_events` are tolerated.
    pub(crate) async fn on_events(
        &self,
        room_id: &RoomId,
        device: &Peer,
        events: Vec<PduWire>,
        more: bool,
        continued: bool,
    ) -> Result<Ingested> {
        // Answers race (several peers asked, heads exchanges crossing), so
        // trust anything we still want, not just this answer's request.
        let mut expected: HashSet<OwnedEventId> = self
            .state()
            .wanted
            .lock()
            .await
            .get(room_id)
            .map(|w| w.keys().cloned().collect())
            .unwrap_or_default();
        expected.extend(self.missing_parents(room_id, None).await?);
        expected
            .extend(self.state().lacking.lock().await.get(room_id).into_iter().flatten().cloned());
        expected
            .extend(self.state().holes.lock().await.get(room_id).into_iter().flatten().cloned());
        let mut pending: Vec<Pdu> = events
            .into_iter()
            .filter_map(|wire| Pdu::from_wire(wire).ok())
            .filter(|pdu| pdu.room_id() == room_id)
            .collect();
        #[cfg(any(test, feature = "testing"))]
        self.state().fetched.lock().await.extend(pending.iter().map(|p| p.event_id.clone()));
        let mut verified = Vec::new();
        loop {
            let (hit, rest): (Vec<_>, Vec<_>) =
                pending.into_iter().partition(|p| expected.contains(&p.event_id));
            pending = rest;
            if hit.is_empty() {
                break;
            }
            for pdu in &hit {
                expected.extend(pdu.prev_events.iter().chain(&pdu.prev_state_events).cloned());
            }
            verified.extend(hit);
        }
        let received = verified.len() + pending.len();
        if !pending.is_empty() {
            let ids: Vec<_> = pending.iter().map(|p| p.event_id.clone()).collect();
            let mut unknown = self.unknown(room_id, &ids).await?.unwrap_or(ids);
            // Already parked counts as held: a re-sent ancestor, not news.
            if let Some(parked) = self.state().parked.lock().await.get(room_id) {
                unknown.retain(|id| !parked.iter().any(|p| &p.event_id == id));
            }
            warn!(
                count = pending.len(),
                held = pending.len() - unknown.len(),
                ?unknown,
                "photon: dropping fetched events nobody asked for"
            );
        }
        debug!(
            %room_id,
            from = %device.device_id(),
            received,
            more,
            continued,
            kept = ?verified.iter().map(|p| &p.event_id).collect::<Vec<_>>(),
            "photon trace: answer"
        );
        // A chunk with more of the same answer behind it keeps the request
        // outstanding; the last one ends it.
        let deferred = {
            let mut asking = self.state().asking.lock().await;
            let key = (room_id.to_owned(), device.asked_as().to_owned());
            // (Only a chunk that brought something: empty ones would
            // let anyone hold the room's one ask for as long as they sent
            // them.)
            if continued && received > 0 {
                if let Some(a) = asking.get_mut(&key) {
                    a.at = ruma::time::Instant::now();
                }
                None
            } else {
                Some(asking.remove(&key).map(|a| a.deferred).unwrap_or_default())
            }
        };
        let gaps_from = (!more && !continued).then(|| device.asked_as());
        {
            let mut wanted = self.state().wanted.lock().await;
            let mut lacking = self.state().lacking.lock().await;
            if let Some(wanted) = wanted.get_mut(room_id) {
                for pdu in &verified {
                    wanted.remove(&pdu.event_id);
                }
                // What this peer was asked for and did not send, it has not
                // got: a gap until someone sends it.
                if gaps_from.is_some() {
                    let lacking = lacking.entry(room_id.to_owned()).or_default();
                    wanted.retain(|id, to| {
                        let kept = to != device.asked_as();
                        if !kept {
                            lacking.insert(id.clone());
                        }
                        kept
                    });
                }
            }
            if let Some(lacking) = lacking.get_mut(room_id) {
                for pdu in &verified {
                    lacking.remove(&pdu.event_id);
                }
            }
        }
        {
            let mut from = self.state().parked_from.lock().await;
            for pdu in &verified {
                from.insert(pdu.event_id.clone(), device.asked_as().to_owned());
            }
        }
        let got_any = !verified.is_empty();
        self.park(room_id, verified).await;
        let live = self.drain_parked(room_id, gaps_from).await?;
        info!(%room_id, count = live.len(), "photon: repaired");
        self.show_later(room_id, live).await;
        let Some(deferred) = deferred else {
            return Ok(Ingested::Accepted);
        };
        // Ask straight away for what's still missing: the rest of this gap
        // if there's more, and whatever turned up while we waited. An answer
        // that brought nothing new (we were removed, or the peer won't serve
        // us) would only bring nothing again, so leave that to heads.
        let mut still = if got_any {
            let mut still = self.missing_parents(room_id, Some(device.asked_as())).await?;
            // What a capped answer left out is still owed by this peer. If
            // it were not asked for again, the answer that ends the exchange
            // would record it as a gap the peer cannot fill, and whatever
            // waits on it would stay parked until the next heads exchange.
            if let Some(wanted) = self.state().wanted.lock().await.get(room_id) {
                still.extend(
                    wanted
                        .iter()
                        .filter(|(_, to)| *to == device.asked_as())
                        .map(|(id, _)| id.clone()),
                );
            }
            still
        } else {
            Vec::new()
        };
        let deferred: Vec<_> = deferred.into_iter().collect();
        still.extend(self.unknown(room_id, &deferred).await?.unwrap_or(deferred));
        if !still.is_empty() {
            self.request_missing(room_id, device, still).await?;
        }
        Ok(Ingested::Accepted)
    }

    /// Adopt a room bundle we asked for: joined if the state says our account
    /// is in the room, an invite shell if it is invited.
    async fn on_room(
        &self,
        room_id: &RoomId,
        device: &Peer,
        events: Vec<PduWire>,
        group: Option<super::transport::GroupTicket>,
    ) -> Result<Ingested> {
        if !self.state().asked_rooms.lock().await.remove(room_id) {
            return Ok(Ingested::Dropped("room bundle nobody asked for".into()));
        }
        if self.with_dag(room_id, |_| Ok(())).await?.is_some() {
            return Ok(Ingested::Ignored("already have the room".into()));
        }
        let mxid = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let member = self.member_id().await?;
        let (mut dag, _) = RoomDag::from_wires(events.clone())?;
        if dag.room_id() != room_id {
            return Ok(Ingested::Dropped("bundle's create does not hash to its room id".into()));
        }
        let state = dag.current_state()?;
        let mine = state
            .get(&("m.room.member".to_owned(), member.to_string()))
            .or_else(|| state.get(&("m.room.member".to_owned(), mxid.to_string())))
            .map(|id| dag.get(id))
            .transpose()?
            .flatten()
            .and_then(|pdu| {
                Some((super::membership_of(&pdu.wire.content)?, pdu.wire.sender.clone()))
            });
        match mine {
            Some((MembershipState::Join, _)) => {
                let all: Vec<Pdu> = dag.linearize()?.into_iter().cloned().collect();
                self.insert_dag(dag).await?;
                self.inject(room_id, &all.iter().collect::<Vec<_>>()).await?;
                info!(%room_id, from = %device.device_id(), events = all.len(), "photon: bootstrapped room from a peer");
                #[cfg(feature = "experimental-fermion")]
                self.take_welcome(room_id).await?;
                #[cfg(feature = "experimental-fermion")]
                if let Some(ticket) = group
                    && self.hadron(room_id).await
                {
                    // As when the room comes from account data
                    // (`restore_rooms`): ask our devices for our leaf, and
                    // replace it only with none to ask (or, later, none
                    // that answers). Replacing it puts them all out.
                    self.store_ticket(room_id, &ticket).await?;
                    if !self.ask_leaf(room_id).await? {
                        self.rejoin(room_id, ticket).await;
                    }
                }
                #[cfg(not(feature = "experimental-fermion"))]
                let _ = group;
                let live = self.drain_parked(room_id, None).await?;
                self.show_later(room_id, live).await;
                let missing = self.missing_parents(room_id, None).await?;
                if !missing.is_empty() {
                    self.request_missing(room_id, device, missing).await?;
                }
                Ok(Ingested::Accepted)
            }
            Some((MembershipState::Invite, inviter)) => {
                let bundle = PhotonInviteContent { room_id: room_id.to_owned(), events, group };
                self.ingest_invite(&inviter, bundle).await
            }
            _ => Ok(Ingested::Dropped("bundle does not show us in the room".into())),
        }
    }

    /// Ask `device` for whatever the room's parked events are missing that
    /// we haven't asked for already.
    pub(crate) async fn request_parents(&self, room_id: &RoomId, device: &Peer) -> Result<()> {
        let missing = self.missing_parents(room_id, Some(device.asked_as())).await?;
        self.request_missing(room_id, device, missing).await
    }

    async fn request_missing(
        &self,
        room_id: &RoomId,
        device: &Peer,
        mut want: Vec<OwnedEventId>,
    ) -> Result<()> {
        let key = (room_id.to_owned(), device.asked_as().to_owned());
        {
            let mut asking = self.state().asking.lock().await;
            // One ask per room at a time, for `ASK_PATIENCE_MS`: a peer
            // answers with everything from what we want back to what we
            // hold, and asking others meanwhile only has them send the same
            // again (or, told to stop at what the first is sending, leave
            // out the ancestry under it, as each peer takes every ancestor
            // of what we hold as held). Once the patience runs out the ask
            // stays open, so a late answer is still taken, but it no longer
            // keeps other peers from being asked.
            let patience = Duration::from_millis(
                self.state().ask_patience_ms.load(std::sync::atomic::Ordering::Relaxed),
            );
            if asking
                .iter()
                .any(|((room, to), a)| room == room_id && *to != key.1 && a.at.elapsed() < patience)
            {
                return Ok(());
            }
            if let Some(a) = asking.get_mut(&key)
                && a.at.elapsed()
                    < Duration::from_millis(
                        self.state().ask_timeout_ms.load(std::sync::atomic::Ordering::Relaxed),
                    )
            {
                a.deferred.extend(want);
                return Ok(());
            }
            let mut deferred = asking.remove(&key).map(|a| a.deferred).unwrap_or_default();
            deferred.retain(|id| !want.contains(id));
            want.extend(deferred);
            let mut seen = HashSet::new();
            want.retain(|id| seen.insert(id.clone()));
            asking.insert(
                key.clone(),
                Asking { at: ruma::time::Instant::now(), deferred: HashSet::new() },
            );
        }
        if want.is_empty() {
            self.state().asking.lock().await.remove(&key);
            return Ok(());
        }
        {
            let mut wanted = self.state().wanted.lock().await;
            let wanted = wanted.entry(room_id.to_owned()).or_default();
            for id in &want {
                wanted.insert(id.clone(), device.asked_as().to_owned());
            }
        }

        let mut have = self.with_dag(room_id, |dag| Ok(heads(dag))).await?.unwrap_or_default();
        for id in self.history_sample(room_id).await? {
            if !have.contains(&id) {
                have.push(id);
            }
        }
        let parked: Vec<_> = self
            .state()
            .parked
            .lock()
            .await
            .get(room_id)
            .into_iter()
            .flatten()
            .map(|p| p.event_id.clone())
            .collect();
        debug!(%room_id, peer = %device.user_id(), device = %device.device_id(), ?want, have = have.len(), parked = parked.len(), "photon: asking for missing events");
        let epochs = self.epoch_heads(room_id).await.into_iter().map(|head| head.epoch).collect();
        self.send_sync(device, room_id, SyncBody::GetMissing { want, have, parked, epochs }).await
    }

    /// Test access: ask the device `device` of ours for `room_id`.
    #[cfg(any(test, feature = "testing"))]
    pub async fn request_room_for_testing(&self, room_id: &RoomId, device: &DeviceId) {
        let me = self.client.user_id().unwrap();
        let device = self.client.encryption().get_device(me, device).await.unwrap().unwrap();
        self.request_room(room_id, &Peer::Device(device)).await.unwrap();
    }

    /// Test access: whether we hold `room_id`'s DAG.
    #[cfg(any(test, feature = "testing"))]
    pub async fn holds_room_for_testing(&self, room_id: &RoomId) -> bool {
        self.with_dag(room_id, |_| Ok(())).await.unwrap().is_some()
    }

    pub(crate) async fn request_room(&self, room_id: &RoomId, device: &Peer) -> Result<()> {
        {
            let mut asked = self.state().asked_rooms.lock().await;
            // Shortcut: an unanswered ask is forgotten only when the set
            // fills; give each an expiry if rooms go unanswered in practice.
            if asked.len() >= super::MAX_PARKED_ROOMS {
                asked.clear();
            }
            if !asked.insert(room_id.to_owned()) {
                return Ok(());
            }
        }
        debug!(%room_id, "photon: asking for a room we don't hold");
        self.send_sync(device, room_id, SyncBody::GetRoom).await
    }

    /// Which of `ids` aren't in the room's DAG, or `None` if we don't hold
    /// the room.
    pub(crate) async fn unknown(
        &self,
        room_id: &RoomId,
        ids: &[OwnedEventId],
    ) -> Result<Option<Vec<OwnedEventId>>> {
        self.with_dag(room_id, |dag| {
            dag.get_all(ids)?;
            let mut unknown = Vec::new();
            for id in ids {
                if !dag.contains(id)? {
                    unknown.push(id.clone());
                }
            }
            Ok(unknown)
        })
        .await
    }

    /// Parents of parked events (only those from `from`, if given) that are
    /// neither in the DAG nor parked, and the room's holes.
    async fn missing_parents(
        &self,
        room_id: &RoomId,
        from: Option<&DeviceId>,
    ) -> Result<Vec<OwnedEventId>> {
        let parked = self.state().parked.lock().await.get(room_id).cloned().unwrap_or_default();
        let parked_ids: HashSet<_> = parked.iter().map(|p| p.event_id.clone()).collect();
        let sources = self.state().parked_from.lock().await;
        let mut candidates: HashSet<OwnedEventId> = parked
            .iter()
            .filter(|p| from.is_none_or(|d| sources.get(&p.event_id).is_some_and(|s| s == d)))
            .flat_map(|p| p.prev_events.iter().chain(&p.prev_state_events))
            .filter(|id| !parked_ids.contains(*id))
            .cloned()
            .collect();
        drop(sources);
        let holes = self.state().holes.lock().await.get(room_id).cloned().unwrap_or_default();
        candidates.extend(holes.iter().cloned());
        let missing = self
            .with_dag(room_id, |dag| {
                dag.get_all(&candidates)?;
                let mut missing = Vec::new();
                for id in &candidates {
                    if !dag.contains(id)? {
                        missing.push(id.clone());
                    }
                }
                Ok(missing)
            })
            .await?
            .unwrap_or_else(|| candidates.iter().cloned().collect());
        if !holes.is_empty()
            && let Some(mine) = self.state().holes.lock().await.get_mut(room_id)
        {
            mine.retain(|id| missing.contains(id));
        }
        Ok(missing)
    }

    pub(crate) async fn is_member(&self, room_id: &RoomId, user: &UserId) -> Result<bool> {
        let users: Option<Vec<OwnedUserId>> = self
            .with_dag(room_id, |dag| {
                members(dag, &[MembershipState::Join, MembershipState::Invite])
            })
            .await?;
        Ok(users.is_some_and(|users| users.iter().any(|u| u == user)))
    }

    /// `user`'s current membership event, if it left or was removed.
    async fn removal(&self, room_id: &RoomId, user: &UserId) -> Result<Option<OwnedEventId>> {
        let removal = self
            .with_dag(room_id, |dag| {
                let state = dag.current_state()?;
                let removal = state
                    .get(&("m.room.member".to_owned(), user.to_string()))
                    .map(|id| dag.get(id))
                    .transpose()?
                    .flatten()
                    .filter(|pdu| {
                        matches!(
                            super::membership_of(&pdu.wire.content),
                            Some(MembershipState::Leave | MembershipState::Ban)
                        )
                    });
                Ok(removal.map(|pdu| pdu.event_id.clone()))
            })
            .await?;
        Ok(removal.flatten())
    }

    /// Send a repair message to every one of `users`: sealed to those the
    /// room gives an inbox key (hadron, one leaf per user), Olm-encrypted
    /// to each device of the rest.
    /// Tell `user` our extremities of the room, as [`Self::resync`] tells
    /// every member.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn say_heads_to(&self, room_id: &RoomId, user: &UserId) -> Result<()> {
        let Some(heads) = self.with_dag(room_id, |dag| Ok(heads(dag))).await? else {
            return Ok(());
        };
        let content = PhotonSyncContent {
            room_id: room_id.to_owned(),
            body: SyncBody::Heads { heads, epochs: self.epoch_heads(room_id).await, reply: false },
        };
        self.send_sync_to_users(&[user.to_owned()], &content).await
    }

    pub(crate) async fn send_sync_to_users(
        &self,
        users: &[OwnedUserId],
        content: &PhotonSyncContent,
    ) -> Result<()> {
        let mut rest = Vec::new();
        for user in users {
            #[cfg(feature = "experimental-fermion")]
            {
                let inboxes = self.inboxes_of(&content.room_id, user).await?;
                for inbox in &inboxes {
                    if let Err(error) = self.seal(user, inbox, None, content).await {
                        warn!(%user, ?error, "hadron: could not seal a message to a user");
                    }
                }
                if !inboxes.is_empty() {
                    continue;
                }
            }
            // Our own devices, where they share a leaf: sealed to the
            // key they all hold, not Olm to each.
            #[cfg(feature = "experimental-fermion")]
            if self.shared_leaf()
                && Some(&**user) == self.client.user_id()
                && self.seal_to_devices(None, content).await?
            {
                continue;
            }
            // Nobody else is reached by Olm there: an invitee has their
            // Welcome, and hears the rest once their join gives a key.
            if self.olm_off() {
                continue;
            }
            #[cfg(feature = "experimental-fermion")]
            if Some(&**user) == self.client.user_id() {
                self.state().fermion.olm_to_own.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            rest.push(user.clone());
        }
        self.send_to_users(&rest, PhotonSyncContent::TYPE, content).await
    }

    pub(crate) async fn send_sync(
        &self,
        device: &Peer,
        room_id: &RoomId,
        body: SyncBody,
    ) -> Result<()> {
        let content = PhotonSyncContent { room_id: room_id.to_owned(), body };
        let device = match device {
            Peer::Device(device) => device,
            #[cfg(feature = "experimental-fermion")]
            Peer::User { user, device, inbox } => {
                return self.seal(user, inbox, Some(device), &content).await;
            }
            #[cfg(not(feature = "experimental-fermion"))]
            Peer::User { .. } => return Ok(()),
        };
        #[cfg(feature = "experimental-fermion")]
        if self.shared_leaf()
            && Some(device.user_id()) == self.client.user_id()
            && self.seal_to_devices(Some(device.device_id()), &content).await?
        {
            return Ok(());
        }
        if self.olm_off() {
            warn!(
                kind = content.body.kind(),
                "hadron: not sent: nothing goes by Olm where leaves are shared"
            );
            return Ok(());
        }
        #[cfg(feature = "experimental-fermion")]
        if Some(device.user_id()) == self.client.user_id() {
            self.state().fermion.olm_to_own.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let failures = self
            .client
            .encryption()
            .encrypt_and_send_raw_to_device(
                vec![device],
                PhotonSyncContent::TYPE,
                self.stamp(Raw::new(&content).map_err(crate::Error::from)?.cast_unchecked())
                    .await?,
                self.strategy(),
            )
            .await?;
        if !failures.is_empty() {
            warn!(?failures, "photon: sync message not delivered");
        }
        Ok(())
    }
}

/// Event and state extremities.
fn heads(dag: &mut RoomDag) -> Vec<OwnedEventId> {
    let mut heads = dag.event_extremities();
    for id in dag.state_extremities() {
        if !heads.contains(&id) {
            heads.push(id);
        }
    }
    heads
}
