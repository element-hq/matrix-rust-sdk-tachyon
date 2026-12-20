//! Creating, joining and leaving photon rooms, and inviting and removing
//! users.
//!
//! An invite is two things: the authored `m.room.member` invite event, fanned
//! out like any other, and an invite bundle to the invitee carrying the
//! room's whole state DAG, since the invitee has no other way to learn the
//! room (sent first, so the room exists on their side when the fan-out
//! reaches them). The bundle is Olm-encrypted, or in a hadron room with one
//! leaf per user sealed to a KeyPackage of the invitee. The invitee verifies
//! the bundle, renders an invite shell, and on join authors a join on the
//! heads it knows and injects the history it has.

use matrix_sdk_base::{RoomState, deserialized_responses::EncryptionInfo};
use ruma::{
    OwnedRoomId, RoomId, UserId,
    events::{
        AnyStrippedStateEvent, StaticEventContent as _, ToDeviceEvent,
        room::{
            create::RoomCreateEventContent,
            join_rules::{JoinRule, RoomJoinRulesEventContent},
            member::MembershipState,
            name::RoomNameEventContent,
            power_levels::RoomPowerLevelsEventContent,
        },
    },
    serde::Raw,
};
use serde_json::json;
use tracing::{info, instrument, warn};

use super::{
    Ingested, Photon, Result, author_into,
    dag::RoomDag,
    event::{Pdu, PduWire, ROOM_VERSION, RULES},
    identity::{self, Locator, is_member_key, member_content},
    transport::PhotonInviteContent,
};

/// State types shown in an invite shell.
const STRIPPED_TYPES: &[&str] = &[
    "m.room.create",
    "m.room.join_rules",
    "m.room.name",
    "m.room.topic",
    "m.room.avatar",
    "m.room.canonical_alias",
    "m.room.encryption",
];

impl Photon {
    /// Create a room: create, creator join, power levels, join rules and
    /// optionally a name. Nobody else is in it yet, so nothing is sent.
    #[instrument(skip(self))]
    pub async fn create_room(&self, name: Option<&str>) -> Result<OwnedRoomId> {
        self.create_room_with(name, false).await
    }

    /// [`Self::create_room`], sequenced for vanilla MLS if `vanilla_mls`
    /// (see `fermion::arbiter::ArbiterContent`).
    pub async fn create_room_with(
        &self,
        name: Option<&str>,
        vanilla_mls: bool,
    ) -> Result<OwnedRoomId> {
        self.create_room_as(name, vanilla_mls, false, false).await
    }

    /// [`Self::create_room`], for a room that is only ever reached by
    /// mailbox (`docs/axion/DESIGN.md` §3): nothing of it is addressed to
    /// a user id or requested as an account. An operation that could only
    /// be done that way (inviting a user whose server has no mailboxes)
    /// fails instead.
    pub async fn create_axion_only_room(&self, name: Option<&str>) -> Result<OwnedRoomId> {
        self.create_room_as(name, false, false, true).await
    }

    /// [`Self::create_room_with`]. `devices` makes our device group (hadron
    /// with one leaf per user): a room of our own devices, whose MLS group
    /// holds a leaf for each of them.
    pub(crate) async fn create_room_as(
        &self,
        name: Option<&str>,
        vanilla_mls: bool,
        devices: bool,
        axion_only: bool,
    ) -> Result<OwnedRoomId> {
        #[cfg(not(feature = "experimental-fermion"))]
        let _ = vanilla_mls;
        #[cfg(feature = "experimental-fermion")]
        let server = self
            .client
            .user_id()
            .ok_or(crate::Error::AuthenticationRequired)?
            .server_name()
            .to_owned();
        let me = self.member_id().await?;
        // A room the transport carries has no group, and so no leaf: like
        // our device group, its events are vouched for by the
        // self-signing key.
        #[cfg(feature = "experimental-portable")]
        let carrier = self.carrier().filter(|_| !devices);
        #[cfg(not(feature = "experimental-portable"))]
        let carrier: Option<()> = None;
        let carried = carrier.is_some();
        #[cfg(feature = "experimental-fermion")]
        if !devices && !carried {
            self.require_pin().await?;
        }
        // Our device group has a leaf per device, so no shared leaf key
        // signs its events: the self-signing key vouches for the signer.
        let signer = match devices || carried {
            true => self.self_signing_signer(&me).await?,
            false => self.signer(None, &me).await?,
        };
        let signer = signer.as_ref();
        #[allow(unused_mut)]
        let mut my_member = self.my_member_content(MembershipState::Join).await?;
        #[cfg(feature = "experimental-fermion")]
        if !devices && !carried {
            self.with_inbox(None, &mut my_member).await?;
        }
        #[cfg(feature = "experimental-fermion")]
        if axion_only && my_member.get(super::axion::MAILBOX).is_none() {
            return Err(super::axion::not_by_name("we have no mailbox to be reached at"));
        }
        // Mailboxes need the MLS layers: without them there is none to be
        // reached at.
        #[cfg(not(feature = "experimental-fermion"))]
        if axion_only {
            return Err(super::Error::NotAuthorized("we have no mailbox to be reached at".into()));
        }
        let mut create = RoomCreateEventContent::new_v11();
        create.room_version = ROOM_VERSION;
        #[cfg(feature = "experimental-fermion")]
        if devices {
            create.room_type = Some(super::fermion::shared::DEVICES_TYPE.into());
        }
        // No member event precedes the create event, so it carries its
        // sender's signing-key delegation itself.
        #[cfg_attr(not(feature = "experimental-fermion"), allow(unused_mut))]
        let mut create = serde_json::to_value(&create)?;
        #[cfg(feature = "experimental-fermion")]
        if axion_only {
            create[super::axion::ONLY] = true.into();
        }
        if carried {
            create[super::CARRIED] = true.into();
        }
        let mut create = serde_json::value::to_raw_value(&create)?;
        if let Some(signer) = signer {
            create = signer.delegate(&create)?;
        }
        let create = PduWire {
            event_type: "m.room.create".into(),
            content: create,
            state_key: Some(String::new()),
            sender: me.clone(),
            origin_server_ts: ruma::MilliSecondsSinceUnixEpoch::now(),
            room_id: None,
            prev_events: vec![],
            prev_state_events: vec![],
            hashes: None,
            signatures: None,
        }
        .sealed(signer)?;
        let mut dag = RoomDag::new(create)?;
        #[allow(unused_mut)]
        let mut levels = RoomPowerLevelsEventContent::new(&RULES.authorization);
        // Where a carried room is, is any member's to say: whoever is
        // left when someone goes moves it.
        #[cfg(feature = "experimental-portable")]
        if carried {
            levels.events.insert(super::portable::PLACE.into(), ruma::int!(0));
        }
        let genesis: Vec<(&str, &str, Box<serde_json::value::RawValue>)> = vec![
            ("m.room.member", me.as_str(), raw(&my_member)?),
            ("m.room.power_levels", "", raw(&levels)?),
            ("m.room.join_rules", "", raw(&RoomJoinRulesEventContent::new(JoinRule::Invite))?),
        ];
        for (event_type, state_key, content) in genesis {
            author_into(&mut dag, me.clone(), event_type, Some(state_key), content, signer)?;
        }
        if let Some(name) = name {
            let content = raw(&RoomNameEventContent::new(name.to_owned()))?;
            author_into(&mut dag, me.clone(), "m.room.name", Some(""), content, signer)?;
        }
        #[cfg(feature = "experimental-fermion")]
        // A sequenced (vanilla MLS) room cannot do without one.
        if !carried && (vanilla_mls || self.arbiter_rooms()) {
            let content = super::fermion::arbiter::arbiter_content(&server, vanilla_mls)?;
            let event_type = super::fermion::arbiter::ARBITER_TYPE;
            author_into(&mut dag, me.clone(), event_type, Some(""), content, signer)?;
        }
        let room_id = dag.room_id().to_owned();
        let all: Vec<Pdu> = dag.linearize()?.into_iter().cloned().collect();
        #[cfg(feature = "experimental-fermion")]
        if !carried {
            self.create_group(&room_id, vanilla_mls, devices).await?;
        }
        #[cfg(feature = "experimental-portable")]
        if let Some(carrier) = &carrier {
            carrier.room_create(&room_id).await?;
        }
        self.insert_dag(dag).await?;
        self.inject(&room_id, &all.iter().collect::<Vec<_>>()).await?;
        info!(%room_id, "photon: created room");
        #[cfg(feature = "experimental-fermion")]
        if !devices && !carried {
            self.save_snapshots_later();
        }
        Ok(room_id)
    }

    /// Invite a user: author the invite, hand them the room's state DAG, then
    /// fan the invite out.
    #[instrument(skip(self))]
    pub async fn invite(&self, room_id: &RoomId, user_id: &UserId) -> Result<()> {
        // No shared room means no device-list updates for the invitee: a
        // device that logged in since we last looked would miss the invite.
        self.forget_queried(user_id).await;
        // The invitee is named by member key if we can see their
        // cross-signing identity. The content then records the address we
        // reached them at, so the other members can reach them too.
        let member = self.member_id_for(user_id).await?;
        let strict = self.with_dag(room_id, |dag| Ok(dag.strict())).await?;
        if strict == Some(true) && !is_member_key(&member) {
            return Err(super::Error::NotAuthorized(format!(
                "{user_id} has no cross-signing identity to sign events with"
            )));
        }
        let reached =
            if is_member_key(&member) { vec![Locator::matrix(user_id)] } else { Vec::new() };
        #[allow(unused_mut)]
        let mut content = member_content(MembershipState::Invite, None, &reached);
        let carried = self.carried(room_id).await;
        // Before the invite is written: the transport may have to put
        // the room somewhere the invited user can get to.
        #[cfg(feature = "experimental-portable")]
        if carried && let Some(carrier) = self.carrier() {
            carrier.room_opening(room_id, user_id).await?;
        }
        #[cfg(feature = "experimental-fermion")]
        if !carried
            && self.shared_in(room_id).await
            && let Some(leaf) = self.known_leaf(&member, user_id).await?
        {
            content[identity::INVITED_LEAF] = leaf.into();
        }
        // One leaf per user: a KeyPackage of theirs, which the bundle and
        // their Welcome are sealed to. Without one there is no invite.
        #[cfg(feature = "experimental-fermion")]
        let package = match !carried && self.shared_in(room_id).await {
            true => {
                let only = self.axion_only(room_id).await;
                let (package, mailbox) = self.invited_package(&member, user_id, only).await?;
                // The mailbox the room writes to them at until their own
                // member event names one (`docs/axion/DESIGN.md` §6).
                match mailbox {
                    Some(mailbox) => content[super::axion::MAILBOX] = mailbox,
                    None if only => {
                        return Err(super::axion::not_by_name(
                            "the invitee's KeyPackage names no mailbox",
                        ));
                    }
                    None => {}
                }
                Some(package)
            }
            false => None,
        };
        let _one_epoch = self.state().sending.lock().await;
        let (invite, recipients) =
            self.author(room_id, "m.room.member", Some(member.as_str()), &content).await?;
        self.inject(room_id, &[&invite]).await?;
        let events = self.state_wires(room_id).await?;
        #[cfg(feature = "experimental-fermion")]
        let group = self.ticket(room_id).await?;
        #[cfg(not(feature = "experimental-fermion"))]
        let group = None;
        let bundle = PhotonInviteContent { room_id: room_id.to_owned(), events, group };
        // A room the transport carries: the bundle is the transport's to
        // hand over, and the invite goes to the room as any event does.
        #[cfg(feature = "experimental-portable")]
        if carried {
            let carrier = self.carrier().ok_or_else(|| {
                super::Error::NotAuthorized("the room's transport is not connected".into())
            })?;
            carrier.room_invite(room_id, user_id, serde_json::to_value(&bundle)?).await?;
            // The invitee has the invite in the bundle: it goes to the
            // room only if someone else is there to read it.
            let me = self.client.user_id();
            if recipients.iter().all(|user| user == user_id || Some(&**user) == me) {
                return Ok(());
            }
            return self.fan_out(&recipients, &invite).await;
        }
        #[cfg(not(feature = "experimental-fermion"))]
        self.send_to_users(&[user_id.to_owned()], PhotonInviteContent::TYPE, &bundle).await?;
        self.fan_out(&recipients, &invite).await?;
        drop(_one_epoch);
        // One leaf per user: their Welcome goes ahead of the invite. Where
        // the two do not arrive together (a transport that takes a minute
        // a message), an invitee holding only the invite accepts it by an
        // external commit on its ticket, beside the leaf we add here: two
        // epochs, and a commit from each side to heal them. The Welcome
        // waits with them for the room (it is parked: `fermion/member.rs`).
        #[cfg(feature = "experimental-fermion")]
        match &package {
            Some(package) => {
                if let Err(error) = self.add_invited(room_id, user_id, package.clone()).await {
                    warn!(%room_id, %user_id, ?error, "hadron: could not add the invited user's leaf");
                }
                self.seal_invite(user_id, package, &bundle).await?
            }
            None => {
                self.send_to_users(&[user_id.to_owned()], PhotonInviteContent::TYPE, &bundle)
                    .await?
            }
        }
        Ok(())
    }

    /// Accept an invite: author a join on the heads we know, show the whole
    /// room, tell everyone.
    #[instrument(skip(self))]
    pub async fn join(&self, room_id: &RoomId) -> Result<()> {
        self.join_inner(room_id).await?;
        #[cfg(feature = "experimental-fermion")]
        self.save_snapshots_later();
        Ok(())
    }

    async fn join_inner(&self, room_id: &RoomId) -> Result<()> {
        let me = self.my_member_in(room_id).await?;
        // A room the transport carries: there is no group to be in, only
        // somewhere to get to.
        #[cfg(feature = "experimental-portable")]
        if self.carried(room_id).await {
            let carrier = self.carrier().ok_or_else(|| {
                super::Error::NotAuthorized("the room's transport is not connected".into())
            })?;
            carrier.room_join(room_id).await?;
            let content = self.my_member_content(MembershipState::Join).await?;
            let _one_epoch = self.state().sending.lock().await;
            let (join, recipients) =
                self.author_as(room_id, &me, "m.room.member", Some(me.as_str()), &content).await?;
            let all: Vec<Pdu> = self
                .with_dag(room_id, |dag| Ok(dag.linearize()?.into_iter().cloned().collect()))
                .await?
                .expect("room exists");
            self.inject(room_id, &all.iter().collect::<Vec<_>>()).await?;
            return self.fan_out(&recipients, &join).await;
        }
        // Wait for any Welcome being processed: whether it put us in the
        // group decides how we join.
        #[cfg(feature = "experimental-fermion")]
        let entering = self.state().fermion.joining.lock().await;
        // Hadron: we add ourselves to the group by an external commit sent
        // with the join.
        #[cfg(feature = "experimental-fermion")]
        if self.hadron(room_id).await
            // One leaf per user: whoever invited us added our leaf already.
            && !(self.shared_in(room_id).await && self.in_group(room_id).await?)
        {
            return self.join_externally(room_id).await;
        }
        #[cfg(feature = "experimental-fermion")]
        if !self.in_group(room_id).await? {
            return Err(super::Error::Mls("not in the room's group yet; try again".into()));
        }
        #[cfg(feature = "experimental-fermion")]
        drop(entering);
        #[allow(unused_mut)]
        let mut content = self.my_member_content(MembershipState::Join).await?;
        #[cfg(feature = "experimental-fermion")]
        self.with_inbox(Some(room_id), &mut content).await?;
        let one_epoch = self.state().sending.lock().await;
        let (join, recipients) =
            self.author_as(room_id, &me, "m.room.member", Some(me.as_str()), &content).await?;
        // Everything we hold, in canonical order; the join is in there and
        // flips the room to joined.
        let all: Vec<Pdu> = self
            .with_dag(room_id, |dag| Ok(dag.linearize()?.into_iter().cloned().collect()))
            .await?
            .expect("room exists");
        self.inject(room_id, &all.iter().collect::<Vec<_>>()).await?;
        // One leaf per user: a device that opened the Welcome with another
        // device's KeyPackage has no slot to send from yet. It takes one by
        // a commit, which only a joined member may send (so after the
        // join) and which takes the `sending` lock itself (so released).
        drop(one_epoch);
        #[cfg(feature = "experimental-fermion")]
        self.ensure_slot(room_id).await?;
        let _one_epoch = self.state().sending.lock().await;
        self.fan_out(&recipients, &join).await
    }

    /// Leave (or decline an invite to) a room. The processors mark the room
    /// left when they see our own leave event.
    #[instrument(skip(self))]
    pub async fn leave(&self, room_id: &RoomId) -> Result<()> {
        let me = self.my_member_in(room_id).await?;
        self.set_membership(room_id, &me, MembershipState::Leave, None).await
    }

    /// Kick (`Leave`), ban or unban (`Leave` from `Ban`) a user.
    #[instrument(skip(self))]
    pub async fn set_membership(
        &self,
        room_id: &RoomId,
        user_id: &UserId,
        membership: MembershipState,
        reason: Option<&str>,
    ) -> Result<()> {
        let member = self.member_in(room_id, user_id).await?;
        let mut content = serde_json::Map::new();
        content.insert("membership".into(), membership.to_string().into());
        if let Some(reason) = reason {
            content.insert("reason".into(), reason.into());
        }
        // Our own member event carries our current account key and
        // addresses. An event about another member carries over the
        // identity fields of their current member event, or nobody could
        // alias or reach them afterwards.
        if member == self.member_id().await? {
            if let Some(key) = self.account_key().await? {
                content.insert(identity::ACCOUNT_KEY.into(), key.into());
            }
            content.insert(identity::LOCATORS.into(), serde_json::to_value(self.my_locators())?);
        } else {
            let carried = self
                .with_dag(room_id, |dag| identity::identity_fields(dag, &member))
                .await?
                .unwrap_or_default();
            content.extend(carried);
        }
        self.send_event(room_id, "m.room.member", Some(member.as_str()), &content).await?;
        Ok(())
    }

    /// An Olm-encrypted invite bundle arrived.
    pub(crate) async fn receive_invite(
        &self,
        event: ToDeviceEvent<PhotonInviteContent>,
        info: Option<EncryptionInfo>,
        claim: Option<String>,
    ) -> Result<Ingested> {
        let sender = match self.authenticate(&event.sender, info.as_ref()).await {
            Ok(sender) => sender,
            Err(reason) => return Ok(Ingested::Dropped(reason)),
        };
        self.check_devices(&sender, claim).await;
        self.ingest_invite(&sender, event.content).await
    }

    /// Verify and adopt an invite bundle from the authenticated `sender`.
    /// A room we already hold (we left or were removed) takes the bundle's
    /// events into its DAG rather than being replaced by it: the inviter may
    /// be behind us, and replacing would lose history and roll state back.
    pub(crate) async fn ingest_invite(
        &self,
        sender: &UserId,
        bundle: PhotonInviteContent,
    ) -> Result<Ingested> {
        let mxid = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let member = self.member_id().await?;
        let me = [member, mxid];
        let room_id = bundle.room_id.clone();
        if self.client.get_room(&room_id).is_some_and(|room| room.state() == RoomState::Joined) {
            return Ok(Ingested::Ignored("already joined".into()));
        }
        #[cfg(feature = "experimental-fermion")]
        let ticket = bundle.group.clone();
        let pdus: Vec<Pdu> = bundle
            .events
            .iter()
            .filter_map(|wire| Pdu::from_wire(wire.clone()).ok())
            .filter(|pdu| pdu.room_id() == room_id)
            .collect();
        let merged = self
            .with_dag(&room_id, |dag| {
                let leftovers = dag.accept_all_with_gaps(pdus.clone())?;
                if !leftovers.is_empty() {
                    warn!(count = leftovers.len(), "photon: invite bundle events we couldn't take");
                }
                invite_shell(dag, &me, sender)
            })
            .await
            // A room we are not in whose stored copy cannot be read (it
            // has been left without its create event before now) is
            // replaced by the bundle's.
            .unwrap_or_else(|error| {
                warn!(%room_id, ?error, "photon: the room we hold cannot take the invite; replacing it");
                None
            });
        let held = merged.is_some();
        let stripped = match merged {
            Some(shell) => shell,
            None => {
                let (mut dag, leftovers) = RoomDag::from_wires(bundle.events)?;
                if !leftovers.is_empty() {
                    warn!(count = leftovers.len(), "photon: invite bundle had orphan events");
                }
                if dag.room_id() != room_id {
                    return Ok(Ingested::Dropped(
                        "bundle's create does not hash to its room id".into(),
                    ));
                }
                let shell = invite_shell(&mut dag, &me, sender)?;
                if shell.is_some() {
                    self.insert_dag(dag).await?;
                }
                shell
            }
        };
        // The resolved state must show `sender` inviting us.
        let Some(stripped) = stripped else {
            return Ok(Ingested::Dropped(format!("state does not show {sender} inviting us")));
        };
        info!(%room_id, %sender, merged = held, "photon trace: adopted invite bundle");
        self.client.photon_inject_invite(&room_id, stripped).await?;
        #[cfg(feature = "experimental-fermion")]
        self.take_welcome(&room_id).await?;
        #[cfg(feature = "experimental-fermion")]
        if let Some(ticket) = &ticket {
            self.store_ticket(&room_id, ticket).await?;
        }
        info!(%room_id, %sender, "photon: invited");
        Ok(Ingested::Accepted)
    }
}

/// The invite shell (the room's basics plus both member events) if the DAG's
/// resolved state shows `sender` inviting `me`.
fn invite_shell(
    dag: &mut RoomDag,
    me: &[ruma::OwnedUserId],
    sender: &UserId,
) -> Result<Option<Vec<Raw<AnyStrippedStateEvent>>>> {
    let state = dag.current_state()?;
    // Our member event (under whichever of our ids), by a member the
    // authenticated sender is an address of.
    let mut invited_as = None;
    let mut inviter = None;
    for id in me {
        let Some(event_id) = state.get(&("m.room.member".to_owned(), id.to_string())) else {
            continue;
        };
        let Some((membership, by)) = dag.get(event_id)?.and_then(|pdu| {
            Some((super::membership_of(&pdu.wire.content)?, pdu.wire.sender.clone()))
        }) else {
            continue;
        };
        if membership == MembershipState::Invite && identity::reaches(dag, &by, sender)? {
            invited_as = Some(id.clone());
            inviter = Some(by);
            break;
        }
    }
    let (Some(invited_as), Some(inviter)) = (invited_as, inviter) else { return Ok(None) };
    let aliases = identity::aliases(dag)?;
    let mut stripped: Vec<Raw<AnyStrippedStateEvent>> = Vec::new();
    for ((event_type, state_key), event_id) in state.iter() {
        let shown = STRIPPED_TYPES.contains(&event_type.as_str())
            || (event_type == "m.room.member"
                && (state_key == invited_as.as_str() || state_key == inviter.as_str()));
        if shown && let Some(pdu) = dag.get(event_id)? {
            let mut json = json!({
                "type": pdu.wire.event_type,
                "state_key": pdu.wire.state_key,
                "sender": pdu.wire.sender,
                "content": pdu.wire.content,
            });
            identity::alias_event(&mut json, &aliases);
            stripped.push(Raw::from_json(serde_json::value::to_raw_value(&json)?));
        }
    }
    Ok(Some(stripped))
}

fn raw(value: &impl serde::Serialize) -> serde_json::Result<Box<serde_json::value::RawValue>> {
    serde_json::value::to_raw_value(value)
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    // Some of these are for a leaf per device, which hadron has not.
    #![cfg_attr(feature = "experimental-hadron", allow(unused_imports, dead_code))]

    use matrix_sdk_test::async_test;
    #[cfg(not(feature = "experimental-fermion"))]
    use ruma::OwnedUserId;
    use ruma::{owned_user_id, user_id};
    use serde_json::json;
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path_regex},
    };

    use super::*;
    #[cfg(not(feature = "experimental-fermion"))]
    use crate::photon::dag::Verdict;
    use crate::test_utils::logged_in_client_with_server;

    #[cfg(not(feature = "experimental-fermion"))]
    const ALICE: &str = "@alice:example.org";

    #[cfg(not(feature = "experimental-fermion"))]
    fn pdu(
        dag: &RoomDag,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: serde_json::Value,
    ) -> Pdu {
        Pdu::from_wire(PduWire {
            event_type: event_type.into(),
            content: serde_json::value::to_raw_value(&content).unwrap(),
            state_key: state_key.map(ToOwned::to_owned),
            sender: OwnedUserId::try_from(sender).unwrap(),
            origin_server_ts: ruma::MilliSecondsSinceUnixEpoch::now(),
            room_id: Some(dag.room_id().to_owned()),
            prev_events: dag.event_extremities(),
            prev_state_events: dag.state_extremities(),
            hashes: None,
            signatures: None,
        })
        .unwrap()
    }

    /// Nobody has devices: key queries are empty and nothing is sent.
    async fn mock_no_devices(server: &wiremock::MockServer) {
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"device_keys": {}})))
            .mount(server)
            .await;
    }

    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_create_room_and_invite() {
        let (client, server) = logged_in_client_with_server().await;
        client.photon().set_require_cross_signed_devices(false);
        mock_no_devices(&server).await;
        let photon = client.photon();
        let me = client.user_id().unwrap().to_owned();

        let room_id = photon.create_room(Some("photon")).await.unwrap();
        let room = client.get_room(&room_id).unwrap();
        assert!(room.is_photon());
        assert_eq!(room.state(), RoomState::Joined);
        assert_eq!(room.name().as_deref(), Some("photon"));
        assert!(room.is_state_fully_synced() || room.are_members_synced());
        let (cache, _) = client.event_cache().unwrap().room(&room_id).await.unwrap();
        // Create, join, power levels, join rules, name.
        assert_eq!(cache.subscribe().await.unwrap().0.len(), 5);

        let bob = user_id!("@bob:example.org");
        room.invite_user_by_id(bob).await.unwrap();
        let invitee = room.get_member_no_sync(bob).await.unwrap().expect("bob is a member");
        assert_eq!(*invitee.membership(), MembershipState::Invite);
        let joined_and_invited = photon
            .with_dag(&room_id, |dag| {
                super::super::members(dag, &[MembershipState::Join, MembershipState::Invite])
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(joined_and_invited, {
            let mut v = vec![owned_user_id!("@bob:example.org"), me];
            v.sort();
            v
        });

        room.kick_user(bob, Some("bye")).await.unwrap();
        let kicked = room.get_member_no_sync(bob).await.unwrap().unwrap();
        assert_eq!(*kicked.membership(), MembershipState::Leave);

        // Banning a user who was never in the room is authorised.
        let banned = photon
            .set_membership(&room_id, user_id!("@carol:example.org"), MembershipState::Ban, None)
            .await;
        assert!(banned.is_ok(), "the creator may ban anyone");
    }

    // Joining needs the group under fermion; its integration tests cover it.
    #[cfg(not(feature = "experimental-fermion"))]
    #[async_test]
    async fn test_invite_bundle_then_join_then_kicked() {
        let (client, server) = logged_in_client_with_server().await;
        client.photon().set_require_cross_signed_devices(false);
        mock_no_devices(&server).await;
        let photon = client.photon();
        let me = client.user_id().unwrap().to_owned();
        let alice = owned_user_id!("@alice:example.org");

        // Alice's room, with an invite for us.
        let mut dag = RoomDag::new(crate::photon::event::tests::create()).unwrap();
        for (t, k, c) in [
            ("m.room.member", ALICE, json!({"membership": "join"})),
            ("m.room.join_rules", "", json!({"join_rule": "invite"})),
            ("m.room.name", "", json!({"name": "alice's"})),
            ("m.room.message", "", json!({"body": "hello", "msgtype": "m.text"})),
        ] {
            let sk = (t != "m.room.message").then_some(k);
            assert_eq!(dag.accept(pdu(&dag, ALICE, t, sk, c)).unwrap(), Verdict::Accepted);
        }
        let room_id = dag.room_id().to_owned();

        // A bundle from someone who did not invite us is dropped.
        let bundle = PhotonInviteContent {
            room_id: room_id.clone(),
            events: dag.state_wires(),
            group: None,
        };
        assert!(matches!(
            photon.ingest_invite(&alice, bundle).await.unwrap(),
            Ingested::Dropped(_)
        ));

        dag.accept(pdu(
            &dag,
            ALICE,
            "m.room.member",
            Some(me.as_str()),
            json!({"membership": "invite"}),
        ))
        .unwrap();
        let bundle = PhotonInviteContent {
            room_id: room_id.clone(),
            events: dag.state_wires(),
            group: None,
        };
        // Bob relaying alice's bundle is dropped too: the inviter must be
        // the authenticated sender.
        assert!(matches!(
            photon.ingest_invite(user_id!("@bob:example.org"), bundle.clone()).await.unwrap(),
            Ingested::Dropped(_)
        ));
        assert_eq!(photon.ingest_invite(&alice, bundle).await.unwrap(), Ingested::Accepted);

        let room = client.get_room(&room_id).unwrap();
        assert_eq!(room.state(), RoomState::Invited);
        assert!(room.is_photon());
        assert_eq!(room.name().as_deref(), Some("alice's"));
        assert_eq!(room.invite_details().await.unwrap().inviter_id, alice);

        // A message arriving while we're invited is kept but not shown.
        let late =
            pdu(&dag, ALICE, "m.room.message", None, json!({"body": "psst", "msgtype": "m.text"}));
        dag.accept(late.clone()).unwrap();
        assert_eq!(photon.ingest(&alice, late).await.unwrap(), Ingested::Accepted);

        room.join().await.unwrap();
        assert_eq!(room.state(), RoomState::Joined);
        let (cache, _) = client.event_cache().unwrap().room(&room_id).await.unwrap();
        let events = cache.subscribe().await.unwrap().0;
        // create, alice join, join rules, name, invite, psst, our join
        // ("hello" was a message before the bundle: not shared).
        assert_eq!(
            events.len(),
            7,
            "{:?}",
            events.iter().map(|e| e.event_id()).collect::<Vec<_>>()
        );
        let our_join =
            photon.with_dag(&room_id, |d| Ok(d.event_extremities())).await.unwrap().unwrap();
        assert_eq!(our_join.len(), 1);

        // Alice kicks us: the room flips to left.
        let kick =
            pdu(&dag, ALICE, "m.room.member", Some(me.as_str()), json!({"membership": "leave"}));
        // Alice's DAG doesn't know our join yet; our DAG accepts her kick as a
        // fork.
        assert_eq!(photon.ingest(&alice, kick.clone()).await.unwrap(), Ingested::Accepted);
        photon.flush_for_testing().await;
        assert_eq!(room.state(), RoomState::Left);

        // She re-invites us from her DAG, which still lacks our join: the
        // bundle merges into ours rather than replacing it.
        dag.accept(kick).unwrap();
        dag.accept(pdu(
            &dag,
            ALICE,
            "m.room.member",
            Some(me.as_str()),
            json!({"membership": "invite"}),
        ))
        .unwrap();
        let bundle = PhotonInviteContent {
            room_id: room_id.clone(),
            events: dag.state_wires(),
            group: None,
        };
        assert_eq!(photon.ingest_invite(&alice, bundle).await.unwrap(), Ingested::Accepted);
        assert_eq!(room.state(), RoomState::Invited);
        let kept = photon.with_dag(&room_id, |d| Ok(d.contains(&our_join[0])?)).await.unwrap();
        assert_eq!(kept, Some(true), "our join survives the re-invite");
    }
}
