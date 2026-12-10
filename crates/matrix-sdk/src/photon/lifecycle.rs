//! Creating, joining and leaving photon rooms, and inviting and removing
//! users.
//!
//! An invite is two things: the authored `m.room.member` invite event, fanned
//! out like any other, and an invite bundle to the invitee carrying the
//! room's whole state DAG, since the invitee has no other way to learn the
//! room (sent first, so the room exists on their side when the fan-out
//! reaches them). The bundle is Olm-encrypted. The invitee verifies
//! the bundle, renders an invite shell, and on join authors a join on the
//! heads it knows and injects the history it has.

use ruma::{
    OwnedRoomId, RoomId, UserId,
    events::{
        StaticEventContent as _,
        room::{
            create::RoomCreateEventContent,
            join_rules::{JoinRule, RoomJoinRulesEventContent},
            member::MembershipState,
            name::RoomNameEventContent,
            power_levels::RoomPowerLevelsEventContent,
        },
    },
};
use tracing::{info, instrument};

use super::{
    Photon, Result, author_into,
    dag::RoomDag,
    event::{Pdu, PduWire, ROOM_VERSION, RULES},
    identity::{self, Locator, is_member_key, member_content},
    transport::PhotonInviteContent,
};

impl Photon {
    /// Create a room: create, creator join, power levels, join rules and
    /// optionally a name. Nobody else is in it yet, so nothing is sent.
    #[instrument(skip(self))]
    pub async fn create_room(&self, name: Option<&str>) -> Result<OwnedRoomId> {
        let me = self.member_id().await?;
        let signer = self.signer(&me).await?;
        let signer = signer.as_ref();
        let my_member = self.my_member_content(MembershipState::Join).await?;
        let mut create = RoomCreateEventContent::new_v11();
        create.room_version = ROOM_VERSION;
        // No member event precedes the create event, so it carries its
        // sender's signing-key delegation itself.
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
        let genesis: Vec<(&str, &str, Box<serde_json::value::RawValue>)> = vec![
            ("m.room.member", me.as_str(), raw(&my_member)?),
            (
                "m.room.power_levels",
                "",
                raw(&RoomPowerLevelsEventContent::new(&RULES.authorization))?,
            ),
            ("m.room.join_rules", "", raw(&RoomJoinRulesEventContent::new(JoinRule::Invite))?),
        ];
        for (event_type, state_key, content) in genesis {
            author_into(&mut dag, me.clone(), event_type, Some(state_key), content, signer)?;
        }
        if let Some(name) = name {
            let content = raw(&RoomNameEventContent::new(name.to_owned()))?;
            author_into(&mut dag, me.clone(), "m.room.name", Some(""), content, signer)?;
        }
        let room_id = dag.room_id().to_owned();
        let all: Vec<Pdu> = dag.linearize()?.into_iter().cloned().collect();
        self.insert_dag(dag).await?;
        self.inject(&room_id, &all.iter().collect::<Vec<_>>()).await?;
        info!(%room_id, "photon: created room");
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
        let content = member_content(MembershipState::Invite, None, &reached);
        let (invite, recipients) =
            self.author(room_id, "m.room.member", Some(member.as_str()), &content).await?;
        self.inject(room_id, &[&invite]).await?;
        let events = self.state_wires(room_id).await?;
        let bundle = PhotonInviteContent { room_id: room_id.to_owned(), events };
        self.send_to_users(&[user_id.to_owned()], PhotonInviteContent::TYPE, &bundle).await?;
        self.fan_out(&recipients, &invite).await?;
        Ok(())
    }

    /// Accept an invite: author a join on the heads we know, show the whole
    /// room, tell everyone.
    #[instrument(skip(self))]
    pub async fn join(&self, room_id: &RoomId) -> Result<()> {
        let me = self.my_member_in(room_id).await?;
        let content = self.my_member_content(MembershipState::Join).await?;
        let (join, recipients) =
            self.author_as(room_id, &me, "m.room.member", Some(me.as_str()), &content).await?;
        // Everything we hold, in canonical order; the join is in there and
        // flips the room to joined.
        let all: Vec<Pdu> = self
            .with_dag(room_id, |dag| Ok(dag.linearize()?.into_iter().cloned().collect()))
            .await?
            .expect("room exists");
        self.inject(room_id, &all.iter().collect::<Vec<_>>()).await?;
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
}

fn raw(value: &impl serde::Serialize) -> serde_json::Result<Box<serde_json::value::RawValue>> {
    serde_json::value::to_raw_value(value)
}
