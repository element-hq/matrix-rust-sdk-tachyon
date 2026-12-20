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
    OwnedRoomId,
    events::room::{
        create::RoomCreateEventContent,
        join_rules::{JoinRule, RoomJoinRulesEventContent},
        member::MembershipState,
        name::RoomNameEventContent,
        power_levels::RoomPowerLevelsEventContent,
    },
};
use tracing::{info, instrument};

use super::{
    Photon, Result, author_into,
    dag::RoomDag,
    event::{Pdu, PduWire, ROOM_VERSION, RULES},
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
}

fn raw(value: &impl serde::Serialize) -> serde_json::Result<Box<serde_json::value::RawValue>> {
    serde_json::value::to_raw_value(value)
}
