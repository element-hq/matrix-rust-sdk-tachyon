//! Feeding photon events into the SDK as if they had arrived via sync.
//!
//! A synthetic sliding-sync (MSC4186) response is pushed through the real
//! `process_sliding_sync`, which updates the state store and `RoomInfo`
//! (room list, display name, membership) but never touches the sync token
//! or the crypto to-device processor. The event cache is then fed
//! synchronously and the sync handlers run without the room-updates
//! broadcast, so the cache's listener task doesn't deliver a second copy.

use matrix_sdk_base::{RequestedRequiredStates, RoomState};
use ruma::{
    OwnedRoomId, RoomId, UInt,
    api::client::sync::sync_events::msc4186 as http,
    events::{
        AnyStrippedStateEvent, AnySyncStateEvent, AnySyncTimelineEvent, StateEventType,
        SyncEphemeralRoomEvent, receipt::ReceiptEventContent, typing::TypingEventContent,
    },
    serde::Raw,
};
use tracing::{debug, instrument};

use crate::{Client, Result};

type SyncTypingEvent = SyncEphemeralRoomEvent<TypingEventContent>;
type SyncReceiptEvent = SyncEphemeralRoomEvent<ReceiptEventContent>;

/// A synthetic room update for one photon room.
#[derive(Debug, Default)]
pub struct RoomUpdate {
    /// State events to apply (the whole resolved state is fine; the pipeline
    /// is last-write-wins per `(type, state_key)`).
    pub state: Vec<Raw<AnySyncStateEvent>>,
    /// Timeline events to append, in order.
    pub timeline: Vec<Raw<AnySyncTimelineEvent>>,
    /// The recency stamp (room list ordering), typically the newest
    /// `origin_server_ts`.
    pub bump_stamp: Option<UInt>,
}

impl Client {
    /// Inject a joined photon room update.
    #[instrument(skip(self, update), fields(state = update.state.len(), timeline = update.timeline.len()))]
    pub(crate) async fn photon_inject(&self, room_id: &RoomId, update: RoomUpdate) -> Result<()> {
        self.mark_photon(room_id, RoomState::Joined).await?;
        let mut room = http::response::Room::new();
        room.required_state = update.state;
        room.timeline = update.timeline;
        room.bump_stamp = update.bump_stamp;
        self.photon_process(room_id.to_owned(), room).await
    }

    /// Inject a photon invite: renders an invited room shell from stripped
    /// state.
    #[instrument(skip(self, invite_state))]
    pub(crate) async fn photon_inject_invite(
        &self,
        room_id: &RoomId,
        invite_state: Vec<Raw<AnyStrippedStateEvent>>,
    ) -> Result<()> {
        self.mark_photon(room_id, RoomState::Invited).await?;
        let mut room = http::response::Room::new();
        room.invite_state = Some(invite_state);
        self.photon_process(room_id.to_owned(), room).await
    }

    /// Create the room if needed and persist the photon marker before the
    /// processors clone and save its `RoomInfo`.
    async fn mark_photon(&self, room_id: &RoomId, state: RoomState) -> Result<()> {
        // Not a room a server told us of: what it said of the room (its
        // creator and type among it) would pass for the room's own.
        if self.get_room(room_id).is_some_and(|room| !room.is_photon()) {
            return Err(crate::HttpError::Photon(
                "a room the server knows is not a photon room".into(),
            )
            .into());
        }
        let room = self.base_client().get_or_create_room(room_id, state);
        if !room.is_photon() {
            room.update_and_save_room_info(|mut info| {
                info.mark_photon();
                // Members and encryption state are in the injected state;
                // never ask the server.
                info.mark_members_synced();
                info.mark_encryption_state_synced();
                (info, Default::default())
            })
            .await?;
        }
        Ok(())
    }

    /// Inject typing users or a receipt for a joined photon room, as the
    /// sliding-sync extensions would deliver them.
    pub(crate) async fn photon_inject_ephemeral(
        &self,
        room_id: &RoomId,
        typing: Option<Raw<SyncTypingEvent>>,
        receipt: Option<Raw<SyncReceiptEvent>>,
    ) -> Result<()> {
        let mut response = http::Response::new(String::new());
        if let Some(typing) = typing {
            response.extensions.typing.rooms.insert(room_id.to_owned(), typing);
        }
        if let Some(receipt) = receipt {
            response.extensions.receipts.rooms.insert(room_id.to_owned(), receipt);
        }
        self.photon_process_response(room_id.to_owned(), response).await
    }

    async fn photon_process(&self, room_id: OwnedRoomId, room: http::response::Room) -> Result<()> {
        let mut response = http::Response::new(String::new());
        response.rooms.insert(room_id.clone(), room);
        self.photon_process_response(room_id, response).await
    }

    /// Runs on the runtime's own threads where there is one: a caller over
    /// FFI is polled on the host's thread (512 KiB of stack on iOS), which
    /// the sync processors under here overflow.
    async fn photon_process_response(
        &self,
        room_id: OwnedRoomId,
        response: http::Response,
    ) -> Result<()> {
        #[cfg(not(target_family = "wasm"))]
        {
            let client = self.clone();
            matrix_sdk_common::executor::spawn(async move {
                client.photon_process_response_here(room_id, response).await
            })
            .await
            .map_err(|e| crate::Error::UnknownError(Box::new(e)))?
        }
        #[cfg(target_family = "wasm")]
        self.photon_process_response_here(room_id, response).await
    }

    async fn photon_process_response_here(
        &self,
        room_id: OwnedRoomId,
        response: http::Response,
    ) -> Result<()> {
        // Declaring `m.room.encryption` as requested keeps the room marked
        // encryption-state-synced.
        let required = RequestedRequiredStates::new(
            vec![(StateEventType::RoomEncryption, String::new())],
            Default::default(),
        );

        let base = self.base_client();
        let started = ruma::time::Instant::now();
        let sync_response = {
            let guard = base.state_store_lock().lock().await;
            let mut sync_response = base.process_sliding_sync(&response, &required, &guard).await?;
            // The sliding-sync client handles receipts outside
            // `process_sliding_sync`; do the same.
            if let Some(receipt) = base
                .process_sliding_sync_receipts_extension_for_room(&room_id, &response, &guard)
                .await?
            {
                sync_response
                    .rooms
                    .joined
                    .entry(room_id)
                    .or_default()
                    .ephemeral
                    .push(receipt.cast());
            }
            sync_response
        };

        // Feed the cache synchronously and skip the broadcast, or the
        // cache's listener task would deliver a second copy later.
        let processed = started.elapsed();
        if let Some(event_cache) = self.event_cache() {
            event_cache.handle_room_updates(sync_response.rooms.clone()).await?;
        }
        let cached = started.elapsed();
        self.call_sync_response_handlers_inner(&sync_response, false).await?;
        if started.elapsed().as_millis() > 20 {
            debug!(
                processed_ms = processed.as_millis(),
                cached_ms = cached.as_millis(),
                total_ms = started.elapsed().as_millis(),
                "photon: slow injection"
            );
        }
        Ok(())
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use matrix_sdk_base::RoomState;
    use matrix_sdk_test::async_test;
    use ruma::{events::room::member::MembershipState, user_id};
    use serde_json::json;

    use super::*;
    use crate::{
        photon::{
            dag::RoomDag,
            event::{Pdu, PduWire, tests::create},
        },
        test_utils::logged_in_client_with_server,
    };

    #[async_test]
    async fn test_injected_room_is_joined_photon_and_cached() {
        let (client, _server) = logged_in_client_with_server().await;
        let mut room_updates = client.subscribe_to_all_room_updates();

        // A minimal room: create, join, name.
        let mut dag = RoomDag::new(create()).unwrap();
        let alice = user_id!("@alice:example.org");
        let build = |dag: &RoomDag, event_type: &str, state_key: &str, content| {
            Pdu::from_wire(PduWire {
                event_type: event_type.into(),
                content: serde_json::value::to_raw_value(&content).unwrap(),
                state_key: Some(state_key.to_owned()),
                sender: alice.to_owned(),
                origin_server_ts: ruma::MilliSecondsSinceUnixEpoch::now(),
                room_id: Some(dag.room_id().to_owned()),
                prev_events: dag.event_extremities(),
                prev_state_events: dag.state_extremities(),
                hashes: None,
                signatures: None,
            })
            .unwrap()
        };
        let join = build(&dag, "m.room.member", alice.as_str(), json!({"membership": "join"}));
        dag.accept(join).unwrap();
        let name = build(&dag, "m.room.name", "", json!({"name": "photon"}));
        dag.accept(name).unwrap();
        let events = dag.linearize().unwrap();
        let room_id = dag.room_id().to_owned();

        let update = RoomUpdate {
            state: events.iter().map(|p| p.to_sync_event().cast_unchecked()).collect(),
            timeline: events.iter().map(|p| p.to_sync_event()).collect(),
            bump_stamp: Some(1u32.into()),
        };
        client.photon_inject(&room_id, update).await.unwrap();

        let room = client.get_room(&room_id).expect("room exists");
        assert!(room.is_photon());
        assert_eq!(room.state(), RoomState::Joined);
        assert!(room.are_members_synced());
        assert_eq!(room.name().as_deref(), Some("photon"));
        let member = room.get_member_no_sync(alice).await.unwrap().expect("alice is a member");
        assert_eq!(*member.membership(), MembershipState::Join);
        // No network: members come from the injected state.
        assert_eq!(room.members(matrix_sdk_base::RoomMemberships::JOIN).await.unwrap().len(), 1);

        let (cache, _) = client.event_cache().unwrap().room(&room_id).await.unwrap();
        let (cached, _) = cache.subscribe().await.unwrap();
        assert_eq!(cached.len(), 3);
        assert!(room_updates.try_recv().is_err(), "no room-updates broadcast for injections");

        // A second injection appends.
        let msg = Pdu::from_wire(PduWire {
            event_type: "m.room.message".into(),
            content: serde_json::value::to_raw_value(&json!({"body": "hi", "msgtype": "m.text"}))
                .unwrap(),
            state_key: None,
            sender: alice.to_owned(),
            origin_server_ts: ruma::MilliSecondsSinceUnixEpoch::now(),
            room_id: Some(room_id.clone()),
            prev_events: dag.event_extremities(),
            prev_state_events: dag.state_extremities(),
            hashes: None,
            signatures: None,
        })
        .unwrap();
        client
            .photon_inject(
                &room_id,
                RoomUpdate { timeline: vec![msg.to_sync_event()], ..Default::default() },
            )
            .await
            .unwrap();
        let (cached, _) = cache.subscribe().await.unwrap();
        assert_eq!(cached.len(), 4);
        assert_eq!(cached[3].event_id(), Some(&*msg.event_id));
    }

    #[async_test]
    async fn test_injected_invite_renders_invited_shell() {
        let (client, _server) = logged_in_client_with_server().await;
        let create = create();
        let room_id = create.room_id();
        let me = client.user_id().unwrap().to_owned();
        let stripped = |event_type: &str, state_key: &str, content: serde_json::Value| {
            Raw::new(&json!({
                "type": event_type, "state_key": state_key, "sender": "@alice:example.org",
                "content": content,
            }))
            .unwrap()
            .cast_unchecked()
        };
        client
            .photon_inject_invite(
                &room_id,
                vec![
                    stripped("m.room.create", "", json!({"room_version": "12"})),
                    stripped("m.room.name", "", json!({"name": "photon"})),
                    stripped("m.room.member", me.as_str(), json!({"membership": "invite"})),
                ],
            )
            .await
            .unwrap();
        let room = client.get_room(&room_id).unwrap();
        assert!(room.is_photon());
        assert_eq!(room.state(), RoomState::Invited);
        assert_eq!(room.name().as_deref(), Some("photon"));
    }
}

/// A photon room lives on its members' devices: whatever a homeserver
/// says of a room with its id is not of the room, and would be shown as
/// if it were (forged events, state, a leave that makes it go dark). These
/// take it out of a server's sync response before anything reads it.
impl Client {
    fn is_photon_room(&self, room_id: &RoomId) -> bool {
        self.get_room(room_id).is_some_and(|room| room.is_photon())
    }

    /// `response` without what it says of photon rooms, if it says anything.
    pub(crate) fn without_photon_rooms(&self, response: &http::Response) -> Option<http::Response> {
        let ext = &response.extensions;
        let named = response
            .rooms
            .keys()
            .chain(ext.account_data.rooms.keys())
            .chain(ext.receipts.rooms.keys())
            .chain(ext.typing.rooms.keys())
            .any(|id| self.is_photon_room(id));
        if !named {
            return None;
        }
        tracing::warn!("photon: a server's sync names a photon room; that part is dropped");
        let mut response = response.clone();
        response.rooms.retain(|id, _| !self.is_photon_room(id));
        response.extensions.account_data.rooms.retain(|id, _| !self.is_photon_room(id));
        response.extensions.receipts.rooms.retain(|id, _| !self.is_photon_room(id));
        response.extensions.typing.rooms.retain(|id, _| !self.is_photon_room(id));
        Some(response)
    }

    /// The same for the `/sync` of sync v2.
    pub(crate) fn drop_photon_rooms(
        &self,
        response: &mut ruma::api::client::sync::sync_events::v3::Response,
    ) {
        let rooms = &mut response.rooms;
        let before = rooms.join.len() + rooms.leave.len() + rooms.invite.len() + rooms.knock.len();
        rooms.join.retain(|id, _| !self.is_photon_room(id));
        rooms.leave.retain(|id, _| !self.is_photon_room(id));
        rooms.invite.retain(|id, _| !self.is_photon_room(id));
        rooms.knock.retain(|id, _| !self.is_photon_room(id));
        if before != rooms.join.len() + rooms.leave.len() + rooms.invite.len() + rooms.knock.len() {
            tracing::warn!("photon: a server's sync names a photon room; that part is dropped");
        }
    }
}
