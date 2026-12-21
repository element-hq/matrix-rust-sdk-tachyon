//! Photon rooms between two clients over Olm and Megolm. The mock
//! homeserver serves only `/keys/*` and `/sendToDevice`; each test relays
//! the encrypted to-device messages one client sent into the other's sync.

use std::sync::{Arc, Mutex};

use matrix_sdk::{
    Client, RoomState,
    ruma::{
        OwnedRoomId,
        events::room::{member::MembershipState, message::RoomMessageEventContent},
        int,
    },
    test_utils::mocks::{MatrixMockServer, encryption::PendingToDeviceMessages},
};
use matrix_sdk_test::async_test;

/// Deliver everything queued for `recipient` in one sync, then forget it.
async fn relay(
    server: &MatrixMockServer,
    queue: &Arc<Mutex<PendingToDeviceMessages>>,
    recipient: &Client,
) -> usize {
    let messages = queue
        .lock()
        .unwrap()
        .get_mut(recipient.user_id().unwrap())
        .and_then(|devices| devices.remove(recipient.device_id().unwrap()))
        .unwrap_or_default();
    let count = messages.len();
    server
        .mock_sync()
        .ok_and_run(recipient, |builder| {
            for message in messages {
                builder.add_to_device_event(message.deserialize_as().unwrap());
            }
        })
        .await;
    recipient.photon().flush_for_testing().await;
    count
}

/// The bodies of the messages in `client`'s timeline of the room, in order.
async fn timeline_bodies(client: &Client, room_id: &OwnedRoomId) -> Vec<String> {
    let (cache, _) = client.event_cache().unwrap().room(room_id).await.unwrap();
    cache
        .subscribe()
        .await
        .unwrap()
        .0
        .iter()
        .filter_map(|event| {
            let value = event.raw().deserialize_as::<serde_json::Value>().ok()?;
            value["content"]["body"].as_str().map(ToOwned::to_owned)
        })
        .collect()
}

/// The id of `client`'s outbound Megolm session for the room, and whether it
/// has been invalidated.
async fn megolm_session(client: &Client, room_id: &OwnedRoomId) -> (String, bool) {
    let olm = client.olm_machine_for_testing().await;
    let store = olm.as_ref().unwrap().store();
    let session = store.get_outbound_group_session(room_id).await.unwrap().unwrap();
    (session.session_id().to_owned(), session.invalidated())
}

/// A room can be created, invited into, joined, chatted in and kicked from
/// with no server-side room. After the kick the kicked user can neither send
/// nor receive, and the Megolm session they held is invalidated.
#[async_test]
async fn test_two_clients_create_invite_join_chat_kick() {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        // The mock server's users have no cross-signed devices.
        client.photon().set_require_cross_signed_devices(false);
    }
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    // A single-sender capture attributes every request to that sender, so
    // only one sender's guard may be mounted at a time.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;

    // Alice creates a room and invites bob.
    let room_id = alice.photon().create_room(Some("photon")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    assert!(bob.get_room(&room_id).is_none());

    // Bob gets the invite bundle, alice's Megolm key and the invite event (a
    // duplicate of what the bundle carried).
    assert_eq!(relay(&server, &queue, &bob).await, 3);
    let bob_room = bob.get_room(&room_id).expect("bob has the room");
    assert_eq!(bob_room.state(), RoomState::Invited);
    assert!(bob_room.is_photon());
    assert_eq!(bob_room.name().as_deref(), Some("photon"));
    assert_eq!(bob_room.invite_details().await.unwrap().inviter_id, *alice.user_id().unwrap());

    // Bob joins; alice learns it.
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob_room.join().await.unwrap();
    assert_eq!(bob_room.state(), RoomState::Joined);
    // Bob's Megolm key, then the join.
    assert_eq!(relay(&server, &queue, &alice).await, 2);
    let bob_as_seen_by_alice =
        alice_room.get_member_no_sync(bob.user_id().unwrap()).await.unwrap().unwrap();
    assert_eq!(*bob_as_seen_by_alice.membership(), MembershipState::Join);

    // Both chat.
    bob_room.send(RoomMessageEventContent::text_plain("hi alice")).await.unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.send(RoomMessageEventContent::text_plain("hi bob")).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&alice, &room_id).await, ["hi alice", "hi bob"]);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["hi alice", "hi bob"]);

    // Both resolve the same state and heads.
    let alice_heads =
        alice.photon().with_dag_for_testing(&room_id, |d| d.event_extremities()).await;
    let bob_heads = bob.photon().with_dag_for_testing(&room_id, |d| d.event_extremities()).await;
    assert_eq!(alice_heads, bob_heads);

    // Alice kicks bob.
    let (session_with_bob, _) = megolm_session(&alice, &room_id).await;
    alice_room.kick_user(bob.user_id().unwrap(), Some("bye")).await.unwrap();
    // The kick, and before it the key of the fresh Megolm session it is
    // encrypted under: the SDK discards a room's session when it sees a
    // member leave, which here is before the kick is sent.
    assert_eq!(relay(&server, &queue, &bob).await, 2);
    assert_eq!(bob_room.state(), RoomState::Left);

    // Bob's later message is refused by his own copy of the room.
    assert!(bob_room.send(RoomMessageEventContent::text_plain("still here?")).await.is_err());
    // ...and alice does not send to him any more.
    alice_room.send(RoomMessageEventContent::text_plain("bob is gone")).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 0);
    // ...and has dropped the Megolm sessions he holds: the one from before
    // the kick, and the one the kick went out under.
    let (session, invalidated) = megolm_session(&alice, &room_id).await;
    assert_ne!(session, session_with_bob);
    assert!(invalidated);
    drop(traffic);
}

/// Alice and bob in a joined photon room, alice's traffic captured.
async fn joined_pair(
    server: &MatrixMockServer,
    queue: &Arc<Mutex<PendingToDeviceMessages>>,
) -> (Client, Client, OwnedRoomId) {
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
    }
    let room_id = {
        let _traffic = server
            .capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone())
            .await;
        let room_id = alice.photon().create_room(Some("photon")).await.unwrap();
        let alice_room = alice.get_room(&room_id).unwrap();
        alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
        relay(server, queue, &bob).await;
        room_id
    };
    {
        let _traffic = server
            .capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone())
            .await;
        bob.get_room(&room_id).unwrap().join().await.unwrap();
        relay(server, queue, &alice).await;
    }
    (alice, bob, room_id)
}

/// Drop everything queued for `recipient`.
fn lose(queue: &Arc<Mutex<PendingToDeviceMessages>>, recipient: &Client) -> usize {
    queue
        .lock()
        .unwrap()
        .get_mut(recipient.user_id().unwrap())
        .and_then(|devices| devices.remove(recipient.device_id().unwrap()))
        .map_or(0, |messages| messages.len())
}

/// The SDK's typed state setters (room name, power levels) are sent as photon
/// events and reach the other member.
#[async_test]
async fn test_typed_state_events_go_through_photon() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let _traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;

    // No server endpoint is mocked for either; both must travel as photon
    // events.
    alice_room.set_name("renamed".to_owned()).await.unwrap();
    alice_room.update_power_levels(vec![(bob.user_id().unwrap(), int!(50))]).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 2);

    let bob_room = bob.get_room(&room_id).unwrap();
    assert_eq!(bob_room.name().as_deref(), Some("renamed"));
    let levels = bob_room.power_levels().await.unwrap();
    assert_eq!(levels.users.get(bob.user_id().unwrap()), Some(&int!(50)));
}

/// A user who is kicked, re-invited and rejoins sees the room's full state,
/// not only what changed since they were first a member.
#[async_test]
async fn test_rejoin_after_kick_shows_the_whole_state() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_id = bob.user_id().unwrap().to_owned();
    {
        let _traffic = server
            .capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone())
            .await;
        alice_room.set_name("renamed".to_owned()).await.unwrap();
        alice_room.kick_user(&bob_id, None).await.unwrap();
        alice_room.invite_user_by_id(&bob_id).await.unwrap();
        relay(&server, &queue, &bob).await;
    }
    let bob_room = bob.get_room(&room_id).unwrap();
    assert_eq!(bob_room.state(), RoomState::Invited);
    {
        let _traffic = server
            .capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone())
            .await;
        bob_room.join().await.unwrap();
    }

    // The re-invite replaced bob's copy of the room; rejoining must show all
    // of its state again, not just what changed since his first stay.
    assert_eq!(bob_room.state(), RoomState::Joined);
    assert_eq!(bob_room.name().as_deref(), Some("renamed"));
    let mut joined: Vec<_> = bob_room
        .members(matrix_sdk::RoomMemberships::JOIN)
        .await
        .unwrap()
        .iter()
        .map(|m| m.user_id().to_owned())
        .collect();
    joined.sort();
    assert_eq!(joined, [alice.user_id().unwrap().to_owned(), bob_id]);
}

/// An event whose parents were lost in transit is held back, the parents are
/// requested from the sender, and all of them then appear in order.
#[async_test]
async fn test_lost_events_are_fetched_when_a_child_arrives() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    // Two of alice's messages never reach bob; the third does and is parked.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.send(RoomMessageEventContent::text_plain("one")).await.unwrap();
    alice_room.send(RoomMessageEventContent::text_plain("two")).await.unwrap();
    assert_eq!(lose(&queue, &bob), 2);
    alice_room.send(RoomMessageEventContent::text_plain("three")).await.unwrap();
    drop(traffic);
    // Bob asks alice for the parents.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert!(timeline_bodies(&bob, &room_id).await.is_empty());
    drop(traffic);
    // Alice answers; bob shows all three.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["one", "two", "three"]);
    drop(traffic);
}

/// A kick whose parent event was lost is still applied: the kicker answers
/// the kicked user's request for the events leading up to the kick.
#[async_test]
async fn test_kick_that_outran_its_parents_still_lands() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    // Bob misses a rename, then gets the kick built on it, which parks.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.set_name("renamed".to_owned()).await.unwrap();
    assert_eq!(lose(&queue, &bob), 1);
    alice_room.kick_user(bob.user_id().unwrap(), None).await.unwrap();
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    // The kick, and the key of the fresh Megolm session it is encrypted
    // under.
    assert_eq!(relay(&server, &queue, &bob).await, 2);
    drop(traffic);
    let bob_room = bob.get_room(&room_id).unwrap();
    assert_eq!(bob_room.state(), RoomState::Joined);

    // Bob's no longer a member, but alice still answers for what led up to
    // the kick, so bob learns he's out.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    drop(traffic);
    assert_eq!(bob_room.state(), RoomState::Left);
}

/// A lost event that nothing later refers to is recovered when the sender's
/// periodic resync announces its DAG heads.
#[async_test]
async fn test_resync_heads_repair_a_quiet_room() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;

    // Alice's last message is lost and nothing follows it.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice
        .get_room(&room_id)
        .unwrap()
        .send(RoomMessageEventContent::text_plain("lost"))
        .await
        .unwrap();
    assert_eq!(lose(&queue, &bob), 1);
    // Her periodic resync tells bob her heads.
    alice.photon().resync().await.unwrap();
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    drop(traffic);
    // Bob asked for the unknown head (his own heads are behind, so no reply);
    // alice answers.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["lost"]);
    let alice_heads =
        alice.photon().with_dag_for_testing(&room_id, |d| d.event_extremities()).await;
    let bob_heads = bob.photon().with_dag_for_testing(&room_id, |d| d.event_extremities()).await;
    assert_eq!(alice_heads, bob_heads);
    drop(traffic);
}

/// Only one request for missing events is open per peer: a second request
/// waits for the answer to the first and then asks for what is still
/// missing.
#[async_test]
async fn test_second_repair_ask_follows_the_first_answer() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    // Two lost messages, each announced by a resync; bob asks for each
    // before either answer arrives.
    for body in ["lost1", "lost2"] {
        let traffic = server
            .capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone())
            .await;
        alice_room.send(RoomMessageEventContent::text_plain(body)).await.unwrap();
        assert_eq!(lose(&queue, &bob), 1);
        alice.photon().resync().await.unwrap();
        drop(traffic);
        let traffic = server
            .capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone())
            .await;
        assert_eq!(relay(&server, &queue, &bob).await, 1);
        drop(traffic);
    }
    // One ask is in flight per peer, so the second waits for the first
    // answer, then goes out with what's still missing.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["lost1", "lost2"]);
    drop(traffic);
}

/// A member's new device learns of the room from another member's resync,
/// fetches its state, and then fetches the history that later events refer
/// to.
#[async_test]
async fn test_new_device_bootstraps_room_and_fetches_history() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.send(RoomMessageEventContent::text_plain("before")).await.unwrap();
    relay(&server, &queue, &bob).await;
    drop(traffic);

    // Bob logs in on a new device, which holds no photon state.
    let bob2 = server.set_up_new_device_for_encryption(&bob, "B0B2".into(), vec![&alice]).await;
    bob2.photon().set_require_cross_signed_devices(false);
    bob2.update_tracked_users_for_testing([alice.user_id().unwrap()]).await;
    server.mock_sync().ok_and_run(&bob2, |_| {}).await;
    assert!(bob2.get_room(&room_id).is_none());

    // Alice's resync reaches it; it asks her for the room.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.photon().resync().await.unwrap();
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &bob2).await, 1);
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(relay(&server, &queue, &bob2).await, 1);
    let bob2_room = bob2.get_room(&room_id).expect("bootstrapped");
    assert_eq!(bob2_room.state(), RoomState::Joined);
    assert_eq!(bob2_room.name().as_deref(), Some("photon"));

    // Alice's next message cites history the bundle didn't carry; the new
    // device fetches it.
    alice_room.send(RoomMessageEventContent::text_plain("hello")).await.unwrap();
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    // Alice's Megolm key, then the event.
    assert_eq!(relay(&server, &queue, &bob2).await, 2);
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(relay(&server, &queue, &bob2).await, 1);
    assert_eq!(timeline_bodies(&bob2, &room_id).await, ["before", "hello"]);
    drop(traffic);
}

/// Typing notices and public read receipts reach the other member, and a
/// private read receipt is not sent.
#[async_test]
async fn test_typing_and_read_receipts() {
    use matrix_sdk::ruma::{
        api::client::receipt::create_receipt::v3::ReceiptType as SendReceiptType,
        events::receipt::{ReceiptThread, ReceiptType},
    };

    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_room = bob.get_room(&room_id).unwrap();
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    let event_id =
        alice_room.send(RoomMessageEventContent::text_plain("hi")).await.unwrap().response.event_id;
    relay(&server, &queue, &bob).await;
    drop(traffic);

    // Bob types, then reads alice's message.
    let (_guard, mut typing) = alice_room.subscribe_to_typing_notifications();
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob_room.typing_notice(true).await.unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(typing.try_recv().unwrap(), [bob.user_id().unwrap().to_owned()]);
    bob_room
        .send_single_receipt(SendReceiptType::Read, ReceiptThread::Unthreaded, event_id.clone())
        .await
        .unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    drop(traffic);

    let read = |room: matrix_sdk::Room| {
        let bob_id = bob.user_id().unwrap().to_owned();
        async move {
            room.load_user_receipt(ReceiptType::Read, &ReceiptThread::Unthreaded, &bob_id)
                .await
                .unwrap()
                .map(|(id, _)| id)
        }
    };
    assert_eq!(read(alice_room.clone()).await, Some(event_id.clone()));
    // Bob's own copy has it too.
    assert_eq!(read(bob_room.clone()).await, Some(event_id.clone()));

    // A private receipt stays local.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob_room
        .send_single_receipt(SendReceiptType::ReadPrivate, ReceiptThread::Unthreaded, event_id)
        .await
        .unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 0);
    drop(traffic);
}

/// Two events sent concurrently end up in the same order in both clients'
/// timelines, even where one client first showed its own event alone.
#[async_test]
async fn test_concurrent_events_show_in_canonical_order_everywhere() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;

    // Alice and bob each send before seeing the other's message; alice's has
    // the earlier timestamp, so it sorts first.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.get_room(&room_id).unwrap().send(RoomMessageEventContent::text_plain("a")).await.unwrap();
    drop(traffic);
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob.get_room(&room_id).unwrap().send(RoomMessageEventContent::text_plain("b")).await.unwrap();
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["b"]);
    relay(&server, &queue, &alice).await;
    relay(&server, &queue, &bob).await;
    drop(traffic);

    // Bob's "b" moved after the late-arriving "a".
    assert_eq!(timeline_bodies(&alice, &room_id).await, ["a", "b"]);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["a", "b"]);
}
