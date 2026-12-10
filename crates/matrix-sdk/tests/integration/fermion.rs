//! Fermion rooms between two or three clients: the room's MLS group follows
//! the room's membership, any member may commit, and a mock arbiter rules on
//! the order of commits (`docs/boson/DESIGN.md`).

use std::sync::{Arc, Mutex};

use matrix_sdk::{
    Client, RoomState,
    photon::fermion::{arbiter::COMMIT_TYPE, device_of},
    ruma::{
        OwnedDeviceId, OwnedRoomId, OwnedUserId,
        events::{AnyToDeviceEvent, room::message::RoomMessageEventContent},
        serde::Raw,
    },
    test_utils::mocks::{
        MatrixMockServer,
        encryption::{MockArbiter, PendingToDeviceMessages},
    },
};
use matrix_sdk_test::async_test;

/// Deliver everything queued for `recipient` in one sync, then forget it.
pub(crate) async fn relay(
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

/// A room's epoch and the devices in its group, as `client` sees it.
pub(crate) async fn group(
    client: &Client,
    room_id: &OwnedRoomId,
) -> (u64, Vec<(OwnedUserId, OwnedDeviceId)>) {
    client
        .photon()
        .with_group_for_testing(room_id, |group| {
            let mut devices: Vec<_> =
                group.members().filter_map(|m| device_of(&m.credential)).collect();
            devices.sort();
            (group.epoch().as_u64(), devices)
        })
        .await
        .expect("has the group")
}

/// The user and device id of `client`, as [`group`] lists a leaf.
pub(crate) fn device(client: &Client) -> (OwnedUserId, OwnedDeviceId) {
    (client.user_id().unwrap().to_owned(), client.device_id().unwrap().to_owned())
}

/// A member's reconcile makes the group follow the room: it adds the devices
/// of an invited user by a commit and removes those of a kicked user by
/// another.
#[async_test]
async fn test_arbiter_adds_invited_devices_and_removes_kicked_ones() {
    let server = MatrixMockServer::new().await;
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    bob.photon().top_up_key_packages().await.unwrap();
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let traffic =
        server.capture_put_to_device_traffic(alice.user_id().unwrap(), queue.clone()).await;

    // A fresh room: alice's device alone.
    let room_id = alice.photon().create_room(Some("fermion")).await.unwrap();
    assert_eq!(group(&alice, &room_id).await, (0, vec![device(&alice)]));
    assert!(alice.photon().reconcile(&room_id).await.is_ok());
    assert_eq!(group(&alice, &room_id).await.0, 0, "nothing to do");

    // Inviting bob makes alice claim his KeyPackage and commit.
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(group(&alice, &room_id).await, (1, both));
    // Bob gets the invite bundle and his Welcome (and the invite event
    // itself if alice's own reconcile beat its fan-out).
    assert!(relay(&server, &queue, &bob).await >= 2);
    let commits = alice
        .photon()
        .with_dag_for_testing(&room_id, |dag| {
            dag.linearize().unwrap().iter().filter(|p| p.wire.event_type == COMMIT_TYPE).count()
        })
        .await;
    assert_eq!(commits, 1);

    // Kicking him removes his leaf.
    alice_room.kick_user(bob.user_id().unwrap(), Some("bye")).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await, (2, vec![device(&alice)]));
    drop(traffic);

    // Bob holds no group any more: reconciling is a no-op for him.
    assert!(bob.photon().reconcile(&room_id).await.is_ok());
}

/// The epoch of the room's group as `bob` holds it, if he holds the group.
pub(crate) async fn bobs_group(bob: &Client, room_id: &OwnedRoomId) -> Option<u64> {
    bob.photon().with_group_for_testing(room_id, |g| g.epoch().as_u64()).await
}

/// An invited user who has published no KeyPackage cannot be added to the
/// group, and cannot join the room until they are.
#[async_test]
async fn test_join_waits_for_the_welcome() {
    let server = MatrixMockServer::new().await;
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    // Bob published no KeyPackage, so alice can't add him yet.
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let _traffic =
        server.capture_put_to_device_traffic(alice.user_id().unwrap(), queue.clone()).await;
    let room_id = alice.photon().create_room(Some("fermion")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 0);
    relay(&server, &queue, &bob).await;
    let bob_room = bob.get_room(&room_id).unwrap();
    assert_eq!(bob_room.state(), RoomState::Invited);
    assert!(bob_room.join().await.is_err(), "no group yet");

    // Once he has one, the next reconcile lets him in.
    bob.photon().top_up_key_packages().await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 1);
    relay(&server, &queue, &bob).await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(1));
}

/// The bodies of the messages in `client`'s timeline of the room, in order.
pub(crate) async fn timeline_bodies(client: &Client, room_id: &OwnedRoomId) -> Vec<String> {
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

/// Alice and bob, both joined to a room alice created, with bob's device
/// in its group and nothing left in flight.
async fn joined_pair(
    server: &MatrixMockServer,
    queue: &Arc<Mutex<PendingToDeviceMessages>>,
) -> (Client, Client, OwnedRoomId) {
    let (alice, bob, room_id, _) = joined_pair_with(server, queue).await;
    (alice, bob, room_id)
}

/// [`joined_pair`], also returning the mock arbiter.
pub(crate) async fn joined_pair_with(
    server: &MatrixMockServer,
    queue: &Arc<Mutex<PendingToDeviceMessages>>,
) -> (Client, Client, OwnedRoomId, MockArbiter) {
    server.mock_fermion_key_packages().await;
    let arbiter = server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    bob.photon().top_up_key_packages().await.unwrap();
    let room_id = {
        let _traffic =
            server.capture_put_to_device_traffic(alice.user_id().unwrap(), queue.clone()).await;
        let room_id = alice.photon().create_room(Some("fermion")).await.unwrap();
        let alice_room = alice.get_room(&room_id).unwrap();
        alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
        alice.photon().reconcile(&room_id).await.unwrap();
        relay(server, queue, &bob).await;
        room_id
    };
    {
        let _traffic =
            server.capture_put_to_device_traffic(bob.user_id().unwrap(), queue.clone()).await;
        bob.get_room(&room_id).unwrap().join().await.unwrap();
        relay(server, queue, &alice).await;
    }
    (alice, bob, room_id, arbiter)
}

/// Drop everything queued for `recipient`.
pub(crate) fn lose(queue: &Arc<Mutex<PendingToDeviceMessages>>, recipient: &Client) -> usize {
    hold(queue, recipient).len()
}

/// Take everything queued for `recipient`, to [`release`] later.
pub(crate) fn hold(
    queue: &Arc<Mutex<PendingToDeviceMessages>>,
    recipient: &Client,
) -> Vec<Raw<AnyToDeviceEvent>> {
    queue
        .lock()
        .unwrap()
        .get_mut(recipient.user_id().unwrap())
        .and_then(|devices| devices.remove(recipient.device_id().unwrap()))
        .unwrap_or_default()
}

/// A joiner that cannot fetch the device keys of an existing member (its
/// server is unreachable) still accepts the Welcome and joins the group.
#[async_test]
async fn test_a_joiner_that_cannot_see_a_members_devices_still_joins() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, _) = joined_pair_with(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().top_up_key_packages().await.unwrap();
    // Bob's server is out of carl's reach: carl can fetch no device of
    // bob's, so bob's leaf in the Welcome's tree cannot be checked. It is
    // accepted on the word of alice, who sent the Welcome, rather than
    // the Welcome being dropped.
    server.hide_device_keys(bob.user_id().unwrap());
    let traffic =
        server.capture_put_to_device_traffic(alice.user_id().unwrap(), queue.clone()).await;
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    drop(traffic);
    relay(&server, &queue, &carl).await;
    let mut all = vec![device(&alice), device(&bob), device(&carl)];
    all.sort();
    assert_eq!(group(&carl, &room_id).await.1, all);
}

/// As in a plain photon room, an event whose parents were lost is held back
/// until the parents have been requested from the sender and received.
#[async_test]
async fn test_lost_events_are_fetched_when_a_child_arrives() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    // Two of alice's messages never reach bob; the third does and is parked.
    let traffic =
        server.capture_put_to_device_traffic(alice.user_id().unwrap(), queue.clone()).await;
    alice_room.send(RoomMessageEventContent::text_plain("one")).await.unwrap();
    alice_room.send(RoomMessageEventContent::text_plain("two")).await.unwrap();
    assert_eq!(lose(&queue, &bob), 2);
    alice_room.send(RoomMessageEventContent::text_plain("three")).await.unwrap();
    drop(traffic);
    // Bob asks alice for the parents (over Olm, as in a plain photon room).
    let traffic = server.capture_put_to_device_traffic(bob.user_id().unwrap(), queue.clone()).await;
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert!(timeline_bodies(&bob, &room_id).await.is_empty());
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic(alice.user_id().unwrap(), queue.clone()).await;
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["one", "two", "three"]);
    drop(traffic);
}

/// Typing notices and read receipts reach the other member as MLS messages.
#[async_test]
async fn test_typing_and_read_receipts_over_mls() {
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
        server.capture_put_to_device_traffic(alice.user_id().unwrap(), queue.clone()).await;
    let event_id =
        alice_room.send(RoomMessageEventContent::text_plain("hi")).await.unwrap().response.event_id;
    relay(&server, &queue, &bob).await;
    drop(traffic);

    let (_guard, mut typing) = alice_room.subscribe_to_typing_notifications();
    let traffic = server.capture_put_to_device_traffic(bob.user_id().unwrap(), queue.clone()).await;
    bob_room.typing_notice(true).await.unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(typing.try_recv().unwrap(), [bob.user_id().unwrap().to_owned()]);
    bob_room
        .send_single_receipt(SendReceiptType::Read, ReceiptThread::Unthreaded, event_id.clone())
        .await
        .unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    drop(traffic);
    let read = alice_room
        .load_user_receipt(ReceiptType::Read, &ReceiptThread::Unthreaded, bob.user_id().unwrap())
        .await
        .unwrap()
        .map(|(id, _)| id);
    assert_eq!(read, Some(event_id));
}

/// A Welcome labelled with a room whose group it does not belong to is
/// dropped, as is a Welcome that was not Olm-encrypted.
#[async_test]
async fn test_a_welcome_not_from_the_rooms_group_is_dropped() {
    let server = MatrixMockServer::new().await;
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    alice.photon().top_up_key_packages().await.unwrap();
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let traffic = server.capture_put_to_device_traffic(bob.user_id().unwrap(), queue.clone()).await;

    // Alice's room, where bob is no member; bob's, where he invites her,
    // labelling his Welcome as alice's room. Its signer is a device that is
    // no member's there, and its group is not that room's.
    let alices = alice.photon().create_room(Some("alice's")).await.unwrap();
    let bobs = bob.photon().create_room(Some("bob's")).await.unwrap();
    bob.photon().set_welcome_room_for_testing(Some(alices.clone()));
    bob.get_room(&bobs).unwrap().invite_user_by_id(alice.user_id().unwrap()).await.unwrap();
    bob.photon().reconcile(&bobs).await.unwrap();
    drop(traffic);
    assert!(relay(&server, &queue, &alice).await >= 1);
    assert_eq!(group(&alice, &alices).await, (0, vec![device(&alice)]));
    assert_eq!(bobs_group(&alice, &bobs).await, None);

    // A Welcome that did not come over Olm is dropped before anything in
    // it is read.
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            builder.add_to_device_event(serde_json::json!({
                "type": "org.matrix.experimental.fermion.v1.welcome",
                "sender": bob.user_id().unwrap(),
                "content": {"room_id": alices, "payload": {"deflated": "AAAA"}},
            }));
        })
        .await;
    assert_eq!(group(&alice, &alices).await, (0, vec![device(&alice)]));
}
