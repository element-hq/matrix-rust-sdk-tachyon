//! Fermion rooms between two or three clients: the room's MLS group follows
//! the room's membership, any member may commit, and a mock arbiter rules on
//! the order of commits (`docs/boson/DESIGN.md`).

use std::sync::{Arc, Mutex};

use matrix_sdk::{
    Client, RoomState,
    photon::fermion::{
        arbiter::{COMMIT_TYPE, CommitContent},
        device_of,
    },
    ruma::{
        OwnedDeviceId, OwnedRoomId, OwnedUserId,
        events::{
            AnyToDeviceEvent,
            room::{member::MembershipState, message::RoomMessageEventContent},
        },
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
    // With axion, also fetch what is waiting in the recipient's mailboxes.
    let count = count + recipient.photon().fetch_mailboxes_for_testing().await.unwrap_or(0);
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
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_arbiter_adds_invited_devices_and_removes_kicked_ones() {
    let server = MatrixMockServer::new().await;
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
        // These rooms name the mock arbiter (a room names none by default).
        client.photon().set_arbiter_rooms(true);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    bob.photon().top_up_key_packages().await.unwrap();
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;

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

/// The epoch that the room's latest fork resolution (a commit that closes
/// other extremities) was built on, or that its latest commit was built on
/// if no commit resolved a fork.
pub(crate) async fn resolution_base(client: &Client, room_id: &OwnedRoomId) -> Vec<u8> {
    client
        .photon()
        .with_dag_for_testing(room_id, |dag| {
            let contents: Vec<CommitContent> = dag
                .linearize()
                .unwrap()
                .into_iter()
                .filter(|p| p.wire.event_type == COMMIT_TYPE)
                .map(|p| serde_json::from_str(p.wire.content.get()).unwrap())
                .collect();
            let commit =
                contents.iter().rfind(|c| !c.resolves.is_empty()).or(contents.last()).unwrap();
            commit.base.clone().into_inner()
        })
        .await
}

/// An invited device joins the group from its Welcome, even if the Welcome
/// arrives before the invite, in a room that names its members by key.
/// Kicked, it loses the group; re-invited, it gets a new Welcome.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_members_join_from_the_welcome_and_follow_commits() {
    let server = MatrixMockServer::new().await;
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
        // Both have a cross-signing identity, so the room names its
        // members by member key. The other tests here have none, and cover
        // rooms that name members by user id.
        client.encryption().bootstrap_cross_signing(None).await.unwrap();
        let me = client.photon().member_id().await.unwrap();
        assert!(matrix_sdk::photon::identity::is_member_key(&me), "{me}");
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    bob.photon().top_up_key_packages().await.unwrap();
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;

    let room_id = alice.photon().create_room(Some("fermion")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    // Deliver the Welcome first: it lands before the invite bundle and
    // waits for it.
    queue
        .lock()
        .unwrap()
        .get_mut(bob.user_id().unwrap())
        .unwrap()
        .get_mut(bob.device_id().unwrap())
        .unwrap()
        .rotate_right(1);
    relay(&server, &queue, &bob).await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(1));
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
    drop(traffic);

    // Bob joins; nothing changes in the group (he was added when invited).
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    let bob_room = bob.get_room(&room_id).unwrap();
    bob_room.join().await.unwrap();
    relay(&server, &queue, &alice).await;
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 1);
    drop(traffic);
    // The room's DAG names both members by key; the SDK's room store
    // names them by user id.
    let state_keys: Vec<String> = alice
        .photon()
        .with_dag_for_testing(&room_id, |d| {
            d.current_state()
                .unwrap()
                .keys()
                .filter(|(t, _)| t == "m.room.member")
                .map(|(_, k)| k.clone())
                .collect()
        })
        .await;
    assert!(
        state_keys.len() == 2 && state_keys.iter().all(|k| k.ends_with(":key.invalid")),
        "{state_keys:?}"
    );
    let bob_seen = alice_room.get_member_no_sync(bob.user_id().unwrap()).await.unwrap().unwrap();
    assert_eq!(*bob_seen.membership(), MembershipState::Join);
    let alice_seen = bob_room.get_member_no_sync(alice.user_id().unwrap()).await.unwrap().unwrap();
    assert_eq!(*alice_seen.membership(), MembershipState::Join);

    // Alice kicks bob: his copy of the group ends with the commit.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.kick_user(bob.user_id().unwrap(), None).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await, (2, vec![device(&alice)]));
    // The kick and the commit.
    assert_eq!(relay(&server, &queue, &bob).await, 2);
    assert_eq!(bob_room.state(), RoomState::Left);
    assert_eq!(bobs_group(&bob, &room_id).await, None);

    // Re-invited, he gets a fresh Welcome and a fresh group.
    bob.photon().top_up_key_packages().await.unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 3);
    relay(&server, &queue, &bob).await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(3));
    drop(traffic);
}

/// An invited user who has published no KeyPackage cannot be added to the
/// group, and cannot join the room until they are.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_join_waits_for_the_welcome() {
    let server = MatrixMockServer::new().await;
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
        // These rooms name the mock arbiter (a room names none by default).
        client.photon().set_arbiter_rooms(true);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    // Bob published no KeyPackage, so alice can't add him yet.
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let _traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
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
    joined_pair_in(server, queue, false).await
}

/// [`joined_pair_with`], in a sequenced room if `vanilla_mls`.
pub(crate) async fn joined_pair_in(
    server: &MatrixMockServer,
    queue: &Arc<Mutex<PendingToDeviceMessages>>,
    vanilla_mls: bool,
) -> (Client, Client, OwnedRoomId, MockArbiter) {
    server.mock_fermion_key_packages().await;
    let arbiter = server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
        // These rooms name the mock arbiter (a room names none by default).
        client.photon().set_arbiter_rooms(true);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    bob.photon().top_up_key_packages().await.unwrap();
    let room_id = {
        let _traffic = server
            .capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone())
            .await;
        let room_id = alice.photon().create_room_with(Some("fermion"), vanilla_mls).await.unwrap();
        let alice_room = alice.get_room(&room_id).unwrap();
        alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
        alice.photon().reconcile(&room_id).await.unwrap();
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

/// Queue `held` for `recipient` again, ahead of whatever is queued now.
pub(crate) fn release(
    queue: &Arc<Mutex<PendingToDeviceMessages>>,
    recipient: &Client,
    mut held: Vec<Raw<AnyToDeviceEvent>>,
) {
    let mut queue = queue.lock().unwrap();
    let queued = queue
        .entry(recipient.user_id().unwrap().to_owned())
        .or_default()
        .entry(recipient.device_id().unwrap().to_owned())
        .or_default();
    held.append(queued);
    *queued = held;
}

/// Each message is one MLS message to the other member, with no key shares.
/// A kicked member's device is removed from the group, after which it can
/// neither send to the room nor be sent to.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_two_clients_chat_and_kick_over_mls() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_room = bob.get_room(&room_id).unwrap();
    assert_eq!(bob_room.state(), RoomState::Joined);
    let bob_as_seen_by_alice =
        alice_room.get_member_no_sync(bob.user_id().unwrap()).await.unwrap().unwrap();
    assert_eq!(*bob_as_seen_by_alice.membership(), MembershipState::Join);

    // Both chat: one MLS message each way, nothing else (no key shares).
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob_room.send(RoomMessageEventContent::text_plain("hi alice")).await.unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.send(RoomMessageEventContent::text_plain("hi bob")).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&alice, &room_id).await, ["hi alice", "hi bob"]);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["hi alice", "hi bob"]);
    let alice_heads =
        alice.photon().with_dag_for_testing(&room_id, |d| d.event_extremities()).await;
    let bob_heads = bob.photon().with_dag_for_testing(&room_id, |d| d.event_extremities()).await;
    assert_eq!(alice_heads, bob_heads);

    // Alice kicks bob: the kick, then the commit removing him.
    alice_room.kick_user(bob.user_id().unwrap(), Some("bye")).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 2);
    assert_eq!(bob_room.state(), RoomState::Left);
    assert_eq!(bobs_group(&bob, &room_id).await, None);
    assert!(bob_room.send(RoomMessageEventContent::text_plain("still here?")).await.is_err());
    // Alice's later message is not sent to him: his device is not in the
    // group.
    alice_room.send(RoomMessageEventContent::text_plain("bob is gone")).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 0);
    drop(traffic);
}

/// A commit removing a kicked user's device that arrives before the kick
/// event is applied after the kick, rather than refused for removing a
/// device the room still wants.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_commit_that_beats_its_kick_event_waits_for_it() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().top_up_key_packages().await.unwrap();
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 2);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(2));

    // Alice kicks carl; the commit removing him reaches bob before the
    // kick. Applied in DAG order, it waits for the kick instead of being
    // refused for removing a device the room still wants.
    alice_room.kick_user(carl.user_id().unwrap(), None).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 3);
    {
        let mut queue = queue.lock().unwrap();
        let bobs = queue
            .get_mut(bob.user_id().unwrap())
            .unwrap()
            .get_mut(bob.device_id().unwrap())
            .unwrap();
        bobs.reverse();
    }
    assert_eq!(relay(&server, &queue, &bob).await, 2);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(3));
    assert_eq!(bob.photon().refusals_for_testing(), 0);
    drop(traffic);
}

/// A message encrypted in an epoch the recipient has not reached yet is kept
/// until the commit that starts that epoch arrives, and then decrypted.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_messages_of_a_future_epoch_wait_for_the_commit() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().top_up_key_packages().await.unwrap();

    // Alice invites carl (a commit to epoch 2) and says hello in epoch 2;
    // the hello reaches bob first.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 2);
    alice_room.send(RoomMessageEventContent::text_plain("hello")).await.unwrap();
    {
        let mut queue = queue.lock().unwrap();
        let bobs = queue
            .get_mut(bob.user_id().unwrap())
            .unwrap()
            .get_mut(bob.device_id().unwrap())
            .unwrap();
        let hello = bobs.pop().unwrap();
        bobs.insert(0, hello);
    }
    relay(&server, &queue, &bob).await;
    bob.photon().retry_future_for_testing(&room_id).await;
    bob.photon().flush_for_testing().await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(2));
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["hello"]);
    drop(traffic);
}

/// Two commits on the same epoch fork the group. Both members read both
/// branches, the author of the lowest extremity resolves the fork onto the
/// branch the arbiter ruled canonical, and traffic continues in one epoch.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_concurrent_commits_fork_and_the_lowest_extremity_resolves() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_room = bob.get_room(&room_id).unwrap();
    let extremities =
        async |client: &Client| client.photon().extremities_for_testing(&room_id).await;
    assert_eq!(extremities(&alice).await, extremities(&bob).await);

    // Both rotate their leaf on epoch 1 before seeing the other's commit;
    // bob cannot reach the arbiter, so his goes out unruled and forks
    // alice's (with the arbiter reachable it would have been dropped).
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    alice_room.send(RoomMessageEventContent::text_plain("from alice's branch")).await.unwrap();
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    arbiter.cut.lock().unwrap().push(bob.user_id().unwrap().to_owned());
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    arbiter.cut.lock().unwrap().clear();
    bob_room.send(RoomMessageEventContent::text_plain("from bob's branch")).await.unwrap();
    drop(traffic);
    let (e2a, e2b) = (extremities(&alice).await, extremities(&bob).await);
    assert_ne!(e2a, e2b);

    // The author of the lowest extremity resolves the fork as soon as it
    // sees it, on a task of its own, so capture both clients' traffic
    // from here on.
    let traffic = server
        .capture_put_to_device_traffic_from(
            &[alice.user_id().unwrap(), bob.user_id().unwrap()],
            queue.clone(),
        )
        .await;

    // Bob applies alice's commit on epoch 1 as a sibling branch and reads
    // her message from it.
    assert_eq!(relay(&server, &queue, &bob).await, 2);
    assert_eq!(extremities(&bob).await, [e2b[0].clone(), e2a[0].clone()]);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(2));
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["from alice's branch", "from bob's branch"]);

    // Alice does the same (and may get bob's resolution with it).
    assert!(relay(&server, &queue, &alice).await >= 2);
    assert_eq!(
        timeline_bodies(&alice, &room_id).await,
        ["from alice's branch", "from bob's branch"]
    );

    // The resolver resolves (a no-op if its task already did); the other
    // does nothing.
    let (resolver, other) = if e2a[0] < e2b[0] { (&alice, &bob) } else { (&bob, &alice) };
    resolver.photon().reconcile(&room_id).await.unwrap();
    drop(traffic);
    let e3 = extremities(resolver).await;
    assert_eq!(e3.len(), 1);
    assert!(e3 != e2a && e3 != e2b);

    // The other follows: the resolution, built on alice's branch (the one
    // the ruling her commit carried names), carrying the ruling on itself
    // (bob's add, alice's rotation, then the resolution and bob's rotation
    // as alice reported it when it reached her unruled, in whichever order
    // those two were reported); one extremity, and traffic flows on it.
    relay(&server, &queue, other).await;
    assert_eq!(extremities(other).await, e3);
    for client in [resolver, other] {
        let ruling = client.photon().ruling_for_testing(&room_id).await;
        assert!(ruling.as_ref().is_some_and(|(index, _)| *index >= 2), "{ruling:?}");
    }
    assert_eq!(resolution_base(resolver, &room_id).await, e2a[0]);
    assert_eq!(group(&alice, &room_id).await.0, 3);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(3));
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob_room.send(RoomMessageEventContent::text_plain("merged")).await.unwrap();
    drop(traffic);
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(timeline_bodies(&alice, &room_id).await.last().unwrap(), "merged");
    for client in [&alice, &bob] {
        client.photon().reconcile(&room_id).await.unwrap();
        assert_eq!(extremities(client).await, e3, "nothing left to resolve");
    }
}

/// A commit that adds a device of a user who is neither invited nor joined
/// is refused: the member that receives it stays on its epoch.
#[async_test]
async fn test_a_commit_adding_a_device_the_room_does_not_want_is_refused() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, _) = joined_pair_with(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().top_up_key_packages().await.unwrap();

    // Bob adds carl, whom nobody invited: alice refuses the commit and stays
    // where she was, and does not hold bob's branch.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    let carls_device = bob
        .encryption()
        .get_device(carl.user_id().unwrap(), carl.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    bob.photon().commit_add_for_testing(&room_id, &carls_device).await.unwrap();
    assert_eq!(bobs_group(&bob, &room_id).await, Some(2));
    drop(traffic);
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(group(&alice, &room_id).await, (1, both));
    assert_eq!(alice.photon().extremities_for_testing(&room_id).await.len(), 1);
}

/// A commit adding a leaf that the named device did not sign for is refused,
/// whether the device is one the room wants or one already in the group.
#[async_test]
async fn test_a_leaf_not_bound_to_its_device_is_refused() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, _) = joined_pair_with(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    // Carl is invited, so his device is wanted, but he published no
    // KeyPackage, so nobody can add him honestly.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    drop(traffic);
    relay(&server, &queue, &bob).await;
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(group(&alice, &room_id).await, (1, both.clone()));

    // Bob plants a leaf in carl's name under his own MLS key, with his own
    // device's signature: carl's device never vouched for it, so alice
    // refuses the commit.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    let carls_device = bob
        .encryption()
        .get_device(carl.user_id().unwrap(), carl.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    bob.photon().commit_forged_add_for_testing(&room_id, &carls_device).await.unwrap();
    drop(traffic);
    let refusals = alice.photon().refusals_for_testing();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(alice.photon().refusals_for_testing(), refusals + 1);
    assert_eq!(group(&alice, &room_id).await, (1, both.clone()));

    // A second leaf for a device already in the tree is refused too, even
    // though alice's device is wanted.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    let alices_device = bob
        .encryption()
        .get_device(alice.user_id().unwrap(), alice.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    bob.photon().commit_forged_add_for_testing(&room_id, &alices_device).await.unwrap();
    drop(traffic);
    // The commit, and a Welcome to alice's device for the planted leaf,
    // whose tree carries the unbound leaf in carl's name: dropped too.
    assert_eq!(relay(&server, &queue, &alice).await, 2);
    assert_eq!(alice.photon().refusals_for_testing(), refusals + 2);
    assert_eq!(group(&alice, &room_id).await, (1, both));
}

/// A joiner that cannot fetch the device keys of an existing member (its
/// server is unreachable) still accepts the Welcome and joins the group.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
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
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    drop(traffic);
    relay(&server, &queue, &carl).await;
    let mut all = vec![device(&alice), device(&bob), device(&carl)];
    all.sort();
    assert_eq!(group(&carl, &room_id).await.1, all);
}

/// When the arbiter's latest ruling names a commit the members refused, the
/// next commit resolves it away: the arbiter accepts that commit although it
/// is not built on its head, and the refused commit's author follows.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_refused_commit_at_the_arbiters_head_is_resolved_away() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, _) = joined_pair_with(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().top_up_key_packages().await.unwrap();
    // Alice resolves what she refused as soon as she has refused it.
    alice.photon().set_commit_delay_ms(0);

    // Bob adds carl, whom nobody invited. The arbiter cannot tell and makes
    // bob's commit its head; alice refuses it.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    let carls_device = bob
        .encryption()
        .get_device(carl.user_id().unwrap(), carl.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    bob.photon().commit_add_for_testing(&room_id, &carls_device).await.unwrap();
    drop(traffic);
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(group(&alice, &room_id).await.0, 1);

    // Alice's next commit names bob's as resolved: the arbiter accepts it
    // off its head, and bob, who holds that epoch, moves to alice's.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    drop(traffic);
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    let extremities = alice.photon().extremities_for_testing(&room_id).await;
    assert_eq!(extremities.len(), 1);
    assert_eq!(bob.photon().extremities_for_testing(&room_id).await, extremities);
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(group(&alice, &room_id).await, (2, both.clone()));
    assert_eq!(group(&bob, &room_id).await, (2, both));
}

/// A refused branch two commits deep is still readable by the member that
/// refused it, and one commit resolves both of its epochs away.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_refused_branch_two_deep_is_resolved_and_readable() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, _) = joined_pair_with(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().top_up_key_packages().await.unwrap();
    alice.photon().set_commit_delay_ms(0);
    let bob_room = bob.get_room(&room_id).unwrap();

    // Bob adds carl, whom nobody invited, then rotates on top of that and
    // chats: the arbiter's head is two commits deep into a branch alice
    // refused. She keeps both epochs, marked as refused, so that she can
    // still read what was sent in them.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    let carls_device = bob
        .encryption()
        .get_device(carl.user_id().unwrap(), carl.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    bob.photon().commit_add_for_testing(&room_id, &carls_device).await.unwrap();
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    assert_eq!(bobs_group(&bob, &room_id).await, Some(3));
    bob_room.send(RoomMessageEventContent::text_plain("from the dead branch")).await.unwrap();
    drop(traffic);
    assert_eq!(relay(&server, &queue, &alice).await, 3); // two commits and a message
    assert_eq!(group(&alice, &room_id).await.0, 1);
    assert_eq!(alice.photon().refusals_for_testing(), 2);
    assert_eq!(alice.photon().extremities_for_testing(&room_id).await.len(), 1);
    assert_eq!(timeline_bodies(&alice, &room_id).await, ["from the dead branch"]);

    // Alice's next commit resolves both, MACed under the head's key (which
    // she derived by staging bob's second commit): the arbiter takes it,
    // and bob moves to her. Bob's next commit on her epoch is accepted,
    // which it would not be had the arbiter's head stayed on his branch.
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    drop(traffic);
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    let extremities = alice.photon().extremities_for_testing(&room_id).await;
    assert_eq!(extremities.len(), 1);
    assert_eq!(bob.photon().extremities_for_testing(&room_id).await, extremities);
    assert_eq!(group(&alice, &room_id).await.0, 2);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    drop(traffic);
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(group(&alice, &room_id).await.0, 3);
}

/// A member cut off from the arbiter commits anyway and forks the group.
/// Once the arbiter is reachable again the fork is resolved onto the branch
/// the arbiter ruled canonical, and traffic continues.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_fork_from_a_netsplit_is_resolved_on_the_canonical_branch() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let cut = arbiter.cut;
    let bob_room = bob.get_room(&room_id).unwrap();
    let extremities =
        async |client: &Client| client.photon().extremities_for_testing(&room_id).await;

    // Bob cannot reach the arbiter: he commits anyway, concurrently with
    // alice, whose commit the arbiter accepted.
    cut.lock().unwrap().push(bob.user_id().unwrap().to_owned());
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    drop(traffic);
    let (e2a, e2b) = (extremities(&alice).await, extremities(&bob).await);
    assert_ne!(e2a, e2b);
    // The author of the lowest extremity will resolve, possibly as soon as
    // it sees the fork: capture its traffic from here.
    let (resolver, other) = if e2a[0] < e2b[0] { (&alice, &bob) } else { (&bob, &alice) };
    let traffic = server
        .capture_put_to_device_traffic_from(&[resolver.user_id().unwrap()], queue.clone())
        .await;
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert_eq!(relay(&server, &queue, &alice).await, 1);

    // The netsplit heals and the resolver resolves. Alice's branch is the
    // arbiter's head: a resolution built on bob's is rejected and redone on
    // alice's, unless bob resolved while cut off, in which case the arbiter
    // learns of it when it is next asked.
    cut.lock().unwrap().clear();
    resolver.photon().reconcile(&room_id).await.unwrap();
    drop(traffic);
    let e3 = extremities(resolver).await;
    assert_eq!(e3.len(), 1);
    assert!(relay(&server, &queue, other).await >= 1);
    other.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(extremities(other).await, e3);
    assert_eq!(group(&alice, &room_id).await.0, 3);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(3));
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob_room.send(RoomMessageEventContent::text_plain("healed")).await.unwrap();
    drop(traffic);
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    assert_eq!(timeline_bodies(&alice, &room_id).await.last().unwrap(), "healed");
}

/// Two members each commit while cut off from the other, and each retires
/// the epoch they shared before the other's commit arrives (a split longer
/// than the retirement window). Neither can apply the other's commit, so no
/// commit closes the fork; events still cross by repair
/// (`docs/boson/KNOWN_ISSUES.md`).
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_split_longer_than_retirement_is_not_closed() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let cut = arbiter.cut;
    let bob_room = bob.get_room(&room_id).unwrap();
    let extremities =
        async |client: &Client| client.photon().extremities_for_testing(&room_id).await;
    let both = [alice.user_id().unwrap(), bob.user_id().unwrap()];

    cut.lock().unwrap().push(bob.user_id().unwrap().to_owned());
    let traffic = server.capture_put_to_device_traffic_from(&both, queue.clone()).await;
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    // Each retires the shared base before hearing from the other.
    alice.photon().set_retire_ms(0);
    bob.photon().set_retire_ms(0);
    let (a, b) = (extremities(&alice).await, extremities(&bob).await);
    assert_ne!(a, b);

    // The split heals: everything is delivered and both reconcile, again
    // and again.
    cut.lock().unwrap().clear();
    alice.photon().set_commit_delay_ms(0);
    bob.photon().set_commit_delay_ms(0);
    for _ in 0..4 {
        relay(&server, &queue, &bob).await;
        relay(&server, &queue, &alice).await;
        for client in [&alice, &bob] {
            client.photon().reconcile(&room_id).await.unwrap();
            client.photon().resync().await.unwrap();
        }
    }
    bob_room.send(RoomMessageEventContent::text_plain("after")).await.unwrap();
    for _ in 0..4 {
        relay(&server, &queue, &alice).await;
        relay(&server, &queue, &bob).await;
    }
    drop(traffic);
    assert_eq!(timeline_bodies(&alice, &room_id).await, ["after"]);
    assert_eq!(extremities(&alice).await, a);
    assert_eq!(extremities(&bob).await, b);
}

/// As in a plain photon room, an event whose parents were lost is held back
/// until the parents have been requested from the sender and received.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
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
    // Bob asks alice for the parents (over Olm, as in a plain photon room).
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    assert!(timeline_bodies(&bob, &room_id).await.is_empty());
    drop(traffic);
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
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
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    let event_id =
        alice_room.send(RoomMessageEventContent::text_plain("hi")).await.unwrap().response.event_id;
    relay(&server, &queue, &bob).await;
    drop(traffic);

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
    let read = alice_room
        .load_user_receipt(ReceiptType::Read, &ReceiptThread::Unthreaded, bob.user_id().unwrap())
        .await
        .unwrap()
        .map(|(id, _)| id);
    assert_eq!(read, Some(event_id));
}

/// A commit and a Welcome too large to send inline are uploaded to the media
/// repository as encrypted files, and the recipient fetches and applies
/// them.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_an_oversized_commit_and_welcome_travel_as_encrypted_media() {
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path, path_regex},
    };

    let server = MatrixMockServer::new().await;
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        client.photon().set_require_cross_signed_devices(false);
        // These rooms name the mock arbiter (a room names none by default).
        client.photon().set_arbiter_rooms(true);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    bob.photon().top_up_key_packages().await.unwrap();
    // A media repo, and an arbiter that inlines nothing: the commit is too
    // big for its event, and the Welcome for its message.
    server.mock_authenticated_media_config().ok_default().mount().await;
    let blobs: Arc<Mutex<Vec<Vec<u8>>>> = Default::default();
    let uploaded = blobs.clone();
    Mock::given(method("POST"))
        .and(path("/_matrix/media/v3/upload"))
        .respond_with(move |request: &wiremock::Request| {
            let mut blobs = uploaded.lock().unwrap();
            blobs.push(request.body.clone());
            let uri = format!("mxc://example.org/blob{}", blobs.len() - 1);
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "content_uri": uri }))
        })
        .expect(3)
        .mount(server.server())
        .await;
    let stored = blobs.clone();
    Mock::given(method("GET"))
        .and(path_regex("/download/example.org/blob"))
        .respond_with(move |request: &wiremock::Request| {
            let index: usize = request.url.path().rsplit("blob").next().unwrap().parse().unwrap();
            ResponseTemplate::new(200).set_body_bytes(stored.lock().unwrap()[index].clone())
        })
        .expect(3..)
        .mount(server.server())
        .await;
    alice.photon().set_inline_limit_for_testing(64);

    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let _traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    let room_id = alice.photon().create_room(Some("big")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(blobs.lock().unwrap().len(), 2, "the commit and the welcome went to the media repo");

    relay(&server, &queue, &bob).await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(1));
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);

    // And a commit bob has to fetch to apply.
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    relay(&server, &queue, &bob).await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(2));
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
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
        // These rooms name the mock arbiter (a room names none by default).
        client.photon().set_arbiter_rooms(true);
    }
    // Alice (the lowest leaf) commits in these tests; bob never gets to.
    bob.photon().set_commit_delay_ms(u64::MAX / 2);
    alice.photon().top_up_key_packages().await.unwrap();
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;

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

/// Retiring past epochs deletes their HPKE private keys but keeps the
/// current leaf's, so later commits and messages still decrypt.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_retired_epoch_takes_its_leaf_key_with_it() {
    let server = MatrixMockServer::new().await;
    let queue: Arc<Mutex<PendingToDeviceMessages>> = Default::default();
    let (alice, bob, room_id) = joined_pair(&server, &queue).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_room = bob.get_room(&room_id).unwrap();
    let keys =
        async |client: &Client| client.photon().encryption_key_pair_count_for_testing().await;

    // Every commit path alice wrote is still in her key index, and a
    // rotation adds another.
    let before = keys(&alice).await;
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    drop(traffic);
    assert!(keys(&alice).await > before);
    assert_eq!(relay(&server, &queue, &bob).await, 1);

    // Retiring the epochs she left (on the next use of the store) leaves
    // her current leaf's key alone.
    alice.photon().set_retire_ms(0);
    assert_eq!(alice.photon().extremities_for_testing(&room_id).await.len(), 1);
    assert_eq!(keys(&alice).await, 1);

    // Which is the one bob's commit encrypts to, and her ratchets still run.
    let traffic =
        server.capture_put_to_device_traffic_from(&[bob.user_id().unwrap()], queue.clone()).await;
    bob_room.send(RoomMessageEventContent::text_plain("before")).await.unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    bob.photon().set_commit_delay_ms(0);
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    assert_eq!(relay(&server, &queue, &alice).await, 1);
    drop(traffic);
    assert_eq!(group(&alice, &room_id).await.0, bobs_group(&bob, &room_id).await.unwrap());
    let traffic =
        server.capture_put_to_device_traffic_from(&[alice.user_id().unwrap()], queue.clone()).await;
    alice_room.send(RoomMessageEventContent::text_plain("after")).await.unwrap();
    assert_eq!(relay(&server, &queue, &bob).await, 1);
    drop(traffic);
    assert_eq!(timeline_bodies(&bob, &room_id).await, ["before", "after"]);
}
