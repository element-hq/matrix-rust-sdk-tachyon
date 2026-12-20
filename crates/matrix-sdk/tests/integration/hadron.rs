//! Hadron rooms with one leaf per device: a device adds itself to a room's
//! group by an MLS external commit, and a user's rooms are saved in account
//! data for their other devices to take up (`docs/hadron/DESIGN.md` §5 and
//! §7).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use matrix_sdk::{
    Client, RoomState,
    photon::{fermion::arbiter::COMMIT_TYPE, identity::is_member_key},
    room::power_levels::RoomPowerLevelChanges,
    ruma::{OwnedRoomId, events::room::message::RoomMessageEventContent, int, user_id},
    test_utils::mocks::{MatrixMockServer, encryption::PendingToDeviceMessages},
};
use matrix_sdk_test::async_test;
use wiremock::{Mock, Request, ResponseTemplate, matchers::path_regex};

use crate::fermion::{device, group, hold, relay, release};

type Queue = Arc<Mutex<PendingToDeviceMessages>>;

/// Alice and bob on a mock homeserver that stores their account data and
/// holds their to-device traffic in `queue` until a test relays it.
pub(crate) async fn pair(server: &MatrixMockServer, queue: &Queue) -> (Client, Client) {
    let (alice, bob, _) = pair_and_arbiter(server, queue).await;
    (alice, bob)
}

/// [`pair`], also returning the mock arbiter.
pub(crate) async fn pair_and_arbiter(
    server: &MatrixMockServer,
    queue: &Queue,
) -> (Client, Client, matrix_sdk::test_utils::mocks::encryption::MockArbiter) {
    server.mock_fermion_key_packages().await;
    let arbiter = server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    for client in [&alice, &bob] {
        set_up(client).await;
    }
    // Capture carl's traffic too, for the tests that add him.
    let carl = user_id!("@carlg:example.org");
    let senders = [alice.user_id().unwrap(), bob.user_id().unwrap(), carl];
    // Leak the guard so that the capture lasts for the whole test.
    std::mem::forget(server.capture_put_to_device_traffic_from(&senders, queue.clone()).await);
    let stored: Arc<Mutex<HashMap<String, serde_json::Value>>> = Default::default();
    Mock::given(path_regex(
        r"^/_matrix/client/v3/user/.*/account_data/(org\.matrix\.experimental\.hadron|m\.secret_storage|m\.cross_signing|m\.megolm_backup)",
    ))
    .respond_with(move |request: &Request| {
        let mut stored = stored.lock().unwrap();
        let key = request.url.path().to_owned();
        if request.method.as_str() == "PUT" {
            stored.insert(key, request.body_json().unwrap());
            return ResponseTemplate::new(200).set_body_json(serde_json::json!({}));
        }
        match stored.get(&key) {
            Some(content) => ResponseTemplate::new(200).set_body_json(content),
            None => ResponseTemplate::new(404)
                .set_body_json(serde_json::json!({"errcode": "M_NOT_FOUND", "error": "none"})),
        }
    })
    .mount(server.server())
    .await;
    (alice, bob, arbiter)
}

/// Configure `client` for these tests and give it a cross-signing
/// identity, so that rooms name their members by member key and every event
/// is signed. (`fermion.rs` covers rooms that name members by user id.)
pub(crate) async fn set_up(client: &Client) {
    tune(client);
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    assert!(is_member_key(&client.photon().member_id().await.unwrap()));
}

/// Test settings: accept devices that are not cross-signed, commit without
/// delay, and save rooms under a fixed key.
pub(crate) fn tune(client: &Client) {
    client.photon().set_require_cross_signed_devices(false);
    client.photon().set_commit_delay_ms(0);
    client.photon().set_snapshot_key_for_testing(vec![7; 32]);
}

/// Relay until nobody has anything queued.
pub(crate) async fn settle(server: &MatrixMockServer, queue: &Queue, clients: &[&Client]) {
    for _ in 0..20 {
        let mut moved = 0;
        for client in clients {
            moved += relay(server, queue, client).await;
        }
        if moved == 0 {
            return;
        }
    }
    panic!("the clients never went quiet");
}

/// How many commit events `client` holds for the room.
pub(crate) async fn commits(client: &Client, room_id: &OwnedRoomId) -> usize {
    client
        .photon()
        .with_dag_for_testing(room_id, |dag| {
            dag.linearize().unwrap().iter().filter(|p| p.wire.event_type == COMMIT_TYPE).count()
        })
        .await
}

/// The bodies of the messages in `client`'s copy of the room's DAG, in
/// order.
pub(crate) async fn bodies(client: &Client, room_id: &OwnedRoomId) -> Vec<String> {
    client
        .photon()
        .with_dag_for_testing(room_id, |dag| {
            dag.linearize()
                .unwrap()
                .iter()
                .filter(|p| p.wire.event_type == "m.room.message")
                .filter_map(|p| {
                    let value: serde_json::Value =
                        serde_json::from_str(p.wire.content.get()).ok()?;
                    value["body"].as_str().map(ToOwned::to_owned)
                })
                .collect()
        })
        .await
}

/// Whether `client` is an active member of the room's group.
pub(crate) async fn in_group(client: &Client, room_id: &OwnedRoomId) -> bool {
    client.photon().with_group_for_testing(room_id, |g| g.is_active()).await.unwrap_or(false)
}

/// Alice and bob, both joined to a room alice created, with nothing left
/// in flight.
async fn joined(server: &MatrixMockServer, queue: &Queue) -> (Client, Client, OwnedRoomId) {
    let (alice, bob) = pair(server, queue).await;
    let room_id = alice.photon().create_room(Some("hadron")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    settle(server, queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(server, queue, &[&alice, &bob]).await;
    (alice, bob, room_id)
}

/// Inviting a user adds nothing to the group. The invitee joins by an
/// external commit of its own, without the inviter being online, and the
/// inviter applies that commit when it next syncs.
#[async_test]
async fn test_an_invitee_adds_itself_with_the_inviter_gone() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;

    // Inviting adds nobody: the group stays alice's alone.
    let room_id = alice.photon().create_room(Some("hadron")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await, (0, vec![device(&alice)]));
    assert_eq!(commits(&alice, &room_id).await, 0);

    // Bob receives the invite bundle and joins with no further message to
    // or from alice: his own external commit adds him to the group.
    relay(&server, &queue, &bob).await;
    let bob_room = bob.get_room(&room_id).unwrap();
    assert_eq!(bob_room.state(), RoomState::Invited);
    assert!(!in_group(&bob, &room_id).await);
    bob_room.join().await.unwrap();
    assert_eq!(bob_room.state(), RoomState::Joined);
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(group(&bob, &room_id).await, (1, both.clone()));

    // Alice then receives his join and his commit.
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&alice, &room_id).await, (1, both));
    assert_eq!(commits(&alice, &room_id).await, 1);
    assert_eq!(alice.photon().refusals_for_testing(), 0);

    // And they read each other.
    alice_room.send(RoomMessageEventContent::text_plain("hello bob")).await.unwrap();
    bob_room.send(RoomMessageEventContent::text_plain("hello alice")).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    for client in [&alice, &bob] {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["hello alice", "hello bob"]);
    }
}

/// A user's new device restores their rooms from account data alone and
/// adds itself to each room's group by external commit. Throughout, the
/// homeserver never sees the room id.
#[async_test]
async fn test_a_new_device_takes_up_its_rooms_from_account_data() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    bob.photon().save_snapshots().await.unwrap();

    // Bob logs in elsewhere. Nobody is told, nothing is relayed: the new
    // device has the room, and is in its group, from account data alone.
    let bob2 = server.set_up_new_device_for_encryption(&bob, "B0B2".into(), vec![&alice]).await;
    tune(&bob2);
    // The new device is verified: it holds bob's cross-signing keys, which
    // it needs in order to sign events as him.
    let keys = bob
        .olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .export_cross_signing_keys()
        .await
        .unwrap()
        .unwrap();
    bob2.encryption().request_user_identity(bob.user_id().unwrap()).await.unwrap();
    bob2.olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .import_cross_signing_keys(keys)
        .await
        .unwrap();
    assert_eq!(bob2.photon().member_id().await.unwrap(), bob.photon().member_id().await.unwrap());
    assert!(bob2.get_room(&room_id).is_none());
    lose_all(&queue);
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 1);
    let bob2_room = bob2.get_room(&room_id).expect("restored");
    assert_eq!(bob2_room.state(), RoomState::Joined);
    assert_eq!(bob2_room.name().as_deref(), Some("hadron"));
    let mut all = vec![device(&alice), device(&bob), device(&bob2)];
    all.sort();
    assert_eq!(group(&bob2, &room_id).await, (2, all.clone()));
    // Restoring again finds nothing new.
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 0);

    // The other devices apply its commit when they next sync.
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    assert_eq!(group(&alice, &room_id).await, (2, all.clone()));
    assert_eq!(group(&bob, &room_id).await, (2, all));
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    alice
        .get_room(&room_id)
        .unwrap()
        .send(RoomMessageEventContent::text_plain("to all three"))
        .await
        .unwrap();
    bob2_room.send(RoomMessageEventContent::text_plain("from the new one")).await.unwrap();
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    for client in [&alice, &bob, &bob2] {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["from the new one", "to all three"]);
    }

    // Through all of that (invite, joins, account data, commits, messages)
    // the server was never shown the room's id, in a path or in a body.
    let name = room_id.as_str().trim_start_matches('!');
    let requests = server.server().received_requests().await.unwrap();
    assert!(requests.len() > 20);
    for request in requests {
        let shown = format!("{} {}", request.url, String::from_utf8_lossy(&request.body));
        assert!(!shown.contains(name), "the server saw the room id: {:.300}", shown);
    }
}

/// A joiner whose ticket (the GroupInfo in its invite) is for an epoch that
/// no member holds any more joins to no effect. It learns from heads
/// announcements that it is not in the group, asks a member for a fresh
/// ticket and joins again.
#[async_test]
async fn test_a_joiner_on_a_stale_ticket_asks_for_a_fresh_one() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    // Alice discards each epoch as soon as she leaves it.
    alice.photon().set_retire_ms(0);
    let room_id = alice.photon().create_room(Some("hadron")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;

    // The group advances before bob joins, so the ticket in his invite
    // (the GroupInfo he joins on) is for an epoch nobody holds any more.
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 2);
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&alice, &room_id).await, (2, vec![device(&alice)]), "nothing to apply it to");
    assert!(group(&bob, &room_id).await != group(&alice, &room_id).await);

    // Heads announcements show bob that the group is at an epoch he
    // cannot reach. He asks alice for a fresh ticket and joins again.
    for _ in 0..3 {
        alice.photon().resync().await.unwrap();
        settle(&server, &queue, &[&alice, &bob]).await;
    }
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(group(&alice, &room_id).await, (3, both.clone()));
    assert_eq!(group(&bob, &room_id).await, (3, both));
    bob.get_room(&room_id)
        .unwrap()
        .send(RoomMessageEventContent::text_plain("made it"))
        .await
        .unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&alice, &room_id).await, ["made it"]);
}

/// A member that tries to rejoin on a ticket whose GroupInfo is corrupt
/// keeps the group state it already holds.
#[async_test]
async fn test_a_bad_ticket_does_not_cost_the_group_held() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("hadron")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let held = group(&bob, &room_id).await;

    bob.photon().rejoin_on_a_bad_ticket_for_testing(&alice, &room_id).await;
    assert_eq!(group(&bob, &room_id).await, held);
    let text = RoomMessageEventContent::text_plain("still here");
    bob.get_room(&room_id).unwrap().send(text).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&alice, &room_id).await, ["still here"]);
}

/// Whoever is on an epoch seals the room's state where the others on it
/// do, however they came there: the seal is in the group's context, which
/// a joiner takes with the GroupInfo. (An invitee holds no commit from
/// before it joined, so it could not seal at one a ticket named.)
#[async_test]
async fn test_a_joiner_seals_the_room_where_the_members_do() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("hadron")).await.unwrap();
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    let sealed = alice.photon().seal_for_testing(&room_id).await;
    assert!(sealed.is_some(), "a member's commit seals the room");

    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
    assert_eq!(alice.photon().seal_for_testing(&room_id).await, sealed, "a join moves no seal");
    assert_eq!(bob.photon().seal_for_testing(&room_id).await, sealed);

    // And the next commit moves it for both.
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let moved = alice.photon().seal_for_testing(&room_id).await;
    assert_ne!(moved, sealed);
    assert_eq!(bob.photon().seal_for_testing(&room_id).await, moved);
}

/// A member's commit that names, for the seal, anything but its event's
/// state heads is refused and moves no seal; the room is mended by the
/// commits that follow.
#[async_test]
async fn test_a_commit_that_misnames_the_seal_is_refused() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let sealed = bob.photon().seal_for_testing(&room_id).await;
    assert!(sealed.is_some());
    let refused = bob.photon().refusals_for_testing();

    alice.photon().misseal_for_testing(true);
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    alice.photon().misseal_for_testing(false);
    settle(&server, &queue, &[&alice, &bob]).await;
    assert!(bob.photon().refusals_for_testing() > refused, "bob took the commit");
    assert_eq!(bob.photon().seal_for_testing(&room_id).await, sealed);
    assert_eq!(alice.photon().seal_for_testing(&room_id).await, sealed);

    for _ in 0..5 {
        alice.photon().resync().await.unwrap();
        bob.photon().resync().await.unwrap();
        settle(&server, &queue, &[&alice, &bob]).await;
    }
    println!("alice {:?}, bob {:?}", group(&alice, &room_id).await, group(&bob, &room_id).await);
    assert_eq!(group(&alice, &room_id).await, group(&bob, &room_id).await);
    // No state was sent meanwhile, so the heads are those sealed before.
    assert_eq!(alice.photon().seal_for_testing(&room_id).await, sealed);
    assert_eq!(bob.photon().seal_for_testing(&room_id).await, sealed);
    let text = RoomMessageEventContent::text_plain("mended");
    bob.get_room(&room_id).unwrap().send(text).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&alice, &room_id).await, ["mended"]);
}

/// Invitees who all join at once, each by an external commit on the same
/// epoch, end up in one group. No joiner holds that epoch, so none can read
/// the others' commits; the inviter does, and brings them onto one branch.
#[async_test]
async fn test_invitees_who_join_at_once_end_up_in_one_group() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    let all = [&alice, &bob, &carl];
    // Alice needs their KeyPackages to add them to her branch.
    for client in all {
        client.photon().top_up_key_packages().await.unwrap();
    }

    let room_id = alice.photon().create_room(Some("hadron")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    // Bob's invite bundle is made before carl is invited, and carl's
    // invite is sent in an epoch bob never holds: bob first learns of carl
    // from alice's Welcome.
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &carl).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    carl.get_room(&room_id).unwrap().join().await.unwrap();

    settle(&server, &queue, &all).await;
    for client in all {
        client.photon().reconcile(&room_id).await.unwrap();
        settle(&server, &queue, &all).await;
    }
    let mut devices = vec![device(&alice), device(&bob), device(&carl)];
    devices.sort();
    let (epoch, members) = group(&alice, &room_id).await;
    assert_eq!(members, devices);
    for client in [&bob, &carl] {
        assert_eq!(group(client, &room_id).await, (epoch, devices.clone()));
    }

    for (client, text) in [(&alice, "from alice"), (&bob, "from bob"), (&carl, "from carl")] {
        let content = RoomMessageEventContent::text_plain(text);
        client.get_room(&room_id).unwrap().send(content).await.unwrap();
    }
    settle(&server, &queue, &all).await;
    for client in all {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["from alice", "from bob", "from carl"]);
    }
}

/// A joiner that added itself by external commit, and is then welcomed by a
/// member who had not yet seen that commit, follows the member's branch. It
/// does not treat its own epoch as a rival branch of a fork and commit on
/// it.
#[async_test]
async fn test_a_joiner_welcomed_before_its_commit_lands_does_not_rival_the_welcome() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    let all = [&alice, &bob, &carl];
    for client in all {
        client.photon().top_up_key_packages().await.unwrap();
    }

    let room_id = alice.photon().create_room(Some("hadron")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    relay(&server, &queue, &carl).await;

    // Both add themselves on the invite's epoch; alice hears bob's commit
    // and adds carl before carl's reaches her.
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    relay(&server, &queue, &alice).await;
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    let carls_device = alice
        .encryption()
        .get_device(carl.user_id().unwrap(), carl.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    // The arbiter has carl's commit, so alice waits a delay for it first;
    // the second try is that delay run out.
    alice.photon().commit_add_for_testing(&room_id, &carls_device).await.unwrap();
    alice.photon().commit_add_for_testing(&room_id, &carls_device).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 2);
    relay(&server, &queue, &carl).await;

    // Carl is on alice's branch and has nothing to commit: he does not
    // count his own epoch as a branch of a fork.
    let (epoch, _) = group(&alice, &room_id).await;
    assert_eq!(group(&carl, &room_id).await.0, epoch);
    let before = commits(&carl, &room_id).await;
    carl.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    assert_eq!(commits(&carl, &room_id).await, before);

    settle(&server, &queue, &all).await;
    for client in all {
        client.photon().reconcile(&room_id).await.unwrap();
        settle(&server, &queue, &all).await;
    }
    let mut devices = vec![device(&alice), device(&bob), device(&carl)];
    devices.sort();
    let (epoch, members) = group(&alice, &room_id).await;
    assert_eq!(members, devices);
    for client in [&bob, &carl] {
        assert_eq!(group(client, &room_id).await, (epoch, devices.clone()));
    }
}

/// A commit that removes a kicked user's devices is not refused by members
/// who also hold a concurrent invite of that user, in whose state the
/// user is invited. A commit seals the room's state as its
/// committer saw it, where the user is out, and is judged against that
/// state.
#[async_test]
async fn test_a_removal_that_crossed_an_invite_is_not_refused() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    carl.photon().top_up_key_packages().await.unwrap();
    let all = [&alice, &bob, &carl];
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &all).await;
    // Put carl's device in the group while he is only invited.
    let carls_device = alice
        .encryption()
        .get_device(carl.user_id().unwrap(), carl.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    alice.photon().commit_add_for_testing(&room_id, &carls_device).await.unwrap();
    settle(&server, &queue, &all).await;
    assert_eq!(group(&bob, &room_id).await.1.len(), 3);

    // Alice takes the invite back and commits the device out; bob, who has
    // not heard, invites carl again.
    bob.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice_room.kick_user(carl.user_id().unwrap(), None).await.unwrap();
    for _ in 0..2 {
        alice.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    }
    let (epoch, members) = group(&alice, &room_id).await;
    assert_eq!(members.len(), 2, "alice removed carl's device");
    relay(&server, &queue, &bob).await;
    assert_eq!(bob.photon().refusals_for_testing(), 0);
    assert_eq!(group(&bob, &room_id).await.0, epoch);
}

/// A kick and a re-invite cross a join: alice
/// takes carl's invite back, bob (who has heard) invites him again, and
/// carl, who has heard of neither, joins and adds
/// himself. Alice receives his join and commit before bob's invite: to
/// her carl is out, and she refuses the commit. Then the invite arrives
/// and carl is in the room, on an epoch bob followed and alice holds
/// only to read. Nobody has a difference to commit.
///
/// Alice hears at a heads exchange that bob is on the epoch she refused
/// and mends as for a fork; carl, whose ticket's epoch she built on,
/// asks for a ticket again. Returns whether the three ended on one
/// epoch (they never did before: alice stayed an epoch behind).
async fn kick_and_re_invite_cross() -> bool {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    carl.photon().top_up_key_packages().await.unwrap();
    let all = [&alice, &bob, &carl];
    for client in all {
        client.photon().set_commit_delay_ms(u64::MAX / 2);
    }
    let hold = |client: &Client| queue.lock().unwrap().remove(client.user_id().unwrap());
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &all).await;

    alice_room.kick_user(carl.user_id().unwrap(), None).await.unwrap();
    let kick = hold(&carl);
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    let invite = hold(&alice).expect("bob's invite, to alice");
    let invited = hold(&carl);

    carl.get_room(&room_id).unwrap().join().await.unwrap();
    relay(&server, &queue, &alice).await;
    relay(&server, &queue, &bob).await;
    println!(
        "alice refused {}, alice {:?}, bob {:?}, carl {:?}",
        alice.photon().refusals_for_testing(),
        group(&alice, &room_id).await,
        group(&bob, &room_id).await,
        group(&carl, &room_id).await
    );
    assert!(alice.photon().refusals_for_testing() > 0, "alice took carl's commit");
    assert_eq!(group(&bob, &room_id).await, group(&carl, &room_id).await);

    // The invite reaches alice, and everything else everyone.
    queue.lock().unwrap().insert(alice.user_id().unwrap().to_owned(), invite);
    relay(&server, &queue, &alice).await;
    for late in [kick, invited].into_iter().flatten() {
        queue.lock().unwrap().insert(carl.user_id().unwrap().to_owned(), late);
        relay(&server, &queue, &carl).await;
    }
    settle(&server, &queue, &all).await;
    for client in all {
        client.photon().set_commit_delay_ms(0);
    }
    for round in 0..10 {
        let groups = [
            group(&alice, &room_id).await,
            group(&bob, &room_id).await,
            group(&carl, &room_id).await,
        ];
        println!("round {round}: {groups:?}");
        if groups[0] == groups[1] && groups[1] == groups[2] && groups[0].1.len() == 3 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        for client in all {
            client.photon().resync().await.unwrap();
        }
        settle(&server, &queue, &all).await;
    }
    false
}

#[async_test]
async fn test_a_kick_and_a_re_invite_that_cross_are_mended() {
    assert!(kick_and_re_invite_cross().await);
}

/// The ancestry of the commit that a Welcome carries is added to the
/// joiner's DAG before the Welcome's tree is validated, although the joiner
/// did not ask for those events. Otherwise the joiner would validate the
/// tree against the room's state as of its invite, and drop a Welcome whose
/// tree reflects later membership changes.
#[async_test]
async fn test_a_welcomes_history_is_taken_in() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    carl.photon().top_up_key_packages().await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &[&alice, &bob, &carl]).await;

    // The room moves on after the invite: bob is kicked and committed out.
    alice_room.kick_user(bob.user_id().unwrap(), None).await.unwrap();
    for _ in 0..2 {
        alice.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    }
    assert_eq!(group(&alice, &room_id).await.1.len(), 1);
    let carls_device = alice
        .encryption()
        .get_device(carl.user_id().unwrap(), carl.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    alice.photon().commit_add_for_testing(&room_id, &carls_device).await.unwrap();
    relay(&server, &queue, &carl).await;

    // Carl is in, and knows of the kick.
    assert_eq!(group(&carl, &room_id).await, group(&alice, &room_id).await);
    let mut memberships = Vec::new();
    for client in [&alice, &carl] {
        memberships.push(
            client
                .photon()
                .with_dag_for_testing(&room_id, |dag| {
                    let all = dag.linearize().unwrap();
                    all.iter().filter(|p| p.wire.event_type == "m.room.member").count()
                })
                .await,
        );
    }
    assert_eq!(memberships[1], memberships[0]);
}

/// A leaver's device is removed by one commit. Every member sees that the
/// device must go; the commit delay staggers them by leaf, so the lowest
/// leaf removes it and the rest find nothing left to do. With no delay (as
/// most tests here run) all would commit at once and fork.
#[async_test]
async fn test_a_leavers_device_is_removed_by_one_commit() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    let all = [&alice, &bob, &carl];
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &all).await;
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &all).await;
    assert_eq!(group(&bob, &room_id).await.1.len(), 3);

    for client in [&alice, &bob] {
        client.photon().set_commit_delay_ms(2000);
    }
    let before = commits(&alice, &room_id).await;
    carl.get_room(&room_id).unwrap().leave().await.unwrap();
    // Wait long enough that bob would have committed too, had alice's
    // commit not reached him first.
    for _ in 0..12 {
        settle(&server, &queue, &[&alice, &bob]).await;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let (epoch, members) = group(&alice, &room_id).await;
    assert_eq!(members.len(), 2);
    assert_eq!(group(&bob, &room_id).await, (epoch, members));
    assert_eq!(commits(&alice, &room_id).await, before + 1);
    assert_eq!(commits(&bob, &room_id).await, before + 1);
}

/// Power levels that the application sets by user id are stored in the room
/// under the user's member key, which is how the room names its members,
/// and read back by user id.
#[async_test]
async fn test_power_levels_set_by_address_apply_to_the_member_key() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    let bobs_address = bob.user_id().unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.update_power_levels(vec![(bobs_address, int!(50))]).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    let bobs_key = bob.photon().member_id().await.unwrap();
    for client in [&alice, &bob] {
        let users = client
            .photon()
            .with_dag_for_testing(&room_id, |dag| {
                let state = dag.current_state().unwrap();
                let id = &state[&("m.room.power_levels".to_owned(), String::new())];
                let content = dag.get(id).unwrap().unwrap().wire.content.get().to_owned();
                serde_json::from_str::<serde_json::Value>(&content).unwrap()["users"].clone()
            })
            .await;
        assert_eq!(users[bobs_key.as_str()], 50);
        assert!(users.get(bobs_address.as_str()).is_none());
        // The application, which knows bob by user id, sees the level.
        let levels = client.get_room(&room_id).unwrap().power_levels().await.unwrap();
        assert_eq!(levels.for_user(bobs_address), int!(50));
    }
}

/// Drop everything in flight.
fn lose_all(queue: &Queue) {
    queue.lock().unwrap().clear();
}

/// A sequenced room still works with hadron enabled: members add an
/// invitee's devices by Welcome and the arbiter's log orders the commits,
/// while the room names its members by member key and its events are
/// signed like any other room's.
#[async_test]
async fn test_a_sequenced_room_works_beside_hadrons() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    bob.photon().top_up_key_packages().await.unwrap();
    let room_id = alice.photon().create_room_with(Some("sequenced"), true).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    // Bob was added by alice's commit, not by an external commit of his.
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();
    assert_eq!(group(&bob, &room_id).await, (1, both.clone()));
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(commits(&bob, &room_id).await, commits(&alice, &room_id).await);

    // Each rotates in turn, through the arbiter's log, and both follow.
    for (n, client) in [&alice, &bob].into_iter().enumerate() {
        client.photon().rotate_leaf(&room_id).await.unwrap();
        settle(&server, &queue, &[&alice, &bob]).await;
        for _ in 0..50 {
            if group(&alice, &room_id).await == group(&bob, &room_id).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(group(&alice, &room_id).await, (n as u64 + 2, both.clone()));
        assert_eq!(group(&bob, &room_id).await, (n as u64 + 2, both.clone()));
    }
    alice.get_room(&room_id).unwrap().send(RoomMessageEventContent::text_plain("a")).await.unwrap();
    bob.get_room(&room_id).unwrap().send(RoomMessageEventContent::text_plain("b")).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    for client in [&alice, &bob] {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["a", "b"]);
    }
    assert_eq!(alice.photon().refusals_for_testing(), 0);
}

/// A homeserver gives bob another identity and a device signed by it.
/// Alice, who requires cross-signed devices, should take the room's word
/// for who bob is (his member key), not the server's: bob's leaf stays and
/// the new device is no device of his.
///
/// Fails: where each device has a leaf, alice takes a device for bob's by
/// the identity the server serves. She removes bob's own device, and the
/// new one is wanted (`docs/hadron/KNOWN_ISSUES.md`).
#[async_test]
#[ignore = "fails: a served identity unseats a member's devices, see docs/hadron/KNOWN_ISSUES.md"]
async fn test_a_device_under_an_identity_the_server_swapped_in_gets_no_leaf() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id) = joined(&server, &queue).await;
    alice.photon().set_require_cross_signed_devices(true);
    let before = group(&alice, &room_id).await;

    let ghost = server.set_up_new_device_for_encryption(&bob, "GH0ST".into(), vec![&alice]).await;
    ghost.photon().set_commit_delay_ms(0);
    ghost.encryption().bootstrap_cross_signing(None).await.unwrap();
    assert_ne!(ghost.photon().member_id().await.unwrap(), bob.photon().member_id().await.unwrap());
    alice.encryption().request_user_identity(bob.user_id().unwrap()).await.unwrap();

    alice.get_room(&room_id).unwrap().send(RoomMessageEventContent::text_plain("x")).await.unwrap();
    alice.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob, &ghost]).await;
    assert_eq!(group(&alice, &room_id).await.1, before.1);
    assert!(!ghost.photon().holds_room_for_testing(&room_id).await);
}

/// Who `client`'s copy of the room says is joined, among `all`.
async fn joined_in(client: &Client, room_id: &OwnedRoomId, all: &[&Client]) -> Vec<usize> {
    let mut ids = Vec::new();
    for other in all {
        ids.push(other.photon().member_id().await.unwrap());
    }
    client
        .photon()
        .with_dag_for_testing(room_id, |dag| {
            let mut dag = dag.clone();
            let state = dag.current_state().unwrap();
            let joined = |id: &matrix_sdk::ruma::OwnedUserId| {
                state.get(&("m.room.member".to_owned(), id.to_string())).is_some_and(|event| {
                    let pdu = dag.get(event).unwrap().unwrap();
                    let content: serde_json::Value =
                        serde_json::from_str(pdu.wire.content.get()).unwrap();
                    content["membership"] == "join"
                })
            };
            (0..ids.len()).filter(|&i| joined(&ids[i])).collect()
        })
        .await
}

/// The MLS group follows the room, whatever the order things happen in
/// (`docs/hadron/INVARIANTS.md` M1). Three users invite, join, leave and
/// kick at random while traffic reaches a random few of them; then
/// everything is delivered. Every client the room says is joined then
/// holds the same group, its leaves are the devices of exactly the users
/// its copy of the room says are joined, it reads what is sent next, and
/// nobody else does.
///
/// `HADRON_SYNC_SEEDS=a..b` picks the schedules (default 0..4).
#[async_test]
async fn test_the_group_follows_the_room_under_any_schedule() {
    let seeds = std::env::var("HADRON_SYNC_SEEDS").unwrap_or_else(|_| "0..4".into());
    let (from, to) = seeds.split_once("..").unwrap();
    for seed in from.parse::<u64>().unwrap()..to.parse().unwrap() {
        let server = MatrixMockServer::new().await;
        let queue: Queue = Default::default();
        let (alice, bob, room_id) = joined(&server, &queue).await;
        let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
        set_up(&carl).await;
        let all = [&alice, &bob, &carl];
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % n) as usize
        };
        let mut log = Vec::new();
        let mut held: [Option<Vec<_>>; 3] = [None, None, None];
        for step in 0..16 {
            let (who, whom) = (next(3), 1 + next(2));
            let op = next(12);
            let room = all[who].get_room(&room_id);
            let target = all[whom].user_id().unwrap();
            let done = match (op, room) {
                (0 | 1, Some(room)) => room.invite_user_by_id(target).await.is_ok(),
                (2..=4, Some(room)) if who != 0 => room.join().await.is_ok(),
                (5, Some(room)) if who != 0 => room.leave().await.is_ok(),
                (6, Some(room)) if who != whom => room.kick_user(target, None).await.is_ok(),
                (7, Some(room)) => {
                    room.send(RoomMessageEventContent::text_plain(format!("m{step}"))).await.is_ok()
                }
                // The right to invite is taken from, or given back to, whoever
                // is no admin; and the target is made one, or unmade.
                (8, Some(room)) => {
                    let invite = Some(100 * next(2) as i64);
                    let changes = RoomPowerLevelChanges { invite, ..Default::default() };
                    room.apply_power_level_changes(changes).await.is_ok()
                }
                (9, Some(room)) => {
                    let level = int!(50) * (next(3) as i32).into();
                    room.update_power_levels(vec![(target, level)]).await.is_ok()
                }
                // Traffic to someone is held back, and let through later,
                // after whatever was sent meanwhile.
                (10 | 11, _) => {
                    match held[whom].take() {
                        Some(old) => {
                            relay(&server, &queue, all[whom]).await;
                            release(&queue, all[whom], old);
                        }
                        None => held[whom] = Some(hold(&queue, all[whom])),
                    }
                    true
                }
                _ => false,
            };
            log.push(format!("{step}: {who} op {op} on {whom}: {done}"));
            // Traffic reaches a random few.
            for client in all {
                if next(3) == 0 {
                    relay(&server, &queue, client).await;
                }
            }
        }
        for (i, old) in held.into_iter().enumerate() {
            if let Some(old) = old {
                relay(&server, &queue, all[i]).await;
                release(&queue, all[i], old);
            }
        }
        // Everything is delivered, and whoever has to commits.
        for _ in 0..4 {
            settle(&server, &queue, &all).await;
            for client in all {
                if in_group(client, &room_id).await {
                    drop(client.photon().reconcile_now_for_testing(&room_id).await);
                }
            }
            // Heads announcements, which a client otherwise makes on a
            // timer: whoever is behind learns of it.
            for client in all {
                drop(client.photon().resync().await);
            }
        }
        settle(&server, &queue, &all).await;

        let truth = joined_in(&alice, &room_id, &all).await;
        let context = format!("seed {seed}, alice's room has {truth:?} joined, after {log:#?}");
        let mut leaves: Vec<_> = truth.iter().map(|&i| device(all[i])).collect();
        leaves.sort();
        let epoch = group(&alice, &room_id).await.0;
        println!("SCHEDULE seed {seed}: joined {truth:?}, epoch {epoch}");
        for &i in &truth {
            assert_eq!(joined_in(all[i], &room_id, &all).await, truth, "{i}: {context}");
            assert_eq!(group(all[i], &room_id).await, (epoch, leaves.clone()), "{i}: {context}");
        }
        alice
            .get_room(&room_id)
            .unwrap()
            .send(RoomMessageEventContent::text_plain("after"))
            .await
            .unwrap();
        settle(&server, &queue, &all).await;
        for (i, client) in all.iter().enumerate() {
            let reads = client.photon().holds_room_for_testing(&room_id).await
                && bodies(client, &room_id).await.contains(&"after".to_owned());
            assert_eq!(reads, truth.contains(&i), "{i} reads: {context}");
        }
    }
}
