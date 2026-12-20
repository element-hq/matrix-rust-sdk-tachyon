//! Hadron with one leaf per user (`docs/hadron/VIRTUAL_CLIENTS.md` and
//! `docs/hadron/DESIGN.md` §6): a user's devices share one leaf in each
//! room's group and coordinate in a device group of their own. The leaf is
//! tied to the user's succession key, which lives in secret storage, and
//! control traffic between users is sealed to keys instead of going over
//! Olm.

use std::sync::{Arc, Mutex};

use matrix_sdk::{
    Client,
    ruma::{OwnedDeviceId, OwnedUserId, RoomId, events::room::message::RoomMessageEventContent},
    test_utils::mocks::{MatrixMockServer, encryption::PendingToDeviceMessages},
};
use matrix_sdk_test::async_test;

use crate::{
    fermion::{group, relay},
    hadron::{bodies, commits, in_group, pair, set_up, settle},
};

pub(crate) type Queue = Arc<Mutex<PendingToDeviceMessages>>;

/// How [`group`] lists the leaf shared by the devices of `client`'s user.
fn leaf(client: &Client) -> (OwnedUserId, OwnedDeviceId) {
    (client.user_id().unwrap().to_owned(), "*".into())
}

/// The signature key of the leaf of `of`'s user in the room's group, as
/// `client` holds it.
async fn leaf_key(client: &Client, room_id: &RoomId, of: &Client) -> Vec<u8> {
    let user = of.user_id().unwrap().to_owned();
    client
        .photon()
        .with_group_for_testing(room_id, |group| {
            let mut keys = group.members().filter(|member| {
                matrix_sdk::photon::fermion::device_of(&member.credential)
                    .is_some_and(|(of, _)| of == user)
            });
            keys.next().unwrap().signature_key
        })
        .await
        .unwrap()
}

/// Alice and bob, each with a shared leaf, a succession key and published
/// KeyPackages.
pub(crate) async fn shared_pair(server: &MatrixMockServer, queue: &Queue) -> (Client, Client) {
    let (alice, bob) = pair(server, queue).await;
    for client in [&alice, &bob] {
        client.photon().set_shared_leaf_for_testing();
        // Setting up recovery does this in an application. A user has no
        // leaf without a succession key.
        client.photon().make_succession_key().await.unwrap();
        // A client does this when it starts. An inviter adds a user's leaf
        // by one of their KeyPackages.
        client.photon().top_up_key_packages().await.unwrap();
    }
    (alice, bob)
}

/// A user has no leaf until they have a succession key (that is, until
/// recovery is set up). Without one they can create no room, and they
/// publish no KeyPackage, so nobody can invite them: there is nothing to
/// seal the invite to.
#[async_test]
async fn test_a_leaf_needs_a_succession_key() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().set_shared_leaf_for_testing();
    }
    alice.photon().create_room(Some("shared")).await.unwrap_err();
    alice.photon().make_succession_key().await.unwrap();
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let room = alice.get_room(&room_id).unwrap();
    room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap_err();
    // The invite was refused before any event was sent: the room holds no
    // invite.
    assert_eq!(room.state(), matrix_sdk::RoomState::Joined);
    relay(&server, &queue, &bob).await;
    assert!(bob.get_room(&room_id).is_none());
    assert_eq!(group(&alice, &room_id).await, (0, vec![leaf(&alice)]));

    bob.photon().make_succession_key().await.unwrap();
    bob.photon().top_up_key_packages().await.unwrap();
    room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&alice, &room_id).await.1.len(), 2);
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
}

/// An invite and its Welcome are sealed to a KeyPackage of the invitee's
/// leaf rather than Olm-encrypted to each of their devices, so the inviter
/// starts no Olm session with them.
#[async_test]
async fn test_an_invite_is_sealed_to_a_key_package() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let sealed = bob.photon().sealed_for_testing();
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    {
        let sent = queue.lock().unwrap();
        let events: Vec<_> = sent.values().flat_map(|devices| devices.values()).flatten().collect();
        assert!(!events.is_empty());
        for event in events {
            let event_type = event.get_field::<String>("type").unwrap().unwrap();
            assert_ne!(event_type, "m.room.encrypted", "an invite went over Olm");
        }
    }
    relay(&server, &queue, &bob).await;
    // The bundle and the Welcome.
    assert_eq!(bob.photon().sealed_for_testing(), sealed + 2);
    assert!(in_group(&bob, &room_id).await);
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
}

/// An invitee whose server cannot be reached still has a leaf in the tree,
/// because the inviter added it. A second invitee that can fetch none of
/// the first one's devices validates that leaf against the master key the
/// room names the first by, and so accepts its own Welcome.
#[async_test]
async fn test_an_invitee_out_of_reach_costs_nobody_their_welcome() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    carl.photon().set_shared_leaf_for_testing();
    carl.photon().make_succession_key().await.unwrap();
    carl.photon().top_up_key_packages().await.unwrap();
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let room = alice.get_room(&room_id).unwrap();
    // Bob is invited and never answers; carl has never seen his devices.
    room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    server.hide_device_keys(bob.user_id().unwrap());
    room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &carl).await;
    assert!(in_group(&carl, &room_id).await);
}

/// A room works when the homeserver tells each user about their own
/// devices only: no member needs another user's device list.
#[async_test]
async fn test_nobody_is_told_anothers_devices() {
    let server = MatrixMockServer::new().await;
    server.serve_devices_to_their_owner_only();
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    let bob_room = bob.get_room(&room_id).unwrap();
    bob_room.join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    alice_room.send(RoomMessageEventContent::text_plain("hello bob")).await.unwrap();
    bob_room.send(RoomMessageEventContent::text_plain("hello alice")).await.unwrap();
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    for (client, other) in [(&alice, &bob), (&bob, &alice)] {
        assert_eq!(group(client, &room_id).await.1, both);
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["hello alice", "hello bob"]);
        assert_eq!(client.photon().refusals_for_testing(), 0);
        let theirs = client.encryption().get_user_devices(other.user_id().unwrap()).await.unwrap();
        assert_eq!(theirs.devices().count(), 0);
    }
}

/// A room's group has one leaf per user. Inviting a user adds their leaf by
/// the inviter's commit and a Welcome, joining takes no commit, and a
/// rotated leaf still belongs to its user.
#[async_test]
async fn test_a_room_holds_one_leaf_per_user() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;

    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    assert_eq!(group(&alice, &room_id).await, (0, vec![leaf(&alice)]));
    // Inviting bob adds his leaf, by a commit of alice's and a Welcome.
    // He holds the group before he accepts, and his join takes no commit.
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    assert_eq!(group(&alice, &room_id).await, (1, both.clone()));
    relay(&server, &queue, &bob).await;
    assert_eq!(group(&bob, &room_id).await, (1, both.clone()));
    let bob_room = bob.get_room(&room_id).unwrap();
    bob_room.join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    // One commit of bob's own follows, which fills in the tree nodes
    // above his leaf. Until then every commit would have to carry a
    // ciphertext for his leaf alone.
    for client in [&alice, &bob] {
        assert_eq!(group(client, &room_id).await, (2, both.clone()));
        assert_eq!(commits(client, &room_id).await, 2);
        assert_eq!(client.photon().refusals_for_testing(), 0);
    }

    alice_room.send(RoomMessageEventContent::text_plain("hello bob")).await.unwrap();
    bob_room.send(RoomMessageEventContent::text_plain("hello alice")).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    for client in [&alice, &bob] {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["hello alice", "hello bob"]);
    }

    // A rotated leaf must still chain to bob's master key, or the room
    // would refuse it.
    bob.photon().rotate_leaf(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&alice, &room_id).await, (3, both));
    assert_eq!(alice.photon().refusals_for_testing(), 0);
}

/// The answer to a request for a room's events is sealed to a key that the
/// requester made for that request and keeps only in memory. Once the key
/// is forgotten nobody can open the answer, and the events are requested
/// again.
#[async_test]
async fn test_an_answer_is_sealed_to_a_key_kept_in_memory_only() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    say(&alice, &room_id, "lost").await;
    queue.lock().unwrap().clear();
    alice.photon().resync().await.unwrap();
    // Her heads reach bob, who requests the event; she answers.
    relay(&server, &queue, &bob).await;
    relay(&server, &queue, &alice).await;
    let sealed_to: Vec<Vec<u8>> = {
        let sent = queue.lock().unwrap();
        let events =
            sent.get(bob.user_id().unwrap()).into_iter().flat_map(|d| d.values()).flatten();
        events
            .filter_map(|event| {
                let to = event.get_field::<serde_json::Value>("content").ok()??;
                let to = to.get("to")?.as_str()?.to_owned();
                Some(
                    ruma::serde::Base64::<ruma::serde::base64::Standard>::parse(to)
                        .ok()?
                        .into_inner(),
                )
            })
            .collect()
    };
    assert!(!sealed_to.is_empty());
    assert!(sealed_to.iter().all(|to| bob.photon().holds_reply_key_for_testing(to)));
    // As if bob had restarted before the answer arrived: he has lost the
    // key, and has no open request holding back a new one.
    bob.photon().set_ask_timeout_ms(0);
    bob.photon().set_ask_patience_ms(0);
    bob.photon().forget_reply_keys_for_testing();
    relay(&server, &queue, &bob).await;
    assert!(bodies(&bob, &room_id).await.is_empty());
    alice.photon().resync().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&bob, &room_id).await, ["lost"]);
}

/// Repair traffic (heads, requests for events and their answers) is sealed
/// once to each user's inbox key rather than sent to each device.
#[async_test]
async fn test_repair_is_sealed_to_users() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    // A message of alice's is lost in transit. Her next heads announcement
    // reveals it, bob requests what he lacks and she sends it. Each of
    // those messages is sealed once to the other user's inbox key, however
    // many devices they have.
    say(&alice, &room_id, "lost").await;
    queue.lock().unwrap().clear();
    let before = [alice.photon().sealed_for_testing(), bob.photon().sealed_for_testing()];
    alice.photon().resync().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&bob, &room_id).await, ["lost"]);
    // Heads and the events to bob; his request to alice.
    assert!(bob.photon().sealed_for_testing() >= before[1] + 2);
    assert!(alice.photon().sealed_for_testing() > before[0]);
}

/// Send a text message to the room as `client`.
pub(crate) async fn say(client: &Client, room_id: &RoomId, text: &str) {
    let content = RoomMessageEventContent::text_plain(text);
    client.get_room(room_id).unwrap().send(content).await.unwrap();
}

/// A leaf is bound to the master key that the room names its member by
/// (the member id), not to whichever master key the homeserver currently
/// serves for the user id. A homeserver that serves a different one does
/// not get the leaf removed.
#[async_test]
async fn test_a_master_key_the_homeserver_swaps_does_not_unseat_a_leaf() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    say(&bob, &room_id, "before").await;
    settle(&server, &queue, &[&alice, &bob]).await;
    let before = group(&alice, &room_id).await;
    let key = leaf_key(&alice, &room_id, &bob).await;
    let served = |alice: &Client| {
        let (alice, bob) = (alice.clone(), bob.user_id().unwrap().to_owned());
        async move {
            let identity = alice.encryption().request_user_identity(&bob).await.unwrap();
            identity.unwrap().master_key().get_first_key().unwrap()
        }
    };
    let master = served(&alice).await;

    // The homeserver now serves a different master key for bob's user id.
    // (Bob makes it here, but alice cannot tell who did.) Bob's device
    // sends nothing further, so the room's state still names his first
    // master key.
    assert!(bob.encryption().reset_cross_signing().await.unwrap().is_none(), "no auth asked");
    assert_ne!(served(&alice).await, master);
    alice.photon().reconcile(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice]).await;
    assert_eq!(group(&alice, &room_id).await, before);
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, key);
}
