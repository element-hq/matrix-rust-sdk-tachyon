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
    hadron::{bodies, commits, in_group, pair, pair_and_arbiter, set_up, settle, tune},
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

/// A device that joins the user's device group is given the private keys of
/// the KeyPackages the user's other devices have published, so it can open
/// a Welcome made with one of them.
#[async_test]
async fn test_a_later_device_is_given_the_key_packages() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    // Bob published KeyPackages before his second device existed. The
    // second device joins his device group, where the first gives it the
    // private keys of those KeyPackages.
    let (alice, bob) = shared_pair(&server, &queue).await;
    bob.photon().save_snapshots().await.unwrap();
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 1);
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;

    // So the second device can open a Welcome made with one of them while
    // the first is offline.
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    relay(&server, &queue, &bob2).await;
    assert_eq!(group(&bob2, &room_id).await, (1, both));
}

/// Each of a user's devices can open a Welcome made with a KeyPackage that
/// any of them published, and each can then send from the shared leaf.
#[async_test]
async fn test_every_device_opens_the_welcome() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().set_shared_leaf_for_testing();
        client.photon().make_succession_key().await.unwrap();
    }
    // Bob's two devices meet in his device group, then publish KeyPackages:
    // each gives the other the private halves of its own.
    bob.photon().save_snapshots().await.unwrap();
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 1);
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    for client in [&alice, &bob, &bob2] {
        client.photon().top_up_key_packages().await.unwrap();
    }
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;

    // Alice adds bob's leaf by a KeyPackage of one of his devices. Both
    // open the Welcome: neither has to be given the leaf by the other.
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    for client in [&bob, &bob2] {
        relay(&server, &queue, client).await;
        assert_eq!(group(client, &room_id).await, (1, both.clone()));
    }
    // The mock server does not tell one device that the other has joined,
    // so each device accepts the invite.
    let all = [&alice, &bob, &bob2];
    for client in [&bob, &bob2] {
        client.get_room(&room_id).unwrap().join().await.unwrap();
        settle(&server, &queue, &all).await;
    }
    // Each device can send once it has a slot in the leaf, which it takes
    // by a commit of its own.
    say(&bob, &room_id, "from the first").await;
    settle(&server, &queue, &all).await;
    say(&bob2, &room_id, "from the second").await;
    settle(&server, &queue, &all).await;
    for client in all {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["from the first", "from the second"]);
        assert_eq!(client.photon().refusals_for_testing(), 0);
    }
}

/// Two devices of one user that commit at the same time, to take a slot in
/// the shared leaf or to rotate it, fork the group like any two members,
/// and the fork is resolved.
#[async_test]
async fn test_two_devices_take_a_slot_at_once() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, arbiter) = pair_and_arbiter(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().set_shared_leaf_for_testing();
        client.photon().make_succession_key().await.unwrap();
    }
    bob.photon().save_snapshots().await.unwrap();
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 1);
    let all = [&alice, &bob, &bob2];
    settle(&server, &queue, &all).await;
    for client in all {
        client.photon().top_up_key_packages().await.unwrap();
    }
    settle(&server, &queue, &all).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    for client in [&bob, &bob2] {
        relay(&server, &queue, client).await;
    }
    // Set the delay each member waits, according to its rank, before
    // resolving a fork that another member is elected to resolve. With no
    // delay (as the other tests here run) everyone would resolve at once
    // and fork again.
    for client in all {
        client.photon().set_commit_delay_ms(300);
    }
    // Both devices accept the invite and both send before either hears
    // from the other. A device without a slot in the leaf commits to take
    // one, and both may do so at once. Whatever forks, they end on one
    // epoch with a slot each.
    for client in [&bob, &bob2] {
        client.get_room(&room_id).unwrap().join().await.unwrap();
    }
    say(&bob, &room_id, "from the first").await;
    say(&bob2, &room_id, "from the second").await;
    for _ in 0..200 {
        settle(&server, &queue, &all).await;
        let seen = bodies(&alice, &room_id).await.len();
        if seen == 2
            && group(&bob, &room_id).await == group(&alice, &room_id).await
            && group(&bob2, &room_id).await == group(&alice, &room_id).await
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    settle(&server, &queue, &all).await;
    // Then both commit on the same epoch as the same leaf: a fork between
    // two devices of one member, which is resolved like any other. They
    // are cut off from the arbiter, which would otherwise make the second
    // wait for the first's commit.
    let before = group(&alice, &room_id).await.0;
    arbiter.cut.lock().unwrap().push(bob.user_id().unwrap().to_owned());
    for client in [&bob, &bob2] {
        client.photon().rotate_leaf(&room_id).await.unwrap();
    }
    assert_ne!(
        bob.photon().extremities_for_testing(&room_id).await,
        bob2.photon().extremities_for_testing(&room_id).await
    );
    arbiter.cut.lock().unwrap().clear();
    for _ in 0..200 {
        settle(&server, &queue, &all).await;
        let at = group(&alice, &room_id).await;
        if at.0 > before
            && group(&bob, &room_id).await == at
            && group(&bob2, &room_id).await == at
            && all_quiet(&all, &room_id).await
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    settle(&server, &queue, &all).await;
    say(&bob, &room_id, "first again").await;
    settle(&server, &queue, &all).await;
    say(&bob2, &room_id, "second again").await;
    settle(&server, &queue, &all).await;
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    for client in all {
        assert_eq!(group(client, &room_id).await.1, both);
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["first again", "from the first", "from the second", "second again"]);
    }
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

/// Whether nobody holds a fork of the room's group.
async fn all_quiet(clients: &[&Client], room_id: &RoomId) -> bool {
    for client in clients {
        if client.photon().extremities_for_testing(room_id).await.len() != 1 {
            return false;
        }
    }
    true
}

/// Another device of `of`'s user that is verified (it holds their
/// cross-signing keys and signed itself with them), admitted to their
/// device group by `of`, and known to `others`.
pub(crate) async fn second_device(
    server: &MatrixMockServer,
    of: &Client,
    others: Vec<&Client>,
) -> Client {
    admitted_device(server, of, others, "D3V2").await
}

/// Another device of `of`'s user, with device id `id`, that `of` admitted
/// to their device group.
async fn admitted_device(
    server: &MatrixMockServer,
    of: &Client,
    others: Vec<&Client>,
    id: &str,
) -> Client {
    let new = signed_device(server, of, others, id).await;
    admit(of, &new).await;
    new
}

/// What happens when the user verifies `new` from `by`: `new` trusts
/// `by`, and `by` admits `new` to their device group.
async fn admit(by: &Client, new: &Client) {
    let user = by.user_id().unwrap();
    let theirs = new.encryption().get_device(user, by.device_id().unwrap()).await.unwrap().unwrap();
    theirs.set_local_trust(matrix_sdk::encryption::LocalTrust::Verified).await.unwrap();
    by.photon().admit_device(new.device_id().unwrap()).await.unwrap();
}

/// Another device of `of`'s user that signed itself with their
/// cross-signing keys but that no device of theirs admitted to the device
/// group. This is a login while no other device is online, or one by a
/// thief with keys taken from a device.
async fn signed_device(
    server: &MatrixMockServer,
    of: &Client,
    others: Vec<&Client>,
    id: &str,
) -> Client {
    let new = keyed_device(server, of, others, id).await;
    new.encryption().get_own_device().await.unwrap().unwrap().verify().await.unwrap();
    for client in [of, &new] {
        client.encryption().request_user_identity(of.user_id().unwrap()).await.unwrap();
    }
    new
}

/// Another device of `of`'s user that holds their cross-signing keys but
/// was not signed with them.
async fn keyed_device(
    server: &MatrixMockServer,
    of: &Client,
    others: Vec<&Client>,
    id: &str,
) -> Client {
    let new = server.set_up_new_device_for_encryption(of, id.into(), others).await;
    tune(&new);
    new.photon().set_shared_leaf_for_testing();
    let keys = of
        .olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .export_cross_signing_keys()
        .await
        .unwrap()
        .unwrap();
    new.encryption().request_user_identity(of.user_id().unwrap()).await.unwrap();
    new.olm_machine_for_testing()
        .await
        .as_ref()
        .unwrap()
        .import_cross_signing_keys(keys)
        .await
        .unwrap();
    new
}

/// Send a text message to the room as `client`.
pub(crate) async fn say(client: &Client, room_id: &RoomId, text: &str) {
    let content = RoomMessageEventContent::text_plain(text);
    client.get_room(room_id).unwrap().send(content).await.unwrap();
}

/// A user's second device is given the room's leaf by the first through
/// their device group, without any commit in the room. It decrypts with the
/// leaf at once and takes a slot, by one commit, when it first sends.
#[async_test]
async fn test_a_second_device_takes_the_leaf_from_the_first() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().save_snapshots().await.unwrap();
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();

    // Bob logs in on a second device. The room and his device group come
    // from account data. The new device joins the device group with a leaf
    // of its own, and there his first device gives it the room's leaf. The
    // room sees none of this: no commit, no new epoch, no new leaf.
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 2);
    assert!(!in_group(&bob2, &room_id).await);
    let all = [&alice, &bob, &bob2];
    settle(&server, &queue, &all).await;
    let devices = bob.photon().device_group_for_testing().await.unwrap();
    assert_eq!(bob2.photon().device_group_for_testing().await, Some(devices.clone()));
    let me = bob.user_id().unwrap().to_owned();
    let mut bobs = vec![(me.clone(), bob.device_id().unwrap().to_owned()), (me, "D3V2".into())];
    bobs.sort();
    assert_eq!(group(&bob, &devices).await, (1, bobs.clone()));
    assert_eq!(group(&bob2, &devices).await, (1, bobs));
    assert!(alice.get_room(&devices).is_none());
    for client in all {
        assert_eq!(group(client, &room_id).await, (2, both.clone()));
    }
    assert_eq!(commits(&alice, &room_id).await, 2);
    assert_eq!(commits(&bob, &room_id).await, 2);
    let key = leaf_key(&alice, &room_id, &bob).await;

    // The new device decrypts alice's message, as the first device does.
    say(&alice, &room_id, "to both").await;
    settle(&server, &queue, &all).await;
    assert_eq!(bodies(&bob, &room_id).await, ["to both"]);
    assert_eq!(bodies(&bob2, &room_id).await, ["to both"]);

    // To send, the new device takes a slot in the leaf by one commit.
    // Alice applies it like any commit; bob's first device follows it and
    // takes up the leaf's new key.
    say(&bob2, &room_id, "from the new one").await;
    settle(&server, &queue, &all).await;
    for client in all {
        assert_eq!(group(client, &room_id).await, (3, both.clone()));
    }
    // The new device was given the leaf's signature key: it signs with
    // that key in this room, not with one it generated.
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, key);
    // Both of bob's devices speak from the one leaf, and read each other.
    say(&bob, &room_id, "from the old one").await;
    say(&bob2, &room_id, "the new one again").await;
    say(&alice, &room_id, "alice again").await;
    settle(&server, &queue, &all).await;
    for client in all {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(
            seen,
            ["alice again", "from the new one", "from the old one", "the new one again", "to both"]
        );
        assert_eq!(group(client, &room_id).await, (3, both.clone()));
        assert_eq!(client.photon().refusals_for_testing(), 0);
        // What bob's devices sent each other was sealed, not sent over
        // Olm.
        assert_eq!(client.photon().olm_to_own_for_testing(), 0);
    }
    assert!(bob.photon().sealed_for_testing() + bob2.photon().sealed_for_testing() > 0);
}

/// Whether a thief who holds every key that bob's devices cache, and a
/// succession key of their own, gets into a room that alice invites bob
/// to. If `knows_bob`, alice already shares a room with bob.
async fn thief_takes_the_invite(knows_bob: bool) -> bool {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().set_shared_leaf_for_testing();
        client.photon().make_succession_key().await.unwrap();
    }
    if knows_bob {
        bob.photon().top_up_key_packages().await.unwrap();
        let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
        alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
        relay(&server, &queue, &bob).await;
        bob.get_room(&room_id).unwrap().join().await.unwrap();
        settle(&server, &queue, &[&alice, &bob]).await;
    }
    let thief = signed_device(&server, &bob, vec![&alice], "TH13F").await;
    thief.photon().make_succession_key().await.unwrap();
    // An invite is sealed to a KeyPackage, so the thief publishes its own.
    thief.photon().top_up_key_packages().await.unwrap();

    // Bob's own devices are offline. The thief's device accepts the
    // invite if it can open it; the invite is sealed to a KeyPackage of
    // the leaf alice knows bob by, if she knows one.
    let room_id = alice.photon().create_room(Some("another")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &thief).await;
    if let Some(room) = thief.get_room(&room_id) {
        let _ = room.join().await;
    }
    settle(&server, &queue, &[&alice, &thief]).await;
    // (Alice adds the KeyPackage's leaf when she invites, so the size of
    // the group shows nothing. What matters is whether the thief holds
    // the group.)
    let taken = in_group(&thief, &room_id).await;

    // Where the thief did not get in, bob himself still can.
    if !taken {
        assert!(
            thief.get_room(&room_id).is_none(),
            "the thief read an invite sealed to bob's leaf"
        );
        relay(&server, &queue, &bob).await;
        bob.get_room(&room_id).unwrap().join().await.unwrap();
        settle(&server, &queue, &[&alice, &bob]).await;
        assert_eq!(group(&alice, &room_id).await.1.len(), 2);
        assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
    }
    taken
}

/// An invite is addressed to the leaf that the inviter already knows the
/// user by, and the room accepts no other leaf for them, so a thief with
/// the user's master key cannot accept it. Where the inviter shares no
/// room with the user, the master key is all it has to go by, and the
/// thief can.
#[async_test]
async fn test_an_invite_names_the_leaf_it_is_for() {
    assert!(!thief_takes_the_invite(true).await);
    assert!(thief_takes_the_invite(false).await, "first contact goes by the master key");
}

/// A device is given the user's leaves only if a device the user verified
/// admitted it to the device group. A device the server added, one that
/// merely holds the cross-signing keys, and one admitted by an unadmitted
/// device all get nothing.
#[async_test]
async fn test_a_device_the_server_added_is_given_nothing() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    bob.photon().save_snapshots().await.unwrap();
    let devices = bob.photon().device_group_for_testing().await.unwrap();
    let bobs = (0, vec![(bob.user_id().unwrap().to_owned(), bob.device_id().unwrap().to_owned())]);
    assert_eq!(group(&bob, &devices).await, bobs);

    // A device the server added to bob's device list, which holds none of
    // his keys. This is the worst case: the check for cross-signed
    // devices is off (it is on by default) and the device even has the
    // key to his saved rooms. It has no key that can sign a leaf or an
    // event as bob, so it cannot make the commit that would add it to his
    // device group (where his leaves are handed out) or to the room, and
    // it cannot read what it is sent.
    let ghost = server.set_up_new_device_for_encryption(&bob, "GH0ST".into(), vec![&alice]).await;
    tune(&ghost);
    ghost.photon().set_shared_leaf_for_testing();
    let _ = ghost.photon().restore_rooms().await;
    assert!(ghost.photon().export_mls(&room_id).await.is_err());

    // A device that holds his cross-signing keys (taken from one of his
    // devices) and signed itself with them, but that no device of his
    // admitted. It does not wait to be admitted: it commits itself into
    // the device group and asks there for the room's leaf. Bob's device
    // does not accept that commit and does not answer.
    let unsigned = signed_device(&server, &bob, vec![&alice], "UNS1GN3D").await;
    unsigned.photon().set_unvetted_device_group_for_testing();
    assert_eq!(unsigned.photon().restore_rooms().await.unwrap(), 2);
    assert!(in_group(&unsigned, &devices).await);
    // Nor is a device admitted on an admission it wrote for itself, or on
    // one written by a device that was never admitted.
    let forger = signed_device(&server, &bob, vec![&alice, &unsigned], "F0RG3R").await;
    forger.photon().admit_device(forger.device_id().unwrap()).await.unwrap_err();
    unsigned.photon().admit_device(forger.device_id().unwrap()).await.unwrap();
    forger.photon().restore_rooms().await.unwrap();
    assert!(!in_group(&forger, &devices).await);

    settle(&server, &queue, &[&alice, &bob, &ghost, &unsigned]).await;
    assert_eq!(group(&bob, &devices).await, bobs);
    assert!(!in_group(&unsigned, &room_id).await);
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    for client in [&alice, &bob] {
        assert_eq!(group(client, &room_id).await, (2, both.clone()));
    }
    say(&alice, &room_id, "not for ghosts").await;
    settle(&server, &queue, &[&alice, &bob, &ghost, &unsigned]).await;
    assert_eq!(bodies(&bob, &room_id).await, ["not for ghosts"]);
    assert!(bodies(&unsigned, &room_id).await.is_empty());
    for client in [&alice, &bob] {
        assert_eq!(group(client, &room_id).await, (2, both.clone()));
    }
    assert_eq!(group(&bob, &devices).await, bobs);

    // The thief makes a device group of their own, saves it over bob's
    // and leaves an admission for the next device bob logs in. That
    // device follows only an admission from a device it has verified, and
    // so joins bob's group, which bob's admission names.
    let thief = signed_device(&server, &bob, vec![&alice], "TH13F").await;
    thief.photon().save_snapshots().await.unwrap();
    let theirs = thief.photon().device_group_for_testing().await.unwrap();
    assert_ne!(theirs, devices);
    let bob2 = signed_device(&server, &bob, vec![&alice, &thief], "D3V2").await;
    admit(&bob, &bob2).await;
    bob2.photon().restore_rooms().await.unwrap();
    assert!(!in_group(&bob2, &theirs).await);
    thief.photon().admit_device(bob2.device_id().unwrap()).await.unwrap();
    bob2.photon().restore_rooms().await.unwrap();
    assert!(!in_group(&bob2, &theirs).await);
    settle(&server, &queue, &[&alice, &bob, &thief, &bob2]).await;
    assert!(!in_group(&bob2, &theirs).await);
    assert_eq!(group(&thief, &theirs).await.1.len(), 1);
    // (Bob's own device admitted it to his device group.)
    assert!(in_group(&bob2, &devices).await);
    assert_eq!(group(&bob, &devices).await.1.len(), 2);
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
