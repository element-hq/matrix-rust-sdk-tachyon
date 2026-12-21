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
    pair(server, queue).await
}

/// A user has no leaf until they have a succession key (that is, until
/// recovery is set up). Without one they can create no room, and they
/// publish no KeyPackage, so nobody can invite them: there is nothing to
/// seal the invite to.
#[async_test]
async fn test_a_leaf_needs_a_succession_key() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = crate::hadron::pair_without_recovery(&server, &queue).await;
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

/// An invite turned down and forgotten leaves nothing behind for the next
/// invite to be merged into: the room is whole after a restart.
#[async_test]
async fn test_an_invite_after_one_was_forgotten_survives_a_restart() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let invite = || async {
        alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
        settle(&server, &queue, &[&alice, &bob]).await;
    };
    invite().await;
    let room = bob.get_room(&room_id).unwrap();
    room.leave().await.unwrap();
    room.forget().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    invite().await;
    bob.photon().unload_for_testing(&room_id).await;
    bob.join_room_by_id(&room_id).await.unwrap();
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
    // As an app that joins by id does: no server hears of it.
    bob.join_room_by_id(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
}

/// On a homeserver that does not answer a claim for device `*` (one that
/// knows nothing of shared leaves), the inviter claims the invitee's
/// KeyPackage from one of their cross-signed devices by name.
#[async_test]
async fn test_an_invite_works_where_the_server_claims_by_device_only() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    server.claim_key_packages_by_device_only();
    let room_id = alice.photon().create_room(Some("stock")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    assert!(in_group(&bob, &room_id).await);
    bob.join_room_by_id_or_alias((&*room_id).into(), &[]).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
}

/// A device that lost the bundles of its published KeyPackages (its store
/// was deleted) finds the server holding packages it cannot open, takes
/// them off and publishes new ones: it can be invited again.
#[async_test]
async fn test_key_packages_nobody_can_open_are_replaced() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    server.claim_key_packages_by_device_only();
    bob.photon().forget_key_packages_for_testing().await;
    bob.photon().top_up_key_packages().await.unwrap();
    let room_id = alice.photon().create_room(Some("again")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    assert!(in_group(&bob, &room_id).await);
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

/// Nothing a client can ask a server about a room is asked of a photon
/// room: the request would name it. Tags, `m.direct`, a report and an
/// avatar (a file in the clear) are refused before they are sent.
#[async_test]
async fn test_no_request_to_the_server_names_a_photon_room() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let room = alice.get_room(&room_id).unwrap();
    room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    room.set_tag(matrix_sdk::ruma::events::tag::TagName::Favorite, Default::default())
        .await
        .unwrap_err();
    room.set_is_direct(true).await.unwrap_err();
    room.report_room("spam".to_owned()).await.unwrap_err();
    room.upload_avatar(&mime::IMAGE_PNG, vec![1, 2, 3], None).await.unwrap_err();

    let named = |text: &str| text.contains(room_id.as_str());
    for request in server.server().received_requests().await.unwrap() {
        let path = percent_encoding::percent_decode_str(request.url.as_str()).decode_utf8_lossy();
        assert!(!named(&path), "{path}");
        assert!(!named(&String::from_utf8_lossy(&request.body)), "{}", request.url);
        assert!(!request.url.path().contains("/media/"), "{}", request.url);
    }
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
    // One device accepts the invite. The other is sent the join and shows
    // the room as joined: nobody has to accept there too.
    let all = [&alice, &bob, &bob2];
    assert_eq!(bob2.get_room(&room_id).unwrap().state(), matrix_sdk::RoomState::Invited);
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &all).await;
    assert_eq!(bob2.get_room(&room_id).unwrap().state(), matrix_sdk::RoomState::Joined);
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
    // The message itself is not sealed to that key: it comes as a message
    // of the group, as it first did. So bob reads it though he has lost the
    // key (as if he had restarted before the answer arrived).
    bob.photon().forget_reply_keys_for_testing();
    relay(&server, &queue, &bob).await;
    assert_eq!(bodies(&bob, &room_id).await, ["lost"]);
}

/// A user's leaf moves to a new signature key once it has used one for long
/// enough, and keys that it no longer uses in any room are deleted after a
/// further period. This limits what a stolen key, or a device seized
/// later, can open.
#[async_test]
async fn test_a_leaf_key_is_changed_in_time_and_old_ones_dropped() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().resync().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let key = leaf_key(&alice, &room_id, &bob).await;
    assert!(bob.photon().old_leaf_keys_for_testing().await > 0);

    // A recent key is neither replaced nor deleted.
    bob.photon().resync().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, key);

    // Old enough to change; nothing old is dropped yet.
    bob.photon().set_leaf_key_ages_ms(0, u64::MAX);
    bob.photon().resync().await.unwrap();
    for _ in 0..50 {
        settle(&server, &queue, &[&alice, &bob]).await;
        if leaf_key(&alice, &room_id, &bob).await != key {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_ne!(leaf_key(&alice, &room_id, &bob).await, key);
    assert!(bob.photon().old_leaf_keys_for_testing().await > 0);

    // Then the old keys are deleted, and the room still works.
    bob.photon().set_leaf_key_ages_ms(u64::MAX, 0);
    bob.photon().resync().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bob.photon().old_leaf_keys_for_testing().await, 0);
    say(&alice, &room_id, "to the new key").await;
    say(&bob, &room_id, "from it").await;
    settle(&server, &queue, &[&alice, &bob]).await;
    for client in [&alice, &bob] {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["from it", "to the new key"]);
    }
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

/// Relay until the clients have all held the same epoch of the room's
/// group for a while. Returns that epoch and its leaves.
pub(crate) async fn agree(
    server: &MatrixMockServer,
    queue: &Queue,
    clients: &[&Client],
    room_id: &ruma::OwnedRoomId,
) -> (u64, Vec<(OwnedUserId, OwnedDeviceId)>) {
    let mut held = 0;
    for _ in 0..300 {
        settle(server, queue, clients).await;
        let first = group(clients[0], room_id).await;
        let mut same = true;
        for client in &clients[1..] {
            same &= group(client, room_id).await == first;
        }
        held = if same { held + 1 } else { 0 };
        if held == 10 {
            return first;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the clients never agreed");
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
    // What a playground draws: the device group's tree has a leaf per device.
    assert_eq!(bob2.photon().export_device_group().await, Some(devices.clone()));
    let drawn = bob2.photon().export_mls(&devices).await.unwrap().unwrap();
    assert_eq!(drawn["leaves"].as_array().unwrap().len(), 2);
    assert!(drawn["forks"].as_array().unwrap().is_empty());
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

/// A new device that no other device of the user is online to admit can
/// replace the user's leaf by external commit, but only once the succession
/// key is unlocked with the recovery key. The earlier device is given the
/// new leaf when it returns, but only once he has verified it from the new
/// one.
#[async_test]
async fn test_a_device_nobody_answers_replaces_the_leaf_and_hands_it_back_once_verified() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    // Bob sets up recovery: his leaf moves to a key that his succession
    // key vouches for. The succession key's secret is kept in secret
    // storage, not on his devices.
    let first = leaf_key(&alice, &room_id, &bob).await;
    let secret = bob.photon().make_succession_key().await.unwrap();
    let (start, leaves) = agree(&server, &queue, &[&alice, &bob], &room_id).await;
    assert_eq!(leaves, both);
    assert_ne!(leaf_key(&alice, &room_id, &bob).await, first);
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    say(&alice, &room_id, "before the recovery").await;
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&bob, &room_id).await, ["before the recovery"]);
    bob.photon().save_snapshots().await.unwrap();

    // Bob logs in on a second device while his first is offline. No device
    // of his is there to admit it, so it is in neither his device group
    // nor the room's group, and the room sees nothing until he acts.
    let bob2 = signed_device(&server, &bob, vec![&alice], "D3V2").await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 2);
    settle(&server, &queue, &[&alice, &bob2]).await;
    let devices = bob.photon().device_group_for_testing().await.unwrap();
    assert!(!in_group(&bob2, &devices).await);
    assert!(!in_group(&bob2, &room_id).await);
    assert_eq!(group(&alice, &room_id).await, (start, both.clone()));
    let key = leaf_key(&alice, &room_id, &bob).await;

    // The cross-signing keys alone do not let it replace his leaf.
    let locked = RoomMessageEventContent::text_plain("locked out");
    bob2.get_room(&room_id).unwrap().send(locked).await.unwrap_err();
    settle(&server, &queue, &[&alice, &bob2]).await;
    assert_eq!(group(&alice, &room_id).await, (start, both.clone()));

    // He enters his recovery key and sends a message: the new device joins
    // by an external commit that replaces his leaf, so bob still has one
    // leaf. It cannot learn which device group is his, so it starts a new
    // one.
    let line = bob.photon().line_for_testing().await;
    bob2.photon().unlock_succession_key(&secret, line.as_deref());
    bob2.photon().restore_rooms().await.unwrap();
    assert!(!in_group(&bob2, &devices).await);
    let fresh = bob2.photon().device_group_for_testing().await.unwrap();
    assert_ne!(fresh, devices);
    assert!(in_group(&bob2, &fresh).await);
    say(&bob2, &room_id, "nobody home").await;
    bob2.photon().lock_succession_key();
    settle(&server, &queue, &[&alice, &bob2]).await;
    assert_eq!(group(&bob2, &room_id).await, (start + 1, both.clone()));
    assert_eq!(group(&alice, &room_id).await, (start + 1, both.clone()));
    // (The message he tried to send before unlocking never became an
    // event: the device held no key that could sign it as his.)
    assert_eq!(bodies(&alice, &room_id).await, ["before the recovery", "nobody home"]);
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    // Alice gives the new leaf nothing said before it: the recovery key
    // opens no history (S21). What is said from then on it reads.
    say(&alice, &room_id, "after the recovery").await;
    for _ in 0..2 {
        bob2.photon().resync().await.unwrap();
        alice.photon().resync().await.unwrap();
        settle(&server, &queue, &[&alice, &bob2]).await;
    }
    assert_eq!(bodies(&bob2, &room_id).await, ["nobody home", "after the recovery"]);
    // The new device was never given the old leaf's signature key, so the
    // new leaf is under a key it generated, which bob's succession key
    // vouches for.
    let replaced = leaf_key(&alice, &room_id, &bob).await;
    assert_ne!(replaced, key);

    // The first device comes back online to find that bob's leaf is not
    // the one it holds. It asks the second to let it in, and is not: that
    // it held the leaf the second replaced proves nothing (a device he
    // removed may hold such a key too).
    let all = [&alice, &bob, &bob2];
    settle(&server, &queue, &all).await;
    bob.photon().ask_back_in_for_testing(&room_id).await;
    settle(&server, &queue, &all).await;
    assert_eq!(bob.photon().device_group_for_testing().await.unwrap(), devices);
    assert_eq!(group(&bob2, &fresh).await.1.len(), 1);
    assert!(!in_group(&bob, &room_id).await);
    // He verifies the first device from the second: it is admitted to the
    // second's device group when it next asks, is given the new leaf, and
    // can send again.
    let user = bob.user_id().unwrap();
    let first = bob2.encryption().get_device(user, bob.device_id().unwrap()).await.unwrap();
    first.unwrap().set_local_trust(matrix_sdk::encryption::LocalTrust::Verified).await.unwrap();
    bob.photon().ask_back_in_for_testing(&room_id).await;
    settle(&server, &queue, &all).await;
    assert_eq!(group(&bob, &room_id).await, (start + 1, both.clone()));
    assert_eq!(bob.photon().device_group_for_testing().await.unwrap(), fresh);
    assert_eq!(group(&bob, &fresh).await.1.len(), 2);
    assert_eq!(group(&bob2, &fresh).await, group(&bob, &fresh).await);
    say(&bob, &room_id, "back").await;
    say(&alice, &room_id, "welcome back").await;
    // (Two commits follow: one takes the first device's slot, and one
    // seals the member event that announces the new leaf's inbox key.)
    let (epoch, leaves) = agree(&server, &queue, &all, &room_id).await;
    assert!(epoch > start + 1);
    assert_eq!(leaves, both);
    for client in all {
        let seen = bodies(client, &room_id).await;
        for text in ["nobody home", "back", "welcome back"] {
            assert!(seen.iter().any(|body| body == text), "{text} missing: {seen:?}");
        }
        assert_eq!(client.photon().refusals_for_testing(), 0);
    }
}

/// Both members of a room lose their devices and log in with their recovery
/// keys, each with no device of their own to ask. Each replaces their leaf,
/// under a key the other has never heard of, and they still end up in one
/// group, reading each other from then on.
#[async_test]
async fn test_two_users_who_both_replace_their_leaves_find_each_other() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();
    let alices = alice.photon().make_succession_key().await.unwrap();
    agree(&server, &queue, &[&alice, &bob], &room_id).await;
    let bobs = bob.photon().make_succession_key().await.unwrap();
    agree(&server, &queue, &[&alice, &bob], &room_id).await;
    alice.photon().save_snapshots().await.unwrap();
    bob.photon().save_snapshots().await.unwrap();

    // Their first devices are never heard from again.
    let alice2 = signed_device(&server, &alice, vec![&bob], "A2").await;
    let bob2 = signed_device(&server, &bob, vec![&alice, &alice2], "B2").await;
    for (new, old, secret) in [(&alice2, &alice, &alices), (&bob2, &bob, &bobs)] {
        let line = old.photon().line_for_testing().await;
        new.photon().unlock_succession_key(secret, line.as_deref());
        new.photon().restore_rooms().await.unwrap();
    }
    let new = [&alice2, &bob2];
    settle(&server, &queue, &new).await;
    say(&alice2, &room_id, "anyone there?").await;
    say(&bob2, &room_id, "me").await;
    for _ in 0..3 {
        for client in new {
            client.photon().resync().await.unwrap();
        }
        settle(&server, &queue, &new).await;
    }
    let (_, leaves) = agree(&server, &queue, &new, &room_id).await;
    assert_eq!(leaves, both);
    // One group, not two of the same shape.
    let current = |drawn: serde_json::Value| drawn["epochs"]["current"].clone();
    assert_eq!(
        current(alice2.photon().export_mls(&room_id).await.unwrap().unwrap()),
        current(bob2.photon().export_mls(&room_id).await.unwrap().unwrap()),
    );
    // What each said before the other's new leaf was known to it was said
    // to the leaf that one replaced, and a new line is given nothing said
    // to the line before it (S21). From here on they read each other.
    say(&alice2, &room_id, "still there?").await;
    say(&bob2, &room_id, "yes").await;
    settle(&server, &queue, &new).await;
    for client in new {
        let seen = bodies(client, &room_id).await;
        for text in ["still there?", "yes"] {
            assert!(seen.iter().any(|body| body == text), "{text} missing: {seen:?}");
        }
    }
}

/// Three users all lose their devices, each with a copy of the room saved
/// at another time: alice's from before anyone joined, bob's from before
/// carl did. They end up in one group.
#[async_test]
async fn test_three_users_who_recover_from_copies_of_different_ages_end_up_in_one_group() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = crate::hadron::pair_without_recovery(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    crate::hadron::set_up_without_recovery(&carl).await;
    // Each sets recovery up once: its succession key is the one its new
    // device will hold.
    let mut secrets = Vec::new();
    for client in [&alice, &bob, &carl] {
        secrets.push(client.photon().make_succession_key().await.unwrap());
        client.photon().top_up_key_packages().await.unwrap();
    }
    let [alices, bobs, carls] = &secrets[..] else { unreachable!() };
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    settle(&server, &queue, &[&alice]).await;
    alice.photon().save_snapshots().await.unwrap();
    let room = alice.get_room(&room_id).unwrap();
    room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    agree(&server, &queue, &[&alice, &bob], &room_id).await;
    bob.photon().save_snapshots().await.unwrap();
    room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &carl).await;
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    let (_, all) = agree(&server, &queue, &[&alice, &bob, &carl], &room_id).await;
    assert_eq!(all.len(), 3);
    carl.photon().save_snapshots().await.unwrap();

    let alice2 = signed_device(&server, &alice, vec![&bob, &carl], "A2").await;
    let bob2 = signed_device(&server, &bob, vec![&alice, &alice2, &carl], "B2").await;
    let carl2 = signed_device(&server, &carl, vec![&alice, &alice2, &bob, &bob2], "C2").await;
    for (new, old, secret) in
        [(&alice2, &alice, alices), (&bob2, &bob, bobs), (&carl2, &carl, carls)]
    {
        let line = old.photon().line_for_testing().await;
        new.photon().unlock_succession_key(secret, line.as_deref());
        new.photon().restore_rooms().await.unwrap();
    }
    let new = [&alice2, &bob2, &carl2];
    settle(&server, &queue, &new).await;
    for _ in 0..6 {
        for client in new {
            client.photon().resync().await.unwrap();
        }
        settle(&server, &queue, &new).await;
    }
    let (_, leaves) = agree(&server, &queue, &new, &room_id).await;
    assert_eq!(leaves, all);
    let mut current = Vec::new();
    for client in new {
        let drawn = client.photon().export_mls(&room_id).await.unwrap().unwrap();
        current.push(drawn["epochs"]["current"].clone());
    }
    assert!(current.iter().all(|epoch| *epoch == current[0]), "{current:?}");
}

/// Alice loses her device just after bob joined, before it saved the room
/// again, and logs in with her recovery key: the room she takes up has
/// nobody but her in it. Bob, whom her new device has never heard of,
/// brings it up to date.
#[async_test]
async fn test_a_room_saved_before_a_member_joined_is_caught_up() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let secret = alice.photon().make_succession_key().await.unwrap();
    settle(&server, &queue, &[&alice]).await;
    alice.photon().save_snapshots().await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    let (_, both) = agree(&server, &queue, &[&alice, &bob], &room_id).await;
    assert_eq!(both.len(), 2);

    let alice2 = signed_device(&server, &alice, vec![&bob], "A2").await;
    let line = alice.photon().line_for_testing().await;
    alice2.photon().unlock_succession_key(&secret, line.as_deref());
    alice2.photon().restore_rooms().await.unwrap();
    // Her first device had not saved the room since bob joined.
    assert_eq!(group(&alice2, &room_id).await.1.len(), 1);
    let now = [&alice2, &bob];
    settle(&server, &queue, &now).await;
    say(&bob, &room_id, "where did you go?").await;
    for _ in 0..3 {
        for client in now {
            client.photon().resync().await.unwrap();
        }
        settle(&server, &queue, &now).await;
    }
    let (_, leaves) = agree(&server, &queue, &now, &room_id).await;
    assert_eq!(leaves, both);
    let current = |drawn: serde_json::Value| drawn["epochs"]["current"].clone();
    assert_eq!(
        current(alice2.photon().export_mls(&room_id).await.unwrap().unwrap()),
        current(bob.photon().export_mls(&room_id).await.unwrap().unwrap()),
    );
    say(&alice2, &room_id, "new phone").await;
    settle(&server, &queue, &now).await;
    for client in now {
        let seen = bodies(client, &room_id).await;
        for text in ["where did you go?", "new phone"] {
            assert!(seen.iter().any(|body| body == text), "{text} missing: {seen:?}");
        }
    }
}

/// A user's saved rooms can be opened with the leaf's key, which a device is
/// given in the device group, or with a key wrapped to the succession key,
/// provided a leaf of the user signed that wrapping.
#[async_test]
async fn test_saved_rooms_open_with_the_leafs_key_or_the_succession_key() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    // (The other tests save rooms under a fixed test key.)
    bob.photon().clear_snapshot_key_for_testing();
    for client in [&alice, &bob] {
        client.photon().make_succession_key().await.unwrap();
        client.photon().top_up_key_packages().await.unwrap();
    }
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let secret = bob.photon().make_succession_key().await.unwrap();
    agree(&server, &queue, &[&alice, &bob], &room_id).await;
    bob.photon().save_snapshots().await.unwrap();

    // A second, verified device: the cross-signing keys open the saved
    // copy of his device group and nothing else. In the device group the
    // first device gives it the leaf's key, which opens the other rooms.
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    bob2.photon().clear_snapshot_key_for_testing();
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 1);
    assert!(bob2.get_room(&room_id).is_none());
    // (It looks again by itself once it has the key.)
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    bob2.photon().restore_rooms().await.unwrap();
    assert!(bob2.get_room(&room_id).is_some());

    // A third device with no other device online: it too restores only
    // the device group, until the succession key is unlocked. The key that
    // opens the other rooms is also stored wrapped to the succession key.
    let bob3 = admitted_device(&server, &bob, vec![&alice], "D3V3").await;
    bob3.photon().clear_snapshot_key_for_testing();
    assert_eq!(bob3.photon().restore_rooms().await.unwrap(), 1);
    assert!(bob3.get_room(&room_id).is_none());
    // A wrapped key signed by a leaf of another line than the one secret
    // storage names is not accepted, though the leaf verifies and is
    // pinned to the same succession key (as one made with the
    // self-signing key alone can be). Here the line is misnamed, so that
    // bob's own wrap stands in for one from a line that is not his
    // (`docs/hadron/INVARIANTS.md` R6).
    let other = vodozemac::Ed25519SecretKey::new().public_key().to_base64();
    bob3.photon().unlock_succession_key(&secret, Some(&other));
    assert_eq!(bob3.photon().restore_rooms().await.unwrap(), 0);
    assert!(bob3.get_room(&room_id).is_none());
    let line = bob.photon().line_for_testing().await;
    assert!(line.is_some());
    bob3.photon().unlock_succession_key(&secret, line.as_deref());
    // A wrapped key that no leaf of his signed is not accepted: the
    // server can write account data, and anyone can wrap a key to the
    // succession key's public seal key.
    let wrap = ruma::events::GlobalAccountDataEventType::from("org.matrix.experimental.hadron.key");
    let good = bob.account().fetch_account_data(wrap.clone()).await.unwrap().unwrap();
    let mut bad: serde_json::Value = good.deserialize_as_unchecked().unwrap();
    bad.as_object_mut().unwrap().remove("by");
    let bad = ruma::serde::Raw::new(&bad).unwrap().cast_unchecked();
    bob.account().set_account_data_raw(wrap.clone(), bad).await.unwrap();
    assert_eq!(bob3.photon().restore_rooms().await.unwrap(), 0);
    assert!(bob3.get_room(&room_id).is_none());
    bob.account().set_account_data_raw(wrap, good.cast_unchecked()).await.unwrap();
    assert_eq!(bob3.photon().restore_rooms().await.unwrap(), 1);
    assert!(bob3.get_room(&room_id).is_some());
}

/// A user in no room recovers on a new device: its leaf is vouched for by
/// the succession key all the same, so it publishes KeyPackages and can be
/// invited.
#[async_test]
async fn test_a_recovery_with_no_rooms_can_be_invited() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let store = bob.encryption().secret_storage().create_secret_store().await.unwrap();
    bob.photon().store_succession_key(&store).await;
    let recovery_key = store.secret_storage_key();

    let bob2 = signed_device(&server, &bob, vec![&alice], "D3V2").await;
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    bob2.photon().recover_with(&store, true).await;

    let room_id = alice.photon().create_room(Some("after")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob2).await;
    bob2.join_room_by_id(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob2]).await;
    assert!(in_group(&bob2, &room_id).await);
}

/// Recovery was set up by a client that knows nothing of hadron, so secret
/// storage holds no succession key. The first hadron device given the
/// recovery key makes one, stores it, and can be invited; the next device
/// finds it there.
#[async_test]
async fn test_a_recovery_with_no_succession_key_makes_one() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let name = matrix_sdk::photon::Photon::SUCCESSION_SECRET;
    let store = bob.encryption().secret_storage().create_secret_store().await.unwrap();
    assert_eq!(store.get_secret(name).await.unwrap(), None);
    let recovery_key = store.secret_storage_key();

    let bob2 = signed_device(&server, &bob, vec![&alice], "D3V2").await;
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    bob2.photon().recover_with(&store, false).await;
    let secret = store.get_secret(name).await.unwrap().expect("made and stored");

    let room_id = alice.photon().create_room(Some("after")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob2).await;
    bob2.join_room_by_id(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob2]).await;
    assert!(in_group(&bob2, &room_id).await);

    // A later device is given the same one, and makes no other.
    let bob3 = signed_device(&server, &bob, vec![&alice], "D3V3").await;
    let store = bob3.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    bob3.photon().recover_with(&store, true).await;
    assert_eq!(store.get_secret(name).await.unwrap(), Some(secret));
}

/// Setting up recovery creates the succession key and stores it in secret
/// storage. The recovery key then lets a new device replace the leaf,
/// changing the recovery key carries the succession key over, and a
/// succession key that has been replaced can no longer replace the leaf.
#[async_test]
async fn test_setting_recovery_up_makes_the_succession_key_and_the_recovery_key_uses_it() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let mut both = vec![leaf(&alice), leaf(&bob)];
    both.sort();

    // Bob sets up recovery. That creates his succession key, moves his
    // leaf to a key it vouches for, and puts its secret in secret storage,
    // with nothing further asked of the application. (This test calls the
    // photon functions that `Recovery::enable`, `recover` and `reset_key`
    // call, because the mock server has no key backup for those to run
    // against.)
    let first = leaf_key(&alice, &room_id, &bob).await;
    let store = bob.encryption().secret_storage().create_secret_store().await.unwrap();
    bob.photon().store_succession_key(&store).await;
    let recovery_key = store.secret_storage_key();
    let (start, leaves) = agree(&server, &queue, &[&alice, &bob], &room_id).await;
    assert_eq!(leaves, both);
    let pinned = leaf_key(&alice, &room_id, &bob).await;
    assert_ne!(pinned, first);
    let name = matrix_sdk::photon::Photon::SUCCESSION_SECRET;
    let secret = store.get_secret(name).await.unwrap().expect("in secret storage");
    bob.photon().save_snapshots().await.unwrap();

    // He logs in on another device while no device of his is online, and
    // enters the recovery key: the new device replaces his leaf without
    // being given anything else.
    let bob2 = signed_device(&server, &bob, vec![&alice], "D3V2").await;
    let storage = bob2.encryption().secret_storage();
    let store = storage.open_secret_store(&recovery_key).await.unwrap();
    bob2.photon().recover_with(&store, true).await;
    say(&bob2, &room_id, "recovered").await;
    settle(&server, &queue, &[&alice, &bob2]).await;
    assert!(in_group(&bob2, &room_id).await);
    assert_eq!(group(&alice, &room_id).await.1, both);
    assert!(group(&alice, &room_id).await.0 > start);
    assert_ne!(leaf_key(&alice, &room_id, &bob).await, pinned);
    assert_eq!(bodies(&alice, &room_id).await, ["recovered"]);
    assert_eq!(alice.photon().refusals_for_testing(), 0);

    // Changing the recovery key with the old one in hand (the key was
    // kept unlocked above) carries the same succession key over.
    let store = storage.create_secret_store().await.unwrap();
    bob2.photon().store_succession_key(&store).await;
    assert_eq!(store.get_secret(name).await.unwrap(), Some(secret.clone()));
    // Changing the recovery key without the old one (he lost it): no
    // device holds the succession key, so the device makes a new one and
    // the leaf's current key signs the move to it. Nobody refuses it,
    // because the key the leaf was under signed.
    let before = leaf_key(&alice, &room_id, &bob).await;
    let store = storage.create_secret_store().await.unwrap();
    bob2.photon().store_succession_key(&store).await;
    let again = store.get_secret(name).await.unwrap().expect("a new one");
    assert_ne!(again, secret);
    let (_, leaves) = agree(&server, &queue, &[&alice, &bob2], &room_id).await;
    assert_eq!(leaves, both);
    let repinned = leaf_key(&alice, &room_id, &bob).await;
    assert_ne!(repinned, before);
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    // (His member event names the new key once it is sent again; the key
    // that signs his events follows from it.)
    say(&bob2, &room_id, "pinned again").await;
    settle(&server, &queue, &[&alice, &bob2]).await;
    let epoch = agree(&server, &queue, &[&alice, &bob2], &room_id).await.0;
    bob2.photon().save_snapshots().await.unwrap();

    // The old succession key, which anyone with the old recovery key
    // holds, can no longer replace his leaf...
    let old = signed_device(&server, &bob, vec![&alice], "0LDK3Y").await;
    old.photon().unlock_succession_key(&secret, None);
    old.photon().usurp_leaf_for_testing(&alice, &room_id).await;
    settle(&server, &queue, &[&alice, &bob2]).await;
    assert_eq!(agree(&server, &queue, &[&alice, &bob2], &room_id).await, (epoch, both.clone()));
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, repinned);

    // ... and the new one does.
    let bob3 = signed_device(&server, &bob, vec![&alice], "D3V3").await;
    let line = bob2.photon().line_for_testing().await;
    bob3.photon().unlock_succession_key(&again, line.as_deref());
    bob3.photon().restore_rooms().await.unwrap();
    say(&bob3, &room_id, "recovered again").await;
    bob3.photon().lock_succession_key();
    settle(&server, &queue, &[&alice, &bob3]).await;
    assert!(in_group(&bob3, &room_id).await);
    assert_ne!(leaf_key(&alice, &room_id, &bob).await, repinned);
    assert_eq!(bodies(&alice, &room_id).await, ["recovered", "pinned again", "recovered again"]);
}

/// Bob, with recovery set up, logs in elsewhere and types his recovery
/// key, with his first device there (`home`) or not.
async fn recovery_key_login(home: bool) {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let store = bob.encryption().secret_storage().create_secret_store().await.unwrap();
    bob.photon().store_succession_key(&store).await;
    let recovery_key = store.secret_storage_key();
    let (start, _) = agree(&server, &queue, &[&alice, &bob], &room_id).await;
    let pinned = leaf_key(&alice, &room_id, &bob).await;
    bob.photon().save_snapshots().await.unwrap();
    let devices = bob.photon().device_group_for_testing().await.unwrap();

    let bob2 = signed_device(&server, &bob, vec![&alice], "D3V2").await;
    bob2.photon().set_enter_wait_ms(if home { 60_000 } else { 50 });
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    bob2.photon().recover_with(&store, false).await;
    if home {
        // The first device sees that the succession key its leaf is tied
        // to signed for the second device, and admits it. Bob's leaf is
        // not replaced, and the room sees only a commit taking a slot.
        let all = [&alice, &bob, &bob2];
        settle(&server, &queue, &all).await;
        assert!(in_group(&bob2, &devices).await);
        assert_eq!(bob2.photon().device_group_for_testing().await.unwrap(), devices);
        // It restores its rooms by itself once let in (this is for a
        // run where that has not finished yet).
        bob2.photon().restore_rooms().await.unwrap();
        assert!(bob2.get_room(&room_id).is_some());
        settle(&server, &queue, &all).await;
        say(&bob2, &room_id, "let in").await;
        agree(&server, &queue, &all, &room_id).await;
        assert_eq!(leaf_key(&alice, &room_id, &bob).await, pinned);
        assert_eq!(bodies(&bob, &room_id).await, ["let in"]);
        for client in all {
            assert_eq!(client.photon().refusals_for_testing(), 0);
            // The request to be admitted and its answer were sealed to
            // the key bob's devices share; nothing went over Olm between
            // them.
            assert_eq!(client.photon().olm_to_own_for_testing(), 0);
        }
    } else {
        // No device answers: it replaces his leaf and starts a device
        // group, whose id it records in secret storage for the next
        // login.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        settle(&server, &queue, &[&alice, &bob2]).await;
        let fresh = bob2.photon().device_group_for_testing().await.unwrap();
        assert_ne!(fresh, devices);
        let name = matrix_sdk::photon::Photon::DEVICES_SECRET;
        assert_eq!(store.get_secret(name).await.unwrap().as_deref(), Some(fresh.as_str()));
        say(&bob2, &room_id, "nobody home").await;
        settle(&server, &queue, &[&alice, &bob2]).await;
        assert!(group(&alice, &room_id).await.0 > start);
        assert_ne!(leaf_key(&alice, &room_id, &bob).await, pinned);
        assert_eq!(alice.photon().refusals_for_testing(), 0);
        assert_eq!(bob2.photon().olm_to_own_for_testing(), 0);
    }
}

/// A login with the recovery key takes the answer only of a leaf of the
/// line secret storage names: a leaf of another line, though it verifies
/// and is pinned to the same succession key (as one made with the
/// self-signing key alone can be), lets it into nothing
/// (`docs/hadron/INVARIANTS.md` S14).
#[async_test]
async fn test_a_login_takes_no_answer_from_another_line() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let store = bob.encryption().secret_storage().create_secret_store().await.unwrap();
    bob.photon().store_succession_key(&store).await;
    let devices = bob.photon().device_group_for_testing().await.unwrap();
    // Secret storage names the line bob's leaf is on. Here it is made to
    // name another, so that bob's own (honest) answer stands in for one
    // from a line that is not his.
    let name = matrix_sdk::photon::Photon::LEAF_SECRET;
    assert!(store.get_secret(name).await.unwrap().is_some());
    let other = vodozemac::Ed25519SecretKey::new().public_key().to_base64();
    store.put_secret(name, &other).await.unwrap();

    let bob2 = signed_device(&server, &bob, vec![&alice], "D3V2").await;
    bob2.photon().set_enter_wait_ms(60_000);
    let key = store.secret_storage_key();
    let store = bob2.encryption().secret_storage().open_secret_store(&key).await.unwrap();
    bob2.photon().recover_with(&store, false).await;
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    assert!(!in_group(&bob2, &devices).await);
    assert_eq!(bob2.photon().device_group_for_testing().await, None);
}

/// A device that is given the recovery key first asks the user's other
/// devices to admit it, and replaces the leaf only if none answers.
#[async_test]
async fn test_the_recovery_key_asks_a_device_before_it_replaces_the_leaf() {
    recovery_key_login(true).await;
    recovery_key_login(false).await;
}

/// A device that was logged out but kept its keys cannot take the user's
/// leaf by moving it to a key of its own from the epoch it was last in.
/// That move is as valid as the one the user's remaining device made from
/// the same epoch, except that the user's homeserver witnessed the
/// remaining device's move and witnesses nothing for a logged-out session
/// (`docs/hadron/INVARIANTS.md` S15).
#[async_test]
async fn test_a_device_that_left_cannot_move_the_leaf_from_before() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    // (The mock arbiter is also the homeserver that witnesses.)
    let (alice, bob, homeserver) = pair_and_arbiter(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().make_succession_key().await.unwrap();
        client.photon().top_up_key_packages().await.unwrap();
    }
    // A room with no arbiter: where one rules, the commit it heard of
    // first wins, and that is the move made when the device was removed.
    alice.photon().set_arbiter_rooms(false);
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().save_snapshots().await.unwrap();
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 2);
    let all = [&alice, &bob, &bob2];
    settle(&server, &queue, &all).await;
    say(&alice, &room_id, "to both").await;
    settle(&server, &queue, &all).await;
    assert_eq!(bodies(&bob2, &room_id).await, ["to both"]);
    // (The second device sends a message, so it has a slot in the leaf.
    // What it sends from then on is encrypted in the room's epoch, where
    // nobody checks which device sent it. A device that has never sent
    // sends only sealed traffic, which is refused once its key is behind
    // the leaf's: `INVARIANTS.md` S4.)
    say(&bob2, &room_id, "from the second").await;
    agree(&server, &queue, &all, &room_id).await;
    let devices = bob.photon().device_group_for_testing().await.unwrap();
    let key = leaf_key(&alice, &room_id, &bob).await;
    let (_, both) = group(&alice, &room_id).await;

    // Bob's second device is logged out, and his first moves the leaf to
    // a new key.
    let stay = [&alice, &bob];
    let seen = homeserver.witnessed.load(std::sync::atomic::Ordering::Relaxed);
    homeserver.logged_out.lock().unwrap().push(bob2.access_token().unwrap());
    server.delete_device(bob.user_id().unwrap(), "D3V2".into(), stay.to_vec()).await;
    bob.photon().reconcile(&devices).await.unwrap();
    for _ in 0..200 {
        settle(&server, &queue, &stay).await;
        if leaf_key(&alice, &room_id, &bob).await != key {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (_, leaves) = agree(&server, &queue, &stay, &room_id).await;
    assert_eq!(leaves, both);
    let moved = leaf_key(&alice, &room_id, &bob).await;
    assert_ne!(moved, key);
    assert!(homeserver.witnessed.load(std::sync::atomic::Ordering::Relaxed) > seen);

    // The logged-out device does the same from the epoch it is on, the
    // one before, which alice still holds. The homeserver witnesses
    // nothing for it. Whichever commit has the lower name, the room stays
    // on the branch whose move the homeserver witnessed.
    let seen = homeserver.witnessed.load(std::sync::atomic::Ordering::Relaxed);
    bob2.photon().rekey_leaves_for_testing().await.unwrap();
    assert_eq!(homeserver.witnessed.load(std::sync::atomic::Ordering::Relaxed), seen);
    settle(&server, &queue, &all).await;
    // (Without the witness the lower name would win, and the leaf would
    // go to the logged-out device in about half of all runs.)
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, moved);
    say(&bob, &room_id, "still ours").await;
    say(&alice, &room_id, "and mine").await;
    settle(&server, &queue, &all).await;
    let (_, leaves) = agree(&server, &queue, &stay, &room_id).await;
    assert_eq!(leaves, both);
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, moved);
    for client in stay {
        let seen = bodies(client, &room_id).await;
        assert!(seen.iter().any(|body| body == "still ours"), "{seen:?}");
        assert!(seen.iter().any(|body| body == "and mine"), "{seen:?}");
    }
    let seen = bodies(&bob2, &room_id).await;
    assert!(!seen.iter().any(|body| body == "and mine" || body == "still ours"), "{seen:?}");
}

/// A thief with the user's cross-signing keys, and a succession key of
/// their own signed by the stolen master key, can neither replace the
/// user's leaf nor get into the user's device group.
#[async_test]
async fn test_a_stolen_master_key_cannot_replace_the_leaf() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().make_succession_key().await.unwrap();
    let (epoch, both) = agree(&server, &queue, &[&alice, &bob], &room_id).await;
    let key = leaf_key(&alice, &room_id, &bob).await;
    bob.photon().save_snapshots().await.unwrap();

    // A thief holding every key that bob's devices cache (including the
    // master and self-signing keys) logs in and makes a succession key of
    // their own. The master key can sign that as it signed bob's. The
    // thief has it vouch for a leaf to replace bob's.
    let thief = signed_device(&server, &bob, vec![&alice], "TH13F").await;
    thief.photon().restore_rooms().await.unwrap();
    let theirs = thief.photon().make_succession_key().await.unwrap();
    thief.photon().unlock_succession_key(&theirs, None);
    thief.photon().usurp_leaf_for_testing(&alice, &room_id).await;
    settle(&server, &queue, &[&alice, &bob]).await;
    // Nor is the thief admitted to bob's device group by asking to be
    // let back in: bob has not verified it.
    let devices = bob.photon().device_group_for_testing().await.unwrap();
    thief.photon().ask_back_in_for_testing(&room_id).await;
    settle(&server, &queue, &[&alice, &bob, &thief]).await;
    assert_eq!(group(&bob, &devices).await.1.len(), 1);
    // Bob's leaf descends from a key his own succession key vouched
    // for, and a leaf vouched for by another succession key cannot
    // replace it: the commit is dropped before it is validated.
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    assert_eq!(agree(&server, &queue, &[&alice, &bob], &room_id).await, (epoch, both));
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, key);
}

/// An inviter does not add a user by a KeyPackage signed with a key that
/// the user's leaf has since moved on from, even if the server serves it
/// first. A device that was logged out may still hold that KeyPackage's
/// private keys and could open the Welcome.
#[async_test]
async fn test_a_key_package_from_before_the_leaf_moved_adds_nobody() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    // A second device of his publishes KeyPackages for the leaf. Then the
    // leaf moves to a key that device is not given.
    let old = admitted_device(&server, &bob, vec![&alice], "A0LD").await;
    settle(&server, &queue, &[&alice, &bob, &old]).await;
    old.photon().restore_rooms().await.unwrap();
    settle(&server, &queue, &[&alice, &bob, &old]).await;
    old.photon().top_up_key_packages().await.unwrap();
    let key = leaf_key(&alice, &room_id, &bob).await;
    bob.photon().rekey_leaves_for_testing().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let moved = leaf_key(&alice, &room_id, &bob).await;
    assert_ne!(moved, key);

    // The server still lists that device and serves its KeyPackages
    // first. Alice adds bob by a KeyPackage of his leaf's current key.
    let another = alice.photon().create_room(Some("another")).await.unwrap();
    alice.get_room(&another).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    let added = leaf_key(&alice, &another, &bob).await;
    assert_ne!(added, key, "added by a package of the key his leaf left");
    assert_eq!(added, moved);
}

/// When a user's leaf moves to a new key, a room the move did not reach
/// (the device stopped half way, or its commit was lost) is moved at the
/// next reconcile by any device of the user that holds the new key
/// (`docs/hadron/INVARIANTS.md` S3).
#[async_test]
async fn test_a_room_the_new_key_did_not_reach_is_moved_later() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    let key = leaf_key(&alice, &room_id, &bob).await;
    bob.photon().move_leaf_key_only_for_testing().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, key);

    bob.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_ne!(leaf_key(&alice, &room_id, &bob).await, key);
    assert_eq!(group(&alice, &room_id).await, group(&bob, &room_id).await);
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
    }
}

/// Whether a thief who holds every key that bob's devices cache, and a
/// succession key of their own, gets into a room that alice invites bob
/// to. If `knows_bob`, alice already shares a room with bob.
async fn thief_takes_the_invite(knows_bob: bool) -> bool {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    for client in [&alice, &bob] {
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

/// A device that holds the cross-signing keys, and that no device of the
/// user's admitted, is not given a room for the asking.
#[async_test]
async fn test_an_unadmitted_device_is_given_no_room() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    let thief = signed_device(&server, &bob, vec![&alice], "TH13F").await;
    assert!(!thief.photon().holds_room_for_testing(&room_id).await);
    thief.photon().request_room_for_testing(&room_id, bob.device_id().unwrap()).await;
    settle(&server, &queue, &[&alice, &bob, &thief]).await;
    assert!(!thief.photon().holds_room_for_testing(&room_id).await);
}

/// A device that holds the cross-signing keys and committed itself into
/// the device group, unadmitted, cannot hand the user's devices a leaf
/// key of its own making there (`docs/hadron/INVARIANTS.md` S7).
#[async_test]
async fn test_an_unadmitted_device_hands_out_no_leaf_key() {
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

    let thief = signed_device(&server, &bob, vec![&alice], "TH13F").await;
    thief.photon().set_unvetted_device_group_for_testing();
    assert_eq!(thief.photon().restore_rooms().await.unwrap(), 2);
    assert!(in_group(&thief, &devices).await);
    settle(&server, &queue, &[&alice, &bob, &thief]).await;
    assert_eq!(group(&bob, &devices).await.1.len(), 1);

    // A line of the thief's own, further along than bob's.
    let held = bob.photon().old_leaf_keys_for_testing().await;
    for _ in 0..4 {
        thief.photon().move_leaf_key_only_for_testing().await.unwrap();
    }
    let told = thief.photon().tell_leaf_key_for_testing(&room_id).await;
    settle(&server, &queue, &[&alice, &bob, &thief]).await;
    assert_eq!(bob.photon().old_leaf_keys_for_testing().await, held, "told: {told:?}");
}

/// When one of a user's devices is logged out, the remaining devices move
/// the leaf, and the key that signs the user's events, to new keys. The
/// device that left can no longer read the room, request repair, or take
/// the leaf back.
#[async_test]
async fn test_a_device_that_leaves_loses_the_leaf() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = shared_pair(&server, &queue).await;
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().save_snapshots().await.unwrap();
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 2);
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    bob.photon().save_snapshots().await.unwrap();
    let bob3 = admitted_device(&server, &bob, vec![&alice, &bob2], "D3V3").await;
    bob2.encryption().request_user_identity(bob.user_id().unwrap()).await.unwrap();
    assert_eq!(bob3.photon().restore_rooms().await.unwrap(), 2);
    let all = [&alice, &bob, &bob2, &bob3];
    settle(&server, &queue, &all).await;
    say(&alice, &room_id, "to all three").await;
    settle(&server, &queue, &all).await;
    assert_eq!(bodies(&bob2, &room_id).await, ["to all three"]);
    assert_eq!(bodies(&bob3, &room_id).await, ["to all three"]);
    let devices = bob.photon().device_group_for_testing().await.unwrap();
    let key = leaf_key(&alice, &room_id, &bob).await;
    // The key that signs bob's events, according to his member event as
    // alice holds it.
    let bobs = bob.photon().member_id().await.unwrap();
    let signs = |client: &Client| {
        let (client, room_id, bobs) = (client.clone(), room_id.clone(), bobs.clone());
        async move {
            let said = |dag: &mut matrix_sdk::photon::dag::RoomDag| dag.delegated(&bobs).unwrap();
            client.photon().with_dag_for_testing(&room_id, said).await.expect("delegates")
        }
    };
    let signed_by = signs(&alice).await;
    let (epoch, both) = group(&alice, &room_id).await;

    // Bob's third device is logged out. His first removes it from his
    // device group, and then moves the room's leaf to a new key: one
    // commit, which alice takes like any other, and his second follows
    // with the keys his first sends it in their device group.
    let stay = [&alice, &bob, &bob2];
    // Both of bob's remaining devices see the device go and may commit at
    // once. What stops them forking over and over is the commit delay
    // that each waits according to its rank among his devices, which
    // these tests otherwise set to zero. The delay set here is shorter
    // than a round of deliveries on a busy machine, so the two keep
    // resolving each other's commits until the delay, which doubles for
    // each fork in a row, exceeds a round.
    for client in [&bob, &bob2] {
        client.photon().set_commit_delay_ms(300);
    }
    server.delete_device(bob.user_id().unwrap(), "D3V3".into(), stay.to_vec()).await;
    bob.photon().reconcile(&devices).await.unwrap();
    // Relay until the room's leaf has moved and bob's devices agree.
    for _ in 0..200 {
        settle(&server, &queue, &stay).await;
        if leaf_key(&alice, &room_id, &bob).await != key
            && group(&bob, &devices).await == group(&bob2, &devices).await
            && group(&bob2, &room_id).await == group(&alice, &room_id).await
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(3300)).await;
    settle(&server, &queue, &stay).await;
    let me = bob.user_id().unwrap().to_owned();
    let mut bobs = vec![(me.clone(), bob.device_id().unwrap().to_owned()), (me, "D3V2".into())];
    bobs.sort();
    assert_eq!(group(&bob, &devices).await.1, bobs);
    assert_ne!(leaf_key(&alice, &room_id, &bob).await, key);
    // (One commit moves the leaf; another seals the member event that
    // announces the new key's inbox key.)
    let (moved, leaves) = agree(&server, &queue, &stay, &room_id).await;
    assert!(moved > epoch);
    // The key that signs his events changed too, because the device that
    // left also holds the old one.
    assert_ne!(signs(&alice).await, signed_by);
    assert_eq!(leaves, both);
    assert_eq!(alice.photon().refusals_for_testing(), 0);

    // The room carries on for the devices that remain. The second device
    // signs with the new key (it takes a slot by a commit under that
    // key). The device that left is sent nothing and stays where it was.
    say(&alice, &room_id, "not for the one that left").await;
    say(&bob, &room_id, "nor this").await;
    say(&bob2, &room_id, "nor this either").await;
    settle(&server, &queue, &all).await;
    let (spoken, _) = agree(&server, &queue, &stay, &room_id).await;
    // (The epoch is unchanged if the second device had already taken its
    // slot, in the commit announcing the leaf's new inbox key.)
    assert!(spoken >= moved);
    for client in stay {
        let seen = bodies(client, &room_id).await;
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_eq!(client.photon().refusals_for_testing(), 0);
    }
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, leaf_key(&bob2, &room_id, &bob).await);
    assert_eq!(bodies(&bob3, &room_id).await, ["to all three"]);
    assert_eq!(group(&bob3, &room_id).await.0, epoch);

    // The device that left kept the key the leaf was under, which bob's
    // master key still vouches for. Nobody answers repair traffic signed
    // with it: otherwise it could request what was sent since, sealed to
    // a key of its own.
    let sealed = alice.photon().sealed_for_testing();
    bob3.photon().resync().await.unwrap();
    settle(&server, &queue, &all).await;
    assert_eq!(alice.photon().sealed_for_testing(), sealed);
    assert_eq!(bodies(&bob3, &room_id).await, ["to all three"]);

    // Nor can it take the leaf back with that key by an external commit.
    // The leaf has moved on from that key, and the key does not come from
    // a later recovery, so nobody applies the commit and the room carries
    // on without it.
    let moved = leaf_key(&alice, &room_id, &bob).await;
    bob3.photon().usurp_leaf_for_testing(&alice, &room_id).await;
    settle(&server, &queue, &all).await;
    say(&bob, &room_id, "still ours").await;
    say(&alice, &room_id, "and mine").await;
    let (_, leaves) = agree(&server, &queue, &stay, &room_id).await;
    assert_eq!(leaves, both);
    assert_eq!(leaf_key(&alice, &room_id, &bob).await, moved);
    for client in stay {
        let seen = bodies(client, &room_id).await;
        assert!(seen.iter().any(|body| body == "still ours"), "{seen:?}");
        assert!(seen.iter().any(|body| body == "and mine"), "{seen:?}");
    }
    assert!(!bodies(&bob3, &room_id).await.iter().any(|body| body == "and mine"));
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

/// Bob's second device gets a room from his first while the Welcome that
/// was sent to it is held back (by the server, say), and the room moves
/// on. With `moved`, the Welcome's sender changes her leaf's key
/// meanwhile; with `third`, carl (in the room before bob) changes his.
/// Then the Welcome arrives. Returns the second device's extremities
/// before and after, whether its next commit was built on the Welcome's
/// epoch, and whether carl's leaf ended under the key he left (as any of
/// the others has it).
async fn late_welcome(moved: bool, third: bool) -> (usize, usize, bool, bool) {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().make_succession_key().await.unwrap();
    }
    bob.photon().save_snapshots().await.unwrap();
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    assert_eq!(bob2.photon().restore_rooms().await.unwrap(), 1);
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    for client in [&alice, &bob, &bob2] {
        client.photon().top_up_key_packages().await.unwrap();
    }
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;

    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    if third {
        set_up(&carl).await;
        carl.photon().make_succession_key().await.unwrap();
        carl.photon().top_up_key_packages().await.unwrap();
        alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
        relay(&server, &queue, &carl).await;
        carl.get_room(&room_id).unwrap().join().await.unwrap();
        settle(&server, &queue, &[&alice, &carl]).await;
    }
    let others: Vec<&Client> = if third { vec![&alice, &bob, &carl] } else { vec![&alice, &bob] };
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    let late = queue
        .lock()
        .unwrap()
        .get_mut(bob2.user_id().unwrap())
        .and_then(|devices| devices.remove(bob2.device_id().unwrap()))
        .unwrap_or_default();
    assert!(!late.is_empty());
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &others).await;
    say(&bob, &room_id, "one").await;
    settle(&server, &queue, &others).await;
    if moved {
        alice.photon().rekey_leaves_for_testing().await.unwrap();
        settle(&server, &queue, &others).await;
    }
    let left = if third { leaf_key(&alice, &room_id, &carl).await } else { Vec::new() };
    if third {
        carl.photon().rekey_leaves_for_testing().await.unwrap();
        settle(&server, &queue, &others).await;
        say(&carl, &room_id, "moved").await;
        settle(&server, &queue, &others).await;
        assert_ne!(leaf_key(&alice, &room_id, &carl).await, left);
    }
    say(&alice, &room_id, "two").await;
    settle(&server, &queue, &others).await;
    // The second device gets the room from the first.
    bob.photon().save_snapshots().await.unwrap();
    bob2.photon().restore_rooms().await.unwrap();
    let mut all = others.clone();
    all.push(&bob2);
    settle(&server, &queue, &all).await;
    assert!(in_group(&bob2, &room_id).await);
    let before = bob2.photon().extremities_for_testing(&room_id).await;

    queue
        .lock()
        .unwrap()
        .entry(bob2.user_id().unwrap().to_owned())
        .or_default()
        .entry(bob2.device_id().unwrap().to_owned())
        .or_default()
        .extend(late);
    relay(&server, &queue, &bob2).await;
    let after = bob2.photon().extremities_for_testing(&room_id).await;
    assert_eq!(after[0], before[0]);
    settle(&server, &queue, &all).await;
    let base = crate::fermion::resolution_base(&bob2, &room_id).await;
    let mut back = false;
    for client in &all {
        println!(
            "{}: {:?} extremities {}",
            client.device_id().unwrap(),
            group(client, &room_id).await,
            client.photon().extremities_for_testing(&room_id).await.len()
        );
        if third && !std::ptr::eq(*client, &carl) {
            let now = leaf_key(client, &room_id, &carl).await;
            println!("  has carl's leaf under the key he left: {}", now == left);
            back |= now == left;
        }
    }
    (before.len(), after.len(), after.get(1) == Some(&base), back)
}

/// A Welcome that arrives after its device got into the room another
/// way, and after the room moved on, is dropped: its epoch is behind the
/// one the device is at. Taken, it would be a branch of a fork again and
/// the device's next commit could be built on it
/// (`epochs_model::a_replayed_welcome_brings_back_an_epoch_left_behind`).
#[async_test]
async fn test_a_late_welcome_is_dropped() {
    let (before, after, on_it, _) = late_welcome(false, false).await;
    assert_eq!((before, after, on_it), (1, 1, false));
}

/// So it does not undo what the room did since. Carl's leaf moved to a
/// new key after the Welcome was made: nobody ends with it under the key
/// he left (as they did when the Welcome was taken, each following the
/// commit built on its epoch).
#[async_test]
async fn test_a_late_welcome_does_not_undo_a_leaf_key_move() {
    let (before, after, _, back) = late_welcome(false, true).await;
    assert_eq!((before, after, back), (1, 1, false));
}

/// Nor is one taken whose sender has changed her leaf's key since: what
/// she sealed with the key she left is dropped before it is opened (S4).
#[async_test]
async fn test_a_late_welcome_from_a_key_its_sender_left_is_dropped() {
    let (before, after, ..) = late_welcome(true, false).await;
    assert_eq!((before, after), (1, 1));
}

/// Alice invites bob to a second room; what she sent him for it is held
/// back, and, with `moved`, her leaf's key changes meanwhile (as it does
/// when a device of hers is removed, which still holds the old key).
/// Then it arrives. Whether bob takes it: how many sealed messages he
/// took, and whether he has the room.
async fn late_invite(moved: bool) -> (usize, bool) {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().make_succession_key().await.unwrap();
        client.photon().top_up_key_packages().await.unwrap();
    }
    let first = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&first).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&first).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    let second = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&second).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    let late = queue.lock().unwrap().remove(bob.user_id().unwrap()).unwrap_or_default();
    assert!(!late.is_empty());
    if moved {
        let left = leaf_key(&bob, &first, &alice).await;
        alice.photon().rekey_leaves_for_testing().await.unwrap();
        // Bob hears of the move in the room they share, and of nothing
        // else: whatever alice sends him for the second room meanwhile is
        // lost too.
        for _ in 0..20 {
            relay(&server, &queue, &bob).await;
            relay(&server, &queue, &alice).await;
            if leaf_key(&bob, &first, &alice).await != left {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_ne!(leaf_key(&bob, &first, &alice).await, left);
        queue.lock().unwrap().remove(bob.user_id().unwrap());
    }
    assert!(bob.get_room(&second).is_none(), "bob already has the second room");
    let before = bob.photon().sealed_for_testing();
    queue.lock().unwrap().insert(bob.user_id().unwrap().to_owned(), late);
    relay(&server, &queue, &bob).await;
    (bob.photon().sealed_for_testing() - before, bob.get_room(&second).is_some())
}

/// The first message of a room is taken from a sender whose key is the
/// one we know their leaf by.
#[async_test]
async fn test_an_invite_is_taken_from_the_key_we_know_its_sender_by() {
    let (taken, has_room) = late_invite(false).await;
    assert!(taken > 0 && has_room, "{taken} taken, room: {has_room}");
}

/// And not from a key their leaf has moved on from in a room we share
/// with them, though we hold no group for the room it is about (S4):
/// that is what a device of theirs that was removed can still send.
#[async_test]
async fn test_an_invite_from_a_key_its_sender_left_is_dropped() {
    let (taken, has_room) = late_invite(true).await;
    assert!(taken == 0 && !has_room, "{taken} taken, room: {has_room}");
}

/// A recovery from a room saved before another member's leaf moved is a
/// join on an old ticket: a branch from an epoch the room has built on,
/// with that leaf under the key it left. Nothing rules the fork here (no
/// arbiter, and a homeserver that witnesses nothing for the member who
/// moved), so the lower epoch id wins, the join's about one time in two.
/// Whoever mends the fork puts the leaf back under the key the room's
/// state has for it (`docs/hadron/INVARIANTS.md` G8), and its user's
/// device can still write (S20).
#[async_test]
async fn test_a_leaf_key_move_undone_by_a_fork_is_made_again() {
    leaf_move_undone(true).await;
}

/// Where the user has no KeyPackage for whoever mends the fork to put
/// the leaf back by, the leaf is removed all the same (it is under a key
/// a device of theirs that was removed still holds), and their device
/// adds itself again.
#[async_test]
async fn test_a_leaf_a_fork_took_back_is_removed_where_its_user_has_no_key_package() {
    leaf_move_undone(false).await;
}

async fn leaf_move_undone(packages: bool) {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, homeserver) = pair_and_arbiter(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().make_succession_key().await.unwrap();
        client.photon().top_up_key_packages().await.unwrap();
    }
    alice.photon().set_arbiter_rooms(false);
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    // The homeserver witnesses nothing for carl: with a witness anywhere
    // in his leaf's line, the branch his move is on outranks the other.
    homeserver.logged_out.lock().unwrap().push(carl.access_token().unwrap());
    set_up(&carl).await;
    carl.photon().make_succession_key().await.unwrap();
    carl.photon().top_up_key_packages().await.unwrap();
    for user in [&carl, &bob] {
        alice.get_room(&room_id).unwrap().invite_user_by_id(user.user_id().unwrap()).await.unwrap();
        relay(&server, &queue, user).await;
        user.get_room(&room_id).unwrap().join().await.unwrap();
        settle(&server, &queue, &[&alice, &bob, &carl]).await;
    }
    let store = bob.encryption().secret_storage().create_secret_store().await.unwrap();
    bob.photon().store_succession_key(&store).await;
    let recovery_key = store.secret_storage_key();
    settle(&server, &queue, &[&alice, &bob, &carl]).await;
    bob.photon().save_snapshots().await.unwrap();

    // Bob's device is gone from here on, and carl's leaf moves.
    let away = || {
        queue.lock().unwrap().remove(bob.user_id().unwrap());
    };
    let left = leaf_key(&alice, &room_id, &carl).await;
    carl.photon().rekey_leaves_for_testing().await.unwrap();
    away();
    settle(&server, &queue, &[&alice, &carl]).await;
    say(&carl, &room_id, "moved").await;
    away();
    settle(&server, &queue, &[&alice, &carl]).await;
    away();
    assert_ne!(leaf_key(&alice, &room_id, &carl).await, left);

    // Bob recovers on a new device, nobody answering, from the room as
    // he saved it. Nobody mends the fork yet.
    for client in [&alice, &carl] {
        client.photon().set_commit_delay_ms(u64::MAX / 2);
    }
    let bob2 = signed_device(&server, &bob, vec![&alice, &carl], "D3V2").await;
    bob2.photon().set_enter_wait_ms(50);
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    bob2.photon().recover_with(&store, false).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    away();
    let all = [&alice, &bob2, &carl];
    settle(&server, &queue, &all).await;

    // Alice mends it.
    if !packages {
        server.exhaust_one_time_keys(
            carl.user_id().unwrap().to_owned(),
            carl.device_id().unwrap().to_owned(),
        );
    }
    alice.photon().set_commit_delay_ms(0);
    alice.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    settle(&server, &queue, &all).await;
    carl.photon().set_commit_delay_ms(0);
    if !packages {
        // Carl has no leaf under the key he left, wherever the join won;
        // his device adds itself again.
        let carls = |client: &Client| {
            let (client, user) = (client.clone(), carl.user_id().unwrap().to_owned());
            let room_id = room_id.clone();
            async move {
                client
                    .photon()
                    .with_group_for_testing(&room_id, |group| {
                        let mut carls = group.members().filter(|m| {
                            matrix_sdk::photon::fermion::device_of(&m.credential)
                                .is_some_and(|(of, _)| of == user)
                        });
                        carls.next().map(|m| m.signature_key)
                    })
                    .await
                    .flatten()
            }
        };
        assert_ne!(carls(&alice).await, Some(left.clone()), "still under the key it left");
        for _ in 0..10 {
            if carls(&alice).await.is_some()
                && group(&carl, &room_id).await == group(&alice, &room_id).await
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            for client in all {
                client.photon().resync().await.unwrap();
            }
            settle(&server, &queue, &all).await;
        }
    }
    assert_ne!(leaf_key(&alice, &room_id, &carl).await, left, "back under the key it left");
    // Carl's device is where the room is, and writes.
    carl.photon().resync().await.unwrap();
    agree(&server, &queue, &[&alice, &carl], &room_id).await;
    assert_eq!(leaf_key(&carl, &room_id, &carl).await, leaf_key(&alice, &room_id, &carl).await);
    carl.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    say(&carl, &room_id, "still here").await;
    agree(&server, &queue, &[&alice, &carl], &room_id).await;
    assert_ne!(leaf_key(&alice, &room_id, &carl).await, left);
    // Where the join lost, bob's device is alone on the epoch it opened
    // (the others read what it says there). It hears at a heads exchange
    // that the room is out of its reach and, a commit delay on, asks for
    // a way in.
    for _ in 0..10 {
        if group(&bob2, &room_id).await == group(&alice, &room_id).await {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        for client in all {
            client.photon().resync().await.unwrap();
        }
        settle(&server, &queue, &all).await;
    }
    agree(&server, &queue, &all, &room_id).await;
    assert_eq!(leaf_key(&bob2, &room_id, &carl).await, leaf_key(&carl, &room_id, &carl).await);
}
