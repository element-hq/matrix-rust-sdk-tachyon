//! Forks of a room's MLS group, how they are resolved, and what a
//! dishonest arbiter or member can do (`docs/boson/DESIGN.md` §2.3 and §3).
//!
//! Each fork is built by hand: a committer is cut off from the mock arbiter,
//! so its commit goes out without a ruling and loses the fork to a ruled
//! one, and the test decides when each message is delivered. The mock
//! arbiter rules on every commit reported to it, in the order reported.
//!
//! The member elected to resolve a fork (the author of its lowest extremity)
//! does so as soon as it sees the fork, on a task of its own. So every test
//! captures all traffic for its whole run, and none asserts on whether that
//! task has run yet.
//!
//! The tests of sequenced rooms (`vanilla_mls`, §3.8), where the arbiter
//! keeps a log of commits and the group never forks, are at the end.

use std::{
    future::Future,
    sync::{Arc, Mutex, atomic::Ordering},
};

use matrix_sdk::{
    Client,
    photon::fermion::{
        arbiter::{COMMIT_TYPE, CommitContent},
        arbiter_room, commit_name,
    },
    ruma::{
        OwnedRoomId, UserId,
        events::room::{
            member::{MembershipState, RoomMemberEventContent},
            message::RoomMessageEventContent,
        },
        int,
        serde::Base64,
    },
    test_utils::mocks::{
        MatrixMockServer,
        encryption::{MockArbiter, PendingToDeviceMessages},
    },
};
use matrix_sdk_test::async_test;
use serde_json::json;

use super::fermion::{
    bobs_group, device, group, hold, joined_pair_in, joined_pair_with, lose, relay, release,
    resolution_base, timeline_bodies,
};

type Queue = Arc<Mutex<PendingToDeviceMessages>>;

/// The room's latest commit event: the name the arbiter knows it by, and
/// the epoch it was built on.
async fn last_commit(client: &Client, room_id: &OwnedRoomId) -> (String, Vec<u8>) {
    client
        .photon()
        .with_dag_for_testing(room_id, |dag| {
            let commit = dag
                .linearize()
                .unwrap()
                .into_iter()
                .rfind(|p| p.wire.event_type == COMMIT_TYPE)
                .unwrap();
            let content: CommitContent = serde_json::from_str(commit.wire.content.get()).unwrap();
            (commit_name(content.commit.as_bytes()), content.base.into_inner())
        })
        .await
}

/// The extremities of the room's epoch DAG as `client` holds it: one per
/// unresolved branch.
async fn extremities(client: &Client, room_id: &OwnedRoomId) -> Vec<Vec<u8>> {
    client.photon().extremities_for_testing(room_id).await
}

/// Capture every client's to-device traffic for as long as the guard lives.
async fn capture_all(
    server: &MatrixMockServer,
    queue: &Queue,
    clients: &[&Client],
) -> impl Drop + use<> {
    let senders: Vec<&UserId> = clients.iter().map(|c| c.user_id().unwrap()).collect();
    server.capture_put_to_device_traffic_from(&senders, queue.clone()).await
}

/// [`relay`] under the name these tests use.
async fn deliver(server: &MatrixMockServer, queue: &Queue, client: &Client) -> usize {
    relay(server, queue, client).await
}

async fn rotate(client: &Client, room_id: &OwnedRoomId) {
    client.photon().rotate_leaf(room_id).await.unwrap();
}

/// Cut `client` off from the arbiter while `f` runs, so that what it
/// commits goes out without a ruling.
async fn cut_off<F: Future>(arbiter: &MockArbiter, client: &Client, f: F) -> F::Output {
    arbiter.cut.lock().unwrap().push(client.user_id().unwrap().to_owned());
    let out = f.await;
    arbiter.cut.lock().unwrap().retain(|u| u != client.user_id().unwrap());
    out
}

/// Make a fork: every client rotates its leaf on the epoch they share.
/// The first reaches the arbiter, so its commit carries a ruling; the rest
/// are cut off from it.
async fn fork(arbiter: &MockArbiter, clients: &[&Client], room_id: &OwnedRoomId) {
    rotate(clients[0], room_id).await;
    for client in &clients[1..] {
        cut_off(arbiter, client, rotate(client, room_id)).await;
    }
}

/// Send `ruling` to the room as `courier`, attached to a commit event as
/// rulings are. The commit's base is an epoch nobody holds, so nobody
/// applies it: only the ruling is taken from it.
async fn post_ruling(courier: &Client, room_id: &OwnedRoomId, ruling: serde_json::Value) {
    let content = json!({
        "epoch": 99,
        "commit": "",
        "base": Base64::<ruma::serde::base64::Standard>::new(vec![0u8; 32]),
        "ruling": ruling,
    });
    courier.photon().send_event(room_id, COMMIT_TYPE, None, &content).await.unwrap();
}

async fn send(client: &Client, room_id: &OwnedRoomId, text: &str) {
    client
        .get_room(room_id)
        .unwrap()
        .send(RoomMessageEventContent::text_plain(text))
        .await
        .unwrap();
}

/// Carl, with KeyPackages published, who never commits of his own accord.
async fn carl_for(server: &MatrixMockServer, alice: &Client, bob: &Client) -> Client {
    let carl = server.set_up_carl_for_encryption(alice, bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().set_commit_delay_ms(u64::MAX / 2);
    carl.photon().top_up_key_packages().await.unwrap();
    carl
}

/// Alice, bob and carl in one room. Alice (leaf 0) makes the commits that
/// reconcile the group with the room; the others are set never to.
async fn joined_trio(
    server: &MatrixMockServer,
    queue: &Queue,
) -> (Client, Client, Client, OwnedRoomId, MockArbiter) {
    joined_trio_in(server, queue, false).await
}

/// [`joined_trio`], in a sequenced room if `vanilla_mls`.
async fn joined_trio_in(
    server: &MatrixMockServer,
    queue: &Queue,
    vanilla_mls: bool,
) -> (Client, Client, Client, OwnedRoomId, MockArbiter) {
    let (alice, bob, room_id, arbiter) = joined_pair_in(server, queue, vanilla_mls).await;
    let carl = carl_for(server, &alice, &bob).await;
    {
        let _traffic = capture_all(server, queue, &[&alice, &bob, &carl]).await;
        alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
        alice.photon().reconcile(&room_id).await.unwrap();
        deliver(server, queue, &bob).await;
        deliver(server, queue, &carl).await;
        carl.get_room(&room_id).unwrap().join().await.unwrap();
        deliver(server, queue, &alice).await;
        deliver(server, queue, &bob).await;
        // Bob may have seen the commit adding carl before the invite it
        // reacts to, and refused it until the room moved: a reconcile
        // retries it.
        bob.photon().reconcile(&room_id).await.unwrap();
    }
    let mut all = vec![device(&alice), device(&bob), device(&carl)];
    all.sort();
    for client in [&alice, &bob, &carl] {
        assert_eq!(
            group(client, &room_id).await,
            (2, all.clone()),
            "{}",
            client.user_id().unwrap()
        );
    }
    (alice, bob, carl, room_id, arbiter)
}

/// Have every client reconcile and deliver what that sends to the rest,
/// until two rounds pass with nothing sent, then assert that all hold the
/// same single extremity.
async fn settle(
    server: &MatrixMockServer,
    queue: &Queue,
    clients: &[&Client],
    room_id: &OwnedRoomId,
) {
    let mut quiet_rounds = 0;
    for _ in 0..8 {
        let mut quiet = true;
        for client in clients {
            client.photon().reconcile(room_id).await.unwrap();
            for other in clients.iter().filter(|c| c.user_id() != client.user_id()) {
                quiet &= deliver(server, queue, other).await == 0;
            }
        }
        quiet_rounds = if quiet { quiet_rounds + 1 } else { 0 };
        if quiet_rounds == 2 {
            break;
        }
    }
    let first = extremities(clients[0], room_id).await;
    assert_eq!(first.len(), 1, "one extremity");
    for client in &clients[1..] {
        assert_eq!(extremities(client, room_id).await, first, "{}", client.user_id().unwrap());
    }
}

/// Three concurrent commits on one epoch converge on the branch the arbiter
/// ruled on, and every member reads the messages sent on all three
/// branches.
#[async_test]
async fn test_a_three_way_fork_converges_on_the_ruled_branch() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;
    let all = [&alice, &bob, &carl];

    // Three concurrent rotations on epoch 2, alice's ruled.
    fork(&arbiter, &all, &room_id).await;
    for client in all {
        send(client, &room_id, &format!("from {}", client.user_id().unwrap())).await;
    }
    let alices_branch = extremities(&alice, &room_id).await[0].clone();
    for client in all {
        assert!(deliver(&server, &queue, client).await >= 4, "two commits and two messages");
        assert_eq!(timeline_bodies(client, &room_id).await.len(), 3);
    }

    settle(&server, &queue, &all, &room_id).await;
    for client in all {
        assert_eq!(resolution_base(client, &room_id).await, alices_branch);
        assert_eq!(group(client, &room_id).await.0, 4);
    }
    send(&carl, &room_id, "merged").await;
    assert_eq!(deliver(&server, &queue, &alice).await, 1);
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&alice, &room_id).await.last().unwrap(), "merged");
    assert_eq!(timeline_bodies(&bob, &room_id).await.last().unwrap(), "merged");
}

/// Two members that each resolve the same fork, without seeing the other's
/// resolution, fork again; that second fork is ruled on and resolved like
/// any other.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_fork_of_a_fork_collapses() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    let both = [&alice, &bob];

    // A fork, seen by both. The ruling alice's commit carries names her
    // branch; the elected resolver resolves on it when it gets round to it.
    fork(&arbiter, &both, &room_id).await;
    let (e2a, e2b) = (extremities(&alice, &room_id).await, extremities(&bob, &room_id).await);
    let (resolver, other) = if e2a[0] < e2b[0] { (&alice, &bob) } else { (&bob, &alice) };
    for client in both {
        assert_eq!(deliver(&server, &queue, client).await, 1);
    }

    // The other rotates before any resolution reaches it: a resolution of
    // its own, on the ruled branch too. It cannot reach the arbiter just
    // then, so the arbiter never hears of it and the ruling the resolver
    // sees still names the branch it holds; the resolver's resolution
    // forks the other's.
    arbiter.cut.lock().unwrap().push(other.user_id().unwrap().to_owned());
    rotate(other, &room_id).await;
    assert_eq!(resolution_base(other, &room_id).await, e2a[0]);
    let others_resolution = extremities(other, &room_id).await[0].clone();
    resolver.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(resolution_base(resolver, &room_id).await, e2a[0]);
    let resolvers_resolution = extremities(resolver, &room_id).await[0].clone();
    assert_ne!(others_resolution, resolvers_resolution);
    arbiter.cut.lock().unwrap().clear();

    // The fork of resolutions is ruled like any other (the first reported
    // wins) and collapses to one extremity, built on a resolution.
    settle(&server, &queue, &both, &room_id).await;
    let base = resolution_base(other, &room_id).await;
    assert!(base == others_resolution || base == resolvers_resolution, "built on a resolution");
    assert_eq!(group(&alice, &room_id).await.0, 4);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(4));
}

/// A commit made while a fork is open resolves the fork, and is built on
/// the branch the arbiter ruled on, not on the committer's own branch.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_rotation_during_a_fork_builds_on_the_ruled_branch() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    fork(&arbiter, &[&alice, &bob], &room_id).await;
    let alices_branch = extremities(&alice, &room_id).await[0].clone();
    assert_eq!(deliver(&server, &queue, &bob).await, 1);

    // Bob rotates: the resolution (his rotation, or the one his task made
    // first if he is the fork's elected resolver) is built on alice's
    // branch (the ruling's), not his own, and the commit on it is ruled
    // in turn.
    rotate(&bob, &room_id).await;
    assert_eq!(resolution_base(&bob, &room_id).await, alices_branch);
    assert_eq!(extremities(&bob, &room_id).await.len(), 1);
    assert!(bob.photon().ruling_for_testing(&room_id).await.map(|(i, _)| i) >= Some(2));
}

/// A resolver that learns from the arbiter of a ruled commit it does not
/// hold waits for it once. When that commit arrives, its branch, the only
/// ruled one, wins the fork.
#[async_test]
async fn test_a_ruled_commit_on_its_way_wins_the_fork_when_it_arrives() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Carl commits and the arbiter rules on it; alice and bob have not
    // seen his commit when, cut off from the arbiter, they fork between
    // themselves.
    rotate(&carl, &room_id).await;
    let mut carls = [hold(&queue, &alice), hold(&queue, &bob)];
    for client in [&alice, &bob] {
        cut_off(&arbiter, client, rotate(client, &room_id)).await;
    }
    let (e2a, e2b) = (extremities(&alice, &room_id).await, extremities(&bob, &room_id).await);
    for client in [&alice, &bob] {
        assert_eq!(deliver(&server, &queue, client).await, 1);
    }
    let (resolver, carls) =
        if e2a[0] < e2b[0] { (&alice, &mut carls[0]) } else { (&bob, &mut carls[1]) };

    // The resolver asks the arbiter what is latest before resolving: a
    // ruled commit it does not hold is on its way, so it waits one delay
    // for it, once (its spawned reconcile may have been that once, in
    // which case this one resolves the two unruled branches).
    resolver.photon().reconcile(&room_id).await.unwrap();

    // Carl's commit reaches it: a fork whose only ruled branch is carl's,
    // which wins; whoever's turn it is resolves on it (carl has not seen
    // the fork, so this member does when its delay is up).
    release(&queue, resolver, std::mem::take(carls));
    assert_eq!(deliver(&server, &queue, resolver).await, 1);
    assert!(extremities(resolver, &room_id).await.len() >= 2);
    resolver.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    assert_eq!(extremities(resolver, &room_id).await.len(), 1);
    assert_eq!(resolution_base(resolver, &room_id).await, extremities(&carl, &room_id).await[0]);
}

/// An arbiter cannot stall committers by ruling, every time it is asked,
/// on a new commit that nobody made. A committer waits for a ruled commit
/// it does not hold only once for each commit it actually receives, so the
/// phantom rulings cost one delay.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_an_arbiter_naming_phantoms_cannot_stall_a_commit() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    arbiter.phantoms.store(true, Ordering::Relaxed);

    let before = extremities(&alice, &room_id).await;
    rotate(&alice, &room_id).await;
    assert_eq!(extremities(&alice, &room_id).await, before, "waited once");
    rotate(&alice, &room_id).await;
    assert_ne!(extremities(&alice, &room_id).await, before, "then committed anyway");
    // Receiving alice's commit allows bob one more wait, and no more.
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    let before = extremities(&bob, &room_id).await;
    rotate(&bob, &room_id).await;
    assert_eq!(extremities(&bob, &room_id).await, before);
    rotate(&bob, &room_id).await;
    assert_ne!(extremities(&bob, &room_id).await, before);
}

/// A commit that arrives without a ruling is reported to the arbiter by
/// each member that receives it, and all get the same ruling. If the
/// arbiter will not rule on a commit, every member sees that refusal, not
/// only the commit's author.
#[async_test]
async fn test_an_unruled_commit_is_reported_by_whoever_receives_it() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    cut_off(&arbiter, &carl, rotate(&carl, &room_id)).await;
    let (name, _) = last_commit(&carl, &room_id).await;
    assert_ne!(alice.photon().ruling_for_testing(&room_id).await.map(|r| r.1), Some(name.clone()));
    assert_eq!(deliver(&server, &queue, &alice).await, 1);
    assert_eq!(alice.photon().ruling_for_testing(&room_id).await.map(|r| r.1), Some(name.clone()));

    // The arbiter censors it: bob, receiving it next, sees the refusal.
    arbiter.censored.lock().unwrap().push(name.clone());
    assert_eq!(bob.photon().unruled_for_testing(), 0);
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    assert_eq!(bob.photon().unruled_for_testing(), 1);
    assert_ne!(bob.photon().ruling_for_testing(&room_id).await.map(|r| r.1), Some(name));
}

/// Rotate `client`'s leaf until a commit goes out. A committer that learns
/// from the arbiter of a ruled commit it does not hold waits once for it
/// before committing anyway.
async fn rotate_through_the_wait(client: &Client, room_id: &OwnedRoomId) {
    let before = extremities(client, room_id).await;
    for _ in 0..4 {
        rotate(client, room_id).await;
        if extremities(client, room_id).await != before {
            return;
        }
    }
    panic!("never committed");
}

/// A member that is far behind commits on an old epoch, and the arbiter
/// rules on that commit after a branch of commits built on the same epoch
/// but before the branch's latest commit. The fork goes to the branch that
/// was ruled on first, not to the extremity that was ruled on first, so a
/// late commit cannot reset the room to an old epoch (`docs/boson/DESIGN.md`
/// §3.2).
#[async_test]
async fn test_a_late_commit_on_an_old_epoch_does_not_unseat_the_branch_ruled_before_it() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Alice commits twice, both ruled; bob follows, carl hears nothing.
    rotate(&alice, &room_id).await;
    rotate(&alice, &room_id).await;
    assert_eq!(deliver(&server, &queue, &bob).await, 2);
    let _stale = hold(&queue, &carl);

    // Carl commits on the epoch he is still at: ruled, after alice's two.
    rotate_through_the_wait(&carl, &room_id).await;
    let carls = hold(&queue, &alice);
    assert_eq!(carls.len(), 1);

    // Alice commits again: ruled after carl's.
    rotate_through_the_wait(&alice, &room_id).await;
    let alices = extremities(&alice, &room_id).await;
    assert_eq!(alices.len(), 1);

    // Carl's commit reaches alice: a fork of her branch of three ruled
    // commits against his one, ruled before her latest but after her
    // first. Her branch wins; carl's rotation is redone on it.
    release(&queue, &alice, carls);
    assert_eq!(deliver(&server, &queue, &alice).await, 1);
    assert_eq!(extremities(&alice, &room_id).await.len(), 2);
    alice.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    assert_eq!(extremities(&alice, &room_id).await.len(), 1);
    assert_eq!(resolution_base(&alice, &room_id).await, alices[0]);
}

/// When the arbiter rotates its signing key, members fetch its keys again
/// and go on verifying its rulings; no ruling is dropped.
#[async_test]
async fn test_a_rotated_arbiter_key_is_fetched_again() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    // A fork resolved on the ruling, which primes the key cache.
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    let (first, _) = alice.photon().ruling_for_testing(&room_id).await.unwrap();

    // The arbiter rotates its key. The next fork's rulings are signed by
    // the new one, which the cached keys do not verify: fetched again, they
    // do, and nobody drops a ruling.
    arbiter.rotate_key();
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    let (second, _) = alice.photon().ruling_for_testing(&room_id).await.unwrap();
    assert!(second > first, "no new ruling verified after the key rotation");
    for client in [&alice, &bob] {
        assert_eq!(client.photon().dropped_rulings_for_testing(), 0);
    }
}

/// Clients of the arbiter's own homeserver can verify its rulings.
/// Synapse's notary returns no keys from `/_matrix/key/v2/query` when asked
/// for its own server name, so a client falls back to
/// `/_matrix/key/v2/server`, where a homeserver serves its own keys.
#[async_test]
async fn test_the_arbiters_own_clients_verify_its_rulings_without_a_notary() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    // After the rotation the cached key does not verify new rulings, and
    // the notary returns no keys when asked again.
    arbiter.no_notary.store(true, Ordering::Relaxed);
    arbiter.rotate_key();
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    assert!(alice.photon().ruling_for_testing(&room_id).await.is_some(), "no ruling verified");
    for client in [&alice, &bob] {
        assert_eq!(client.photon().dropped_rulings_for_testing(), 0);
    }
}

/// A second ruling with an index already used, naming a different commit,
/// proves that the arbiter equivocated. The member that sees it stops
/// following rulings, and later forks still resolve by the rule for rooms
/// without an arbiter (`docs/boson/DESIGN.md` §3.4 and §3.5).
#[async_test]
async fn test_an_equivocating_arbiter_is_ignored_from_then_on() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    // A fork resolved on the ruling, which both hold.
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    let (index, canonical) = alice.photon().ruling_for_testing(&room_id).await.unwrap();

    // Bob posts a second ruling with that index, naming something else,
    // signed by the arbiter (the arbiter equivocated; bob only relays it).
    // Alice verifies it, sees the conflict, and stops following rulings.
    let second = arbiter.sign(
        alice.user_id().unwrap().server_name().as_str(),
        json!({ "room_id": arbiter_room(&room_id), "index": index, "canonical": "elsewhere", "ts": 2 }),
    );
    post_ruling(&bob, &room_id, second).await;
    assert_eq!(deliver(&server, &queue, &alice).await, 1);
    assert_eq!(alice.photon().equivocations_for_testing(), 1);
    assert_eq!(alice.photon().ruling_for_testing(&room_id).await, Some((index, canonical)));

    // The next fork still resolves, by the rule for a room without an
    // arbiter.
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    assert_eq!(alice.photon().equivocations_for_testing(), 1);
}

/// A ruling whose `prev` is not the hash of the ruling a member already
/// holds for the preceding index counts as an equivocation.
#[async_test]
async fn test_a_ruling_off_the_chain_is_an_equivocation() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    fork(&arbiter, &[&alice, &bob], &room_id).await;
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    let (index, canonical) = alice.photon().ruling_for_testing(&room_id).await.unwrap();

    // The next ruling names the canonical alice already holds, which any
    // honest chain may, but its `prev` is not the ruling she holds: the
    // arbiter keeps a second chain for someone else. One broken link is
    // enough to convict it.
    let next = arbiter.sign(
        alice.user_id().unwrap().server_name().as_str(),
        json!({ "room_id": arbiter_room(&room_id), "index": index + 1, "canonical": canonical, "prev": "elsewhere", "ts": 2 }),
    );
    post_ruling(&bob, &room_id, next).await;
    assert_eq!(deliver(&server, &queue, &alice).await, 1);
    assert_eq!(alice.photon().equivocations_for_testing(), 1);
    assert_eq!(alice.photon().ruling_for_testing(&room_id).await, Some((index, canonical)));
}

/// The ruling the arbiter gives a committer travels in the commit event, so
/// members that never contacted the arbiter hold it too.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_commit_carries_its_ruling() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    // Alice commits; the arbiter's acceptance comes with a signed ruling,
    // which rides in the commit event, so bob (who asked the arbiter
    // nothing) holds it too.
    rotate(&alice, &room_id).await;
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    let (commit, _) = last_commit(&alice, &room_id).await;
    assert_eq!(bob.photon().ruling_for_testing(&room_id).await.map(|(_, c)| c), Some(commit));
    assert_eq!(bob.photon().equivocations_for_testing(), 0);
}

/// If the member elected to resolve a fork never does, another member
/// resolves it after a delay, on the ruled branch.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_fork_whose_resolver_is_gone_is_resolved_by_the_rest() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    for client in [&alice, &bob] {
        client.photon().set_commit_delay_ms(0);
    }

    // A fork whose elected resolver never sees it (its deliveries are
    // lost, so to the room it looks offline). The other member resolves
    // on the ruled branch after its fallback delay (zero here).
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    let (e2a, e2b) = (extremities(&alice, &room_id).await, extremities(&bob, &room_id).await);
    let (resolver, other) = if e2a[0] < e2b[0] { (&alice, &bob) } else { (&bob, &alice) };
    lose(&queue, resolver);
    assert_eq!(deliver(&server, &queue, other).await, 1);
    let ruled = e2a[0].clone();
    for _ in 0..50 {
        if extremities(other, &room_id).await.len() == 1 {
            break;
        }
        other.photon().reconcile(&room_id).await.unwrap();
        matrix_sdk_common::sleep::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(extremities(other, &room_id).await.len(), 1, "the fallback never resolved");
    assert_eq!(resolution_base(other, &room_id).await, ruled);
}

/// A ruling that the arbiter did not sign is ignored, and the fork resolves
/// on the branch the arbiter did rule on.
#[async_test]
async fn test_a_forged_ruling_is_ignored() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    // Bob posts a "ruling" naming his own branch, signed by nobody, before
    // alice has even seen the fork.
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    let alices_branch = extremities(&alice, &room_id).await[0].clone();
    let (bobs_commit, _) = last_commit(&bob, &room_id).await;
    let forged = json!({
        "room_id": arbiter_room(&room_id),
        "index": 99,
        "canonical": bobs_commit,
        "ts": 1,
        "signatures": { "example.org": { "ed25519:mock": "bm90IGEgc2lnbmF0dXJl" } },
    });
    post_ruling(&bob, &room_id, forged).await;
    for client in [&alice, &bob] {
        assert!(deliver(&server, &queue, client).await >= 1);
    }
    // (Alice reports bob's unruled commit herself when it reaches her, so
    // it may well be ruled by now: by the arbiter, not at 99.)
    assert_ne!(alice.photon().ruling_for_testing(&room_id).await.map(|(i, _)| i), Some(99));

    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    assert_eq!(resolution_base(&alice, &room_id).await, alices_branch);
    assert_eq!(resolution_base(&bob, &room_id).await, alices_branch);
}

/// A fork can be resolved while nobody can reach the arbiter. The arbiter
/// then rules on the next commit, built on a resolution it never heard of,
/// like any other.
#[async_test]
async fn test_a_commit_after_a_heal_is_ruled_on_the_resolution() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    // A fork the arbiter heard of (alice's branch canonical), resolved
    // while nobody could reach the arbiter, so the arbiter hears nothing
    // of the resolution.
    fork(&arbiter, &[&alice, &bob], &room_id).await;
    arbiter
        .cut
        .lock()
        .unwrap()
        .extend([alice.user_id().unwrap().to_owned(), bob.user_id().unwrap().to_owned()]);
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    assert_eq!(group(&alice, &room_id).await.0, 3);

    // The arbiter is back. Alice commits on the resolution it never heard
    // of. It rules on her commit like any other (it does not validate
    // what it orders), so the latest ruling names the latest commit.
    arbiter.cut.lock().unwrap().clear();
    rotate(&alice, &room_id).await;
    let (latest, _) = last_commit(&alice, &room_id).await;
    assert_eq!(alice.photon().ruling_for_testing(&room_id).await.map(|(_, c)| c), Some(latest));
}

/// A commit from a kicked user's device, which the arbiter rules on because
/// it cannot tell members from non-members, is applied by no member.
#[async_test]
async fn test_a_kicked_device_moves_nobody() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Alice kicks carl; carl never hears of it and keeps his leaf.
    alice.get_room(&room_id).unwrap().kick_user(carl.user_id().unwrap(), None).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    lose(&queue, &carl);
    deliver(&server, &queue, &bob).await;

    // Carl commits. The arbiter cannot tell him from a member and rules on
    // it, but it moves no member: the DAG soft-fails an event from a user
    // who is not joined, and a commit from a device the room does not want
    // is refused at the merge point.
    rotate(&carl, &room_id).await;
    deliver(&server, &queue, &bob).await;
    assert_eq!(extremities(&bob, &room_id).await.len(), 1);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(3));
}

/// When the commit removing a kicked user's device is on the branch that
/// loses a fork, the device is removed again on the branch that wins.
#[async_test]
async fn test_a_kick_on_the_losing_branch_is_redone_on_the_canonical_one() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Bob's rotation is ruled; alice's kick of carl, cut off, forks it.
    rotate(&bob, &room_id).await;
    alice.get_room(&room_id).unwrap().kick_user(carl.user_id().unwrap(), None).await.unwrap();
    cut_off(&arbiter, &alice, alice.photon().reconcile(&room_id)).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.1.len(), 2);
    assert_eq!(deliver(&server, &queue, &bob).await, 2, "the kick and the commit");
    assert!(deliver(&server, &queue, &alice).await >= 1);
    assert!(deliver(&server, &queue, &carl).await >= 2);
    assert_eq!(bobs_group(&carl, &room_id).await, None, "carl is out on alice's branch");

    // The resolution lands on bob's branch, where carl is still a leaf, and
    // removes him again (in the resolution itself if bob resolves, since he
    // sees the difference; a commit later if alice does).
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    let mut two = vec![device(&alice), device(&bob)];
    two.sort();
    assert_eq!(group(&alice, &room_id).await.1, two);
    assert_eq!(group(&bob, &room_id).await.1, two);
    assert!(group(&bob, &room_id).await.0 >= 4, "resolved on bob's branch, then removed");
    assert_eq!(bobs_group(&carl, &room_id).await, None);
}

/// A device added on the branch that loses a fork is added again on the
/// winning branch, with a new Welcome.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_an_add_on_the_losing_branch_is_rewelcomed() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let carl = carl_for(&server, &alice, &bob).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Bob's rotation is ruled; alice, cut off, adds carl on a fork of it.
    rotate(&bob, &room_id).await;
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    cut_off(&arbiter, &alice, alice.photon().reconcile(&room_id)).await.unwrap();
    deliver(&server, &queue, &carl).await;
    assert_eq!(bobs_group(&carl, &room_id).await, Some(2), "joined on alice's branch");
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &bob).await;

    // The resolution lands on bob's branch, without carl; alice re-adds him
    // with a fresh Welcome, and he starts over on the canonical branch.
    settle(&server, &queue, &[&alice, &bob, &carl], &room_id).await;
    let mut all = vec![device(&alice), device(&bob), device(&carl)];
    all.sort();
    assert_eq!(group(&alice, &room_id).await.1, all);
    assert_eq!(group(&carl, &room_id).await, group(&bob, &room_id).await);
    send(&carl, &room_id, "third time lucky").await;
    assert_eq!(deliver(&server, &queue, &alice).await, 1);
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&alice, &room_id).await.last().unwrap(), "third time lucky");
    assert_eq!(timeline_bodies(&bob, &room_id).await.last().unwrap(), "third time lucky");
}

/// In a fork two commits deep on each side, every member reads the messages
/// sent on both branches, and the fork resolves on the ruled branch.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_deep_fork_keeps_every_branchs_messages() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    // Each side rotates twice, chatting at each epoch, before hearing from
    // the other; bob is cut off from the arbiter meanwhile.
    for client in [&alice, &bob] {
        for n in 1..=2 {
            cut_off(&arbiter, &bob, rotate(client, &room_id)).await;
            send(client, &room_id, &format!("{} at {n}", client.user_id().unwrap())).await;
        }
    }
    let alices_branch = extremities(&alice, &room_id).await[0].clone();
    for client in [&alice, &bob] {
        assert_eq!(deliver(&server, &queue, client).await, 4);
        assert_eq!(timeline_bodies(client, &room_id).await.len(), 4);
    }

    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    assert_eq!(resolution_base(&alice, &room_id).await, alices_branch);
    assert_eq!(group(&alice, &room_id).await.0, 4);
    assert_eq!(bobs_group(&bob, &room_id).await, Some(4));
}

/// A joiner whose Welcome arrives late, after commits and messages built on
/// events from an epoch it never held, still converges on the room. What
/// lies between its invite bundle and its Welcome, and the parents of every
/// later commit, reach it through repair (`docs/boson/DESIGN.md` §5).
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_a_joiner_behind_a_gap_it_cannot_read_catches_up_by_repair() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    let carl = carl_for(&server, &alice, &bob).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    // Alice renames the room and rotates (epoch 2). The invite bundle is a
    // snapshot of that epoch; what follows under it carl will never read.
    alice_room.set_name("renamed".to_owned()).await.unwrap();
    rotate(&alice, &room_id).await;
    deliver(&server, &queue, &bob).await;
    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    // The invite's reconcile adds carl (epoch 3) while bob, not yet
    // knowing, chats under 2: a parent of everything after it that carl
    // is never sent.
    send(&bob, &room_id, "under one").await;
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &bob).await;
    // Alice chats under 3, rotates (epoch 4, sent under 3) and bob chats
    // under 4, all before carl hears a thing.
    send(&alice, &room_id, "under two").await;
    deliver(&server, &queue, &bob).await;
    rotate(&alice, &room_id).await;
    deliver(&server, &queue, &bob).await;
    send(&bob, &room_id, "under three").await;
    deliver(&server, &queue, &alice).await;
    // Carl's inbox: the invite, the Welcome, the epoch 4 commit and bob's
    // message. Reorder it so that the Welcome arrives last.
    {
        let mut queue = queue.lock().unwrap();
        let inbox = queue
            .get_mut(carl.user_id().unwrap())
            .unwrap()
            .get_mut(carl.device_id().unwrap())
            .unwrap();
        let types: Vec<String> = inbox
            .iter()
            .map(|m| {
                m.deserialize_as::<serde_json::Value>().unwrap()["type"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        // Two Olm envelopes from alice: the invite bundle, then the Welcome.
        let at = types
            .iter()
            .rposition(|t| t == "m.room.encrypted")
            .unwrap_or_else(|| panic!("{types:?}"));
        assert_eq!(types.iter().filter(|t| *t == "m.room.encrypted").count(), 2, "{types:?}");
        let welcome = inbox.remove(at);
        inbox.push(welcome);
    }
    deliver(&server, &queue, &carl).await;
    assert_eq!(bobs_group(&carl, &room_id).await, Some(3), "epoch 4 waits for its parents");
    let carl_room = carl.get_room(&room_id).unwrap();
    carl_room.join().await.unwrap();

    // Repair: carl asks for the commit's parents and the peers answer,
    // until nothing more is sent.
    for _ in 0..6 {
        let mut moved = false;
        for client in [&alice, &bob, &carl] {
            moved |= deliver(&server, &queue, client).await > 0;
        }
        if !moved {
            break;
        }
    }
    assert_eq!(carl_room.name().as_deref(), Some("renamed"));
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["under one", "under two", "under three"]);
    assert_eq!(bobs_group(&carl, &room_id).await, Some(4));
    let joined = carl_room.members(matrix_sdk::RoomMemberships::JOIN).await.unwrap();
    assert_eq!(joined.len(), 3);
    settle(&server, &queue, &[&alice, &bob, &carl], &room_id).await;
}

/// A Welcome carries the ancestry of the commit that added the joiner. The
/// events sent between the joiner's invite bundle and that commit were
/// encrypted in an epoch the joiner never held, and would otherwise reach
/// it only through repair, which costs round trips to peers.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_the_welcome_carries_the_gap_since_the_invite() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    // Carl, with no KeyPackage yet: the invite's reconcile cannot add him.
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    carl.photon().set_require_cross_signed_devices(false);
    carl.photon().set_commit_delay_ms(u64::MAX / 2);
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    alice_room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    deliver(&server, &queue, &bob).await;
    send(&bob, &room_id, "before").await;
    deliver(&server, &queue, &alice).await;
    alice_room.set_name("renamed".to_owned()).await.unwrap();
    // Alice rotates (epoch 2): the rename is in the commit's ancestry.
    rotate(&alice, &room_id).await;
    deliver(&server, &queue, &bob).await;
    assert_eq!(group(&alice, &room_id).await.0, 2, "carl not added yet");
    // Now he can be: the commit's ancestry is the chat above.
    carl.photon().top_up_key_packages().await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &bob).await;
    // The invite bundle and the Welcome, nothing else.
    deliver(&server, &queue, &carl).await;
    assert_eq!(bobs_group(&carl, &room_id).await, Some(3));
    let carl_room = carl.get_room(&room_id).unwrap();
    carl_room.join().await.unwrap();
    assert_eq!(carl_room.name().as_deref(), Some("renamed"));
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["before"]);
}

/// A request for missing events that goes unanswered (the peer's server may
/// be unreachable) does not stop the member asking others. Once the
/// patience window has passed, a peer whose announced heads the member
/// lacks is asked too, while the first request is still open.
#[async_test]
async fn test_an_unanswered_ask_does_not_block_asking_a_peer_that_is_ahead() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Two of alice's messages never reach carl; the third parks, and carl
    // asks alice, who never answers.
    send(&alice, &room_id, "one").await;
    send(&alice, &room_id, "two").await;
    deliver(&server, &queue, &bob).await;
    lose(&queue, &carl);
    send(&alice, &room_id, "three").await;
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    assert!(timeline_bodies(&carl, &room_id).await.is_empty());
    assert_eq!(lose(&queue, &alice), 1, "carl's ask");

    // Bob's heads show him ahead: within the patience window, carl waits
    // on alice (one ask per room at a time).
    bob.photon().resync().await.unwrap();
    deliver(&server, &queue, &carl).await;
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    assert!(timeline_bodies(&carl, &room_id).await.is_empty(), "nothing asked of bob yet");
    // Past it, carl asks bob too.
    carl.photon().set_ask_patience_ms(0);
    bob.photon().resync().await.unwrap();
    deliver(&server, &queue, &carl).await;
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["one", "two", "three"]);
}

/// Messages concurrent with a joiner's invite are withheld from it by every
/// peer, yet later events name them as parents. Once one peer has been
/// asked for such a parent and has answered without it, the parent counts
/// as a gap for every event waiting on it, whichever peer sent that event,
/// and those events are accepted over the gap.
#[async_test]
async fn test_a_parent_one_peer_was_asked_for_and_lacked_is_a_gap_for_all() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    let carl = carl_for(&server, &alice, &bob).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Bob's "secret" predates carl's invite but reaches alice after she
    // committed the add, so her next message cites it; no peer will ever
    // send it to carl.
    send(&bob, &room_id, "secret").await;
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &bob).await;
    bob.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &carl).await;

    // Both cite the secret. Carl parks both and asks alice for it; bob is
    // not asked while alice's ask is open.
    send(&alice, &room_id, "m1").await;
    send(&bob, &room_id, "m2").await;
    deliver(&server, &queue, &carl).await;
    assert!(timeline_bodies(&carl, &room_id).await.is_empty());
    // Alice's answer has nothing: both are accepted over the gap, bob's
    // too, without asking him as well.
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &carl).await;
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["m1", "m2"]);
}

/// A chain of events, each waiting on a gap and on the event before it, is
/// accepted in full once the answer that establishes the gaps arrives. An
/// answer that brings no events is not followed by another request, so
/// accepting one link per answer would leave the rest of the chain waiting.
#[async_test]
async fn test_a_chain_of_events_over_gaps_goes_in_with_one_answer() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    let carl = carl_for(&server, &alice, &bob).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // As in the test above: "secret" is a parent of alice's next message
    // and is withheld from carl.
    send(&bob, &room_id, "secret").await;
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &bob).await;
    bob.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &carl).await;

    // "lost" reaches nobody. "m2" cites it and "m1", which cites the
    // secret; carl gets m2 alone, and his ask of bob goes astray.
    send(&bob, &room_id, "lost").await;
    lose(&queue, &alice);
    lose(&queue, &carl);
    send(&alice, &room_id, "m1").await;
    lose(&queue, &carl);
    deliver(&server, &queue, &bob).await;
    send(&bob, &room_id, "m2").await;
    lose(&queue, &alice);
    deliver(&server, &queue, &carl).await;
    lose(&queue, &bob);
    assert!(timeline_bodies(&carl, &room_id).await.is_empty());
    // Alice's heads have him ask her. She sends m1, which waits on the
    // secret; asked for that, she has nothing to send. Now m1 goes in
    // over its gap, and m2 over its own (she had no "lost" either) in the
    // same round: no other ask would follow an answer with nothing in it.
    carl.photon().set_ask_patience_ms(0);
    carl.photon().set_ask_timeout_ms(0);
    alice.photon().resync().await.unwrap();
    lose(&queue, &bob);
    for _ in 0..2 {
        deliver(&server, &queue, &carl).await;
        lose(&queue, &bob);
        deliver(&server, &queue, &alice).await;
        lose(&queue, &bob);
    }
    deliver(&server, &queue, &carl).await;
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["m1", "m2"]);
}

/// A member that accepted an event over a gap remembers the hole and keeps
/// asking for it until it is filled. A peer assumes the asker holds every
/// ancestor of the events it says it holds, so without that the events
/// behind the gap would never be sent.
#[async_test]
async fn test_a_hole_left_by_a_gap_is_asked_for_until_filled() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // "one" reaches nobody; "two" reaches carl, who parks it and asks
    // alice for "one"; alice never answers.
    send(&alice, &room_id, "one").await;
    lose(&queue, &bob);
    lose(&queue, &carl);
    send(&alice, &room_id, "two").await;
    lose(&queue, &bob);
    deliver(&server, &queue, &carl).await;
    assert_eq!(lose(&queue, &alice), 1, "carl's ask");
    // Bob's heads lead carl to ask him instead; bob has nothing, so "two"
    // is accepted over the gap.
    carl.photon().set_ask_patience_ms(0);
    bob.photon().resync().await.unwrap();
    deliver(&server, &queue, &carl).await;
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["two"]);
    // Alice's heads name nothing carl lacks, but the hole is still asked
    // for (her unanswered ask has timed out), and she fills it.
    carl.photon().set_ask_timeout_ms(0);
    alice.photon().resync().await.unwrap();
    deliver(&server, &queue, &carl).await;
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &carl).await;
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["one", "two"]);
}

/// A heads announcement names the announcer's epoch extremities and the
/// commits that started them, so a peer that missed a commit which no
/// later event refers to fetches it and reaches the epoch.
#[async_test]
async fn test_a_heads_exchange_brings_a_missed_commit_and_its_epoch() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    rotate(&alice, &room_id).await;
    lose(&queue, &bob);
    assert_ne!(extremities(&alice, &room_id).await, extremities(&bob, &room_id).await);
    alice.photon().resync().await.unwrap();
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &bob).await;
    assert_eq!(extremities(&alice, &room_id).await, extremities(&bob, &room_id).await);
}

/// A joiner is sent no message from before its invite, by any route. Here
/// the earlier messages are too many for one chunk of the Welcome's
/// history, so the joiner would get some with the Welcome and ask peers for
/// the rest; neither route may send them.
#[async_test]
async fn test_a_joiner_reads_nothing_from_before_its_invite() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    let carl = carl_for(&server, &alice, &bob).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    let mut secrets = Vec::new();
    for i in 0..25 {
        send(&bob, &room_id, &format!("secret {i} {}", "x".repeat(2048))).await;
        secrets
            .extend(bob.photon().with_dag_for_testing(&room_id, |d| d.event_extremities()).await);
    }
    deliver(&server, &queue, &alice).await;
    assert_eq!(timeline_bodies(&alice, &room_id).await.len(), 25);

    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    deliver(&server, &queue, &bob).await;
    send(&alice, &room_id, "after").await;
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    // Whatever the Welcome left out, carl asks for; alice answers.
    for _ in 0..3 {
        carl.photon().resync().await.unwrap();
        deliver(&server, &queue, &alice).await;
        deliver(&server, &queue, &carl).await;
    }
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["after"]);
    // Carl's DAG starts at the invite bundle, so he would not keep them,
    // but sending them at all would hand their plaintext to a device that
    // never held their epochs.
    let fetched = carl.photon().fetched_for_testing().await;
    let leaked = secrets.iter().filter(|id| fetched.contains(id)).count();
    assert_eq!(leaked, 0, "pre-invite events were sent to the joiner");
}

/// A joiner is sent state events that are concurrent with its invite, even
/// though they sort before it. An invitee is given the room's whole state
/// DAG in its invite bundle anyway, so only messages from before the invite
/// are withheld; a state event the bundle lacked may be a parent of what
/// follows.
#[async_test]
async fn test_a_joiner_is_sent_state_concurrent_with_its_invite() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    let carl = carl_for(&server, &alice, &bob).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Bob changes his display name before the invite, but alice sees it
    // after: carl's bundle lacks it and it sorts before his invite.
    let mut early = RoomMemberEventContent::new(MembershipState::Join);
    early.displayname = Some("early".to_owned());
    bob.get_room(&room_id)
        .unwrap()
        .send_state_event_for_key(bob.user_id().unwrap(), early)
        .await
        .unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    // Alice's next message names the rename as state; carl parks it and
    // asks her.
    send(&alice, &room_id, "later").await;
    deliver(&server, &queue, &carl).await;
    for _ in 0..3 {
        deliver(&server, &queue, &alice).await;
        deliver(&server, &queue, &carl).await;
    }
    assert_eq!(timeline_bodies(&carl, &room_id).await, ["later"]);
    let bob_seen =
        carl.get_room(&room_id).unwrap().get_member_no_sync(bob.user_id().unwrap()).await;
    assert_eq!(bob_seen.unwrap().unwrap().display_name(), Some("early"));
}

/// An honest state change made concurrently with a commit counts under
/// that commit's seal, because the sealed state still authorises its
/// sender, so the room ends up with both changes.
#[async_test]
async fn test_a_state_change_concurrent_with_a_commit_counts() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_with(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_room = bob.get_room(&room_id).unwrap();

    alice_room.update_power_levels(vec![(bob.user_id().unwrap(), int!(50))]).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &bob).await;

    // Alice sets the topic and seals it; bob, not knowing, renames the
    // room and seals that: a fork, and alice's commit had not seen bob's
    // rename.
    alice_room.set_room_topic("sealed").await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    bob_room.set_name("late".to_owned()).await.unwrap();
    bob.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    for _ in 0..3 {
        for client in [&alice, &bob] {
            client.photon().reconcile(&room_id).await.unwrap();
            deliver(&server, &queue, client).await;
        }
    }
    for room in [&alice_room, &bob_room] {
        assert_eq!(room.name().as_deref(), Some("late"));
        assert_eq!(room.topic().as_deref(), Some("sealed"));
    }
}

/// Two halves of a partitioned room that each kick a member of the other
/// merge again when the partition heals. With membership decided by the
/// MLS tree alone, each half would remove the other from its tree, encrypt
/// only to itself, and never hear from the other again. Here membership is
/// room state, resolved over the whole DAG by every client, and the arbiter
/// names one branch among the commits: alice's kick of bob stands, bob's
/// kick of carl (made by a user who had already been kicked) does not, and
/// alice and carl go on talking.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_two_camps_kicking_each_other_merge_after_the_split() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_room = bob.get_room(&room_id).unwrap();
    alice_room.update_power_levels(vec![(bob.user_id().unwrap(), int!(50))]).await.unwrap();
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;

    // The partition: {alice, carl} and {bob}, with bob cut off from the
    // arbiter too.
    arbiter.cut.lock().unwrap().push(bob.user_id().unwrap().to_owned());
    alice_room.kick_user(bob.user_id().unwrap(), None).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &carl).await;
    bob_room.kick_user(carl.user_id().unwrap(), None).await.unwrap();
    // Bob is leaf 1, so left to himself he would commit only after the
    // delay for his rank.
    bob.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.1, {
        let mut v = vec![device(&alice), device(&carl)];
        v.sort();
        v
    });
    assert_eq!(group(&bob, &room_id).await.1, {
        let mut v = vec![device(&alice), device(&bob)];
        v.sort();
        v
    });
    send(&alice, &room_id, "in camp a").await;
    send(&bob, &room_id, "in camp b").await;
    deliver(&server, &queue, &carl).await;
    assert_eq!(timeline_bodies(&carl, &room_id).await.last().unwrap(), "in camp a");

    // The partition heals: everything queued is delivered, and the room
    // settles.
    arbiter.cut.lock().unwrap().clear();
    settle(&server, &queue, &[&alice, &carl], &room_id).await;
    for _ in 0..3 {
        for client in [&alice, &bob, &carl] {
            deliver(&server, &queue, client).await;
        }
        bob.photon().reconcile(&room_id).await.unwrap();
    }
    let mut camp_a = vec![device(&alice), device(&carl)];
    camp_a.sort();
    assert_eq!(group(&alice, &room_id).await.1, camp_a);
    assert_eq!(group(&carl, &room_id).await.1, camp_a);
    for client in [&alice, &carl] {
        let room = client.get_room(&room_id).unwrap();
        let bob_seen = room.get_member_no_sync(bob.user_id().unwrap()).await.unwrap().unwrap();
        assert_eq!(*bob_seen.membership(), MembershipState::Leave, "{}", client.user_id().unwrap());
        let carl_seen = room.get_member_no_sync(carl.user_id().unwrap()).await.unwrap().unwrap();
        assert_eq!(*carl_seen.membership(), MembershipState::Join, "{}", client.user_id().unwrap());
    }
    assert_eq!(bobs_group(&bob, &room_id).await, None, "bob is out");
    send(&alice, &room_id, "merged").await;
    send(&carl, &room_id, "both ways").await;
    deliver(&server, &queue, &carl).await;
    deliver(&server, &queue, &alice).await;
    // Concurrent, so canonical order decides which comes last.
    for client in [&alice, &carl] {
        let bodies = timeline_bodies(client, &room_id).await;
        let tail = &bodies[bodies.len() - 2..];
        assert!(tail.contains(&"merged".to_owned()), "{}: {bodies:?}", client.user_id().unwrap());
        assert!(
            tail.contains(&"both ways".to_owned()),
            "{}: {bodies:?}",
            client.user_id().unwrap()
        );
    }
    assert!(!timeline_bodies(&bob, &room_id).await.contains(&"merged".to_owned()));
}

/// A sequenced room never forks. A commit that is logged behind one its
/// committer had not seen is discarded by the committer (who reads the log
/// and finds that its epoch has moved on) and skipped by everyone else, and
/// the committer commits again once it is on the tip.
#[async_test]
async fn test_a_vanilla_mls_room_is_sequenced_and_never_forks() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    let e1 = extremities(&alice, &room_id).await;
    assert_eq!(e1, extremities(&bob, &room_id).await);

    rotate(&alice, &room_id).await;
    let e2 = extremities(&alice, &room_id).await;
    assert_ne!(e2, e1);
    // Bob reads the log before building, but his read raced alice's
    // commit: he builds on epoch 1 and is logged behind her. Reading the
    // log again finds his epoch moved, so he discards his commit, having
    // applied hers.
    arbiter.stale_reads.store(1, Ordering::Relaxed);
    rotate(&bob, &room_id).await;
    assert_eq!(extremities(&bob, &room_id).await, e2, "discarded, and on the tip");
    assert_eq!(bobs_group(&bob, &room_id).await, Some(2));
    assert_eq!(deliver(&server, &queue, &alice).await, 0, "nothing sent");

    // Alice's commit arrives, applied already; bob commits on the tip.
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    assert_eq!(extremities(&bob, &room_id).await, e2);
    rotate(&bob, &room_id).await;
    let e3 = extremities(&bob, &room_id).await;
    assert_eq!(e3.len(), 1);
    assert_ne!(e3, e2);
    deliver(&server, &queue, &alice).await;
    // Bob's commit is logged past his discarded one, which alice has not
    // read: she reads the log up to it in the background.
    for _ in 0..50 {
        if extremities(&alice, &room_id).await == e3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(extremities(&alice, &room_id).await, e3);
    for client in [&alice, &bob] {
        let ruling = client.photon().ruling_for_testing(&room_id).await;
        assert_eq!(
            ruling.map(|(index, _)| index),
            Some(3),
            "add, alice's rotation, bob's discarded one, bob's rotation"
        );
    }
}

/// In a sequenced room a committer that cannot reach the arbiter does not
/// commit (it would fork), keeps sending in its epoch, and commits when
/// the arbiter is back.
#[async_test]
async fn test_a_vanilla_mls_committer_cut_off_from_the_arbiter_waits() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    let e1 = extremities(&alice, &room_id).await;

    cut_off(&arbiter, &alice, rotate(&alice, &room_id)).await;
    assert_eq!(extremities(&alice, &room_id).await, e1);
    assert_eq!(group(&alice, &room_id).await.0, 1);
    send(&alice, &room_id, "still here").await;
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&bob, &room_id).await.last().unwrap(), "still here");

    rotate(&alice, &room_id).await;
    assert_ne!(extremities(&alice, &room_id).await, e1);
    deliver(&server, &queue, &bob).await;
    assert_eq!(extremities(&bob, &room_id).await, extremities(&alice, &room_id).await);
}

/// A member that is behind in a sequenced room catches up from the
/// arbiter's log. Entries that are not commits (which an abusive member can
/// log, since the arbiter cannot tell them from commits) are skipped, the
/// commits are applied, and the message that showed the member it was
/// behind is then decrypted.
#[async_test]
async fn test_a_vanilla_mls_member_behind_reads_the_log_and_skips_garbage() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;

    let server_name = alice.user_id().unwrap().server_name().as_str();
    arbiter.log_garbage(server_name, arbiter_room(&room_id).as_str());
    rotate(&alice, &room_id).await;
    arbiter.log_garbage(server_name, arbiter_room(&room_id).as_str());
    // Alice's second commit is built on the entry before the garbage. The
    // log holds that entry, so the commit is logged, after the garbage.
    rotate(&alice, &room_id).await;
    assert_eq!(group(&alice, &room_id).await.0, 3);
    assert_eq!(lose(&queue, &bob), 2, "bob missed both commits");

    send(&alice, &room_id, "you there?").await;
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    bob.photon().pull_log_for_testing(&room_id).await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(3));
    assert_eq!(extremities(&bob, &room_id).await, extremities(&alice, &room_id).await);
    // The parked message is retried on a task of its own as each commit
    // lands; give it a moment.
    for _ in 0..50 {
        bob.photon().retry_future_for_testing(&room_id).await;
        if timeline_bodies(&bob, &room_id).await.last().is_some_and(|b| b == "you there?") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(timeline_bodies(&bob, &room_id).await.last().unwrap(), "you there?");
    let ruling = bob.photon().ruling_for_testing(&room_id).await;
    assert_eq!(
        ruling.map(|(index, _)| index),
        Some(4),
        "add, garbage, rotation, garbage, rotation"
    );

    // Bob is on the tip and commits.
    rotate(&bob, &room_id).await;
    assert_eq!(bobs_group(&bob, &room_id).await, Some(4));
    deliver(&server, &queue, &alice).await;
    assert_eq!(group(&alice, &room_id).await.0, 4);
}

/// In a sequenced room a member that adds a leaf no device signed for
/// does not split the group. The others apply the commit anyway, so that
/// all members hold the same state whatever each can see of the device
/// list, accept nothing from the planted leaf, and remove it at the next
/// reconcile.
#[async_test]
async fn test_a_vanilla_mls_planted_leaf_is_followed_and_removed() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    let mut both = vec![device(&alice), device(&bob)];
    both.sort();

    // Bob plants a leaf in alice's name under a key of his own.
    let alices_device = bob
        .encryption()
        .get_device(alice.user_id().unwrap(), alice.device_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    bob.photon().commit_forged_add_for_testing(&room_id, &alices_device).await.unwrap();
    assert_eq!(group(&bob, &room_id).await.0, 2);
    let refusals = alice.photon().refusals_for_testing();
    deliver(&server, &queue, &alice).await;
    assert_eq!(alice.photon().refusals_for_testing(), refusals + 1);
    // Followed: alice is at bob's epoch, with the planted leaf in the tree.
    // (Unless the reconcile her refusal starts, on a task of its own, got
    // there first: then it is gone already.)
    let (epoch, members) = group(&alice, &room_id).await;
    if epoch == 2 {
        assert_eq!(members.len(), 3);
    } else {
        assert_eq!((epoch, members), (3, both.clone()));
    }

    // Her reconcile removes it; bob follows.
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await, (3, both.clone()));
    deliver(&server, &queue, &bob).await;
    assert_eq!(group(&bob, &room_id).await, (3, both));
    send(&alice, &room_id, "clean again").await;
    deliver(&server, &queue, &bob).await;
    assert_eq!(timeline_bodies(&bob, &room_id).await.last().unwrap(), "clean again");
}

/// In a sequenced room a member that commits on a stale base without
/// reading the log, to displace the tip, displaces nothing. The arbiter
/// logs the commit, everyone else skips it because it does not apply to
/// their epoch, and the room carries on without that member, which is left
/// on a branch of its own.
#[async_test]
async fn test_a_vanilla_mls_stale_commit_clobbers_nothing() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;
    let e2 = extremities(&alice, &room_id).await;

    rotate(&alice, &room_id).await;
    let e3 = extremities(&alice, &room_id).await;
    assert_eq!(lose(&queue, &carl), 1, "carl does not see alice's commit");
    // Carl commits on epoch 2 regardless.
    carl.photon().set_ignore_log_for_testing(true);
    rotate(&carl, &room_id).await;
    assert_eq!(group(&carl, &room_id).await.0, 3, "merged his own, on a branch of his own");
    assert_ne!(extremities(&carl, &room_id).await, e2);
    assert_ne!(extremities(&carl, &room_id).await, e3);

    // Bob hears both: alice's applies, carl's does not.
    assert_eq!(deliver(&server, &queue, &bob).await, 2);
    assert_eq!(extremities(&bob, &room_id).await, e3);
    assert_eq!(group(&bob, &room_id).await.0, 3);
    deliver(&server, &queue, &alice).await;
    assert_eq!(extremities(&alice, &room_id).await, e3);
    // Carl's entry reached them under an epoch they had left, so it waited
    // for a read of the log, which skips it.
    for client in [&alice, &bob] {
        client.photon().pull_log_for_testing(&room_id).await;
        let ruling = client.photon().ruling_for_testing(&room_id).await;
        assert_eq!(ruling.map(|(index, _)| index), Some(3), "both entries noted");
        assert_eq!(group(client, &room_id).await.0, 3);
    }

    // The room carries on; carl is left on a branch nobody else holds.
    rotate(&alice, &room_id).await;
    deliver(&server, &queue, &bob).await;
    assert_eq!(extremities(&bob, &room_id).await, extremities(&alice, &room_id).await);
    assert_eq!(group(&bob, &room_id).await.0, 4);
    send(&alice, &room_id, "without carl").await;
    deliver(&server, &queue, &bob).await;
    assert_eq!(timeline_bodies(&bob, &room_id).await.last().unwrap(), "without carl");
    deliver(&server, &queue, &carl).await;
    assert_ne!(extremities(&carl, &room_id).await, extremities(&alice, &room_id).await);
}

/// A member of a sequenced room that lacks an event the logged commit
/// is built on cannot apply that commit yet (it is parked until its
/// parents arrive). It commits nothing meanwhile: its commit would be on
/// the epoch the room has left, and the arbiter would log it all the same.
#[async_test]
async fn test_a_vanilla_mls_member_with_a_parked_log_entry_does_not_commit() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, _arbiter) = joined_pair_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    let e1 = extremities(&bob, &room_id).await;

    send(&alice, &room_id, "bob never hears this").await;
    rotate(&alice, &room_id).await;
    assert_eq!(lose(&queue, &bob), 2, "the message and the commit after it");
    let logged = alice.photon().ruling_for_testing(&room_id).await.map(|(index, _)| index);

    // Bob reads alice's commit in the log, and cannot apply it.
    rotate(&bob, &room_id).await;
    assert_eq!(extremities(&bob, &room_id).await, e1, "no commit of his own");
    assert_eq!(group(&bob, &room_id).await.0, 1);
    alice.photon().pull_log_for_testing(&room_id).await;
    let now = alice.photon().ruling_for_testing(&room_id).await.map(|(index, _)| index);
    assert_eq!(now, logged, "and nothing logged");
}

/// A sequenced room refuses a kick while the arbiter is unreachable:
/// nobody could commit the removal, so the kicked user's leaf would go on
/// decrypting. Messages still flow, and once the arbiter is back the kick
/// and its commit go through.
#[async_test]
async fn test_a_kick_without_the_arbiter_is_refused_rather_than_leak() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, room_id, arbiter) = joined_pair_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob]).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    let kicked =
        cut_off(&arbiter, &alice, alice_room.kick_user(bob.user_id().unwrap(), None)).await;
    assert!(kicked.is_err(), "membership is frozen");
    assert_eq!(group(&alice, &room_id).await.1.len(), 2, "bob stays, in state and group");
    send(&alice, &room_id, "still chatting").await;
    assert_eq!(deliver(&server, &queue, &bob).await, 1);
    assert_eq!(timeline_bodies(&bob, &room_id).await.last().unwrap(), "still chatting");

    alice_room.kick_user(bob.user_id().unwrap(), None).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.0, 2);
    send(&alice, &room_id, "secret").await;
    deliver(&server, &queue, &bob).await;
    assert!(!timeline_bodies(&bob, &room_id).await.iter().any(|b| b == "secret"));
    assert_eq!(bobs_group(&bob, &room_id).await, None);
}

/// A member that has received a kick but not yet the commit removing the
/// kicked user's leaf does not send in between, since it would encrypt to
/// that leaf. It sends once the commit has arrived.
#[async_test]
async fn test_a_kick_received_before_its_commit_holds_sending_until_the_commit() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio_in(&server, &queue, true).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;
    let alice_room = alice.get_room(&room_id).unwrap();

    alice_room.kick_user(&bob.user_id().unwrap().to_owned(), None).await.unwrap();
    assert!(deliver(&server, &queue, &carl).await >= 1, "the kick");
    let carl_room = carl.get_room(&room_id).unwrap();
    let held = carl_room.send(RoomMessageEventContent::text_plain("to whom?")).await;
    assert!(held.is_err(), "bob's leaf is still in carl's group");

    alice.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &carl).await;
    send(&carl, &room_id, "to alice").await;
    deliver(&server, &queue, &alice).await;
    assert_eq!(timeline_bodies(&alice, &room_id).await.last().unwrap(), "to alice");
}

/// Dave, with KeyPackages published, known to `others`, who does nothing.
async fn dave_for(server: &MatrixMockServer, others: &[&Client]) -> Client {
    let dave = server
        .client_builder_for_crypto_end_to_end(
            &matrix_sdk::ruma::owned_user_id!("@dave:example.org"),
            &matrix_sdk::ruma::owned_device_id!("DAVE_DEVICE"),
        )
        .build()
        .await;
    server.mock_sync().ok_and_run(&dave, |_| {}).await;
    for other in others {
        other.update_tracked_users_for_testing([dave.user_id().unwrap()]).await;
        server.mock_sync().ok_and_run(other, |_| {}).await;
    }
    dave.photon().set_require_cross_signed_devices(false);
    dave.photon().set_commit_delay_ms(u64::MAX / 2);
    dave.photon().top_up_key_packages().await.unwrap();
    dave
}

/// Two members who each refuse a commit the other accepted come back to
/// one epoch. Bob refuses alice's add of dave (he has un-invited him, and
/// alice has not heard) and accepts a commit of carl's that alice refuses
/// (she has kicked carl, and bob has not heard). Bob ends on carl's
/// branch and removes carl there, which mends it: alice, who holds the
/// branch as refused, follows.
#[async_test]
#[cfg_attr(
    feature = "experimental-hadron",
    ignore = "written for joins by Welcome; not ported to joins by external commit"
)]
async fn test_refusals_that_cross_do_not_split_the_group() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio(&server, &queue).await;
    let dave = dave_for(&server, &[&alice, &bob, &carl]).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;
    let alice_room = alice.get_room(&room_id).unwrap();
    let bob_room = bob.get_room(&room_id).unwrap();
    alice_room.update_power_levels(vec![(bob.user_id().unwrap(), int!(50))]).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    deliver(&server, &queue, &bob).await;
    deliver(&server, &queue, &carl).await;
    let shared = group(&alice, &room_id).await;
    assert_eq!(group(&bob, &room_id).await, shared);
    assert_eq!(group(&carl, &room_id).await, shared);

    // Alice invites dave and adds him. Bob hears of the invite, un-invites
    // dave, and only then gets the commit: he refuses it.
    alice_room.invite_user_by_id(dave.user_id().unwrap()).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    assert_eq!(group(&alice, &room_id).await.1.len(), 4, "alice added dave");
    let mut before = hold(&queue, &bob);
    let commit = vec![before.pop().unwrap()];
    release(&queue, &bob, before);
    deliver(&server, &queue, &bob).await;
    let start = extremities(&bob, &room_id).await;
    bob_room.kick_user(dave.user_id().unwrap(), None).await.unwrap();
    let mut for_alice = hold(&queue, &alice);
    release(&queue, &bob, commit);
    deliver(&server, &queue, &bob).await;
    assert_eq!(extremities(&bob, &room_id).await, start, "bob refused alice's commit");

    // Alice kicks carl, and bob has yet to hear. Carl, who has heard
    // nothing, commits on the epoch all three began on: bob accepts it,
    // alice refuses it.
    lose(&queue, &carl);
    alice_room.kick_user(carl.user_id().unwrap(), None).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    let for_bob = hold(&queue, &bob);
    lose(&queue, &carl);
    let alices = extremities(&alice, &room_id).await;
    rotate_through_the_wait(&carl, &room_id).await;
    deliver(&server, &queue, &alice).await;
    deliver(&server, &queue, &bob).await;
    assert_eq!(extremities(&alice, &room_id).await, alices, "alice refused carl's commit");
    assert_ne!(extremities(&bob, &room_id).await, start, "bob accepted carl's commit");

    // Everybody hears everything.
    for_alice.extend(hold(&queue, &alice));
    release(&queue, &alice, for_alice);
    release(&queue, &bob, for_bob);
    bob.photon().set_commit_delay_ms(0);
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    let mut two = vec![device(&alice), device(&bob)];
    two.sort();
    assert_eq!(group(&alice, &room_id).await.1, two);
    assert_eq!(group(&bob, &room_id).await.1, two);
}

/// A commit by a device that is kicked concurrently, which the arbiter
/// ruled on first and one member followed before hearing of the kick, does
/// not part that member from the one who kicked: the kicker merges the
/// commit as refused, and follows the member's removal built on it.
#[async_test]
async fn test_a_commit_racing_its_authors_kick_does_not_split_the_group() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let (alice, bob, carl, room_id, _arbiter) = joined_trio(&server, &queue).await;
    let _traffic = capture_all(&server, &queue, &[&alice, &bob, &carl]).await;

    // Carl commits, and bob follows.
    rotate(&carl, &room_id).await;
    deliver(&server, &queue, &bob).await;
    let for_alice = hold(&queue, &alice);

    // Alice, who has not heard, kicks carl and removes his leaf.
    alice.get_room(&room_id).unwrap().kick_user(carl.user_id().unwrap(), None).await.unwrap();
    alice.photon().reconcile(&room_id).await.unwrap();
    lose(&queue, &carl);
    release(&queue, &alice, for_alice);

    bob.photon().set_commit_delay_ms(0);
    settle(&server, &queue, &[&alice, &bob], &room_id).await;
    let mut two = vec![device(&alice), device(&bob)];
    two.sort();
    assert_eq!(group(&alice, &room_id).await.1, two);
    assert_eq!(group(&bob, &room_id).await.1, two);
}
