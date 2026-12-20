//! Hadron's direct route: devices that have told each other where they are
//! talk over iroh, and whatever does not get through that way goes by the
//! transport they have (here a folder).

#![recursion_limit = "256"]

use std::path::Path;

use matrix_sdk_portable_fs::testing::{
    bodies, first_device, folder_client, in_group, room_of, say, wait_for,
};
use matrix_sdk_portable_iroh::{connect, nearby, set_discoverable};
use matrix_sdk_test::async_test;

/// The types of the letters in `local`'s inbox in the folder, oldest first.
fn letters(root: &Path, local: &str) -> Vec<String> {
    let inbox = root.join("users").join(format!("{local}@fs.localhost")).join("inbox");
    let mut files: Vec<_> = std::fs::read_dir(inbox).unwrap().flatten().map(|e| e.path()).collect();
    files.sort();
    files
        .iter()
        .map(|file| {
            let letter: serde_json::Value =
                serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
            letter["type"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[async_test]
async fn test_messages_go_directly_and_fall_back_to_the_transport() {
    let root = tempfile::tempdir().unwrap();
    let (alice, _) = first_device("alice", root.path()).await;
    let (bob, _) = first_device("bob", root.path()).await;
    // No relay: both are on this machine.
    connect(&alice, false).await.unwrap();
    connect(&bob, false).await.unwrap();
    let room_id = room_of(&alice, &bob).await;

    // Each tells the other its address once it hears from them in the
    // room; until then messages go through the folder.
    let mut n = 0;
    wait_for("a message to go directly", async || {
        n += 1;
        let before = alice.photon().route_counts().0;
        say(&alice, &room_id, &format!("warming up {n}")).await;
        alice.photon().route_counts().0 > before
    })
    .await;
    wait_for("bob to catch up", async || bodies(&bob, &room_id).await.len() == n).await;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    // From here nothing is written to the folder.
    let (to_alice, to_bob) = (letters(root.path(), "alice"), letters(root.path(), "bob"));
    say(&alice, &room_id, "direct to bob").await;
    wait_for("bob to read alice", async || {
        bodies(&bob, &room_id).await.last().is_some_and(|body| body == "direct to bob")
    })
    .await;
    say(&bob, &room_id, "direct to alice").await;
    wait_for("alice to read bob", async || {
        bodies(&alice, &room_id).await.last().is_some_and(|body| body == "direct to alice")
    })
    .await;
    assert_eq!(letters(root.path(), "alice"), to_alice);
    assert_eq!(letters(root.path(), "bob"), to_bob);
    assert!(bob.photon().route_counts().1 > 0);

    // Bob's direct route goes away: alice's next message reaches him
    // through the folder.
    bob.photon().disconnect_route().await;
    say(&alice, &room_id, "by the folder").await;
    wait_for("bob to read alice", async || {
        bodies(&bob, &room_id).await.last().is_some_and(|body| body == "by the folder")
    })
    .await;
    assert!(letters(root.path(), "bob").len() > to_bob.len());
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
}

/// Bob has one device with a direct route and one without. Alice reaches
/// the first directly, is told by it that bob has two devices, and so sends
/// the folder's copy too: both of bob's devices read her, and the one
/// reached twice makes nothing of the second copy.
#[async_test]
async fn test_a_user_with_a_device_off_the_direct_route_is_sent_both_ways() {
    let root = tempfile::tempdir().unwrap();
    let (alice, _) = first_device("alice", root.path()).await;
    let (bob, recovery_key) = first_device("bob", root.path()).await;
    connect(&alice, false).await.unwrap();
    connect(&bob, false).await.unwrap();
    let room_id = room_of(&alice, &bob).await;
    bob.photon().save_snapshots().await.unwrap();

    let bob2 = folder_client("bob", root.path()).await;
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    store.import_secrets().await.unwrap();
    bob2.photon().recover_with(&store, false).await;
    wait_for("bob's second device to take the room up", async || {
        bob2.get_room(&room_id).is_some() && in_group(&bob2, &room_id).await
    })
    .await;

    let mut n = 0;
    wait_for("a message to go directly", async || {
        n += 1;
        let before = alice.photon().route_counts().0;
        say(&alice, &room_id, &format!("to both {n}")).await;
        alice.photon().route_counts().0 > before
    })
    .await;
    // Bob's first device counts its device group every few seconds.
    tokio::time::sleep(std::time::Duration::from_secs(11)).await;
    let to_bob = letters(root.path(), "bob").len();
    say(&alice, &room_id, "last").await;
    for client in [&bob, &bob2] {
        wait_for("both of bob's devices to read alice", async || {
            let read = bodies(client, &room_id).await;
            read.len() == n + 1 && read.last().is_some_and(|body| body == "last")
        })
        .await;
    }
    assert!(letters(root.path(), "bob").len() > to_bob);
    for client in [&alice, &bob, &bob2] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
}

/// Once alice and bob reach each other directly, alice asks bob's device
/// for his keys and for a KeyPackage to invite him with: the folder is
/// asked for neither.
#[async_test]
async fn test_keys_are_queried_and_claimed_directly() {
    let root = tempfile::tempdir().unwrap();
    let (alice, _) = first_device("alice", root.path()).await;
    let (bob, _) = first_device("bob", root.path()).await;
    connect(&alice, false).await.unwrap();
    connect(&bob, false).await.unwrap();
    let room_id = room_of(&alice, &bob).await;
    let mut n = 0;
    wait_for("a message to go directly", async || {
        n += 1;
        let before = alice.photon().route_counts().0;
        say(&alice, &room_id, &format!("warming up {n}")).await;
        alice.photon().route_counts().0 > before
    })
    .await;
    wait_for("bob to catch up", async || bodies(&bob, &room_id).await.len() == n).await;

    // Bob's keys leave the folder: only his device can say them now.
    let devices = root.path().join("users/bob@fs.localhost/devices");
    let device = std::fs::read_dir(&devices).unwrap().next().unwrap().unwrap().path();
    std::fs::remove_file(device.join("directory.json")).unwrap();
    let bob_id = bob.user_id().unwrap();
    alice.encryption().request_user_identity(bob_id).await.unwrap().expect("bob's identity");
    let known = alice.encryption().get_user_devices(bob_id).await.unwrap();
    assert_eq!(known.devices().count(), 1, "bob's device did not answer for his keys");
    assert!(known.devices().all(|device| device.is_cross_signed_by_owner()));

    // A second room: the KeyPackage alice invites bob with is one his
    // device made for her, so none of those in the folder is taken.
    let packages = || std::fs::read_dir(device.join("otk")).unwrap().count();
    let before = packages();
    let second = room_of(&alice, &bob).await;
    say(&alice, &second, "in the second room").await;
    wait_for("bob to read alice", async || bodies(&bob, &second).await == ["in the second room"])
        .await;
    assert_eq!(packages(), before, "a KeyPackage was claimed from the folder");
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_route().await;
        client.photon().disconnect_portable();
    }
}

/// Alice and bob have never met and are discoverable on one network: she
/// finds his device there, asks it for his keys and a KeyPackage and hands
/// it the invite, and he answers her the same way. The folder (their
/// server) is asked for no keys and carries none of it.
#[async_test]
#[ignore = "needs multicast on the local network"]
async fn test_strangers_who_are_discoverable_meet_with_no_server() {
    let root = tempfile::tempdir().unwrap();
    let (alice, _) = first_device("alice", root.path()).await;
    let (bob, _) = first_device("bob", root.path()).await;
    connect(&alice, false).await.unwrap();
    connect(&bob, false).await.unwrap();
    assert!(nearby(&alice).is_empty(), "nobody is discoverable yet");
    for client in [&alice, &bob] {
        assert!(set_discoverable(client, true));
    }
    wait_for("each to see the other nearby", async || {
        nearby(&alice).iter().any(|user| user == bob.user_id().unwrap())
            && nearby(&bob).iter().any(|user| user == alice.user_id().unwrap())
    })
    .await;

    // Bob's keys and KeyPackages leave the folder: only his device has
    // them now.
    let devices = root.path().join("users/bob@fs.localhost/devices");
    let device = std::fs::read_dir(&devices).unwrap().next().unwrap().unwrap().path();
    std::fs::remove_file(device.join("directory.json")).unwrap();
    std::fs::remove_file(device.join("fallback.json")).unwrap();
    for package in std::fs::read_dir(device.join("otk")).unwrap().flatten() {
        std::fs::remove_file(package.path()).unwrap();
    }
    let before = (letters(root.path(), "alice"), letters(root.path(), "bob"));

    let room_id = room_of(&alice, &bob).await;
    say(&alice, &room_id, "hello stranger").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["hello stranger"]).await;
    say(&bob, &room_id, "hello").await;
    wait_for("alice to read bob", async || {
        bodies(&alice, &room_id).await == ["hello stranger", "hello"]
    })
    .await;
    assert_eq!((letters(root.path(), "alice"), letters(root.path(), "bob")), before);

    // No longer discoverable, and no longer shown who is.
    assert!(set_discoverable(&alice, false));
    assert!(nearby(&alice).is_empty());
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_route().await;
        client.photon().disconnect_portable();
    }
}
