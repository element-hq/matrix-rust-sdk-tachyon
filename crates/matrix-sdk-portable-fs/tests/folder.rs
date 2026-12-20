//! Hadron over a shared directory: clients with nothing in common but a
//! folder. Needs no server, so it always runs.

#![recursion_limit = "256"]

use matrix_sdk_portable_fs::testing::{
    DOMAIN, bodies, first_device, folder_client, in_group, room_of, say, wait_for,
};
use matrix_sdk_test::async_test;

#[async_test]
async fn test_two_users_chat_through_a_folder() {
    let root = tempfile::tempdir().unwrap();
    let (alice, _) = first_device("alice", root.path()).await;
    let (bob, _) = first_device("bob", root.path()).await;
    let room_id = room_of(&alice, &bob).await;

    say(&bob, &room_id, "hi alice").await;
    wait_for("alice to read bob", async || bodies(&alice, &room_id).await == ["hi alice"]).await;
    say(&alice, &room_id, "hi bob").await;
    wait_for("bob to read alice", async || {
        bodies(&bob, &room_id).await == ["hi alice", "hi bob"]
    })
    .await;
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    assert_eq!(bob.photon().refusals_for_testing(), 0);

    // One-time keys were consumed, not shared: no claim left a file behind.
    let devices = root.path().join("users").join(format!("bob@{DOMAIN}")).join("devices");
    let device = std::fs::read_dir(&devices).unwrap().next().unwrap().unwrap().path();
    let otk: Vec<_> = std::fs::read_dir(device.join("otk")).unwrap().flatten().collect();
    assert!(otk.iter().all(|e| !e.file_name().to_string_lossy().starts_with('.')));
    alice.photon().disconnect_portable();
    bob.photon().disconnect_portable();
}

/// Bob logs in on a second device and types his recovery key. Secret
/// storage and his saved rooms are files in his folder; his first device,
/// reading the same folder, admits the second, which takes up the room.
#[async_test]
async fn test_a_second_device_takes_up_its_rooms_through_a_folder() {
    let root = tempfile::tempdir().unwrap();
    let (alice, _) = first_device("alice", root.path()).await;
    let (bob, recovery_key) = first_device("bob", root.path()).await;
    let room_id = room_of(&alice, &bob).await;
    say(&alice, &room_id, "before").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["before"]).await;
    bob.photon().save_snapshots().await.unwrap();

    let bob2 = folder_client("bob", root.path()).await;
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    store.import_secrets().await.unwrap();
    bob2.photon().recover_with(&store, false).await;
    wait_for("bob's second device to take the room up", async || {
        bob2.get_room(&room_id).is_some() && in_group(&bob2, &room_id).await
    })
    .await;
    say(&bob2, &room_id, "from the second device").await;
    for client in [&alice, &bob] {
        wait_for("the others to read it", async || {
            bodies(client, &room_id).await == ["before", "from the second device"]
        })
        .await;
    }
    for client in [&alice, &bob, &bob2] {
        client.photon().disconnect_portable();
    }
}
