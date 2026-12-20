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

/// A new user on the homeserver `PORTABLE_MATRIX_HS`, syncing.
async fn matrix_user() -> matrix_sdk::Client {
    use matrix_sdk::ruma::{
        DeviceId,
        api::client::{account::register::v3::Request as Register, uiaa},
    };
    let client = matrix_sdk::Client::builder()
        .homeserver_url(std::env::var("PORTABLE_MATRIX_HS").unwrap())
        .request_config(matrix_sdk::config::RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let mut register = Register::new();
    register.username = Some(format!("m-{}", DeviceId::new().as_str().to_lowercase()));
    register.password = Some("secret".to_owned());
    register.auth = Some(uiaa::AuthData::Dummy(uiaa::Dummy::new()));
    client.matrix_auth().register(register).await.unwrap();
    client.photon().set_commit_delay_ms(0);
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    let syncing = client.clone();
    tokio::spawn(async move {
        let _ = syncing.sync(matrix_sdk::config::SyncSettings::default()).await;
    });
    client
}

/// Through the bridge (`portable-matrix/bridge --folder <dir>`): a room
/// made from each side. Skipped unless `PORTABLE_FOLDER` (that directory)
/// and `PORTABLE_MATRIX_HS` are set.
#[async_test]
async fn test_a_matrix_user_and_a_folder_user_share_rooms() {
    let (Ok(root), Ok(_)) = (std::env::var("PORTABLE_FOLDER"), std::env::var("PORTABLE_MATRIX_HS"))
    else {
        return;
    };
    // A name of its own: the folder outlives the test.
    let local = format!("a{}", matrix_sdk::ruma::DeviceId::new().as_str().to_lowercase());
    let (alice, _) = first_device(&local, std::path::Path::new(&root)).await;
    let bob = matrix_user().await;
    // A folder for bob is how the bridge learns someone wants his keys; it
    // then keeps a KeyPackage of his there, which an invite needs.
    let bobs = matrix_sdk_portable_fs::user_dir(std::path::Path::new(&root), bob.user_id().unwrap());
    std::fs::create_dir_all(&bobs).unwrap();
    wait_for("the bridge to stock bob's KeyPackage", async || {
        std::fs::read_dir(bobs.join("devices")).is_ok_and(|devices| {
            devices.flatten().any(|d| {
                std::fs::read_dir(d.path().join("otk")).is_ok_and(|keys| keys.count() > 0)
            })
        })
    })
    .await;
    for (host, guest) in [(&alice, &bob), (&bob, &alice)] {
        let room_id = room_of(host, guest).await;
        say(guest, &room_id, "hello").await;
        wait_for("the host to read", async || bodies(host, &room_id).await == ["hello"]).await;
        say(host, &room_id, "and to you").await;
        wait_for("the guest to read", async || {
            bodies(guest, &room_id).await == ["hello", "and to you"]
        })
        .await;
    }
    alice.photon().disconnect_portable();
}
