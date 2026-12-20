//! Hadron over XMPP, against a server (`portable-matrix/prosody/up.sh`,
//! say). Skipped unless `PORTABLE_XMPP_WS` is set (its WebSocket, such as
//! `ws://localhost:5280/xmpp-websocket`). Each test registers accounts of
//! its own with `prosodyctl` in the docker container
//! `PORTABLE_XMPP_CONTAINER` (default `portable-matrix-prosody`), on the
//! host `PORTABLE_XMPP_HOST` (default `xmpp.localhost`): an account used
//! before still holds its old devices' keys.

#![recursion_limit = "256"]

use matrix_sdk::{
    Client, SessionMeta, SessionTokens,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    ruma::{DeviceId, UserId},
    store::RoomLoadSettings,
};
use matrix_sdk_portable_fs::testing::{bodies, in_group, room_of, say, wait_for};
use matrix_sdk_test::async_test;

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

/// A new account on the server: its local part.
fn account() -> String {
    let local = DeviceId::new().as_str().to_lowercase();
    let registered = std::process::Command::new("docker")
        .args(["exec", &env("PORTABLE_XMPP_CONTAINER", "portable-matrix-prosody")])
        .args(["prosodyctl", "register", &local, &env("PORTABLE_XMPP_HOST", "xmpp.localhost")])
        .arg("secret")
        .status()
        .unwrap();
    assert!(registered.success(), "could not register an account");
    local
}

/// A new device of `local`, whose only server is the XMPP one.
async fn device(ws: &str, local: &str) -> Client {
    let host = env("PORTABLE_XMPP_HOST", "xmpp.localhost");
    let client = Client::builder()
        .homeserver_url("http://127.0.0.1:9")
        .request_config(RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let session = MatrixSession {
        meta: SessionMeta {
            user_id: UserId::parse(format!("@{local}:{host}")).unwrap(),
            device_id: DeviceId::new(),
        },
        tokens: SessionTokens { access_token: "xmpp".to_owned(), refresh_token: None },
    };
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await.unwrap();
    client.photon().set_commit_delay_ms(0);
    let jid = format!("{local}@{host}");
    matrix_sdk_portable_xmpp::connect(&client, ws.to_owned(), jid, "secret".to_owned())
        .await
        .unwrap();
    client
}

/// A new account's first device, with its recovery key.
async fn first_device(ws: &str) -> (Client, String, String) {
    let local = account();
    let client = device(ws, &local).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    (client, local, store.secret_storage_key())
}

#[async_test]
async fn test_two_users_chat_over_xmpp() {
    let Ok(ws) = std::env::var("PORTABLE_XMPP_WS") else { return };
    let (alice, ..) = first_device(&ws).await;
    let (bob, ..) = first_device(&ws).await;
    let room_id = room_of(&alice, &bob).await;

    say(&bob, &room_id, "hi alice").await;
    wait_for("alice to read bob", async || bodies(&alice, &room_id).await == ["hi alice"]).await;
    say(&alice, &room_id, "hi bob").await;
    wait_for("bob to read alice", async || {
        bodies(&bob, &room_id).await == ["hi alice", "hi bob"]
    })
    .await;
    // Account data (secret storage) is in a node only its owner reads.
    let (alice_id, bob_id) = (alice.user_id().unwrap(), bob.user_id().unwrap());
    let transport = matrix_sdk_portable_xmpp::of(&alice).unwrap();
    assert!(transport.reads_account_data_of(alice_id).await);
    assert!(!transport.reads_account_data_of(bob_id).await);
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
}

/// Bob logs in on a second device and types his recovery key. Secret
/// storage and his saved rooms are items of his private PEP node; his
/// first device admits the second, which takes up the room.
#[async_test]
async fn test_a_second_device_takes_up_its_rooms_over_xmpp() {
    let Ok(ws) = std::env::var("PORTABLE_XMPP_WS") else { return };
    let (alice, ..) = first_device(&ws).await;
    let (bob, bob_local, recovery_key) = first_device(&ws).await;
    let room_id = room_of(&alice, &bob).await;
    say(&alice, &room_id, "before").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["before"]).await;
    bob.photon().save_snapshots().await.unwrap();

    let bob2 = device(&ws, &bob_local).await;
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
async fn matrix_user() -> Client {
    use matrix_sdk::ruma::api::client::{account::register::v3::Request as Register, uiaa};
    let client = Client::builder()
        .homeserver_url(std::env::var("PORTABLE_MATRIX_HS").unwrap())
        .request_config(RequestConfig::new().disable_retry())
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

/// Through the bridge (`portable-matrix/bridge`, a component of the XMPP
/// server): a room made from each side. Skipped unless
/// `PORTABLE_MATRIX_HS` is set too.
#[async_test]
async fn test_a_matrix_user_and_an_xmpp_user_share_rooms() {
    let Ok(ws) = std::env::var("PORTABLE_XMPP_WS") else { return };
    if std::env::var("PORTABLE_MATRIX_HS").is_err() {
        return;
    }
    let (alice, ..) = first_device(&ws).await;
    let bob = matrix_user().await;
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
