//! Hadron over atproto spaces, against a PDS of the spaces alpha
//! (social-app's `dev-env`, say). Skipped unless `PORTABLE_ATPROTO_PDS` is
//! set; `PORTABLE_ATPROTO_PLC` defaults to `http://localhost:3001`. With
//! `PORTABLE_ATPROTO_NOTIFY` (a notify relay) inboxes are pushed, else
//! polled.

#![recursion_limit = "256"]

use matrix_sdk::{
    Client, SessionMeta, SessionTokens,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    ruma::DeviceId,
    store::RoomLoadSettings,
};
use matrix_sdk_portable_atproto::{AtprotoConfig, connect, user_of_did};
use matrix_sdk_portable_fs::testing::{bodies, in_group, room_of, say, wait_for};
use matrix_sdk_test::async_test;
use serde_json::{Value, json};

/// A new account on the PDS: what `createAccount` answers.
async fn account(pds: &str) -> Value {
    let name = DeviceId::new().as_str().to_lowercase();
    let body = json!({
        "handle": format!("{name}.test"),
        "email": format!("{name}@test.com"),
        "password": "hunter2",
    });
    let account = reqwest::Client::new()
        .post(format!("{pds}/xrpc/com.atproto.server.createAccount"))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    serde_json::from_str(&account).unwrap()
}

/// A new device of `account`, whose only server is its PDS.
async fn device(pds: &str, account: &Value) -> Client {
    let plc = std::env::var("PORTABLE_ATPROTO_PLC")
        .unwrap_or_else(|_| "http://localhost:3001".to_owned());
    let did = account["did"].as_str().expect("an account").to_owned();
    let client = Client::builder()
        .homeserver_url("http://127.0.0.1:9")
        .request_config(RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let session = MatrixSession {
        meta: SessionMeta { user_id: user_of_did(&did).unwrap(), device_id: DeviceId::new() },
        tokens: SessionTokens { access_token: "atproto".to_owned(), refresh_token: None },
    };
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await.unwrap();
    client.photon().set_commit_delay_ms(0);
    let config = AtprotoConfig {
        pds: pds.to_owned(),
        plc,
        did,
        access_jwt: account["accessJwt"].as_str().unwrap().to_owned(),
        bridge: std::env::var("PORTABLE_ATPROTO_BRIDGE").ok(),
        notify: std::env::var("PORTABLE_ATPROTO_NOTIFY").ok(),
    };
    connect(&client, config).await.unwrap();
    client
}

/// A new account's first device, with recovery set up and KeyPackages
/// published. Returns the account and its recovery key too.
async fn first_device(pds: &str) -> (Client, Value, String) {
    let account = account(pds).await;
    let client = device(pds, &account).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    (client, account, store.secret_storage_key())
}

#[async_test]
async fn test_two_accounts_chat_through_their_inbox_spaces() {
    let Ok(pds) = std::env::var("PORTABLE_ATPROTO_PDS") else { return };
    let (alice, ..) = first_device(&pds).await;
    let (bob, ..) = first_device(&pds).await;
    let room_id = room_of(&alice, &bob).await;

    say(&bob, &room_id, "hi alice").await;
    wait_for("alice to read bob", async || bodies(&alice, &room_id).await == ["hi alice"]).await;
    say(&alice, &room_id, "hi bob").await;
    wait_for("bob to read alice", async || {
        bodies(&bob, &room_id).await == ["hi alice", "hi bob"]
    })
    .await;
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
}

/// Bob logs in on a second device and types his recovery key. Secret
/// storage and his saved rooms are records in a space of his own on his
/// PDS; his first device admits the second, which takes up the room.
#[async_test]
async fn test_a_second_device_takes_up_its_rooms_from_the_pds() {
    let Ok(pds) = std::env::var("PORTABLE_ATPROTO_PDS") else { return };
    let (alice, ..) = first_device(&pds).await;
    let (bob, bobs, recovery_key) = first_device(&pds).await;
    let room_id = room_of(&alice, &bob).await;
    say(&alice, &room_id, "before").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["before"]).await;
    bob.photon().save_snapshots().await.unwrap();

    let bob2 = device(&pds, &bobs).await;
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    store.import_secrets().await.unwrap();
    matrix_sdk_portable_atproto::of(&bob2).unwrap().publish_identity().await.unwrap();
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
