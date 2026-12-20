//! Hadron over ActivityPub, against the rig of two patched Mastodon servers
//! (the mastodon checkout's `portable/up.sh`). Skipped unless
//! `PORTABLE_AP_NEW_ACCOUNT` names its `new-account.sh`.

#![recursion_limit = "256"]

use matrix_sdk::{
    Client, SessionMeta, SessionTokens, authentication::matrix::MatrixSession,
    config::RequestConfig, ruma::DeviceId, store::RoomLoadSettings,
};
use matrix_sdk_portable_activitypub::{ActivityPubConfig, connect, of, user_of_acct};
use matrix_sdk_portable_fs::testing::{bodies, in_group, room_of, say, wait_for};
use matrix_sdk_test::async_test;
use serde_json::Value;

matrix_sdk_test_utils::init_tracing_for_tests!();

/// A new account on server `a` or `b` of the rig: `{server, acct, token}`.
fn account(script: &str, server: &str) -> Value {
    let made = std::process::Command::new(script).arg(server).output().unwrap();
    serde_json::from_slice(&made.stdout).expect("an account from the rig")
}

/// A new device of `account`, whose only server is its Mastodon.
async fn device(account: &Value) -> Client {
    let acct = account["acct"].as_str().unwrap().to_owned();
    let client = Client::builder()
        .homeserver_url("http://127.0.0.1:9")
        .request_config(RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let session = MatrixSession {
        meta: SessionMeta { user_id: user_of_acct(&acct).unwrap(), device_id: DeviceId::new() },
        tokens: SessionTokens { access_token: "activitypub".to_owned(), refresh_token: None },
    };
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await.unwrap();
    client.photon().set_commit_delay_ms(0);
    let config = ActivityPubConfig {
        server: account["server"].as_str().unwrap().to_owned(),
        acct,
        token: account["token"].as_str().unwrap().to_owned(),
        bridge: std::env::var("PORTABLE_AP_BRIDGE").ok(),
    };
    connect(&client, config).await.unwrap();
    client
}

/// A new account's first device, with recovery set up and KeyPackages
/// published. Returns the account and its recovery key too.
async fn first_device(script: &str, server: &str) -> (Client, Value, String) {
    let account = account(script, server);
    let client = device(&account).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    (client, account, store.secret_storage_key())
}

async fn chat(script: &str, alices: &str, bobs: &str) {
    let (alice, ..) = first_device(script, alices).await;
    let (bob, ..) = first_device(script, bobs).await;
    let room_id = room_of(&alice, &bob).await;

    say(&bob, &room_id, "hi alice").await;
    wait_for("alice to read bob", async || bodies(&alice, &room_id).await == ["hi alice"]).await;
    say(&alice, &room_id, "hi bob").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["hi alice", "hi bob"])
        .await;
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
}

#[async_test]
async fn test_two_accounts_of_one_server_chat() {
    let Ok(script) = std::env::var("PORTABLE_AP_NEW_ACCOUNT") else { return };
    chat(&script, "a", "a").await;
}

/// Keys are read from the other server's actor and letters go to its inbox.
#[async_test]
async fn test_two_accounts_of_two_servers_chat() {
    let Ok(script) = std::env::var("PORTABLE_AP_NEW_ACCOUNT") else { return };
    chat(&script, "a", "b").await;
}

/// Bob logs in on a second device and types his recovery key. Secret
/// storage and his saved rooms are account data on his server; his first
/// device admits the second, which takes up the room.
#[async_test]
async fn test_a_second_device_takes_up_its_rooms() {
    let Ok(script) = std::env::var("PORTABLE_AP_NEW_ACCOUNT") else { return };
    let (alice, ..) = first_device(&script, "a").await;
    let (bob, bobs, recovery_key) = first_device(&script, "b").await;
    let room_id = room_of(&alice, &bob).await;
    say(&alice, &room_id, "before").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["before"]).await;
    bob.photon().save_snapshots().await.unwrap();

    let bob2 = device(&bobs).await;
    let store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.unwrap();
    store.import_secrets().await.unwrap();
    of(&bob2).unwrap().publish_identity().await.unwrap();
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
