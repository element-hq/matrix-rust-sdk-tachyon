//! Hadron over email, against a mail server
//! (`portable-matrix/networks/email/up.sh`). Skipped unless `PORTABLE_IMAP`
//! is set (`host:port`; SMTP submission is `PORTABLE_SMTP`, default
//! `127.0.0.1:1587`). Each test makes mailboxes of its own through
//! Stalwart's admin API (`PORTABLE_MAIL_ADMIN`, default
//! `http://localhost:18080`, admin/secret) on `PORTABLE_MAIL_DOMAIN`
//! (default `mail.localhost`): a mailbox used before still holds its old
//! devices' keys.

#![recursion_limit = "256"]

use std::path::Path;

use matrix_sdk::{
    Client, SessionMeta, SessionTokens,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    ruma::{DeviceId, UserId},
    store::RoomLoadSettings,
};
use matrix_sdk_portable_email::Config;
use matrix_sdk_portable_fs::testing::{bodies, in_group, room_of, say, wait_for};
use matrix_sdk_test::async_test;

matrix_sdk_test_utils::init_tracing_for_tests!();

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}

/// A new mailbox on the server: its local part.
fn account() -> String {
    let local = DeviceId::new().as_str().to_lowercase();
    let domain = env("PORTABLE_MAIL_DOMAIN", "mail.localhost");
    let principal = format!(
        r#"{{"type":"individual","name":"{local}","secrets":["secret"],"emails":["{local}@{domain}"],"roles":["user"]}}"#
    );
    let made = std::process::Command::new("curl")
        .args(["-sf", "-u", "admin:secret", "-H", "content-type: application/json", "-d"])
        .arg(principal)
        .arg(format!("{}/api/principal", env("PORTABLE_MAIL_ADMIN", "http://localhost:18080")))
        .output()
        .unwrap();
    assert!(made.status.success(), "could not make a mailbox");
    local
}

/// A new device of `local`, whose only server is the mail server.
async fn device(imap: &str, local: &str, state: &Path) -> Client {
    let domain = env("PORTABLE_MAIL_DOMAIN", "mail.localhost");
    let client = Client::builder()
        .homeserver_url("http://127.0.0.1:9")
        .request_config(RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let device_id = DeviceId::new();
    let config = Config {
        imap: imap.to_owned(),
        smtp: env("PORTABLE_SMTP", "127.0.0.1:1587"),
        login: local.to_owned(),
        password: "secret".to_owned(),
        state: state.join(device_id.as_str()),
    };
    let session = MatrixSession {
        meta: SessionMeta {
            user_id: UserId::parse(format!("@{local}:{domain}")).unwrap(),
            device_id,
        },
        tokens: SessionTokens { access_token: "email".to_owned(), refresh_token: None },
    };
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await.unwrap();
    client.photon().set_commit_delay_ms(0);
    matrix_sdk_portable_email::connect(&client, config).await.unwrap();
    client
}

/// A new mailbox's first device, with its recovery key.
async fn first_device(imap: &str, state: &Path) -> (Client, String, String) {
    let local = account();
    let client = device(imap, &local, state).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    (client, local, store.secret_storage_key())
}

#[async_test]
async fn test_two_users_chat_by_email() {
    let Ok(imap) = std::env::var("PORTABLE_IMAP") else { return };
    let state = tempfile::tempdir().unwrap();
    let (alice, ..) = first_device(&imap, state.path()).await;
    let (bob, ..) = first_device(&imap, state.path()).await;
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
/// storage and his saved rooms are mails he sent himself, which the new
/// device reads the mailbox through for; his first device, reading the
/// same mailbox, admits the second, which takes up the room.
#[async_test]
async fn test_a_second_device_takes_up_its_rooms_by_email() {
    let Ok(imap) = std::env::var("PORTABLE_IMAP") else { return };
    let state = tempfile::tempdir().unwrap();
    let (alice, ..) = first_device(&imap, state.path()).await;
    let (bob, bob_local, recovery_key) = first_device(&imap, state.path()).await;
    let room_id = room_of(&alice, &bob).await;
    say(&alice, &room_id, "before").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["before"]).await;
    bob.photon().save_snapshots().await.unwrap();
    // What bob mailed himself is delivered a moment after it is sent.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    let bob2 = device(&imap, &bob_local, state.path()).await;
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

/// Through the bridge (`portable-matrix/bridge` with `--imap`), which reads
/// the mailbox that catches the homeserver's domain: a room made from each
/// side. Skipped unless `PORTABLE_MATRIX_HS` is set too.
#[async_test]
async fn test_a_matrix_user_and_an_email_user_share_rooms() {
    let Ok(imap) = std::env::var("PORTABLE_IMAP") else { return };
    if std::env::var("PORTABLE_MATRIX_HS").is_err() {
        return;
    }
    let state = tempfile::tempdir().unwrap();
    let (alice, ..) = first_device(&imap, state.path()).await;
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
