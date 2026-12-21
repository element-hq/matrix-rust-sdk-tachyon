//! Hadron over atproto spaces, against a PDS of the spaces alpha
//! (social-app's `dev-env`, say). Skipped unless `PORTABLE_ATPROTO_PDS` is
//! set; `PORTABLE_ATPROTO_PLC` defaults to `http://localhost:3001`. With
//! `PORTABLE_ATPROTO_NOTIFY` (a notify relay) inboxes are pushed, else
//! polled.

#![recursion_limit = "256"]

use matrix_sdk::{
    Client, Room, RoomState, SessionMeta, SessionTokens,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    ruma::{DeviceId, OwnedRoomId},
    store::RoomLoadSettings,
};
use matrix_sdk_portable_atproto::{AtprotoConfig, connect, user_of_did};
use matrix_sdk_portable_fs::testing::{bodies, in_group, room_of, say, wait_for};
use matrix_sdk_test::async_test;
use serde_json::{Value, json};

matrix_sdk_test_utils::init_tracing_for_tests!();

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
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["hi alice", "hi bob"])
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

/// A new user on the homeserver at `PORTABLE_MATRIX_HS` (the dev Synapse,
/// `portable-matrix/synapse/up.sh`), with recovery set up, KeyPackages
/// published, and syncing.
async fn matrix_user(local: &str) -> Client {
    use matrix_sdk::ruma::{
        TransactionId,
        api::client::{account::register::v3::Request as Register, uiaa},
    };
    let hs = std::env::var("PORTABLE_MATRIX_HS").unwrap();
    let client = Client::builder()
        .homeserver_url(&hs)
        .request_config(RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let mut register = Register::new();
    register.username = Some(format!("{local}-{}", TransactionId::new().as_str().to_lowercase()));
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

fn in_room(client: &Client, room_id: &OwnedRoomId) -> bool {
    client.get_room(room_id).is_some_and(|r| r.state() == RoomState::Joined)
}

/// Whether the clients hold the same epoch of the room's group, with the
/// same leaves, and still do a second later.
async fn settled(clients: &[&Client], room_id: &OwnedRoomId) -> bool {
    let groups = async || {
        let mut groups = Vec::new();
        for client in clients {
            let photon = client.photon();
            let group = photon.with_group_for_testing(room_id, |group| {
                let mut keys: Vec<_> = group.members().map(|m| m.signature_key).collect();
                keys.sort();
                (group.is_active(), group.epoch().as_u64(), keys)
            });
            groups.push(group.await);
        }
        groups
    };
    let before = groups().await;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    before.iter().all(|g| g.as_ref().is_some_and(|g| g.0) && g == &before[0])
        && groups().await == before
}

/// Alice is on atproto; bob and charlie are on a Matrix homeserver. The
/// bridge (`portable-matrix/bridge`) stands between: to Matrix it is the
/// homeserver of alice's domain, to atproto an account whose inbox takes
/// letters for Matrix users. A room made from each side, all three in it.
/// Needs `PORTABLE_MATRIX_HS` and `PORTABLE_ATPROTO_BRIDGE` (the bridge's
/// DID) too.
#[async_test]
async fn test_an_atproto_user_and_two_matrix_users_share_rooms() {
    let Ok(pds) = std::env::var("PORTABLE_ATPROTO_PDS") else { return };
    if ["PORTABLE_MATRIX_HS", "PORTABLE_ATPROTO_BRIDGE"].iter().any(|v| std::env::var(v).is_err()) {
        eprintln!("PORTABLE_MATRIX_HS or PORTABLE_ATPROTO_BRIDGE unset: skipping");
        return;
    }
    let (alice, ..) = first_device(&pds).await;
    let bob = matrix_user("bob").await;
    let charlie = matrix_user("charlie").await;
    share_rooms([&alice, &bob, &charlie], &[&alice, &bob]).await;
    alice.photon().disconnect_portable();
}

/// A new account on server b of the Mastodon rig (the mastodon checkout's
/// `portable/up.sh`), whose bridge is the account `PORTABLE_AP_BRIDGE`.
async fn activitypub_user() -> Client {
    use matrix_sdk_portable_activitypub::{ActivityPubConfig, connect, user_of_acct};
    let script = std::env::var("PORTABLE_AP_NEW_ACCOUNT").unwrap();
    let made = std::process::Command::new(script).arg("b").output().unwrap();
    let account: Value = serde_json::from_slice(&made.stdout).expect("an account from the rig");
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
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    client
}

/// Alice is on atproto, bob on ActivityPub (a Mastodon server other than
/// the bridge's) and charlie on a Matrix homeserver. The bridge is an
/// account to each of the first two and a homeserver to the third. A room
/// made from each network, all three in it. Needs what the test above
/// needs, and `PORTABLE_AP_NEW_ACCOUNT` and `PORTABLE_AP_BRIDGE` (the
/// bridge's handle).
#[async_test]
async fn test_atproto_activitypub_and_matrix_users_share_rooms() {
    let Ok(pds) = std::env::var("PORTABLE_ATPROTO_PDS") else { return };
    let needed = [
        "PORTABLE_MATRIX_HS",
        "PORTABLE_ATPROTO_BRIDGE",
        "PORTABLE_AP_NEW_ACCOUNT",
        "PORTABLE_AP_BRIDGE",
    ];
    if needed.iter().any(|v| std::env::var(v).is_err()) {
        eprintln!("one of {needed:?} unset: skipping");
        return;
    }
    let (alice, ..) = first_device(&pds).await;
    let bob = activitypub_user().await;
    let charlie = matrix_user("charlie").await;
    share_rooms([&alice, &bob, &charlie], &[&alice, &bob, &charlie]).await;
    // The Matrix user sees the others by what their own networks call
    // them, and they see the Matrix user by its id (it claims no name).
    // (Less the room each account keeps for itself.)
    let shared = |room: &Room| alice.get_room(room.room_id()).is_some();
    let rooms: Vec<_> = charlie.joined_rooms().into_iter().filter(shared).collect();
    assert_eq!(rooms.len(), 3);
    for room in rooms {
        let name = async |of: &Client, to: &Room| {
            let member = to.get_member_no_sync(of.user_id().unwrap()).await.unwrap()?;
            member.display_name().map(str::to_owned)
        };
        let handle = name(&alice, &room).await.expect("alice's handle");
        assert!(handle.starts_with('@') && !handle.contains(':'), "{handle}");
        let acct = name(&bob, &room).await.expect("bob's handle");
        let (user, _) = bob.user_id().unwrap().localpart().split_once('.').unwrap();
        assert!(acct.starts_with(&format!("@{user}@")), "{acct}");
        let there = alice.get_room(room.room_id()).unwrap();
        assert_eq!(name(&charlie, &there).await, None);
    }
    alice.photon().disconnect_portable();
    bob.photon().disconnect_portable();
}

/// Each of `hosts` makes a room and invites the rest of `all` (alice, bob
/// and charlie) one at a time; then each says a line there and all read it.
async fn share_rooms(all: [&Client; 3], hosts: &[&Client]) {
    for (n, host) in hosts.iter().enumerate() {
        let room_id = host.photon().create_room(Some("bridged")).await.unwrap();
        let mut said = Vec::new();
        for guest in all.into_iter().filter(|c| c.user_id() != host.user_id()) {
            let user = guest.user_id().unwrap();
            let room = host.get_room(&room_id).unwrap();
            wait_for("the invite to go", async || room.invite_user_by_id(user).await.is_ok()).await;
            wait_for("the invite to arrive", async || {
                guest.get_room(&room_id).is_some_and(|r| r.state() == RoomState::Invited)
            })
            .await;
            let room = guest.get_room(&room_id).unwrap();
            wait_for("the welcome", async || room.join().await.is_ok()).await;
            // A joiner's first commit races whatever the others commit
            // next (the next invite, say), and a newcomer invited into that
            // race can be left behind: let the group settle first.
            let members: Vec<_> = all.into_iter().filter(|c| in_room(c, &room_id)).collect();
            wait_for("the group to settle", async || settled(&members, &room_id).await).await;
        }
        for (client, name) in all.into_iter().zip(["alice", "bob", "charlie"]) {
            let text = format!("{name} in room {n}");
            say(client, &room_id, &text).await;
            said.push(text.clone());
            for reader in all {
                let what = format!("{} to read {text:?}", reader.user_id().unwrap());
                wait_for(&what, async || bodies(reader, &room_id).await == said).await;
            }
        }
    }
    // (Refusals are not counted: an invite straight after a join races the
    // joiner's first commit, and the losing branch is refused and mended.)
}
