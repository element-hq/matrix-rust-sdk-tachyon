//! Hadron over Katzenpost's Pigeonhole: devices in one katzenqt1 group. On
//! an in-memory Pigeonhole by default, so it always runs; with
//! `PORTABLE_KP_DAEMON` naming a client daemon's socket or `host:port`
//! (`portable-matrix/katzenpost/up.sh` or `local.sh`) the same tests run
//! over a mixnet, where each step takes minutes: run one test at a time.

#![recursion_limit = "256"]

use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use matrix_sdk::{
    Client, SessionMeta, SessionTokens,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    ruma::{DeviceId, UserId},
    store::RoomLoadSettings,
};
use matrix_sdk_portable_fs::testing::{bodies, in_group, room_of, say};
use matrix_sdk_portable_pigeonhole::{
    Config, PigeonholeTransport,
    backend::sim::World,
    connect, connect_with,
};
use matrix_sdk_test::async_test;

// (`RUST_LOG=warn,matrix_sdk_portable_pigeonhole=debug,matrix_sdk::photon::fermion::inbox=debug`
// with `--nocapture` lists every post: what it is and how many boxes.)
matrix_sdk_test_utils::init_tracing_for_tests!();

fn daemon() -> Option<String> {
    std::env::var("PORTABLE_KP_DAEMON").ok()
}

/// Print every box the in-memory Pigeonhole holds: ours, and the group
/// client's own (vouchers, introductions, receipts), which our posts'
/// log lines do not count.
fn written(world: &World) {
    if daemon().is_none() {
        let boxes = world.plaintexts();
        let bytes: usize = boxes.iter().map(Vec::len).sum();
        println!("{} boxes written in all, {bytes} bytes", boxes.len());
    }
}

/// Poll `condition` until it holds: for a minute in memory, an hour on a
/// mixnet.
async fn wait_for(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    let (patience, pause) = match daemon() {
        Some(_) => (Duration::from_secs(3600), Duration::from_secs(2)),
        None => (Duration::from_secs(60), Duration::from_millis(100)),
    };
    let began = Instant::now();
    while !condition().await {
        assert!(began.elapsed() < patience, "timed out waiting for {what}");
        tokio::time::sleep(pause).await;
    }
    eprintln!("{:6.1}s {what}", began.elapsed().as_secs_f32());
}

/// A new device of `local`, named `name` in the group, which it founds if
/// `host` is `None` and else joins by a voucher handed to `host`.
async fn device(
    local: &str,
    name: &str,
    world: &World,
    state: &Path,
    host: Option<&PigeonholeTransport>,
) -> (Client, Arc<PigeonholeTransport>) {
    let client = Client::builder()
        .homeserver_url("http://127.0.0.1:9")
        .request_config(RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let session = MatrixSession {
        meta: SessionMeta {
            user_id: UserId::parse(format!("@{local}:mixnet.localhost")).unwrap(),
            device_id: DeviceId::new(),
        },
        tokens: SessionTokens { access_token: "pigeonhole".to_owned(), refresh_token: None },
    };
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await.unwrap();
    client.photon().set_commit_delay_ms(0);
    if daemon().is_some() {
        // A device of ours takes minutes to answer a login with the
        // recovery key, not the ten seconds it is given by default.
        client.photon().set_enter_wait_ms(30 * 60 * 1000);
    }
    let config = Config {
        state: state.join(name),
        name: name.to_owned(),
        group: "hadron".to_owned(),
        found: host.is_none(),
        // In memory there is no rate to take: four reads a second.
        reads: daemon().is_none().then_some(4.0),
    };
    let transport = match daemon() {
        Some(daemon) => connect(&client, &daemon, config).await.unwrap(),
        None => connect_with(&client, world.clone(), config).await.unwrap(),
    };
    if let Some(host) = host {
        let mut code = None;
        wait_for("a voucher", async || {
            code = transport.voucher().await.unwrap();
            code.is_some()
        })
        .await;
        host.invite(&code.unwrap()).await.unwrap();
        wait_for("a place in the group", async || transport.joined().await).await;
    }
    (client, transport)
}

/// Make `client` its user's first device: a cross-signing identity,
/// recovery (a user has no leaf without a succession key) and KeyPackages.
/// Returns the recovery key.
async fn first(client: &Client) -> String {
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    store.secret_storage_key()
}

/// Whether `client` has `other`'s identity: nobody can ask for keys here,
/// they arrive when their owner's post does.
async fn knows(client: &Client, other: &Client) -> bool {
    let other = other.user_id().unwrap();
    client.encryption().request_user_identity(other).await.ok().flatten().is_some()
}

#[async_test]
async fn test_two_users_chat_over_pigeonhole() {
    let world = World::default();
    let state = tempfile::tempdir().unwrap();
    let (alice, host) = device("alice", "alice", &world, state.path(), None).await;
    let (bob, _) = device("bob", "bob", &world, state.path(), Some(&host)).await;
    first(&alice).await;
    first(&bob).await;
    wait_for("each to have the other's keys", async || {
        knows(&alice, &bob).await && knows(&bob, &alice).await
    })
    .await;
    let room_id = room_of(&alice, &bob).await;

    say(&bob, &room_id, "hi alice").await;
    wait_for("alice to read bob", async || bodies(&alice, &room_id).await == ["hi alice"]).await;
    say(&alice, &room_id, "hi bob").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["hi alice", "hi bob"])
        .await;
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    assert_eq!(bob.photon().refusals_for_testing(), 0);
    alice.photon().disconnect_portable();
    bob.photon().disconnect_portable();
    written(&world);
}

/// Bob logs in on a second device and types his recovery key. Secret
/// storage and his saved rooms are posts his first device makes again when
/// the second shows up in the group; the first admits the second, which
/// takes up the room.
#[async_test]
async fn test_a_second_device_takes_up_its_rooms_over_pigeonhole() {
    let world = World::default();
    let state = tempfile::tempdir().unwrap();
    let (alice, host) = device("alice", "alice", &world, state.path(), None).await;
    let (bob, _) = device("bob", "bob", &world, state.path(), Some(&host)).await;
    first(&alice).await;
    let recovery_key = first(&bob).await;
    wait_for("each to have the other's keys", async || {
        knows(&alice, &bob).await && knows(&bob, &alice).await
    })
    .await;
    let room_id = room_of(&alice, &bob).await;
    say(&alice, &room_id, "before").await;
    wait_for("bob to read alice", async || bodies(&bob, &room_id).await == ["before"]).await;
    bob.photon().save_snapshots().await.unwrap();

    let (bob2, _) = device("bob", "bob2", &world, state.path(), Some(&host)).await;
    // Nothing can be asked for here: his identity comes with his first
    // device's keys, and his account data when that device has seen the
    // second. Secrets imported before the identity are checked against
    // nothing and dropped.
    wait_for("bob's identity", async || knows(&bob2, &bob).await).await;
    let mut store = None;
    wait_for("bob's secret storage", async || {
        store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.ok();
        store.is_some()
    })
    .await;
    let store = store.unwrap();
    wait_for("bob's secrets", async || store.import_secrets().await.is_ok()).await;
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
    written(&world);
}
