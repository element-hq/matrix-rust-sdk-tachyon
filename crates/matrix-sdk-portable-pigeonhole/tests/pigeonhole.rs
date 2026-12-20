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
    Client, RoomState, SessionMeta, SessionTokens,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    ruma::{DeviceId, UserId},
    store::RoomLoadSettings,
};
use matrix_sdk_portable_fs::testing::{bodies, in_group, room_of, say};
use matrix_sdk_portable_pigeonhole::{
    Config, PigeonholeTransport, backend::sim::World, connect, connect_with,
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
    device_with(local, name, world, state, host, false).await
}

/// [`device`], whose transport carries rooms itself if `rooms`.
async fn device_with(
    local: &str,
    name: &str,
    world: &World,
    state: &Path,
    host: Option<&PigeonholeTransport>,
    rooms: bool,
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
        reads: match std::env::var("PORTABLE_KP_READS").ok().and_then(|r| r.parse().ok()) {
            // (To try a rate other than the one `connect` takes from
            // the mixnet.)
            Some(reads) => Some(reads),
            None => daemon().is_none().then_some(4.0),
        },
        rooms,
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
/// A room the transport carries: a katzenqt1 group of its own, with no MLS
/// group. The group the two devices share to begin with is only where
/// they tell each other who they are and hand over the invite.
#[async_test]
async fn test_two_users_chat_in_a_room_the_transport_carries() {
    let world = World::default();
    let state = tempfile::tempdir().unwrap();
    let (alice, host) = device_with("alice", "alice", &world, state.path(), None, true).await;
    let (bob, guest) = device_with("bob", "bob", &world, state.path(), None, true).await;
    // Each has a group of their own devices; they meet in one for the two
    // of them, by a voucher bob hands alice.
    let code = guest.contact_voucher().await.unwrap();
    host.contact_add(&code).await.unwrap();
    // An identity to sign events with; no recovery and no KeyPackages,
    // which only a leaf needs.
    alice.encryption().bootstrap_cross_signing(None).await.unwrap();
    bob.encryption().bootstrap_cross_signing(None).await.unwrap();
    wait_for("each to have the other's keys", async || {
        knows(&alice, &bob).await && knows(&bob, &alice).await
    })
    .await;
    let room_id = alice.photon().create_room(Some("portable")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    wait_for("bob's invite", async || {
        bob.get_room(&room_id).is_some_and(|r| r.state() == RoomState::Invited)
    })
    .await;
    // What is said before the invite is taken up is read once it is.
    say(&alice, &room_id, "come in").await;
    wait_for("bob to read alice before he joins", async || {
        bodies(&bob, &room_id).await == ["come in"]
    })
    .await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    assert!(!in_group(&alice, &room_id).await && !in_group(&bob, &room_id).await);

    say(&bob, &room_id, "hi alice").await;
    wait_for("alice to read bob", async || {
        bodies(&alice, &room_id).await == ["come in", "hi alice"]
    })
    .await;
    say(&alice, &room_id, "hi bob").await;
    wait_for("bob to read alice", async || {
        bodies(&bob, &room_id).await == ["come in", "hi alice", "hi bob"]
    })
    .await;
    assert_eq!(alice.photon().refusals_for_testing(), 0);
    assert_eq!(bob.photon().refusals_for_testing(), 0);
    alice.photon().disconnect_portable();
    bob.photon().disconnect_portable();
    written(&world);
}

/// A user whose transport carries rooms, with an identity to sign events
/// with.
async fn carrier(local: &str, world: &World, state: &Path) -> (Client, Arc<PigeonholeTransport>) {
    let (client, transport) = device_with(local, local, world, state, None, true).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    (client, transport)
}

/// Make contacts of two users: a group of the two, by a voucher the
/// second hands the first.
async fn meet(a: &(Client, Arc<PigeonholeTransport>), b: &(Client, Arc<PigeonholeTransport>)) {
    let code = b.1.contact_voucher().await.unwrap();
    a.1.contact_add(&code).await.unwrap();
    wait_for("each to have the other's keys", async || {
        knows(&a.0, &b.0).await && knows(&b.0, &a.0).await
    })
    .await;
}

/// `host` invites `guest` to the room, who joins.
async fn bring(host: &Client, guest: &Client, room_id: &matrix_sdk::ruma::RoomId) {
    host.get_room(room_id).unwrap().invite_user_by_id(guest.user_id().unwrap()).await.unwrap();
    wait_for("an invite", async || {
        guest.get_room(room_id).is_some_and(|r| r.state() == RoomState::Invited)
    })
    .await;
    guest.get_room(room_id).unwrap().join().await.unwrap();
}

/// `said` is the last thing each of `clients` has read in the room.
async fn all_read(clients: &[&Client], room_id: &matrix_sdk::ruma::OwnedRoomId, said: &str) {
    for client in clients {
        wait_for(&format!("{} to read {said:?}", client.user_id().unwrap()), async || {
            bodies(client, room_id).await.last().is_some_and(|last| last == said)
        })
        .await;
    }
}

/// A room of two rides the group the two share. A third user is not in
/// that one: the room moves to a group of its own, which the second
/// follows it to and the third is let into by whoever invited them.
#[async_test]
async fn test_a_third_user_joins_a_room_the_transport_carries() {
    let world = World::default();
    let state = tempfile::tempdir().unwrap();
    let alice = carrier("alice", &world, state.path()).await;
    let bob = carrier("bob", &world, state.path()).await;
    let carol = carrier("carol", &world, state.path()).await;
    // Bob and Carol each know Alice, and not each other.
    meet(&alice, &bob).await;
    meet(&alice, &carol).await;
    let room_id = alice.0.photon().create_room(Some("portable")).await.unwrap();
    bring(&alice.0, &bob.0, &room_id).await;
    say(&bob.0, &room_id, "the two of us").await;
    all_read(&[&alice.0], &room_id, "the two of us").await;

    bring(&alice.0, &carol.0, &room_id).await;
    say(&carol.0, &room_id, "hi both").await;
    all_read(&[&alice.0, &bob.0], &room_id, "hi both").await;
    say(&bob.0, &room_id, "hi carol").await;
    all_read(&[&alice.0, &carol.0], &room_id, "hi carol").await;
    say(&alice.0, &room_id, "all here").await;
    all_read(&[&bob.0, &carol.0], &room_id, "all here").await;
    // What was said before she was invited is not Carol's to read.
    assert!(!bodies(&carol.0, &room_id).await.contains(&"the two of us".to_owned()));
    for (client, _) in [&alice, &bob, &carol] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
    written(&world);
}

type User = (Client, Arc<PigeonholeTransport>);

/// Alice, Bob and Carol in a room Alice made: a group of its own.
async fn three(world: &World, state: &Path) -> (User, User, User, matrix_sdk::ruma::OwnedRoomId) {
    let alice = carrier("alice", world, state).await;
    let bob = carrier("bob", world, state).await;
    let carol = carrier("carol", world, state).await;
    meet(&alice, &bob).await;
    meet(&alice, &carol).await;
    let room_id = alice.0.photon().create_room(Some("portable")).await.unwrap();
    bring(&alice.0, &bob.0, &room_id).await;
    bring(&alice.0, &carol.0, &room_id).await;
    say(&carol.0, &room_id, "all here").await;
    all_read(&[&alice.0, &bob.0], &room_id, "all here").await;
    (alice, bob, carol, room_id)
}

/// Which group the room is in, as `client` has it.
async fn place(client: &Client, room_id: &matrix_sdk::ruma::RoomId) -> String {
    let carriage = client.photon().portable_room_carriage(room_id).await.unwrap();
    carriage.place.unwrap().event_id.to_string()
}

/// The room has moved from `was`, and `clients` agree where to.
async fn moved(clients: &[&Client], room_id: &matrix_sdk::ruma::RoomId, was: &str) {
    wait_for("the room to move", async || {
        let now = place(clients[0], room_id).await;
        let mut agreed = now != was;
        for client in clients {
            agreed &= place(client, room_id).await == now;
        }
        agreed
    })
    .await;
}

/// Whoever leaves a room can still read the group it was in: those who
/// stay move it to a new one, and go on there.
#[async_test]
async fn test_a_room_moves_when_a_user_leaves_it() {
    let world = World::default();
    let state = tempfile::tempdir().unwrap();
    let (alice, bob, carol, room_id) = three(&world, state.path()).await;
    let was = place(&alice.0, &room_id).await;
    carol.0.get_room(&room_id).unwrap().leave().await.unwrap();
    moved(&[&alice.0, &bob.0], &room_id, &was).await;
    say(&bob.0, &room_id, "she has gone").await;
    all_read(&[&alice.0], &room_id, "she has gone").await;
    say(&alice.0, &room_id, "so she has").await;
    all_read(&[&bob.0], &room_id, "so she has").await;
    assert!(!bodies(&carol.0, &room_id).await.contains(&"she has gone".to_owned()));
    for (client, _) in [&alice, &bob, &carol] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
    written(&world);
}

/// Removing a user moves the room too: whoever removes them makes the
/// new group, and the user removed has no way into it.
#[async_test]
async fn test_a_room_moves_when_a_user_is_removed_from_it() {
    use matrix_sdk::ruma::events::room::member::MembershipState;
    let world = World::default();
    let state = tempfile::tempdir().unwrap();
    let (alice, bob, carol, room_id) = three(&world, state.path()).await;
    let was = place(&alice.0, &room_id).await;
    let out = carol.0.user_id().unwrap();
    // What a voucher for a new group is signed with: Carol's is a
    // member's now, and not once she is removed.
    let signature = carol.0.photon().portable_room_sign(&room_id, "let me in").await.unwrap();
    let signer = alice.0.photon().portable_room_signer(&room_id, "let me in", &signature).await;
    assert_eq!(signer.as_deref(), Some(out));
    alice.0.photon().set_membership(&room_id, out, MembershipState::Leave, None).await.unwrap();
    moved(&[&alice.0, &bob.0], &room_id, &was).await;
    let signer = alice.0.photon().portable_room_signer(&room_id, "let me in", &signature).await;
    assert_eq!(signer, None);
    say(&alice.0, &room_id, "just us").await;
    all_read(&[&bob.0], &room_id, "just us").await;
    say(&bob.0, &room_id, "just us two").await;
    all_read(&[&alice.0], &room_id, "just us two").await;
    assert!(!bodies(&carol.0, &room_id).await.contains(&"just us".to_owned()));
    for (client, _) in [&alice, &bob, &carol] {
        client.photon().disconnect_portable();
    }
    written(&world);
}

/// `client` is joined to the room.
async fn is_in(client: &Client, room_id: &matrix_sdk::ruma::RoomId) {
    wait_for("a device to take the room up", async || {
        client.get_room(room_id).is_some_and(|r| r.state() == RoomState::Joined)
    })
    .await;
}

/// A second device of a user gets into its user's own group by a voucher
/// and has the identity by the recovery key. The first tells it of their
/// contacts and rooms and lets it into the group of each: a contact's,
/// where a room of two is, and a room's own.
#[async_test]
async fn test_a_second_device_takes_up_rooms_the_transport_carries() {
    let world = World::default();
    let state = tempfile::tempdir().unwrap();
    let alice = carrier("alice", &world, state.path()).await;
    let bob = carrier("bob", &world, state.path()).await;
    let carol = carrier("carol", &world, state.path()).await;
    let store = bob.0.encryption().secret_storage().create_secret_store().await.unwrap();
    let recovery_key = store.secret_storage_key();
    meet(&alice, &bob).await;
    meet(&alice, &carol).await;
    let pair = alice.0.photon().create_room(Some("two")).await.unwrap();
    bring(&alice.0, &bob.0, &pair).await;
    let trio = alice.0.photon().create_room(Some("three")).await.unwrap();
    bring(&alice.0, &bob.0, &trio).await;
    bring(&alice.0, &carol.0, &trio).await;
    say(&carol.0, &trio, "all here").await;
    all_read(&[&alice.0, &bob.0], &trio, "all here").await;

    let (bob2, _) = device_with("bob", "bob2", &world, state.path(), Some(&bob.1), true).await;
    wait_for("bob's identity", async || knows(&bob2, &bob.0).await).await;
    let mut store = None;
    wait_for("bob's secret storage", async || {
        store = bob2.encryption().secret_storage().open_secret_store(&recovery_key).await.ok();
        store.is_some()
    })
    .await;
    let store = store.unwrap();
    wait_for("bob's secrets", async || store.import_secrets().await.is_ok()).await;
    is_in(&bob2, &pair).await;
    is_in(&bob2, &trio).await;

    say(&bob2, &pair, "from my second device").await;
    all_read(&[&alice.0, &bob.0], &pair, "from my second device").await;
    say(&alice.0, &pair, "hello again").await;
    all_read(&[&bob.0, &bob2], &pair, "hello again").await;
    say(&bob2, &trio, "here too").await;
    all_read(&[&alice.0, &bob.0, &carol.0], &trio, "here too").await;
    say(&carol.0, &trio, "so you are").await;
    all_read(&[&alice.0, &bob.0, &bob2], &trio, "so you are").await;

    // A room the first device joins from now on is the second's too.
    let later = alice.0.photon().create_room(Some("later")).await.unwrap();
    bring(&alice.0, &bob.0, &later).await;
    is_in(&bob2, &later).await;
    say(&bob2, &later, "and here").await;
    all_read(&[&alice.0, &bob.0], &later, "and here").await;
    for client in [&alice.0, &bob.0, &carol.0, &bob2] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_portable();
    }
    written(&world);
}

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
