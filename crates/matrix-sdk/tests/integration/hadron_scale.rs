//! A load jig that measures how hadron's costs grow with the size of a
//! room. It asserts almost nothing, and its one test is `#[ignore]`d, so a
//! normal test run skips it. It builds on macOS only (see `heap()`).
//!
//! Alice creates a room and bob joins; both stay. Then `HADRON_SCALE`
//! (default 20) "ghosts" are brought in one at a time. Each is a real
//! client that is invited, joins, and is then dropped: its leaf stays in
//! the group and its member event in the room, but nothing is delivered to
//! it again. What is sent to ghosts is counted and thrown away.
//!
//! It prints what an invite and a join cost as the room grows, then what
//! a message, a kick and a heads round cost at full size:
//!
//! ```text
//! RUST_LOG=error HADRON_SCALE=200 cargo test --release -p matrix-sdk \
//!     --features testing,experimental-hadron --test integration \
//!     hadron_scale -- --ignored --nocapture
//! ```
//!
//! No federation and no real homeserver: times are the process's CPU time
//! (clients and mock server together, so an upper bound on the client).
//! Bytes are counted twice: *uploaded* is the request bodies the senders
//! put on the wire (with shared to-device, the content once and the
//! recipient set as a delta), *delivered* is the event JSON each recipient
//! is handed, summed over recipients.
//!
//! Every client keeps its stores in SQLite under `HADRON_STORE_DIR` (by
//! default a temporary directory). The stores of alice, bob and the last
//! client to join are left there for inspection. At the end each of those
//! three clients is dismantled step by step to measure what it held in
//! memory: the MLS state, the DAG working sets, and the rest of the client.
//! `HADRON_PLAIN_TO_DEVICE=1` turns shared to-device off.
//!
//! By default each user has one leaf shared by their devices (one device
//! each here), as an application would run: an invite is sealed to the
//! invitee's KeyPackage, the inviter adds the invitee's leaf, and joining
//! takes no commit. Large payloads go to the media repository and are
//! counted as `media`. `HADRON_PER_DEVICE=1` gives every device a leaf of
//! its own instead: joins are then external commits, sent over Olm.
//!
//! Other switches:
//! - `HADRON_MAX_MB` (default 6000) aborts the run once the process's peak
//!   memory reaches that many megabytes.
//! - `HADRON_RETIRE_MS` sets how long alice and bob keep a past epoch. The
//!   default is an hour, and the room is built faster than that, so by default
//!   memory grows with the square of the room's size.
//! - `HADRON_NO_FILL=1` skips the commit a ghost makes for its own leaf after
//!   joining, as for a member that was invited while offline.
//! - `HADRON_SOAK=n` repeats the cheap steps `n` times, for a profiler.
//! - `HADRON_PAUSE=secs` sleeps once the room is built, for a heap tool.
//!
//! With `experimental-hadron-pq` the group uses the X-Wing ciphersuite.
//!
//! Past about 400 ghosts most of the memory is the mock server's, not
//! hadron's: wiremock keeps every request a mock matched and the response
//! of every mock that has been dropped. To go further, patch wiremock via
//! `[patch.crates-io]` not to (in `mounted_mock.rs` drop the
//! `matched_requests.push`; in `mock_set.rs` have `deactivate` replace the
//! mock's specification).

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use matrix_sdk::{
    Client,
    ruma::{
        OwnedDeviceId, OwnedRoomId, OwnedUserId, UserId,
        events::room::message::RoomMessageEventContent,
    },
    test_utils::mocks::{MatrixMockServer, encryption::PendingToDeviceMessages},
};
use matrix_sdk_test::async_test;
use wiremock::{Mock, Request, ResponseTemplate, matchers::path_regex};

use crate::{
    fermion::{device, group},
    hadron::set_up,
};

type Queue = Arc<Mutex<PendingToDeviceMessages>>;

/// Traffic by event type: (events or requests, bytes).
#[derive(Default, Clone)]
struct Traffic(BTreeMap<String, (usize, usize)>);

impl Traffic {
    /// Count one to-device event, given as JSON, under its event type.
    fn count(&mut self, json: &str) {
        let kind = serde_json::from_str::<serde_json::Value>(json)
            .ok()
            .and_then(|v| v["type"].as_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        let entry = self.0.entry(kind).or_default();
        entry.0 += 1;
        entry.1 += json.len();
    }

    fn total(&self) -> (usize, usize) {
        self.0.values().fold((0, 0), |(n, b), (m, c)| (n + m, b + c))
    }

    /// What was added since `before`, an earlier value of the same counter.
    fn since(&self, before: &Traffic) -> Traffic {
        let mut out = BTreeMap::new();
        for (kind, (n, b)) in &self.0 {
            let (m, c) = before.0.get(kind).copied().unwrap_or_default();
            if *n > m {
                out.insert(kind.clone(), (n - m, b - c));
            }
        }
        Traffic(out)
    }

    fn show(&self) -> String {
        // `m.room.encrypted` is Olm, which carries per-device invites,
        // Welcomes, repair and heads; the fermion type is MLS ciphertext,
        // which carries the room's events.
        let short = |kind: &str| match kind {
            "m.room.encrypted" => "olm".to_owned(),
            kind if kind.ends_with("fermion.v1.encrypted") => "mls".to_owned(),
            kind => kind.rsplit('.').next().unwrap_or(kind).to_owned(),
        };
        let parts: Vec<_> =
            self.0.iter().map(|(k, (n, b))| format!("{} x{n} {}", short(k), kb(*b))).collect();
        parts.join(", ")
    }
}

fn kb(bytes: usize) -> String {
    format!("{:.1}KB", bytes as f64 / 1024.0)
}

fn ms(d: Duration) -> String {
    format!("{:.0}ms", d.as_secs_f64() * 1000.0)
}

/// The mock homeserver and the counters of a run.
struct Jig {
    server: MatrixMockServer,
    queue: Queue,
    /// The devices that are still delivered to. What is queued for any
    /// other device (a ghost's) is counted and dropped.
    real: Vec<(OwnedUserId, OwnedDeviceId)>,
    /// Everything delivered so far, to anyone.
    sent: Traffic,
    /// Everything uploaded so far (requests, body bytes) by event type, as
    /// the mock server counts it.
    uploads: Arc<Mutex<BTreeMap<String, (usize, usize)>>>,
    /// Where the clients' stores are.
    stores: PathBuf,
    /// The largest account-data snapshot stored so far.
    snapshot: Arc<Mutex<usize>>,
    /// Media downloads so far: (files, bytes).
    fetched: Arc<Mutex<(usize, usize)>>,
}

impl Jig {
    fn uploaded(&self) -> Traffic {
        Traffic(self.uploads.lock().unwrap().clone())
    }

    /// Everything delivered so far: to-device events and media downloads.
    fn delivered(&self) -> Traffic {
        let mut all = self.sent.clone();
        let fetched = *self.fetched.lock().unwrap();
        if fetched.0 > 0 {
            all.0.insert("media".into(), fetched);
        }
        all
    }

    /// A client of `user_id` with its stores in SQLite under `name`.
    async fn client(&self, user_id: &UserId, device_id: &OwnedDeviceId, name: &str) -> Client {
        let dir = self.stores.join(name);
        self.server
            .client_builder_for_crypto_end_to_end(user_id, device_id)
            .no_server_versions()
            .on_builder(|builder| builder.sqlite_store(dir, None))
            .build()
            .await
    }

    /// Deliver to `clients` until nothing more is sent, counting what is
    /// delivered.
    async fn settle(&mut self, clients: &[&Client]) {
        for _ in 0..30 {
            let mut moved = 0;
            for client in clients {
                // Count first: delivery takes the events off the queue.
                self.count_for(client);
                moved += relay(&self.server, &self.queue, client).await;
            }
            self.sweep_ghosts();
            if moved == 0 {
                return;
            }
        }
        panic!("the clients never went quiet");
    }

    /// Count what is queued for `client`, leaving it queued.
    fn count_for(&mut self, client: &Client) {
        let queue = self.queue.lock().unwrap();
        let events = queue
            .get(client.user_id().unwrap())
            .and_then(|devices| devices.get(client.device_id().unwrap()));
        for event in events.into_iter().flatten() {
            self.sent.count(event.json().get());
        }
    }

    /// Count and drop what is queued for devices that are not in `real`.
    fn sweep_ghosts(&mut self) {
        let mut queue = self.queue.lock().unwrap();
        for (user, devices) in queue.iter_mut() {
            for (device, events) in devices.iter_mut() {
                if self.real.iter().any(|(u, d)| u == user && d == device) {
                    continue;
                }
                for event in events.drain(..) {
                    self.sent.count(event.json().get());
                }
            }
        }
    }
}

/// The CPU time this process has used on all threads, which covers the
/// clients and the mock server. Wall time would mostly measure the test
/// waiting on its own mock server.
fn cpu() -> Duration {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage fills the struct it is given.
    let usage = unsafe {
        libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr());
        usage.assume_init()
    };
    let of = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    of(usage.ru_utime) + of(usage.ru_stime)
}

/// Bytes the process has allocated and not freed. Rust and SQLite both
/// use the system allocator here, so this covers both. Uses
/// `malloc_zone_statistics`, which only macOS has.
fn heap() -> i64 {
    let mut stats = std::mem::MaybeUninit::<libc::malloc_statistics_t>::uninit();
    // SAFETY: malloc_zone_statistics fills the struct; a null zone is all
    // zones.
    unsafe {
        libc::malloc_zone_statistics(std::ptr::null_mut(), stats.as_mut_ptr());
        stats.assume_init().size_in_use as i64
    }
}

fn mb(bytes: i64) -> String {
    format!("{:.1}MB", bytes as f64 / 1048576.0)
}

/// The files under `dir`, largest first: (name, bytes).
fn files(dir: &Path) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let meta = entry.metadata().ok()?;
            meta.is_file().then(|| (entry.file_name().to_string_lossy().into_owned(), meta.len()))
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

/// One line describing a store directory: its total size, and the size of
/// each database including its write-ahead log.
fn disk(dir: &Path) -> String {
    let mut by_db: BTreeMap<String, u64> = BTreeMap::new();
    for (name, bytes) in files(dir) {
        let db = name.split(".sqlite3").next().unwrap_or(&name).trim_start_matches("matrix-sdk-");
        *by_db.entry(db.to_owned()).or_default() += bytes;
    }
    let total: u64 = by_db.values().sum();
    let parts: Vec<_> =
        by_db.iter().map(|(db, bytes)| format!("{db} {}", kb(*bytes as usize))).collect();
    format!("{} ({})", kb(total as usize), parts.join(", "))
}

/// Dismantle `client` step by step and print how much memory each part
/// held, and what the client has on disk.
async fn footprint(name: &str, client: Client, dir: &Path) {
    let start = heap();
    client.photon().unload_mls_for_testing().await;
    let no_mls = heap();
    client.photon().unload_dags_for_testing().await;
    let no_dags = heap();
    drop(client);
    // Give its tasks time to end and SQLite time to close, which
    // checkpoints its write-ahead logs.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let gone = heap();
    println!(
        "| {name} | {} | {} | {} | {} | {} |",
        mb(start - gone),
        mb(start - no_mls),
        mb(no_mls - no_dags),
        mb(no_dags - gone),
        disk(dir),
    );
}

/// The most memory this process has held (macOS reports bytes).
fn peak_rss() -> i64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage fills the struct it is given.
    unsafe {
        libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr());
        usage.assume_init().ru_maxrss
    }
}

/// What a server would report as `client`'s one-time key count. Unless a
/// count is set, the sync response builder reports none left, and a client
/// told so uploads a new batch on every sync, discarding private keys whose
/// public halves the mock server is still serving.
fn keys_left(server: &MatrixMockServer, client: &Client) -> u64 {
    server.one_time_key_count(client.user_id().unwrap(), client.device_id().unwrap())
}

/// Sync `client` with nothing new.
async fn sync(server: &MatrixMockServer, client: &Client) {
    let left = keys_left(server, client);
    server
        .mock_sync()
        .ok_and_run(client, |builder| {
            builder.set_one_time_keys_count(left);
        })
        .await;
}

/// Deliver everything queued for `recipient` in one sync, then forget it.
async fn relay(server: &MatrixMockServer, queue: &Queue, recipient: &Client) -> usize {
    let messages = queue
        .lock()
        .unwrap()
        .get_mut(recipient.user_id().unwrap())
        .and_then(|devices| devices.remove(recipient.device_id().unwrap()))
        .unwrap_or_default();
    let count = messages.len();
    let left = keys_left(server, recipient);
    server
        .mock_sync()
        .ok_and_run(recipient, |builder| {
            builder.set_one_time_keys_count(left);
            for message in messages {
                builder.add_to_device_event(message.deserialize_as().unwrap());
            }
        })
        .await;
    recipient.photon().flush_for_testing().await;
    count
}

/// Run `f`, returning its output and the CPU time the process used
/// meanwhile.
async fn timed<R>(f: impl Future<Output = R>) -> (R, Duration) {
    let start = cpu();
    let out = f.await;
    (out, cpu() - start)
}

#[async_test]
#[ignore = "a measurement, not a check: run in release with --ignored --nocapture"]
async fn test_hadron_scale() {
    let ghosts: usize =
        std::env::var("HADRON_SCALE").ok().and_then(|n| n.parse().ok()).unwrap_or(20);
    let report_every = (ghosts / 10).max(1);
    let max_mb: i64 =
        std::env::var("HADRON_MAX_MB").ok().and_then(|n| n.parse().ok()).unwrap_or(6000);
    let retire_ms: Option<u64> =
        std::env::var("HADRON_RETIRE_MS").ok().and_then(|n| n.parse().ok());

    // Do not record requests: wiremock would keep every body it is sent,
    // which is gigabytes of to-device traffic by 800 members.
    let server = MatrixMockServer::from_server(
        wiremock::MockServer::builder().disable_request_recording().start().await,
    );
    server.mock_fermion_key_packages().await;
    server.mock_fermion_arbiter().await;
    server.mock_crypto_endpoints_preset().await;
    // Clients learn from `/versions` whether the server supports shared
    // to-device.
    server
        .mock_versions()
        .with_feature(
            matrix_sdk::photon::transport::SHARED_TO_DEVICE_FEATURE,
            std::env::var("HADRON_PLAIN_TO_DEVICE").is_err(),
        )
        .ok()
        .mount()
        .await;
    let stores = std::env::var("HADRON_STORE_DIR").map(PathBuf::from).unwrap_or_else(|_| {
        std::env::temp_dir().join(format!("hadron-scale-{}", std::process::id()))
    });
    let _ = std::fs::remove_dir_all(&stores);
    let mut jig = Jig {
        server,
        queue: Default::default(),
        real: Vec::new(),
        sent: Traffic::default(),
        uploads: Default::default(),
        stores,
        snapshot: Default::default(),
        fetched: Default::default(),
    };
    // A media repository for payloads too large for a to-device event. A
    // file is deleted once fetched: each has one reader here.
    jig.server.mock_authenticated_media_config().ok_default().mount().await;
    let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Default::default();
    let (stored, counted) = (files.clone(), jig.uploads.clone());
    Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/_matrix/media/v3/upload"))
        .respond_with(move |request: &Request| {
            let mut stored = stored.lock().unwrap();
            let mut counted = counted.lock().unwrap();
            let entry = counted.entry("media".into()).or_default();
            entry.0 += 1;
            entry.1 += request.body.len();
            let id = format!("f{}", entry.0);
            stored.insert(id.clone(), request.body.clone());
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"content_uri": format!("mxc://example.org/{id}")}),
            )
        })
        .mount(jig.server.server())
        .await;
    let fetched = jig.fetched.clone();
    Mock::given(wiremock::matchers::method("GET"))
        .and(path_regex("/download/example.org/f[0-9]+"))
        .respond_with(move |request: &Request| {
            let id = request.url.path().rsplit('/').next().unwrap_or_default().to_owned();
            match files.lock().unwrap().remove(&id) {
                Some(bytes) => {
                    let mut fetched = fetched.lock().unwrap();
                    fetched.0 += 1;
                    fetched.1 += bytes.len();
                    ResponseTemplate::new(200).set_body_bytes(bytes)
                }
                None => ResponseTemplate::new(404),
            }
        })
        .mount(jig.server.server())
        .await;
    let shared = std::env::var("HADRON_PER_DEVICE").is_err();
    let server = &jig.server;
    let alice =
        jig.client(&UserId::parse("@alice:example.org").unwrap(), &"4L1C3".into(), "alice").await;
    let bob =
        jig.client(&UserId::parse("@bob:example.org").unwrap(), &"B0B0B0B0B".into(), "bob").await;
    server.exchange_e2ee_identities(&alice, &bob).await;
    if let Some(ms) = retire_ms {
        alice.photon().set_retire_ms(ms);
        bob.photon().set_retire_ms(ms);
    }
    for client in [&alice, &bob] {
        set_up(client).await;
        if shared {
            client.photon().set_shared_leaf_for_testing();
            client.photon().make_succession_key().await.unwrap();
        }
        client.photon().top_up_key_packages().await.unwrap();
    }
    let ghost_ids: Vec<OwnedUserId> =
        (0..=ghosts).map(|i| UserId::parse(format!("@ghost{i}:example.org")).unwrap()).collect();
    let mut senders: Vec<&UserId> = vec![alice.user_id().unwrap(), bob.user_id().unwrap()];
    senders.extend(ghost_ids.iter().map(|id| &**id));
    let queue = jig.queue.clone();
    std::mem::forget(
        server
            .capture_put_to_device_traffic_counting(&senders, queue.clone(), jig.uploads.clone())
            .await,
    );

    let snapshot = jig.snapshot.clone();
    let stored: Arc<Mutex<HashMap<String, serde_json::Value>>> = Default::default();
    let largest = snapshot.clone();
    Mock::given(path_regex(
        r"^/_matrix/client/v3/user/.*/account_data/org\.matrix\.experimental\.hadron",
    ))
    .respond_with(move |request: &Request| {
        let mut stored = stored.lock().unwrap();
        let key = request.url.path().to_owned();
        if request.method.as_str() == "PUT" {
            let mut largest = largest.lock().unwrap();
            *largest = (*largest).max(request.body.len());
            stored.insert(key, request.body_json().unwrap());
            return ResponseTemplate::new(200).set_body_json(serde_json::json!({}));
        }
        match stored.get(&key) {
            Some(content) => ResponseTemplate::new(200).set_body_json(content),
            None => ResponseTemplate::new(404)
                .set_body_json(serde_json::json!({"errcode": "M_NOT_FOUND", "error": "none"})),
        }
    })
    .mount(server.server())
    .await;

    jig.real = vec![device(&alice), device(&bob)];

    let room_id: OwnedRoomId = alice.photon().create_room(Some("scale")).await.unwrap();
    let alice_room = alice.get_room(&room_id).unwrap();
    alice_room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    jig.settle(&[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    jig.settle(&[&alice, &bob]).await;

    println!("\n### growing the room, one join at a time\n");
    println!(
        "| members | set up | invite | join | alice+bob take it in | uploaded for this join | delivered for this join | heap in use | peak memory | alice on disk |"
    );
    println!("|---:|---:|---:|---:|---:|---|---|---:|---:|---|");
    let started = Instant::now();
    let mut spare = None;
    for (i, ghost_id) in ghost_ids.iter().enumerate() {
        // A hard stop, so that a large run cannot exhaust the machine's
        // memory.
        assert!(
            peak_rss() >> 20 < max_mb,
            "over the memory cap ({max_mb}MB, HADRON_MAX_MB) at ghost {i}"
        );
        let before = jig.delivered();
        let uploaded = jig.uploaded();
        let (ghost, setting_up) = timed(async {
            let device_id = OwnedDeviceId::from(format!("GHOST{i}"));
            let name = if i == ghosts { "newcomer".to_owned() } else { format!("ghost{i}") };
            let ghost = jig.client(ghost_id, &device_id, &name).await;
            jig.server.mock_sync().ok_and_run(&ghost, |_| {}).await;
            set_up(&ghost).await;
            if shared {
                ghost.photon().set_shared_leaf_for_testing();
                ghost.photon().make_succession_key().await.unwrap();
            }
            ghost.photon().top_up_key_packages().await.unwrap();
            for client in [&alice, &bob] {
                client.update_tracked_users_for_testing([&**ghost_id]).await;
                sync(&jig.server, client).await;
            }
            ghost
                .update_tracked_users_for_testing([
                    alice.user_id().unwrap(),
                    bob.user_id().unwrap(),
                ])
                .await;
            sync(&jig.server, &ghost).await;
            ghost
        })
        .await;
        // The last one is set up but not invited yet: it is used for the
        // measurements at full size below.
        if i == ghosts {
            spare = Some(ghost);
            break;
        }
        jig.real.push(device(&ghost));
        let (_, inviting) = timed(async {
            alice_room.invite_user_by_id(ghost_id).await.unwrap();
            jig.settle(&[&alice, &bob, &ghost]).await;
        })
        .await;
        // With one leaf per user, the time to join includes the commit the
        // ghost makes for its own leaf, which a device normally makes a few
        // commit delays after it comes online. `HADRON_NO_FILL=1` skips
        // that commit, as for a member that was invited while offline.
        let fill = shared && std::env::var("HADRON_NO_FILL").is_err();
        let (_, joining) = timed(async {
            ghost.get_room(&room_id).unwrap().join().await.unwrap();
            if fill {
                ghost.photon().reconcile_now_for_testing(&room_id).await.unwrap();
            }
        })
        .await;
        let (_, taking) = timed(jig.settle(&[&alice, &bob])).await;
        jig.settle(&[&ghost, &alice, &bob]).await;
        jig.real.pop();
        // The ghost never comes back, but its device is still listed, so
        // others go on claiming one-time keys to start Olm sessions with
        // it.
        let (user, device_id) = device(&ghost);
        jig.server.never_exhaust_one_time_keys(user, device_id);
        drop(ghost);
        let _ = std::fs::remove_dir_all(jig.stores.join(format!("ghost{i}")));
        jig.sweep_ghosts();
        if (i + 1) % report_every == 0 || i + 1 == ghosts {
            let (_, members) = group(&alice, &room_id).await;
            let traffic = jig.delivered().since(&before);
            let (events, bytes) = traffic.total();
            let up = jig.uploaded().since(&uploaded);
            let (requests, up_bytes) = up.total();
            println!(
                "| {} | {} | {} | {} | {} | {requests} requests, {}: {} | {events} events, {}: {} | {} | {}MB | {} |",
                members.len(),
                ms(setting_up),
                ms(inviting),
                ms(joining),
                ms(taking),
                kb(up_bytes),
                up.show(),
                kb(bytes),
                traffic.show(),
                mb(heap()),
                peak_rss() >> 20,
                disk(&jig.stores.join("alice")),
            );
        }
    }
    let (epoch, members) = group(&alice, &room_id).await;
    println!(
        "\n{} devices in the group at epoch {epoch}, built in {:.1}s; bob agrees: {}",
        members.len(),
        started.elapsed().as_secs_f64(),
        group(&bob, &room_id).await == (epoch, members.clone()),
    );
    // `HADRON_PAUSE=secs`: sleep once the room is built, for a heap tool.
    if let Some(secs) = std::env::var("HADRON_PAUSE").ok().and_then(|n| n.parse().ok()) {
        eprintln!("PAUSED");
        std::thread::sleep(Duration::from_secs(secs));
    }
    println!("largest account-data snapshot: {}", kb(*jig.snapshot.lock().unwrap()));
    println!("peak memory, all clients and the mock server: {}MB", peak_rss() >> 20);

    println!("\n### at {} members\n", members.len());
    println!("| operation | author | receiver (bob) | uploaded | delivered |");
    println!("|---|---:|---:|---|---|");
    let row = |what: &str, author: Duration, receiver: Duration, up: Traffic, traffic: Traffic| {
        let (events, bytes) = traffic.total();
        let (requests, up_bytes) = up.total();
        println!(
            "| {what} | {} | {} | {requests} requests, {}: {} | {events} events, {}: {} |",
            ms(author),
            ms(receiver),
            kb(up_bytes),
            up.show(),
            kb(bytes),
            traffic.show()
        );
    };

    // `HADRON_SOAK=n`: repeat the cheap steps n times each, announcing each
    // phase on stderr, so a profiler can be pointed at one of them.
    let soak: u32 = std::env::var("HADRON_SOAK").ok().and_then(|n| n.parse().ok()).unwrap_or(0);
    if soak > 0 {
        eprintln!("SOAK empty syncs");
        let (_, t) = timed(async {
            for _ in 0..soak {
                sync(&jig.server, &bob).await;
            }
        })
        .await;
        println!("soak: an empty sync costs bob {}", ms(t / soak));
        eprintln!("SOAK sends");
        let (_, t) = timed(async {
            for _ in 0..soak {
                alice_room.send(RoomMessageEventContent::text_plain("hello")).await.unwrap();
            }
        })
        .await;
        println!("soak: a send costs alice {}", ms(t / soak));
        jig.sweep_ghosts();
        eprintln!("SOAK receives");
        let (_, t) = timed(async { relay(&jig.server, &jig.queue, &bob).await }).await;
        println!("soak: a received message costs bob {}", ms(t / soak));
        eprintln!("SOAK done");
        jig.settle(&[&alice, &bob]).await;
    }

    let before = jig.delivered();
    let uploaded = jig.uploaded();
    let (_, author) = timed(async {
        alice_room.send(RoomMessageEventContent::text_plain("hello")).await.unwrap();
    })
    .await;
    let (_, receiver) = timed(jig.settle(&[&bob])).await;
    jig.settle(&[&alice, &bob]).await;
    row(
        "a message",
        author,
        receiver,
        jig.uploaded().since(&uploaded),
        jig.delivered().since(&before),
    );

    let before = jig.delivered();
    let uploaded = jig.uploaded();
    let (_, author) = timed(async {
        alice.photon().resync().await.unwrap();
        jig.sweep_ghosts();
    })
    .await;
    let (_, receiver) = timed(jig.settle(&[&bob, &alice])).await;
    row(
        "a heads round from one device (resync)",
        author,
        receiver,
        jig.uploaded().since(&uploaded),
        jig.delivered().since(&before),
    );

    let before = jig.delivered();
    let uploaded = jig.uploaded();
    let victim = &ghost_ids[0];
    let (_, author) = timed(async {
        alice_room.kick_user(victim, None).await.unwrap();
        for _ in 0..2 {
            alice.photon().reconcile_now_for_testing(&room_id).await.unwrap();
        }
    })
    .await;
    let (_, receiver) = timed(jig.settle(&[&bob])).await;
    jig.settle(&[&alice, &bob]).await;
    row(
        "kick a member and commit its device out",
        author,
        receiver,
        jig.uploaded().since(&uploaded),
        jig.delivered().since(&before),
    );

    if let Some(ghost) = spare.take() {
        let before = jig.delivered();
        let uploaded = jig.uploaded();
        jig.real.push(device(&ghost));
        let (_, author) = timed(async {
            alice_room.invite_user_by_id(ghost.user_id().unwrap()).await.unwrap();
        })
        .await;
        let (_, receiver) = timed(jig.settle(&[&ghost])).await;
        jig.settle(&[&alice, &bob, &ghost]).await;
        row(
            "invite one more (receiver: the invitee)",
            author,
            receiver,
            jig.uploaded().since(&uploaded),
            jig.delivered().since(&before),
        );

        let before = jig.delivered();
        let uploaded = jig.uploaded();
        let (_, author) =
            timed(async { ghost.get_room(&room_id).unwrap().join().await.unwrap() }).await;
        let (_, receiver) = timed(jig.settle(&[&bob])).await;
        jig.settle(&[&alice, &bob, &ghost]).await;
        row(
            "it joins",
            author,
            receiver,
            jig.uploaded().since(&uploaded),
            jig.delivered().since(&before),
        );
        let (epoch, members) = group(&alice, &room_id).await;
        println!(
            "\nthe newcomer agrees with alice: {}",
            group(&ghost, &room_id).await == (epoch, members)
        );
        spare = Some(ghost);
    }
    println!("\ntotal uploaded: {}", jig.uploaded().show());
    println!("total delivered: {}", jig.delivered().show());

    println!("\n### what a client holds\n");
    println!("| client | in memory | of which MLS | DAG working sets | the rest | on disk |");
    println!("|---|---:|---:|---:|---:|---|");
    drop(alice_room);
    jig.settle(&[&alice, &bob]).await;
    let stores = jig.stores.clone();
    if let Some(ghost) = spare {
        footprint("the newcomer (joined at full size)", ghost, &stores.join("newcomer")).await;
    }
    footprint("bob (there from the start, receives)", bob, &stores.join("bob")).await;
    footprint("alice (there from the start, invites)", alice, &stores.join("alice")).await;
    println!("\nheap still in use (the mock server and the rig): {}", mb(heap()));
    println!("stores kept in {}", stores.display());
}
