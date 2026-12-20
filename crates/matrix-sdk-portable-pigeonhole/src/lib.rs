//! Hadron over the Katzenpost mixnet: a katzenqt1 group on Pigeonhole
//! storage stands in for the homeserver. The group is the shared folder of
//! `matrix-sdk-portable-fs` with the mixnet under it: every device writes a
//! stream of its own and reads everyone else's, and nobody, the storage
//! replicas included, can tell who is in it or when they talk.
//!
//! Everything is a file posted to the group, a JSON [`Post`]:
//!
//! | Homeserver endpoint | Post |
//! |---|---|
//! | `/keys/upload`, `/keys/signatures/upload`, cross-signing keys | `keys`: our device's directory item and its fallback keys (a last-resort KeyPackage among them), posted a moment after they last changed, and again when a device we did not know shows up (it joined after our last post) |
//! | `/keys/query`, `/keys/claim` | answered from the `keys` posts read so far: no round trip, which here would take minutes. Nobody can consume a key from someone else's stream, so a claim gets the fallback key; a claim for device `*` gets any device's |
//! | `/sendToDevice` | `to-device`: a [`Letter`] and who it is for; every member reads it, its recipient keeps it |
//! | account data | `account-data`: one event's content, kept by the user's other devices; posted when set, and again (all of it) when a device of ours we did not know shows up |
//! | `/sync` | the group's new lines |
//!
//! A device joins with a contact voucher, handed out of band to a device
//! already in the group ([`PigeonholeTransport::voucher`],
//! [`PigeonholeTransport::invite`]).
//!
//! Nothing binds a stream to a user: as in a folder, MLS and the DAG's
//! signature checks bind a message to its sender, and secret storage's MACs
//! are what a forged `account-data` post fails.
//!
//! What this crate links, `pigeonhole_protocols`, is AGPL-3.0-only.

#![recursion_limit = "256"]

use std::{
    future::Future,
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use matrix_sdk::{
    Client, WeakClient,
    photon::portable::{
        Answer, Batch, Directory, KeyPool, Letter, Transport, TransportError, now_ms,
    },
};
use matrix_sdk_common::executor::spawn;
/// The Pigeonholes a group can live on: the client daemon's, an in-memory one.
pub use pigeonhole_protocols::transport as backend;
use pigeonhole_protocols::{
    protocols::katzenqt1::client as katzenqt1,
    transport::{self as kp, Backend, thinclient::ThinClientBackend},
};
use ruma::{
    OwnedDeviceId, OwnedUserId,
    api::client::{
        config::{get_global_account_data, set_global_account_data},
        keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
        to_device::send_event_to_device,
    },
    to_device::DeviceIdOrAllDevices,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, Notify, mpsc};
use tracing::{debug, warn};

/// How long our keys must have been still before they are posted: the first
/// upload, the cross-signing keys and their signatures come in a burst, and
/// a post costs minutes of mixnet time.
const SETTLE: Duration = Duration::from_secs(2);

/// Which group carries us, and where we keep what we know of it.
#[derive(Clone, Debug)]
pub struct Config {
    /// A directory of this device's: the katzenqt1 client's state and ours.
    pub state: PathBuf,
    /// This device's display name in the group.
    pub name: String,
    /// The group's name (ours for it: members need not agree).
    pub group: String,
    /// Found the group when the state has none, instead of asking to join.
    pub found: bool,
    /// How many times a second, over all the group's streams, a stream
    /// with nothing new is read again. With `None`, [`connect`] takes a
    /// quarter of the rate the mixnet has its clients send at (each read
    /// is a packet, in a slot that carried a decoy otherwise), and
    /// [`connect_with`] leaves it to the group's own client: 2s after a
    /// box, doubling to a minute, so a word to someone idle is half a
    /// minute late on average.
    pub reads: Option<f64>,
}

/// A [`Backend`] whose empty streams are read again in turn, `rate` reads
/// a second between them: it claims a push for each box missed
/// ([`Backend::watch`]), which comes at the stream's next turn whether or
/// not the box has, and the reader reads again.
struct Polled<B> {
    backend: B,
    rate: Option<f64>,
    /// When the next turn is free.
    turn: std::sync::Mutex<tokio::time::Instant>,
}


macro_rules! pass {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $out:ty;)*) => {$(
        fn $name(&self, $($arg: $ty),*) -> impl Future<Output = $out> + Send {
            self.backend.$name($($arg),*)
        }
    )*};
}

impl<B: Backend> Backend for Polled<B> {
    pass! {
        new_keypair() -> kp::Result<kp::Keypair>;
        write_box(write_cap: &[u8], index: &[u8], plaintext: &[u8]) -> kp::Result<()>;
        read_box(read_cap: &[u8], index: &[u8]) -> kp::Result<kp::Read>;
        replica_epoch() -> kp::Result<u64>;
        max_plaintext() -> kp::Result<usize>;
        voucher_mint(write_cap: &[u8], name: &str, form: u8) -> kp::Result<kp::Minted>;
        voucher_derive_stream(voucher: &[u8]) -> kp::Result<(kp::Secret, kp::Secret)>;
        voucher_induct(voucher: &[u8], payload: &[u8], who_reply: &[u8]) -> kp::Result<kp::Inducted>;
        voucher_open(secret_key: &[u8], sealed_reply: &[u8], write_cap: &[u8]) -> kp::Result<kp::Opened>;
        request(node: &[u8; 32], endpoint: &[u8], payload: &[u8]) -> kp::Result<Vec<u8>>;
        services(capability: &str) -> kp::Result<Vec<kp::ServiceNode>>;
        max_request() -> kp::Result<usize>;
        nike_generate_key_pair(scheme: &str) -> kp::Result<(Vec<u8>, kp::Secret)>;
        nike_derive_secret(scheme: &str, private: &[u8], public: &[u8]) -> kp::Result<kp::Secret>;
        box_seal(scheme: &str, public: &[u8], plaintext: &[u8]) -> kp::Result<Vec<u8>>;
        box_open(scheme: &str, private: &[u8], ciphertext: &[u8]) -> kp::Result<Vec<u8>>;
    }

    async fn watch(&self, read_cap: &[u8], index: &[u8]) -> Option<kp::Pushed> {
        let Some(rate) = self.rate else { return self.backend.watch(read_cap, index).await };
        let at = {
            let mut turn = self.turn.lock().unwrap();
            *turn = (*turn).max(tokio::time::Instant::now()) + Duration::from_secs_f64(1.0 / rate);
            *turn
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        spawn(async move {
            tokio::time::sleep_until(at).await;
            let _ = tx.send(());
        });
        Some(rx)
    }
}

/// A file in the group.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Post {
    /// Whose stream this is, for a device that joined after our `keys`
    /// and is about to be sent what it must not take from a stranger
    /// (see `speaks_for`). Not our keys again: a device of our own user
    /// that has our identity before our account data would look for its
    /// secrets too soon.
    Hello {
        user: OwnedUserId,
        device: OwnedDeviceId,
    },
    Keys {
        user: OwnedUserId,
        device: OwnedDeviceId,
        directory: Directory,
        pool: KeyPool,
    },
    /// One post for everyone a letter goes to (each user's devices as in
    /// [`Letter`]'s `device`, which is not read here): the whole group
    /// reads every stream, so a post per recipient is the same boxes over
    /// again.
    ToDevice {
        to: BTreeMap<OwnedUserId, String>,
        letter: Letter,
    },
    AccountData {
        user: OwnedUserId,
        #[serde(rename = "type")]
        event_type: String,
        content: Value,
    },
}

fn deflate(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    // (Writing to a `Vec` does not fail.)
    encoder.write_all(bytes).and_then(|()| encoder.finish()).unwrap_or_default()
}

/// What [`deflate`] was given, if `bytes` is of its making. No more than
/// [`POST_LIMIT`] comes out: anyone in the group could post a few bytes
/// that inflate to gigabytes.
fn inflate(bytes: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    let read = flate2::read::DeflateDecoder::new(bytes).take(POST_LIMIT + 1).read_to_end(&mut out);
    (read.is_ok() && out.len() as u64 <= POST_LIMIT).then_some(out)
}

/// The most a post inflates to.
const POST_LIMIT: u64 = 4 * 1024 * 1024;

#[test]
fn test_a_post_comes_back_as_it_went_and_no_bigger_than_allowed() {
    let post = br#"{"keys":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
    assert_eq!(inflate(&deflate(post)).as_deref(), Some(&post[..]));
    assert!(deflate(post).len() < post.len());
    assert_eq!(inflate(&deflate(&vec![0; POST_LIMIT as usize + 1])), None);
    assert_eq!(inflate(b"not deflated"), None);
}

/// Whether account data of this type is a saved room of hadron's, or the
/// list of them.
fn saved_room(event_type: &str) -> bool {
    event_type.starts_with("org.matrix.experimental.hadron")
        && (event_type.contains(".room.") || event_type.ends_with(".rooms"))
}

/// What survives a restart.
#[derive(Default, Serialize, Deserialize)]
struct State {
    directory: Directory,
    pool: KeyPool,
    /// Every other device's `keys` post, our own user's other devices among
    /// them.
    known: HashMap<OwnedUserId, BTreeMap<OwnedDeviceId, (Directory, KeyPool)>>,
    /// Our user's account data, by type.
    account_data: BTreeMap<String, Value>,
    /// The last line of the group we handled.
    last: Option<usize>,
    /// Whose each stream of the group is (by the stream's key, in hex):
    /// the user and device its first `keys` post named.
    #[serde(default)]
    streams: Streams,
}

type Streams = BTreeMap<String, (OwnedUserId, OwnedDeviceId)>;

/// Whether the stream may say `post`. A stream is the device its first
/// `keys` post names, for good, and no other stream is that device then;
/// it posts letters from that device's user and account data for it, and
/// nothing before its keys. Any member of the group can still be the
/// first to say it is a device of some user: cross-signing answers that.
fn speaks_for(streams: &mut Streams, stream: &str, post: &Post) -> bool {
    match (post, streams.get(stream)) {
        (Post::Keys { user, device, .. } | Post::Hello { user, device }, Some((u, d))) => {
            (u, d) == (user, device)
        }
        (Post::Keys { user, device, .. } | Post::Hello { user, device }, None) => {
            let taken = streams.values().any(|(u, d)| (u, d) == (user, device));
            if !taken {
                streams.insert(stream.to_owned(), (user.clone(), device.clone()));
            }
            !taken
        }
        (Post::ToDevice { letter, .. }, Some((u, _))) => *u == letter.sender,
        (Post::AccountData { user, .. }, Some((u, _))) => u == user,
        (_, None) => false,
    }
}

#[test]
fn test_a_stream_speaks_only_for_the_device_it_first_said_it_was() {
    let who = |user: &str, device: &str| -> (OwnedUserId, OwnedDeviceId) {
        (OwnedUserId::try_from(user).unwrap(), device.into())
    };
    let keys = |user: &str, device: &str| {
        let (user, device) = who(user, device);
        Post::Keys { user, device, directory: Default::default(), pool: Default::default() }
    };
    let data = |user: &str| Post::AccountData {
        user: who(user, "X").0,
        event_type: "m.x".to_owned(),
        content: Value::Null,
    };
    let mut streams = Streams::new();
    // Nothing before a stream says whose it is.
    assert!(!speaks_for(&mut streams, "bob", &data("@bob:x")));
    assert!(speaks_for(&mut streams, "bob", &keys("@bob:x", "B1")));
    assert!(speaks_for(&mut streams, "bob", &keys("@bob:x", "B1")));
    assert!(speaks_for(&mut streams, "bob", &data("@bob:x")));
    // Another stream is not Bob's device, and Bob's is nobody else.
    assert!(!speaks_for(&mut streams, "mallory", &keys("@bob:x", "B1")));
    assert!(!speaks_for(&mut streams, "bob", &keys("@bob:x", "B2")));
    assert!(!speaks_for(&mut streams, "bob", &keys("@alice:x", "B1")));
    assert!(speaks_for(&mut streams, "mallory", &keys("@mallory:x", "M1")));
    assert!(!speaks_for(&mut streams, "mallory", &data("@bob:x")));
    let hello = Post::Hello { user: who("@carol:x", "C1").0, device: "C1".into() };
    assert!(speaks_for(&mut streams, "carol", &hello));
    assert!(speaks_for(&mut streams, "carol", &data("@carol:x")));
    assert!(!speaks_for(&mut streams, "carol", &keys("@carol:x", "C2")));
    // (A second device of Bob's, or someone saying they are: not ours to tell.)
    assert!(speaks_for(&mut streams, "bob2", &keys("@bob:x", "B2")));
}

/// The Pigeonhole transport of a [`Client`].
pub struct PigeonholeTransport {
    config: Config,
    group: katzenqt1::Client,
    chat: String,
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,
    client: WeakClient,
    state: Mutex<State>,
    /// Our keys changed, or someone needs them again.
    publish: Notify,
    /// Our keys are to be posted (again).
    dirty: AtomicBool,
    inbound: mpsc::UnboundedSender<Batch>,
    /// We came with no account data and have set none: a device of ours we
    /// meet has nothing to learn from us.
    fresh: AtomicBool,
    stopped: AtomicBool,
}

impl std::fmt::Debug for PigeonholeTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PigeonholeTransport")
            .field("group", &self.config.group)
            .field("user", &self.user_id)
            .finish()
    }
}

fn error(e: impl std::fmt::Display) -> TransportError {
    TransportError(format!("pigeonhole: {e}"))
}

/// Carry `client`'s hadron traffic over the mixnet, through the Katzenpost
/// client daemon listening at `daemon` (a socket path, or `host:port`).
pub async fn connect(
    client: &Client,
    daemon: &str,
    config: Config,
) -> matrix_sdk::Result<Arc<PigeonholeTransport>> {
    let backend = ThinClientBackend::dial(daemon).await.map_err(error)?;
    let mut config = config;
    if config.reads.is_none() {
        // `LambdaP`: the packets a client sends, real or decoy, per ms.
        // The daemon hands the directory over a moment after the dial:
        // wait a minute for it, and without one read as the group does.
        let mut doc = None;
        for _ in 0..60 {
            doc = backend.client.pki_document().await.ok();
            if doc.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let rate = match doc.as_ref().and_then(|d| d.get(&serde_cbor::Value::Text("LambdaP".into()))) {
            Some(serde_cbor::Value::Float(per_ms)) => Some(per_ms * 1000.0),
            _ => None,
        };
        config.reads = rate.filter(|rate| *rate > 0.0).map(|rate| rate / 4.0);
        tracing::info!(send_rate = ?rate, reads = ?config.reads, "pigeonhole: reading at the mixnet's rate");
    }
    connect_with(client, backend, config).await
}

/// [`connect`] over any Pigeonhole (tests use an in-memory one). Returns
/// once the crypto queue has been flushed; the group is read, and our keys
/// posted, in the background.
pub async fn connect_with<B: Backend>(
    client: &Client,
    backend: B,
    config: Config,
) -> matrix_sdk::Result<Arc<PigeonholeTransport>> {
    let user_id = client.user_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let device_id = client.device_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let group = katzenqt1::Client::open(
        katzenqt1::Config {
            state_dir: config.state.join("katzenqt1"),
            name: config.name.clone(),
            epoch_poll: Duration::from_secs(60),
            no_sync: false,
            key: None,
            wire_version: 5,
        },
        Polled { backend, rate: config.reads, turn: std::sync::Mutex::new(tokio::time::Instant::now()) },
    )
    .await
    .map_err(error)?;
    let chat = match group.chats().await.map_err(error)?.into_iter().next() {
        Some(chat) => chat.id,
        None if config.found => group.create(&config.group).await.map_err(error)?,
        None => group.join(&config.group).await.map_err(error)?,
    };
    let state: State = std::fs::read(config.state.join("pigeonhole.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let (inbound, inbound_rx) = mpsc::unbounded_channel();
    let transport = Arc::new(PigeonholeTransport {
        config,
        group,
        chat,
        user_id,
        device_id,
        client: client.downgrade(),
        fresh: AtomicBool::new(state.account_data.is_empty()),
        state: Mutex::new(state),
        publish: Notify::new(),
        dirty: AtomicBool::new(false),
        inbound,
        stopped: AtomicBool::new(false),
    });
    spawn(transport.clone().pump(inbound_rx));
    spawn(transport.clone().publisher());
    client.photon().connect_portable(transport.clone()).await?;
    spawn(transport.clone().run());
    Ok(transport)
}

impl PigeonholeTransport {
    /// While joining: the voucher code to hand a member of the group, once
    /// it is minted (which takes a mixnet round trip or two).
    pub async fn voucher(&self) -> Result<Option<String>, TransportError> {
        let code = self.group.chat(&self.chat).await.map_err(error)?.code;
        Ok((!code.is_empty()).then_some(code))
    }

    /// Add the device whose voucher code this is to our group.
    pub async fn invite(&self, code: &str) -> Result<(), TransportError> {
        self.group.invite(&self.chat, code.trim()).await.map_err(error)
    }

    /// Whether the group is ours to read and write.
    pub async fn joined(&self) -> bool {
        self.group.chat(&self.chat).await.is_ok_and(|c| c.joined)
    }

    /// How many boxes of ours are still to be written to the mixnet.
    pub async fn unsent(&self) -> Result<usize, TransportError> {
        Ok(self.group.chat(&self.chat).await.map_err(error)?.unsent)
    }

    fn gone(&self) -> bool {
        self.client.get().is_none() || self.stopped.load(Ordering::SeqCst)
    }

    async fn save(&self) {
        let state = self.state.lock().await;
        // Whole, then renamed into place: a crash leaves the old one.
        let path = self.config.state.join("pigeonhole.json");
        let tmp = path.with_extension("tmp");
        let written = serde_json::to_vec(&*state)
            .map_err(std::io::Error::other)
            .and_then(|bytes| std::fs::write(&tmp, bytes))
            .and_then(|()| std::fs::rename(&tmp, &path));
        if let Err(e) = written {
            warn!(error = %e, "pigeonhole: state not saved");
        }
    }

    /// Our keys changed: save, tell our own crypto stack, and post them.
    async fn changed(&self) {
        self.save().await;
        let _ =
            self.inbound.send(Batch { changed: vec![self.user_id.clone()], ..Default::default() });
        self.publish_soon();
    }

    async fn post(&self, post: &Post) -> Result<(), TransportError> {
        // Deflated JSON: most of a post is base64 (keys, ciphertexts),
        // which deflate packs back to nearly the bytes it stands for.
        // ponytail: not a binary format; one would save the JSON's own
        // punctuation and field names too, a few percent more.
        let bytes = serde_json::to_vec(post).map_err(error)?;
        // What it is, for whoever counts where the boxes go (a sealed
        // letter by the start of its `kem`, which the SDK logs the kind
        // of as it seals).
        let kind = match post {
            Post::Keys { .. } => "keys".to_owned(),
            Post::Hello { .. } => "hello".to_owned(),
            Post::AccountData { event_type, .. } => format!("account-data {event_type}"),
            Post::ToDevice { letter, to } => {
                let content = serde_json::to_value(&letter.content).unwrap_or_default();
                let kem: String =
                    content["kem"].as_str().unwrap_or_default().chars().take(12).collect();
                let to: Vec<_> = to.iter().map(|(user, devices)| format!("{user}/{devices}")).collect();
                format!("to-device {} {kem} to={}", letter.event_type, to.join("+"))
            }
        };
        let json = bytes.len();
        let bytes = deflate(&bytes);
        debug!(bytes = bytes.len(), json, boxes = bytes.len().div_ceil(1549), %kind, "pigeonhole: posting");
        self.group.send_file(&self.chat, "hadron", bytes).await.map_err(error)
    }

    /// Post our keys whenever they have changed and then kept still.
    async fn publisher(self: Arc<Self>) {
        loop {
            self.publish.notified().await;
            loop {
                if self.gone() {
                    return;
                }
                // Not yet in the group, or still changing: wait.
                let settled = tokio::time::timeout(SETTLE, self.publish.notified()).await.is_err();
                if settled && self.joined().await {
                    break;
                }
            }
            self.post_keys().await;
        }
    }

    /// Post our keys, if they are to be.
    async fn post_keys(&self) {
        if !self.dirty.swap(false, Ordering::SeqCst) {
            return;
        }
        let post = {
            let state = self.state.lock().await;
            if state.directory.device_keys.is_empty() {
                return;
            }
            // The fallback keys, and for an algorithm without one a
            // one-time key (which then is not: see `KeyPool::claim`).
            let mut pool =
                KeyPool { fallback_keys: state.pool.fallback_keys.clone(), ..Default::default() };
            for (id, key) in &state.pool.one_time_keys {
                if pool.claim(&id.algorithm()).is_none() {
                    pool.one_time_keys.insert(id.clone(), key.clone());
                }
            }
            Post::Keys {
                user: self.user_id.clone(),
                device: self.device_id.clone(),
                directory: state.directory.clone(),
                pool,
            }
        };
        if let Err(e) = self.post(&post).await {
            warn!(error = %e, "pigeonhole: keys not posted");
            self.dirty.store(true, Ordering::SeqCst);
        }
    }

    /// Our keys are to be posted, once they have kept still.
    fn publish_soon(&self) {
        self.dirty.store(true, Ordering::SeqCst);
        self.publish.notify_one();
    }

    /// Post all of our account data again: a device of ours joined after it
    /// was set.
    // ponytail: every device of ours that is already in answers, each with
    // everything; one device answering with what the newcomer asks for when
    // account data or devices are many.
    async fn repost_account_data(&self) {
        // The newcomer takes nothing from a stream until it knows whose
        // it is.
        let hello = Post::Hello { user: self.user_id.clone(), device: self.device_id.clone() };
        if let Err(e) = self.post(&hello).await {
            warn!(error = %e, "pigeonhole: hello not posted");
        }
        let items = self.state.lock().await.account_data.clone();
        for (event_type, content) in items {
            let post = Post::AccountData { user: self.user_id.clone(), event_type, content };
            if let Err(e) = self.post(&post).await {
                warn!(error = %e, "pigeonhole: account data not posted");
            }
        }
    }

    /// Read the group's lines as they come, for as long as the client lives.
    async fn run(self: Arc<Self>) {
        // Subscribe before reading, so that nothing falls between the two.
        let mut events = self.group.subscribe();
        loop {
            self.read().await;
            let Some(event) = events.recv().await else { return };
            if self.gone() {
                self.group.close().await;
                return;
            }
            if let Some(e) = event.error {
                warn!(error = %e, "pigeonhole: the group client stopped");
                return;
            }
        }
    }

    /// Handle every line after the last one handled.
    async fn read(&self) {
        let last = self.state.lock().await.last;
        let Ok(lines) = self.group.lines(&self.chat, last).await else { return };
        if lines.is_empty() {
            return;
        }
        let mut batch = Batch::default();
        let mut newcomer = false;
        for line in &lines {
            let Some(attachment) = line.line.attachment.as_ref().filter(|_| !line.mine) else {
                continue;
            };
            let post = self
                .group
                .read_file(attachment)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Post>(&inflate(&bytes)?).ok());
            let stream: String = line.line.sender.iter().map(|b| format!("{b:02x}")).collect();
            if let Some(post) = &post
                && !speaks_for(&mut self.state.lock().await.streams, &stream, post)
            {
                // ponytail: a state from before streams were kept has
                // none, and drops what it hears until each device posts
                // its keys again (it does when a device joins, or its
                // keys change); ask for them if such states matter.
                warn!(from = %line.from, "pigeonhole: a post its stream cannot make, dropped");
                continue;
            }
            match post {
                Some(Post::Keys { user, device, directory, pool }) if device != self.device_id => {
                    debug!(%user, %device, "pigeonhole: keys");
                    let mut state = self.state.lock().await;
                    let devices = state.known.entry(user.clone()).or_default();
                    if !devices.contains_key(&device) {
                        // It may have joined after we last posted ours.
                        // ponytail: the whole group answers a newcomer, and
                        // the newcomer answers each once; fine for a few
                        // members, a `keys` request to one member when not.
                        self.publish_soon();
                        newcomer |= user == self.user_id;
                    }
                    devices.insert(device, (directory, pool));
                    if !batch.changed.contains(&user) {
                        batch.changed.push(user);
                    }
                }
                Some(Post::ToDevice { mut to, mut letter }) if to.contains_key(&self.user_id) => {
                    debug!(sender = %letter.sender, kind = %letter.event_type, "pigeonhole: letter");
                    letter.device = to.remove(&self.user_id).unwrap_or_default();
                    if letter.is_for(self.device_id.as_str())
                        && let Some(event) = letter.event()
                    {
                        batch.events.push(event);
                    }
                }
                Some(Post::AccountData { user, event_type, content }) if user == self.user_id => {
                    debug!(%event_type, "pigeonhole: account data");
                    self.state.lock().await.account_data.insert(event_type, content);
                }
                Some(_) => {}
                None => debug!(from = %line.from, "pigeonhole: not a hadron post"),
            }
        }
        self.state.lock().await.last = lines.last().map(|l| l.line.id);
        self.save().await;
        if newcomer && !self.fresh.load(Ordering::SeqCst) {
            self.repost_account_data().await;
        }
        if !batch.is_empty() {
            let _ = self.inbound.send(batch);
        }
    }

    /// Process inbound batches in order, off the reading loop.
    async fn pump(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Batch>) {
        while let Some(batch) = rx.recv().await {
            let Some(client) = self.client.get() else { return };
            let (counts, fallback) = {
                let state = self.state.lock().await;
                (state.pool.counts(), state.pool.fallback_algorithms())
            };
            if let Err(error) = client
                .photon()
                .portable_receive(batch.events, batch.changed, counts, fallback)
                .await
            {
                warn!(?error, "pigeonhole: processing inbound traffic failed");
            }
        }
    }
}

#[async_trait]
impl Transport for PigeonholeTransport {
    async fn keys_upload(&self, r: &upload_keys::v3::Request) -> Answer {
        let counts = {
            let mut state = self.state.lock().await;
            if let Some(device_keys) = &r.device_keys {
                let value = serde_json::to_value(device_keys).map_err(error)?;
                state.directory.device_keys.insert(self.device_id.clone(), value);
            }
            for (id, key) in &r.one_time_keys {
                let key = serde_json::to_value(key).map_err(error)?;
                state.pool.one_time_keys.insert(id.clone(), key);
            }
            for (id, key) in &r.fallback_keys {
                let key = serde_json::to_value(key).map_err(error)?;
                state.pool.fallback_keys.retain(|k, _| k.algorithm() != id.algorithm());
                state.pool.fallback_keys.insert(id.clone(), key);
            }
            state.pool.counts()
        };
        self.save().await;
        self.publish_soon();
        Ok(json!({ "one_time_key_counts": counts }))
    }

    async fn upload_signing_keys(&self, r: &upload_signing_keys::v3::Request) -> Answer {
        self.state.lock().await.directory.set_cross_signing(r, now_ms());
        self.changed().await;
        Ok(json!({}))
    }

    async fn upload_signatures(&self, r: &upload_signatures::v3::Request) -> Answer {
        let signed = serde_json::to_value(&r.signed_keys).map_err(error)?;
        self.state.lock().await.directory.absorb_signatures(&self.user_id, &signed);
        self.changed().await;
        Ok(json!({ "failures": {} }))
    }

    async fn keys_query(&self, r: &get_keys::v3::Request) -> Answer {
        let state = self.state.lock().await;
        let mut device_keys = Map::new();
        let mut master = Map::new();
        let mut self_signing = Map::new();
        let mut user_signing = Map::new();
        for (user, wanted) in &r.device_keys {
            let mut directory = Directory::default();
            if *user == self.user_id {
                directory = state.directory.clone();
            }
            for (item, _) in state.known.get(user).into_iter().flat_map(|d| d.values()) {
                directory.merge(item.clone());
            }
            let devices: Map<String, Value> = directory
                .device_keys
                .into_iter()
                .filter(|(d, _)| wanted.is_empty() || wanted.contains(d))
                .map(|(d, v)| (d.to_string(), v))
                .collect();
            device_keys.insert(user.to_string(), Value::Object(devices));
            if let Some(v) = directory.master_key {
                master.insert(user.to_string(), v);
            }
            if let Some(v) = directory.self_signing_key {
                self_signing.insert(user.to_string(), v);
            }
            if let Some(v) = directory.user_signing_key {
                user_signing.insert(user.to_string(), v);
            }
        }
        Ok(json!({
            "device_keys": device_keys,
            "master_keys": master,
            "self_signing_keys": self_signing,
            "user_signing_keys": user_signing,
            "failures": {},
        }))
    }

    // ponytail: a claim for `*` takes the first device that has a key. A
    // post left by a device that is gone may hold a KeyPackage of a leaf
    // key the user has moved on from; the newest post first when that bites.
    async fn keys_claim(&self, r: &claim_keys::v3::Request) -> Answer {
        let state = self.state.lock().await;
        let mut claimed = Map::new();
        for (user, devices) in &r.one_time_keys {
            let mut per_device = Map::new();
            for (device, algorithm) in devices {
                let key = state
                    .known
                    .get(user)
                    .into_iter()
                    .flatten()
                    .filter(|(known, _)| device.as_str() == "*" || *known == device)
                    .find_map(|(_, (_, pool))| pool.claim(algorithm));
                match key {
                    Some((id, key)) => {
                        per_device.insert(device.to_string(), json!({ id.as_str(): key }));
                    }
                    None => debug!(%user, %device, %algorithm, "pigeonhole: no key to claim"),
                }
            }
            claimed.insert(user.to_string(), Value::Object(per_device));
        }
        Ok(json!({ "one_time_keys": claimed, "failures": {} }))
    }

    async fn send_to_device(&self, r: &send_event_to_device::v3::Request) -> Answer {
        if self.stopped.load(Ordering::SeqCst) {
            return Err("pigeonhole: disconnected".into());
        }
        // Our keys first, if they changed and are still settling: what we
        // send may be judged by them (a device cross-signed a moment ago
        // asking its user's others to let it in), and a stream is read in
        // order.
        self.post_keys().await;
        let event_type = r.event_type.to_string();
        // One post per distinct content, naming every user and device it
        // is for. Not our own user while we are its only device: what a
        // room's only member tells their other devices is boxes for nobody.
        let alone = self.state.lock().await.known.get(&self.user_id).is_none_or(BTreeMap::is_empty);
        let mut groups: Vec<(BTreeMap<OwnedUserId, Vec<String>>, Value)> = Vec::new();
        for (user, devices) in r.messages.iter().filter(|(user, _)| !alone || **user != self.user_id) {
            for (target, content) in devices {
                let json: Value = serde_json::from_str(content.json().get()).map_err(error)?;
                let name = match target {
                    DeviceIdOrAllDevices::DeviceId(d) => d.to_string(),
                    DeviceIdOrAllDevices::AllDevices => "*".to_owned(),
                };
                let at = match groups.iter().position(|(_, j)| *j == json) {
                    Some(at) => at,
                    None => {
                        groups.push((BTreeMap::new(), json));
                        groups.len() - 1
                    }
                };
                groups[at].0.entry(user.clone()).or_default().push(name);
            }
        }
        for (to, content) in groups {
            let to = to.into_iter().map(|(user, names)| (user, names.join(","))).collect();
            let letter = Letter {
                sender: self.user_id.clone(),
                event_type: event_type.clone(),
                device: String::new(),
                content,
            };
            self.post(&Post::ToDevice { to, letter }).await?;
        }
        Ok(json!({}))
    }

    async fn account_data_set(&self, r: &set_global_account_data::v3::Request) -> Answer {
        let content: Value = serde_json::from_str(r.data.json().get()).map_err(error)?;
        let event_type = r.event_type.to_string();
        let alone = {
            let mut state = self.state.lock().await;
            state.account_data.insert(event_type.clone(), content.clone());
            state.known.get(&self.user_id).is_none_or(BTreeMap::is_empty)
        };
        self.fresh.store(false, Ordering::SeqCst);
        self.save().await;
        // Account data is for our user's other devices, so with none it
        // is kept here and posted when one shows up (all of it is, then).
        // A saved room waits for that even with others around: it is the
        // room's whole state and history again at every save, a quarter
        // of everything two users posted.
        // ponytail: so a device that joins gets its rooms as they were
        // saved when it came, and is then on its own for those it missed
        // (it is in their groups, so it is sent what comes after); post a
        // saved room that changed since, rarely, if that shows.
        if alone || saved_room(&event_type) {
            return Ok(json!({}));
        }
        self.post(&Post::AccountData { user: self.user_id.clone(), event_type, content }).await?;
        Ok(json!({}))
    }

    async fn account_data_get(
        &self,
        r: &get_global_account_data::v3::Request,
    ) -> Result<Option<Value>, TransportError> {
        Ok(self.state.lock().await.account_data.get(&r.event_type.to_string()).cloned())
    }

    fn disconnect(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.publish.notify_one();
    }
}
