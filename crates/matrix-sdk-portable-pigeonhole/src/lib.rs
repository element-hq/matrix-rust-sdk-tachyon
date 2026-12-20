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
    collections::{BTreeMap, HashMap},
    future::Future,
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
        Answer, Batch, Carriage, Directory, KeyPool, Letter, PLACE, Place, Transport,
        TransportError, now_ms,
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
    OwnedDeviceId, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId,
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
    /// Carry rooms ourselves ([`Transport::carries_rooms`]): a room made
    /// or joined over this transport is a katzenqt1 group of its own and
    /// has no MLS group. [`Config::group`] then holds only our own
    /// devices, and each user we know is met in a group of the two of us
    /// ([`PigeonholeTransport::contact_voucher`]): keys, and invites to
    /// rooms.
    pub rooms: bool,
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

/// The sealed boxes of a [`Backend`]: what a voucher for a room's new
/// group is sealed with, so that only whoever made the group can answer it.
// (X25519 alone: a voucher is worth nothing once it is answered, so there
// is nothing here for a later quantum computer, and the mixnet's hybrid
// with CTIDH1024 costs a second of CPU a box.)
#[async_trait]
trait Sealer: Send + Sync {
    /// A keypair: public, private.
    async fn keypair(&self) -> kp::Result<(Vec<u8>, Vec<u8>)>;
    async fn seal(&self, public: &[u8], plaintext: &[u8]) -> kp::Result<Vec<u8>>;
    async fn open(&self, private: &[u8], sealed: &[u8]) -> kp::Result<Vec<u8>>;
}

const SEAL: &str = "X25519";

#[async_trait]
impl<B: Backend> Sealer for B {
    async fn keypair(&self) -> kp::Result<(Vec<u8>, Vec<u8>)> {
        let (public, private) = self.nike_generate_key_pair(SEAL).await?;
        Ok((public, private.to_vec()))
    }
    async fn seal(&self, public: &[u8], plaintext: &[u8]) -> kp::Result<Vec<u8>> {
        self.box_seal(SEAL, public, plaintext).await
    }
    async fn open(&self, private: &[u8], sealed: &[u8]) -> kp::Result<Vec<u8>> {
        self.box_open(SEAL, private, sealed).await
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(hex: &str) -> Option<Vec<u8>> {
    (hex.len() % 2 == 0)
        .then(|| {
            (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        })?
        .collect()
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
    /// An invite to a room this transport carries: what
    /// `Photon::portable_room_invite` takes.
    Invite {
        to: OwnedUserId,
        bundle: Value,
    },
    /// The voucher of a device that accepts an invite to `room`, for a
    /// device in the room's group to answer: posted where only whoever
    /// invited us reads. Or of a new device of a user who is in the room,
    /// posted to that user's other devices (with no code, for a room that
    /// rides a contact's group: it asks only for what it lacks). `place` is the group it believes the room is in
    /// and `heads` the room's newest events it holds: whoever answers
    /// posts what it lacks back the same way.
    Voucher {
        room: OwnedRoomId,
        #[serde(default)]
        place: Option<OwnedEventId>,
        code: String,
        #[serde(default)]
        heads: Vec<OwnedEventId>,
    },
    /// The voucher of a member's device for the group that the room's
    /// `place` event moved it to, posted where the room was: an
    /// [`Entry`], sealed to the key that event gives, since whoever the
    /// room moved away from reads here too.
    Enter {
        room: OwnedRoomId,
        place: OwnedEventId,
        sealed: String,
    },
    /// To a new device of ours: the users we share a group with, for it
    /// to ask into each ([`Post::Join`]).
    Contacts {
        users: Vec<OwnedUserId>,
    },
    /// The voucher of a device of ours for the group we share with
    /// `contact`, for another of our devices to answer.
    Join {
        contact: OwnedUserId,
        code: String,
    },
    /// An event of a room that this group carries (a room of the two
    /// users of a contact's group): what `Photon::portable_room_receive`
    /// takes.
    Room {
        room: OwnedRoomId,
        #[serde(rename = "type")]
        event_type: String,
        content: Value,
    },
}

/// What [`Post::Enter`] seals.
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    code: String,
    /// The member's signature over [`entry_message`]: a device of a user
    /// the room has moved away from has none to give.
    signature: String,
    heads: Vec<OwnedEventId>,
}

fn entry_message(room: &RoomId, place: &OwnedEventId, code: &str) -> String {
    format!("org.matrix.experimental.photon.enter|{room}|{place}|{code}")
}

/// Where a room is carried.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RoomAt {
    /// The katzenqt1 group's id here.
    chat: String,
    /// The last line of it we handled.
    last: Option<usize>,
    /// The group is a contact's (the room is ours and theirs alone), read
    /// as that is: the room has no group of its own.
    #[serde(default)]
    shared: bool,
    /// The `place` event that put the room here; none for a contact's
    /// group.
    #[serde(default)]
    place: Option<OwnedEventId>,
    /// If we made this group: the private key vouchers for it are sealed
    /// to, in hex.
    #[serde(default)]
    key: Option<String>,
    /// Where the room was before, still read: those who have not heard
    /// of the move post there, and so do those asking to follow it.
    // ponytail: read until the room moves again; stop once every member
    // has been seen here, if the reads of a dead group show.
    #[serde(default)]
    old: Option<Box<RoomAt>>,
}

/// Which kind of group a line is read from.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Our own devices'.
    Own,
    /// Ours and one other user's.
    Contact,
    /// A room's own: its streams say nothing of whose they are, and
    /// carry only the room (events are signed, whoever posts them).
    Room,
}

/// Whether it is on us to move a room: someone who may still read where
/// it is has left or been removed. Whoever removed them does it, if still
/// in the room, and else the first of those who are; so one user moves
/// it, and if two do the room's state settles on one of the places.
// ponytail: each device of that user moves it; one of the two groups is
// then abandoned. The device that wrote the removal, if that shows.
fn moves(me: &UserId, joined: &[OwnedUserId], left: &[(OwnedUserId, OwnedUserId)]) -> bool {
    let by = left.iter().map(|(_, by)| by).filter(|by| joined.contains(by)).min();
    !left.is_empty() && by.or(joined.iter().min()).is_some_and(|mover| mover == me)
}

#[test]
fn test_a_room_is_moved_by_whoever_removed_someone_or_the_first_member_left() {
    let user = |name: &str| OwnedUserId::try_from(name).unwrap();
    let (alice, bob, carol) = (user("@alice:x"), user("@bob:x"), user("@carol:x"));
    let joined = [alice.clone(), bob.clone()];
    assert!(!moves(&alice, &joined, &[]), "nobody has gone");
    // Bob removed Carol: his to move.
    let kicked = [(carol.clone(), bob.clone())];
    assert!(moves(&bob, &joined, &kicked) && !moves(&alice, &joined, &kicked));
    // Carol left by herself: the first of those left.
    let left = [(carol.clone(), carol.clone())];
    assert!(moves(&alice, &joined, &left) && !moves(&bob, &joined, &left));
    assert!(!moves(&carol, &joined, &left));
}

/// What is asked of a room's poster, in order.
enum Outgoing {
    /// A post, for the group that was the room's when it was written.
    Post(String, Vec<u8>),
    /// We are out of the room: drop its groups, once what we said last
    /// is written.
    Forget,
}

/// A voucher to answer.
enum Admit {
    /// For a room.
    Room {
        room: OwnedRoomId,
        place: Option<OwnedEventId>,
        code: String,
        heads: Vec<OwnedEventId>,
        /// Where it came by, if what the newcomer lacks is to go back
        /// that way: nobody but us and them reads there. Else to the
        /// room.
        via: Option<String>,
    },
    /// A device of ours, for the group `chat` that we share with a
    /// contact.
    Contact { chat: String, code: String },
}

fn deflate(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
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
    /// Whose each stream of each group is (by the group's id here and
    /// the stream's key in hex, `group/stream`): the user and device its
    /// first `keys` post named.
    #[serde(default)]
    streams: Streams,
    /// The rooms we carry.
    #[serde(default)]
    rooms: BTreeMap<OwnedRoomId, RoomAt>,
    /// The groups we share with one other user each, by the group's id
    /// here.
    #[serde(default)]
    contacts: BTreeMap<String, Contact>,
    /// The contact group each invite we hold came by: where our voucher
    /// for the room goes.
    #[serde(default)]
    invites: BTreeMap<OwnedRoomId, String>,
    /// Rooms that devices of ours have handed us (their state), until
    /// each is taken up.
    #[serde(default)]
    adopting: Vec<Value>,
    /// Contacts that devices of ours have told us of, until we have
    /// asked into the group shared with each.
    #[serde(default)]
    meeting: Vec<OwnedUserId>,
}

/// A group of ours and one other user's: where the two exchange keys,
/// invites and vouchers, and nobody else reads.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Contact {
    /// The last line of it we handled.
    last: Option<usize>,
    /// Who it is with: the first user other than us to post keys there.
    /// Nobody else is heard in it after.
    user: Option<OwnedUserId>,
    /// Whether our keys as they are now have been posted there.
    keyed: bool,
    /// We let them in and have not heard from them: what we post before
    /// they are reading is not read (on a mixnet; in memory it is), so
    /// our keys wait for theirs.
    #[serde(default)]
    waits: bool,
}

/// Whether a post from `from` (the user its stream speaks for) is heard
/// in a contact's group: the group is with the first user heard there,
/// and with nobody else after, whoever either of the two lets in.
// ponytail: a device of our own in a contact's group is not heard there
// either; it is when second devices are.
fn heard(with: &mut Option<OwnedUserId>, from: Option<&UserId>) -> bool {
    from.is_some_and(|from| with.get_or_insert_with(|| from.to_owned()) == from)
}

#[test]
fn test_a_contacts_group_hears_one_user() {
    let user = |name: &str| OwnedUserId::try_from(name).unwrap();
    let (alice, mallory) = (user("@alice:x"), user("@mallory:x"));
    let mut with = None;
    assert!(!heard(&mut with, None), "a stream that has not said who it is");
    assert!(heard(&mut with, Some(&alice)));
    assert!(!heard(&mut with, Some(&mallory)), "someone the contact let in");
    assert!(heard(&mut with, Some(&alice)));
}

type Streams = BTreeMap<String, (OwnedUserId, OwnedDeviceId)>;

/// Whether the stream may say `post`. A stream is the device its first
/// `keys` post names, for good, and no other stream is that device then;
/// it posts letters from that device's user and account data for it, and
/// nothing before its keys. Any member of the group can still be the
/// first to say it is a device of some user: cross-signing answers that.
fn speaks_for(streams: &mut Streams, stream: &str, post: &Post) -> bool {
    // (`stream` is a group and a stream of it, `group/stream`: a device
    // has a stream in each group it is in.)
    let group = stream.split_once('/').map_or("", |(group, _)| group);
    match (post, streams.get(stream)) {
        (Post::Keys { user, device, .. } | Post::Hello { user, device }, Some((u, d))) => {
            (u, d) == (user, device)
        }
        (Post::Keys { user, device, .. } | Post::Hello { user, device }, None) => {
            let taken = streams.iter().any(|(other, (u, d))| {
                (u, d) == (user, device)
                    && other.split_once('/').map_or("", |(group, _)| group) == group
            });
            if !taken {
                streams.insert(stream.to_owned(), (user.clone(), device.clone()));
            }
            !taken
        }
        (Post::ToDevice { letter, .. }, Some((u, _))) => *u == letter.sender,
        (Post::AccountData { user, .. }, Some((u, _))) => u == user,
        // From whoever the stream is: what they may ask is the room's to say.
        (
            Post::Invite { .. }
            | Post::Voucher { .. }
            | Post::Enter { .. }
            | Post::Room { .. }
            | Post::Contacts { .. }
            | Post::Join { .. },
            Some(_),
        ) => true,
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
    // A device has a stream in each group it is in.
    assert!(speaks_for(&mut streams, "contact/bob", &keys("@bob:x", "B1")));
    assert!(!speaks_for(&mut streams, "contact/mallory", &keys("@bob:x", "B1")));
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
    /// What is to be posted to rooms, in order.
    outbox: mpsc::UnboundedSender<(OwnedRoomId, Outgoing)>,
    /// Vouchers to answer, one at a time.
    admits: mpsc::UnboundedSender<Admit>,
    /// A room's events or members changed: see whether it is where it
    /// should be.
    placing: Notify,
    /// One move of a room at a time.
    moving: Mutex<()>,
    /// Rooms we have just joined: our other devices are to be handed
    /// them.
    handing: std::sync::Mutex<Vec<OwnedRoomId>>,
    sealer: Box<dyn Sealer>,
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
        let rate =
            match doc.as_ref().and_then(|d| d.get(&serde_cbor::Value::Text("LambdaP".into()))) {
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
    let backend = Arc::new(Polled {
        backend,
        rate: config.reads,
        turn: std::sync::Mutex::new(tokio::time::Instant::now()),
    });
    let group = katzenqt1::Client::open(
        katzenqt1::Config {
            state_dir: config.state.join("katzenqt1"),
            name: config.name.clone(),
            epoch_poll: Duration::from_secs(60),
            no_sync: false,
            key: None,
            wire_version: 5,
        },
        backend.clone(),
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
    let (outbox, outbox_rx) = mpsc::unbounded_channel();
    let (admits, admits_rx) = mpsc::unbounded_channel();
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
        outbox,
        admits,
        placing: Notify::new(),
        moving: Mutex::new(()),
        handing: Default::default(),
        sealer: Box::new(backend),
        stopped: AtomicBool::new(false),
    });
    spawn(transport.clone().pump(inbound_rx));
    spawn(transport.clone().room_poster(outbox_rx));
    spawn(transport.clone().publisher());
    spawn(transport.clone().admitter(admits_rx));
    spawn(transport.clone().placer());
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

    /// A voucher for a new group of ours and one other user's, to hand
    /// them out of band (shown as a QR code, say) for their
    /// [`Self::contact_add`]. Whoever answers it is who we take invites
    /// from there: their keys say which user that is, and cross-signing
    /// whether it is who we meant.
    pub async fn contact_voucher(&self) -> Result<String, TransportError> {
        let chat = self.group.join(&format!("contact {}", now_ms())).await.map_err(error)?;
        self.state.lock().await.contacts.insert(chat.clone(), Contact::default());
        self.save().await;
        let code = self.code_of(&chat).await?;
        debug!("pigeonhole: a contact's voucher minted");
        self.publish.notify_one();
        Ok(code)
    }

    /// Answer a voucher from another user's [`Self::contact_voucher`]: a
    /// new group for the two of us.
    pub async fn contact_add(&self, code: &str) -> Result<(), TransportError> {
        let chat = self.group.create(&format!("contact {}", now_ms())).await.map_err(error)?;
        // On a mixnet a group is not there the moment it is asked for.
        while !self.group.chat(&chat).await.is_ok_and(|c| c.joined && c.unsent == 0) {
            if self.gone() {
                return Err("pigeonhole: disconnected".into());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        debug!("pigeonhole: a contact's group made");
        self.group.invite(&chat, code.trim()).await.map_err(error)?;
        debug!("pigeonhole: a contact's voucher answered");
        let contact = Contact { waits: true, ..Default::default() };
        self.state.lock().await.contacts.insert(chat, contact);
        self.save().await;
        Ok(())
    }

    /// The voucher code of a group we asked to join, once it is minted.
    async fn code_of(&self, chat: &str) -> Result<String, TransportError> {
        loop {
            let code = self.group.chat(chat).await.map_err(error)?.code;
            if !code.is_empty() {
                return Ok(code);
            }
            if self.gone() {
                return Err("pigeonhole: disconnected".into());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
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
        self.post_to(&self.chat, post).await
    }

    /// [`Self::post`], to the group `chat`.
    async fn post_to(&self, chat: &str, post: &Post) -> Result<(), TransportError> {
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
            Post::Invite { to, .. } => format!("invite to={to}"),
            Post::Voucher { room, .. } => format!("voucher {room}"),
            Post::Enter { room, .. } => format!("enter {room}"),
            Post::Contacts { .. } => "contacts".to_owned(),
            Post::Join { contact, .. } => format!("join {contact}"),
            Post::Room { content, .. } => {
                format!("room {}", content["event"]["type"].as_str().unwrap_or_default())
            }
            Post::AccountData { event_type, .. } => format!("account-data {event_type}"),
            Post::ToDevice { letter, to } => {
                let content = serde_json::to_value(&letter.content).unwrap_or_default();
                let kem: String =
                    content["kem"].as_str().unwrap_or_default().chars().take(12).collect();
                let to: Vec<_> =
                    to.iter().map(|(user, devices)| format!("{user}/{devices}")).collect();
                format!("to-device {} {kem} to={}", letter.event_type, to.join("+"))
            }
        };
        let json = bytes.len();
        let bytes = deflate(&bytes);
        debug!(bytes = bytes.len(), json, boxes = bytes.len().div_ceil(1549), %kind, "pigeonhole: posting");
        self.group.send_file(chat, "hadron", bytes).await.map_err(error)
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
            // A contact's group we are not yet in gets them once we are.
            if self.state.lock().await.contacts.values().any(|c| !c.keyed && !c.waits) {
                self.publish.notify_one();
            }
        }
    }

    /// Post our keys where they are to be: to our own group if they
    /// changed, and to each contact that has not had them as they are.
    async fn post_keys(&self) {
        let changed = self.dirty.swap(false, Ordering::SeqCst);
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
                // (Rooms we carry have no group to be invited to by a
                // KeyPackage.)
                pool: if self.config.rooms { KeyPool::default() } else { pool },
            }
        };
        // Where each user has a group of their own, ours is for our own
        // devices: nothing to say there while this is the only one.
        // (A device that was let into the group did not found it: someone
        // is there to hear who it is.)
        let alone = self.config.rooms
            && self.config.found
            && self.state.lock().await.known.get(&self.user_id).is_none_or(BTreeMap::is_empty);
        if changed
            && !alone
            && let Err(e) = self.post(&post).await
        {
            warn!(error = %e, "pigeonhole: keys not posted");
            self.dirty.store(true, Ordering::SeqCst);
        }
        let contacts: Vec<String> = {
            let mut state = self.state.lock().await;
            if changed {
                state.contacts.values_mut().for_each(|c| c.keyed = false);
            }
            state
                .contacts
                .iter()
                .filter(|(_, c)| !c.keyed && !c.waits)
                .map(|(chat, _)| chat.clone())
                .collect()
        };
        for chat in contacts {
            if !self.group.chat(&chat).await.is_ok_and(|c| c.joined) {
                continue;
            }
            match self.post_to(&chat, &post).await {
                Ok(()) => {
                    if let Some(contact) = self.state.lock().await.contacts.get_mut(&chat) {
                        contact.keyed = true;
                    }
                }
                Err(e) => warn!(error = %e, "pigeonhole: keys not posted to a contact"),
            }
        }
        self.save().await;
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
        // (A move under way when we last stopped goes on.)
        self.placing.notify_one();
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

    /// Hand each room's posts to a queue of its own: a room we are not
    /// yet let into holds up no other.
    async fn room_poster(
        self: Arc<Self>,
        mut rx: mpsc::UnboundedReceiver<(OwnedRoomId, Outgoing)>,
    ) {
        let mut rooms: HashMap<OwnedRoomId, mpsc::UnboundedSender<Outgoing>> = HashMap::new();
        while let Some((room_id, outgoing)) = rx.recv().await {
            let queue = rooms.entry(room_id.clone()).or_insert_with(|| {
                let (tx, rx) = mpsc::unbounded_channel();
                spawn(self.clone().room_posts(room_id, rx));
                tx
            });
            let _ = queue.send(outgoing);
        }
    }

    /// Post to a room in the order asked, each post once we are in the
    /// group it is for (a join is posted before its voucher is answered).
    async fn room_posts(
        self: Arc<Self>,
        room_id: OwnedRoomId,
        mut rx: mpsc::UnboundedReceiver<Outgoing>,
    ) {
        while let Some(outgoing) = rx.recv().await {
            match outgoing {
                Outgoing::Post(written, bytes) => loop {
                    if self.gone() {
                        return;
                    }
                    let Some(at) = self.state.lock().await.rooms.get(&room_id).cloned() else {
                        // (Handed to us by a device of ours, and not
                        // yet taken up: it waits.)
                        if self.taking(&room_id).await {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                            continue;
                        }
                        warn!(%room_id, "pigeonhole: a post for a room we do not carry");
                        break;
                    };
                    // Where the room was when this was written (what
                    // comes before a move is read by those who have yet
                    // to hear of it), unless that is a group we gave up
                    // getting into.
                    let stands =
                        at.chat == written || at.old.as_ref().is_some_and(|o| o.chat == written);
                    let chat = if stands { &written } else { &at.chat };
                    if self.group.chat(chat).await.is_ok_and(|c| c.joined) {
                        // (A contact's group takes it as any post of ours there.)
                        if let Err(e) = self.group.send_file(chat, "hadron", bytes).await {
                            warn!(%room_id, error = %e, "pigeonhole: a room's post not sent");
                        }
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                },
                Outgoing::Forget => {
                    let at = {
                        let mut state = self.state.lock().await;
                        state.invites.remove(&room_id);
                        state.rooms.remove(&room_id)
                    };
                    let Some(at) = at else { continue };
                    self.save().await;
                    debug!(%room_id, "pigeonhole: out of a room, its groups dropped");
                    for place in [Some(&at), at.old.as_deref()].into_iter().flatten() {
                        if place.shared {
                            continue;
                        }
                        // Not before what we said last (our leave) is written.
                        while self
                            .group
                            .chat(&place.chat)
                            .await
                            .is_ok_and(|c| c.joined && c.unsent > 0)
                        {
                            if self.gone() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                        let _ = self.group.leave(&place.chat).await;
                    }
                }
            }
        }
    }

    /// Answer vouchers for rooms' groups, one at a time (a group takes in
    /// one newcomer at a time), and post each newcomer what it lacks.
    // ponytail: one queue for every room; a queue a room if a slow
    // group holds the others up.
    async fn admitter(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Admit>) {
        while let Some(admit) = rx.recv().await {
            let (room, place, code, heads, via) = match admit {
                Admit::Contact { chat, code } => {
                    debug!("pigeonhole: letting a device of ours into a contact's group");
                    self.answer(&chat, &code).await;
                    continue;
                }
                Admit::Room { room, place, code, heads, via } => (room, place, code, heads, via),
            };
            let Some(at) = self.state.lock().await.rooms.get(&room).cloned() else { continue };
            // A room in a contact's group has no group to be let into;
            // a voucher for a place the room has moved on from is not
            // answered (told of the move below, they ask again).
            if !at.shared && at.place == place {
                debug!(room_id = %room, "pigeonhole: letting a device into a room");
                if !self.answer(&at.chat, &code).await {
                    continue;
                }
            } else if via.is_none() {
                continue;
            }
            // What the room has had since their newest events: they read
            // nothing posted before they were let in. Back the way the
            // voucher came if nobody else reads there, else to the room
            // (which they read from where we let them in).
            let Some(client) = self.client.get() else { return };
            let missing = client.photon().portable_room_missing(&room, &heads).await;
            let chat = via.as_ref().unwrap_or(&at.chat);
            for (event_type, content) in missing {
                let post = Post::Room { room: room.clone(), event_type, content };
                if let Err(e) = self.post_to(chat, &post).await {
                    warn!(error = %e, "pigeonhole: a newcomer not caught up");
                }
            }
        }
    }

    /// Answer the voucher `code` into the group `chat`, once the group
    /// has settled; returns once the newcomer is introduced there.
    async fn answer(&self, chat: &str, code: &str) -> bool {
        // On a mixnet a group is not there the moment it is asked for,
        // and answers nobody while it settles.
        while !self.group.chat(chat).await.is_ok_and(|c| c.joined && !c.adding && c.unsent == 0) {
            if self.gone() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        // ponytail: every device of ours that hears a voucher answers,
        // and all but the first are refused; one of them when a user
        // has many.
        if let Err(e) = self.group.invite(chat, code.trim()).await {
            warn!(error = %e, "pigeonhole: a voucher we could not answer");
            return false;
        }
        // What we post before they are introduced is written ahead of
        // the introduction, where they do not read.
        while self.group.chat(chat).await.is_ok_and(|c| c.adding) {
            if self.gone() {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        true
    }

    /// Tell a new device of ours who our contacts are and which rooms
    /// we are in: it asks into each from there.
    // ponytail: only rooms that are somewhere (someone was invited);
    // a room of our own alone is not handed over.
    async fn hand_over(&self, rooms: Option<Vec<OwnedRoomId>>) {
        let Some(client) = self.client.get() else { return };
        let (users, held) = {
            let state = self.state.lock().await;
            let users: Vec<_> = state.contacts.values().filter_map(|c| c.user.clone()).collect();
            (users, state.rooms.keys().cloned().collect::<Vec<_>>())
        };
        // (A room we joined a moment ago: the contacts are known.)
        if rooms.is_none() && !users.is_empty() {
            if let Err(e) = self.post(&Post::Contacts { users }).await {
                warn!(error = %e, "pigeonhole: contacts not handed over");
            }
        }
        for room in rooms.unwrap_or(held) {
            let Some(bundle) = client.photon().portable_room_bundle(&room).await else { continue };
            if let Err(e) = self.post(&Post::Invite { to: self.user_id.clone(), bundle }).await {
                warn!(error = %e, "pigeonhole: a room not handed over");
            }
        }
    }

    /// Ask into the group shared with each contact a device of ours
    /// told us of.
    async fn meet(&self) {
        let users = self.state.lock().await.meeting.clone();
        for user in users {
            let known = {
                let mut state = self.state.lock().await;
                state.meeting.retain(|u| *u != user);
                state.contacts.values().any(|c| c.user.as_ref() == Some(&user))
            };
            if known {
                continue;
            }
            let asked = async {
                let chat =
                    self.group.join(&format!("contact {}", now_ms())).await.map_err(error)?;
                let contact = Contact { user: Some(user.clone()), ..Default::default() };
                self.state.lock().await.contacts.insert(chat.clone(), contact);
                self.save().await;
                let code = self.code_of(&chat).await?;
                self.post(&Post::Join { contact: user.clone(), code }).await
            };
            match asked.await {
                // (Our keys go there once we are let in.)
                Ok(()) => self.publish.notify_one(),
                Err(e) => warn!(%user, error = %e, "pigeonhole: a contact's group not asked into"),
            }
        }
    }

    /// Whether the room is one a device of ours handed us that we have
    /// yet to get to.
    async fn taking(&self, room_id: &RoomId) -> bool {
        self.state.lock().await.adopting.iter().any(|b| b["room_id"] == room_id.as_str())
    }

    /// Take up the rooms that devices of ours have handed us.
    async fn adopt(&self) {
        let bundles = self.state.lock().await.adopting.clone();
        for bundle in bundles {
            match self.take_up(bundle.clone()).await {
                Ok(true) => self.state.lock().await.adopting.retain(|b| *b != bundle),
                Ok(false) => {}
                Err(e) => debug!(error = %e, "pigeonhole: a room not taken up yet"),
            }
        }
        self.save().await;
    }

    /// Take up a room a device of ours handed us: hold it, then get to
    /// where it is carried and ask our devices for what we lack of it.
    /// `false` while that cannot be done yet.
    async fn take_up(&self, bundle: Value) -> Result<bool, TransportError> {
        let Some(client) = self.client.get() else { return Ok(false) };
        let adopted = client.photon().portable_room_adopt(bundle).await;
        let Some(room_id) = adopted.map_err(|e| error(format!("{e:?}")))? else { return Ok(true) };
        if self.state.lock().await.rooms.contains_key(&room_id) {
            return Ok(true);
        }
        let Some(carriage) = client.photon().portable_room_carriage(&room_id).await else {
            return Ok(true);
        };
        if !carriage.joined.contains(&self.user_id) {
            return Ok(true);
        }
        let room = room_id.clone();
        let Some(place) = carriage.place else {
            // A room of two: in the group we share with the other, once
            // a device of ours has let us into that.
            let Some(other) = carriage.users.iter().find(|u| **u != self.user_id) else {
                return Ok(true);
            };
            let chat = {
                let state = self.state.lock().await;
                let with = state.contacts.iter().find(|(_, c)| c.user.as_ref() == Some(other));
                with.map(|(chat, _)| chat.clone())
            };
            let Some(chat) = chat else { return Ok(false) };
            if !self.group.chat(&chat).await.is_ok_and(|c| c.joined) {
                return Ok(false);
            }
            let at = RoomAt { chat, shared: true, ..Default::default() };
            self.state.lock().await.rooms.insert(room_id, at);
            self.save().await;
            let heads = carriage.heads;
            self.post(&Post::Voucher { room, place: None, code: String::new(), heads }).await?;
            return Ok(true);
        };
        let name = format!("{room_id} {}", now_ms());
        let chat = self.group.join(&name).await.map_err(error)?;
        let place = Some(place.event_id);
        let at = RoomAt { chat: chat.clone(), place: place.clone(), ..Default::default() };
        self.state.lock().await.rooms.insert(room_id, at);
        self.save().await;
        let code = self.code_of(&chat).await?;
        self.post(&Post::Voucher { room, place, code, heads: carriage.heads }).await?;
        Ok(true)
    }

    /// See, whenever a room's events have changed, whether it is where
    /// it should be.
    async fn placer(self: Arc<Self>) {
        loop {
            // What a device of ours handed us is tried again until it
            // can be taken up (our own identity may have yet to arrive).
            let waiting = {
                let state = self.state.lock().await;
                !state.adopting.is_empty() || !state.meeting.is_empty()
            };
            match waiting {
                true => {
                    let _ =
                        tokio::time::timeout(Duration::from_secs(1), self.placing.notified()).await;
                }
                false => self.placing.notified().await,
            }
            if self.gone() {
                return;
            }
            self.meet().await;
            self.adopt().await;
            let joined = std::mem::take(&mut *self.handing.lock().unwrap());
            let alone =
                self.state.lock().await.known.get(&self.user_id).is_none_or(BTreeMap::is_empty);
            if !joined.is_empty() && !alone {
                self.hand_over(Some(joined)).await;
            }
            let rooms: Vec<OwnedRoomId> = self.state.lock().await.rooms.keys().cloned().collect();
            for room_id in rooms {
                if let Err(e) = self.place(&room_id).await {
                    warn!(%room_id, error = %e, "pigeonhole: a room not put where it should be");
                }
            }
        }
    }

    /// Follow the room to where its `place` event says it is; move it
    /// if someone who is out of it can still read there and that is ours
    /// to do; drop it if it is we who are out.
    async fn place(&self, room_id: &RoomId) -> Result<(), TransportError> {
        let _moving = self.moving.lock().await;
        let Some(client) = self.client.get() else { return Ok(()) };
        let Some(at) = self.state.lock().await.rooms.get(room_id).cloned() else { return Ok(()) };
        let Some(carriage) = client.photon().portable_room_carriage(room_id).await else {
            return Ok(());
        };
        if !carriage.users.contains(&self.user_id) {
            let _ = self.outbox.send((room_id.to_owned(), Outgoing::Forget));
            return Ok(());
        }
        match &carriage.place {
            Some(place) if at.place.as_ref() != Some(&place.event_id) => {
                self.enter(&client, room_id, &at, place, carriage.heads.clone()).await
            }
            _ if !at.shared && moves(&self.user_id, &carriage.joined, &carriage.left) => {
                self.relocate(&client, room_id, &at).await
            }
            _ => Ok(()),
        }
    }

    /// The last group we got into for the room, of `at` and the one
    /// before it; a join that was never answered is given up, and a
    /// group older than the one we are in is dropped.
    async fn settled(&self, at: &RoomAt) -> Option<RoomAt> {
        if at.shared || self.group.chat(&at.chat).await.is_ok_and(|c| c.joined) {
            if let Some(older) = at.old.as_deref().filter(|o| !o.shared) {
                let _ = self.group.leave(&older.chat).await;
            }
            return Some(RoomAt { old: None, key: None, ..at.clone() });
        }
        let _ = self.group.cancel(&at.chat).await;
        at.old.as_deref().cloned()
    }

    /// Move the room to a new group of our making: a `place` event says
    /// so where the room is now, with the key that those who are to
    /// follow seal their vouchers to. Whoever the room has left behind
    /// reads that too, and has no member's signature to follow with.
    async fn relocate(
        &self,
        client: &Client,
        room_id: &RoomId,
        at: &RoomAt,
    ) -> Result<(), TransportError> {
        let Some(old) = self.settled(at).await else { return Ok(()) };
        let chat = self.group.create(&format!("{room_id} {}", now_ms())).await.map_err(error)?;
        let (public, private) = self.sealer.keypair().await.map_err(error)?;
        // (It goes where the room is as it is written: see `room_post`.)
        let content = json!({ "key": hex(&public) });
        let event_id = match client.photon().send_event(room_id, PLACE, Some(""), &content).await {
            Ok(event_id) => event_id,
            Err(e) => {
                let _ = self.group.leave(&chat).await;
                return Err(error(format!("the room's move could not be said: {e:?}")));
            }
        };
        debug!(%room_id, place = %event_id, "pigeonhole: a room moved to a new group");
        let at = RoomAt {
            chat,
            last: None,
            shared: false,
            place: Some(event_id),
            key: Some(hex(&private)),
            old: Some(Box::new(old)),
        };
        self.state.lock().await.rooms.insert(room_id.to_owned(), at);
        self.save().await;
        Ok(())
    }

    /// Ask to be let into the group `place` moved the room to: a voucher
    /// sealed to its maker and signed as the member we are, posted where
    /// the room was. If we were never let in anywhere (invited, and the
    /// room moved before our voucher was answered), a voucher to whoever
    /// invited us instead.
    async fn enter(
        &self,
        client: &Client,
        room_id: &RoomId,
        at: &RoomAt,
        place: &Place,
        heads: Vec<OwnedEventId>,
    ) -> Result<(), TransportError> {
        let key = place.content["key"]
            .as_str()
            .and_then(unhex)
            .ok_or_else(|| error("a place with no key to seal a voucher to"))?;
        let old = self.settled(at).await;
        let name = format!("{room_id} {}", now_ms());
        let chat = self.group.join(&name).await.map_err(error)?;
        let to = RoomAt {
            chat: chat.clone(),
            last: None,
            shared: false,
            place: Some(place.event_id.clone()),
            key: None,
            old: old.clone().map(Box::new),
        };
        self.state.lock().await.rooms.insert(room_id.to_owned(), to);
        self.save().await;
        let code = self.code_of(&chat).await?;
        debug!(%room_id, place = %place.event_id, "pigeonhole: following a room to its new group");
        let (room, place) = (room_id.to_owned(), place.event_id.clone());
        match old {
            Some(old) => {
                let message = entry_message(room_id, &place, &code);
                let signature = client
                    .photon()
                    .portable_room_sign(room_id, &message)
                    .await
                    .map_err(|e| error(format!("{e:?}")))?;
                let entry = serde_json::to_vec(&Entry { code, signature, heads }).map_err(error)?;
                let sealed = hex(&self.sealer.seal(&key, &entry).await.map_err(error)?);
                self.post_to(&old.chat, &Post::Enter { room, place, sealed }).await
            }
            None => {
                let by = self.state.lock().await.invites.get(room_id).cloned();
                let by = by.ok_or_else(|| error("nowhere to ask to be let into the room"))?;
                self.post_to(&by, &Post::Voucher { room, place: Some(place), code, heads }).await
            }
        }
    }

    /// An [`Entry`] sealed to the key whose private half is `key`.
    async fn unseal(&self, key: &str, sealed: &str) -> Option<Entry> {
        let opened = self.sealer.open(&unhex(key)?, &unhex(sealed)?).await.ok()?;
        serde_json::from_slice(&opened).ok()
    }

    /// Handle every line after the last one handled.
    async fn read(&self) {
        let (last, contacts, rooms) = {
            let state = self.state.lock().await;
            (state.last, state.contacts.clone(), state.rooms.clone())
        };
        if let Some(last) = self.read_chat(&self.chat, last, Kind::Own).await {
            self.state.lock().await.last = Some(last);
        }
        for (chat, contact) in contacts {
            if let Some(last) = self.read_chat(&chat, contact.last, Kind::Contact).await
                && let Some(contact) = self.state.lock().await.contacts.get_mut(&chat)
            {
                contact.last = Some(last);
            }
        }
        // Each room's own group, and the one it was in before.
        for (room_id, at) in rooms {
            for place in [Some(&at), at.old.as_deref()].into_iter().flatten() {
                if place.shared {
                    continue;
                }
                let Some(last) = self.read_chat(&place.chat, place.last, Kind::Room).await else {
                    continue;
                };
                let mut state = self.state.lock().await;
                let Some(at) = state.rooms.get_mut(&room_id) else { continue };
                if at.chat == place.chat {
                    at.last = Some(last);
                } else if let Some(old) = at.old.as_deref_mut().filter(|o| o.chat == place.chat) {
                    old.last = Some(last);
                }
            }
        }
        self.save().await;
    }

    /// Handle the lines of the group `chat` after `last`; returns the last
    /// one handled now. In a contact's group only one user other than us
    /// is heard.
    async fn read_chat(&self, chat: &str, last: Option<usize>, kind: Kind) -> Option<usize> {
        let contact = kind == Kind::Contact;
        let lines = self.group.lines(chat, last).await.ok()?;
        if lines.is_empty() {
            return None;
        }
        let mut batch = Batch::default();
        let (mut newcomer, mut further) = (false, false);
        for line in &lines {
            let Some(attachment) = line.line.attachment.as_ref().filter(|_| !line.mine) else {
                continue;
            };
            let post = self
                .group
                .read_file(attachment)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Post>(&inflate(&bytes)?).ok());
            let stream = format!("{chat}/{}", hex(&line.line.sender));
            // An event of a room, from wherever it comes and whoever
            // posts it: it is its signer's, and the room's to refuse. (So
            // a stream that has yet to say whose it is, a device let in
            // after the others' keys, is heard in the rooms at once.)
            let post = match post {
                Some(Post::Room { room, event_type, content }) => {
                    if let Some(client) = self.client.get() {
                        debug!(room_id = %room, from = %line.from, "pigeonhole: a room's post");
                        if let Err(error) =
                            client.photon().portable_room_receive(&room, &event_type, content).await
                        {
                            warn!(%room, ?error, "pigeonhole: a room's post we could not take");
                        }
                        self.placing.notify_one();
                    }
                    continue;
                }
                post => post,
            };
            if kind == Kind::Room && !matches!(post, None | Some(Post::Enter { .. })) {
                continue;
            }
            if kind != Kind::Room
                && let Some(post) = &post
                && !speaks_for(&mut self.state.lock().await.streams, &stream, post)
            {
                // ponytail: a state from before streams were kept has
                // none, and drops what it hears until each device posts
                // its keys again (it does when a device joins, or its
                // keys change); ask for them if such states matter.
                warn!(from = %line.from, "pigeonhole: a post its stream cannot make, dropped");
                continue;
            }
            if contact && post.is_some() {
                let mut state = self.state.lock().await;
                let from = state.streams.get(&stream).map(|(u, _)| u.clone());
                let heard = match state.contacts.get_mut(chat) {
                    // (Our own devices are there too.)
                    Some(_) if from.as_ref() == Some(&self.user_id) => true,
                    Some(contact) => {
                        let heard = heard(&mut contact.user, from.as_deref());
                        if heard && std::mem::take(&mut contact.waits) {
                            self.publish.notify_one();
                        }
                        heard
                    }
                    None => false,
                };
                if !heard {
                    warn!(from = %line.from, "pigeonhole: not this group's contact, dropped");
                    continue;
                }
            }
            // From a device of ours, in the group of our own devices.
            let sibling = kind == Kind::Own
                && self.state.lock().await.streams.get(&stream).map(|(u, _)| u)
                    == Some(&self.user_id);
            match post {
                Some(Post::Invite { to, bundle }) if sibling && to == self.user_id => {
                    debug!("pigeonhole: a room handed over by a device of ours");
                    self.state.lock().await.adopting.push(bundle);
                    self.placing.notify_one();
                }
                Some(Post::Contacts { users }) if sibling => {
                    let mut state = self.state.lock().await;
                    for user in users {
                        let met = state.contacts.values().any(|c| c.user.as_ref() == Some(&user));
                        if !met && !state.meeting.contains(&user) {
                            state.meeting.push(user);
                        }
                    }
                    self.placing.notify_one();
                }
                Some(Post::Join { contact, code }) if sibling => {
                    let chat = {
                        let state = self.state.lock().await;
                        let with =
                            state.contacts.iter().find(|(_, c)| c.user.as_ref() == Some(&contact));
                        with.map(|(chat, _)| chat.clone())
                    };
                    if let Some(chat) = chat
                        && self.group.chat(&chat).await.is_ok_and(|c| c.joined)
                    {
                        let _ = self.admits.send(Admit::Contact { chat, code });
                    }
                }
                Some(Post::Keys { user, device, directory, pool }) if device != self.device_id => {
                    debug!(%user, %device, "pigeonhole: keys");
                    let mut state = self.state.lock().await;
                    let devices = state.known.entry(user.clone()).or_default();
                    if !devices.contains_key(&device) {
                        // It may have joined after we last posted ours.
                        // ponytail: the whole group answers a newcomer, and
                        // the newcomer answers each once; fine for a few
                        // members, a `keys` request to one member when not.
                        // (A contact's group gets ours as we get in.)
                        if kind == Kind::Own {
                            self.publish_soon();
                        }
                        // A further device of a contact's: it was let in
                        // after our keys were posted there.
                        if contact && user != self.user_id && !devices.is_empty() {
                            further = true;
                        }
                        newcomer |= user == self.user_id;
                    }
                    devices.insert(device, (directory, pool));
                    if std::mem::take(&mut further)
                        && let Some(contact) = state.contacts.get_mut(chat)
                    {
                        contact.keyed = false;
                        self.publish.notify_one();
                    }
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
                Some(Post::Invite { to, bundle }) if to == self.user_id => {
                    let sender = {
                        let mut state = self.state.lock().await;
                        if let Some(room) =
                            bundle["room_id"].as_str().and_then(|r| RoomId::parse(r).ok())
                        {
                            state.invites.insert(room, chat.to_owned());
                        }
                        state.streams.get(&stream).map(|(u, _)| u.clone())
                    };
                    if let (Some(sender), Some(client)) = (sender, self.client.get()) {
                        debug!(%sender, "pigeonhole: an invite to a room");
                        if let Err(error) =
                            client.photon().portable_room_invite(&sender, bundle).await
                        {
                            warn!(?error, "pigeonhole: an invite we could not take");
                        }
                    }
                }
                Some(Post::Voucher { room, place, code, heads }) => {
                    let (user, ours) = {
                        let state = self.state.lock().await;
                        let user = state.streams.get(&stream).map(|(u, _)| u.clone());
                        // (A room in a contact's group: only a device
                        // of ours asks, for what it lacks.)
                        (user, state.rooms.get(&room).is_some_and(|at| !at.shared || sibling))
                    };
                    if let (true, Some(user), Some(client)) = (ours, user, self.client.get())
                        && client.photon().portable_room_admits(&room, &user).await
                    {
                        debug!(%room, %user, "pigeonhole: a voucher for a room");
                        let via = Some(chat.to_owned());
                        let _ = self.admits.send(Admit::Room { room, place, code, heads, via });
                    }
                }
                Some(Post::Enter { room, place, sealed }) => {
                    // Ours to answer if the place is of our making, and
                    // the voucher a member's.
                    let key = {
                        let state = self.state.lock().await;
                        let at =
                            state.rooms.get(&room).filter(|at| at.place.as_ref() == Some(&place));
                        at.and_then(|at| at.key.clone())
                    };
                    let (Some(key), Some(client)) = (key, self.client.get()) else { continue };
                    let Some(entry) = self.unseal(&key, &sealed).await else {
                        warn!(%room, "pigeonhole: a voucher not sealed to us, dropped");
                        continue;
                    };
                    let message = entry_message(&room, &place, &entry.code);
                    match client
                        .photon()
                        .portable_room_signer(&room, &message, &entry.signature)
                        .await
                    {
                        Some(user) => {
                            debug!(%room, %user, "pigeonhole: a member follows the room");
                            let Entry { code, heads, .. } = entry;
                            let place = Some(place);
                            let _ = self.admits.send(Admit::Room {
                                room,
                                place,
                                code,
                                heads,
                                via: None,
                            });
                        }
                        None => warn!(%room, "pigeonhole: a voucher no member signed, dropped"),
                    }
                }
                Some(_) => {}
                None => debug!(from = %line.from, "pigeonhole: not a hadron post"),
            }
        }
        if newcomer {
            match self.fresh.load(Ordering::SeqCst) {
                false => self.repost_account_data().await,
                // (Whose stream this is, before it is told anything.)
                true if self.config.rooms => {
                    let hello =
                        Post::Hello { user: self.user_id.clone(), device: self.device_id.clone() };
                    if let Err(e) = self.post(&hello).await {
                        warn!(error = %e, "pigeonhole: hello not posted");
                    }
                }
                true => {}
            }
            if self.config.rooms {
                self.hand_over(None).await;
            }
        }
        if !batch.is_empty() {
            let _ = self.inbound.send(batch);
        }
        lines.last().map(|l| l.line.id)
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
        // What a `keys` post holds, to tell an upload that changes it from
        // one that does not: a client uploads again whenever it tops its
        // one-time keys up, and a post of the same keys is a box ahead of
        // whatever is said next.
        let posted = |state: &State| {
            serde_json::to_value((&state.directory, (!self.config.rooms).then_some(&state.pool)))
                .ok()
        };
        let (counts, changed) = {
            let mut state = self.state.lock().await;
            let before = posted(&state);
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
            (state.pool.counts(), posted(&state) != before)
        };
        self.save().await;
        if changed {
            self.publish_soon();
        }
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
        for (user, devices) in
            r.messages.iter().filter(|(user, _)| !alone || **user != self.user_id)
        {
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

    fn carries_rooms(&self) -> bool {
        self.config.rooms
    }

    async fn room_opening(&self, room_id: &RoomId, user: &UserId) -> Result<(), TransportError> {
        if !self.config.rooms {
            return Ok(());
        }
        let _moving = self.moving.lock().await;
        let (at, contact) = {
            let state = self.state.lock().await;
            let contact = state.contacts.iter().find(|(_, c)| c.user.as_deref() == Some(user));
            (state.rooms.get(room_id).cloned(), contact.map(|(chat, _)| chat.clone()))
        };
        // (A room nobody was invited to is nowhere yet.)
        let (Some(at), Some(client)) = (at, self.client.get()) else { return Ok(()) };
        let moves = match at.shared {
            // A room of two rides the group the two share: a third user
            // is not in that one.
            true => contact.as_ref() != Some(&at.chat),
            // Not into a group that someone who is out can still read.
            false => {
                let carriage = client.photon().portable_room_carriage(room_id).await;
                carriage.is_some_and(|Carriage { left, .. }| !left.is_empty())
            }
        };
        match moves {
            true => self.relocate(&client, room_id, &at).await,
            false => Ok(()),
        }
    }

    async fn room_create(&self, _room_id: &RoomId) -> Result<(), TransportError> {
        // Nowhere yet: a room is carried from its first invite, in the
        // group we already share with whoever that is.
        Ok(())
    }

    async fn room_invite(
        &self,
        room_id: &RoomId,
        user: &UserId,
        bundle: Value,
    ) -> Result<(), TransportError> {
        // To the group we share with them alone; in the one group of a
        // transport that keeps no contacts, to that.
        let chat = match self.config.rooms {
            true => self
                .state
                .lock()
                .await
                .contacts
                .iter()
                .find(|(_, c)| c.user.as_deref() == Some(user))
                .map(|(chat, _)| chat.clone())
                .ok_or_else(|| error(format!("{user} is not a contact of ours")))?,
            false => self.chat.clone(),
        };
        // A room of two is carried in the group the two already share:
        // no group of its own, and nobody to let into one. (A room that
        // is somewhere already was moved, if it had to be, before the
        // invite was written: `room_opening`.)
        if self.config.rooms {
            let at = RoomAt { chat: chat.clone(), shared: true, ..Default::default() };
            self.state.lock().await.rooms.entry(room_id.to_owned()).or_insert(at);
            self.save().await;
        }
        self.post_to(&chat, &Post::Invite { to: user.to_owned(), bundle }).await
    }

    async fn room_join(&self, room_id: &RoomId) -> Result<(), TransportError> {
        if self.state.lock().await.rooms.contains_key(room_id) {
            return Ok(());
        }
        if !self.config.rooms {
            return Err("pigeonhole: this transport carries no rooms".into());
        }
        // Whoever invited us, by the group we share with them.
        let inviter = self.state.lock().await.invites.get(room_id).cloned();
        let inviter = inviter.ok_or_else(|| error("no contact invited us to this room"))?;
        let place = match self.client.get() {
            Some(client) => client.photon().portable_room_carriage(room_id).await,
            None => None,
        };
        let Some((place, heads)) = place.and_then(|c| Some((c.place?.event_id, c.heads))) else {
            // A room of two: carried in the group we share with whoever
            // invited us.
            let at = RoomAt { chat: inviter, shared: true, ..Default::default() };
            self.state.lock().await.rooms.insert(room_id.to_owned(), at);
            self.save().await;
            return Ok(());
        };
        // A group of its own: a voucher for someone in it to answer goes
        // to whoever invited us, by the group we share with them.
        let name = format!("{room_id} {}", now_ms());
        let chat = self.group.join(&name).await.map_err(error)?;
        let at = RoomAt { chat: chat.clone(), place: Some(place.clone()), ..Default::default() };
        self.state.lock().await.rooms.insert(room_id.to_owned(), at);
        self.save().await;
        let code = self.code_of(&chat).await?;
        let room = room_id.to_owned();
        self.post_to(&inviter, &Post::Voucher { room, place: Some(place), code, heads }).await
    }

    async fn room_post(
        &self,
        room_id: &RoomId,
        event_type: &str,
        content: Value,
    ) -> Result<(), TransportError> {
        let chat = self.state.lock().await.rooms.get(room_id).map(|at| at.chat.clone());
        let chat = match chat {
            Some(chat) => chat,
            // For wherever the room turns out to be, once we are there.
            None if self.taking(room_id).await => String::new(),
            // Nobody but us is in a room nobody has been invited to.
            None => return Ok(()),
        };
        let kind = content["event"]["type"].as_str().unwrap_or(event_type).to_owned();
        let event = &content["event"];
        let own_membership = kind == "m.room.member" && event["state_key"] == event["sender"];
        let event_type = event_type.to_owned();
        let post = Post::Room { room: room_id.to_owned(), event_type, content };
        let json = serde_json::to_vec(&post).map_err(error)?;
        let bytes = deflate(&json);
        debug!(bytes = bytes.len(), json = json.len(), boxes = bytes.len().div_ceil(1549), kind = %format!("room {kind}"), "pigeonhole: posting");
        // Our own membership (we joined): our other devices are handed
        // the room.
        if own_membership {
            self.handing.lock().unwrap().push(room_id.to_owned());
        }
        // (The room's members may have changed by this.)
        self.placing.notify_one();
        let post = Outgoing::Post(chat, bytes);
        self.outbox.send((room_id.to_owned(), post)).map_err(|_| "pigeonhole: disconnected".into())
    }
}
