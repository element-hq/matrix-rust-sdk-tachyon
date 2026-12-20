//! Axion mailboxes: delivery that names no account
//! (`docs/axion/DESIGN.md`).
//!
//! Where a user's devices share a leaf, a member's traffic goes to a
//! *mailbox*: a log of ciphertexts on their homeserver, made by spending a
//! blind token and read with a key. The server holds nothing that says
//! whose it is, who wrote to it, or who has read it. A member names its
//! mailbox in its own member event, inside the room, so only the room
//! knows which is whose.
//!
//! - The read key is derived from the key the member's leaf signs with and a
//!   nonce in the member event, so every device that shares the leaf can read
//!   the mailbox and no other key need be passed around. A leaf that moves to a
//!   new key gets a new mailbox (as it gets a new inbox key), which a device
//!   that left cannot read.
//! - A write is vouched for by the sender's own mailbox in the room, whose read
//!   key signs it: the server sees which mailbox writes to which (the shape of
//!   the room) and no account.
//! - A token is a blind signature (RSABSSA-SHA384-PSS, RFC 9474) the server
//!   gave our account over a nonce it never saw.
//!
//! A joined member with no mailbox (their server has none) is reached by
//! to-device, as is anything the server refuses. An invitee has none of
//! their own until they join: their invite and Welcome are left for them
//! without naming a sender, for a token, and the claim of their KeyPackage
//! and the query for their keys are made the same way. Their leaf is in
//! the tree from the invite, so until they join the room writes to the
//! reception mailbox published with their KeyPackage
//! (`docs/axion/INVARIANTS.md` U8).
//!
//! The same server API keeps *lockers* (a value under a name derived from
//! a key, used in place of account data for what hadron saves) and files,
//! and has a device woken by push when a mailbox of its user's is written
//! to ([`Pusher`]).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use num_bigint::BigUint;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{OpenMlsProvider as _, random::OpenMlsRand as _};
use ruma::{
    OwnedServerName, OwnedUserId, RoomId, UserId,
    events::{
        AnyGlobalAccountDataEventContent, GlobalAccountDataEventType, StaticEventContent as _,
        room::member::MembershipState,
    },
    serde::{Base64, Raw},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha384};
use tracing::{debug, info, warn};
use vodozemac::Ed25519SecretKey;

use super::fermion::{SHARED, inbox::SealedContent, mls_err, transport::FermionEncryptedContent};
use crate::photon::{
    Photon, Result,
    dag::RoomDag,
    identity::{is_member_key, locators_in},
    membership_of,
    transport::Recipient,
};

/// State store key prefix: the room a file (by its `mxc://` URI) was
/// sent to.
const FILE_ROOM_KEY: &[u8] = b"axion/file_room/";

/// The create event's mark for a room only ever reached by mailbox.
pub(crate) const ONLY: &str = "io.element.axion.only";

/// The error for what a room reached by mailbox only refuses to do,
/// because it would name a user to a server.
pub(crate) fn not_by_name(why: &str) -> crate::photon::Error {
    mls_err(format!("this room is reached by mailbox only: {why}")).into()
}

/// Whether `sender` is the placeholder a homeserver gives as the sender of
/// what was left without naming one (an invite or a Welcome left for a
/// token): only the signature inside such a message says who sent it.
pub(crate) fn is_nobody(sender: &UserId) -> bool {
    sender.localpart() == "_axion"
}

/// The member event content field naming the member's mailbox
/// ([`Address`]).
pub(crate) const MAILBOX: &str = "io.element.axion.mailbox";

/// The label a mailbox's read key is derived with ([`seed_of`]).
const LABEL: &[u8] = b"io.element.axion.mailbox";
/// State store key: what this device keeps ([`Held`]).
const STORE_KEY: &[u8] = b"axion_mailboxes";

/// State store key, set once our homeserver has shown it has mailboxes:
/// from then on a refusal is a failure, not a server without them.
const SUPPORTED_KEY: &[u8] = b"axion/supported";

/// The length of a token period (the server's `PERIOD_DAYS`).
const PERIOD_S: u64 = 7 * 24 * 60 * 60;
/// How far the server's clock may be ahead of or behind ours at the edge
/// of a period.
const PERIOD_SKEW_S: i64 = 60 * 60;
/// How many tokens are fetched at once.
const TOKEN_BATCH: usize = 16;
/// More tokens are fetched when fewer than this many are left.
const TOKEN_LOW: usize = 4;
/// How long a fetch waits at the server for something to arrive.
const POLL_MS: u64 = 30_000;
/// RSABSSA-SHA384-PSS: the salt is as long as the hash.
const SALT_BYTES: usize = 48;

/// Where a member is written to: a mailbox on their homeserver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    /// The mailbox.
    pub id: String,
    /// The server that holds it.
    pub server: OwnedServerName,
    /// Its read key (ed25519, public).
    pub key: Base64,
    /// The nonce that key is derived with, from the key the member's leaf
    /// signs with.
    pub nonce: Base64,
}

/// A blind-signed proof that some account of the server's was entitled to
/// something.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Token {
    period: u64,
    nonce: Base64,
    signature: Base64,
}

/// A mailbox we read.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Read {
    /// The read key's seed.
    seed: Vec<u8>,
    /// The last entry we processed; `None` before the first fetch, which
    /// asks where the log is and starts there.
    after: Option<u64>,
    /// When to renew its lease (seconds).
    #[serde(default)]
    renew: u64,
    /// When to stop reading it (seconds), for one published with a
    /// KeyPackage: when the package can no longer be used.
    #[serde(default)]
    until: Option<u64>,
    /// When to tell the server again whom to wake for it (seconds): at
    /// once, for one it has not been told of.
    #[serde(default)]
    wake_at: u64,
    /// When we first saw that no member event of ours names it (seconds):
    /// our leaf moved to another key and another mailbox, or we left.
    #[serde(default)]
    superseded: Option<u64>,
}

/// Where a wake-up for this device goes: its push gateway, the key that
/// gateway takes sealed devices under, and what the gateway needs to push
/// to it (as a Matrix pusher's `app_id`, `pushkey` and `data`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Pusher {
    /// The gateway's `…/_matrix/push/v1/notify`.
    pub gateway: String,
    /// The gateway's X25519 key (base64), from its
    /// `…/_matrix/push/v1/axion_key`.
    pub gateway_key: String,
    /// The app the gateway pushes to.
    pub app_id: String,
    /// This device's token with the push provider.
    pub pushkey: String,
    /// What else the gateway is to be given for this device.
    #[serde(default)]
    pub data: Option<Value>,
}

/// HPKE's `info` for a device sealed to a push gateway.
const PUSH_INFO: &[u8] = b"io.element.axion.push";

/// How long a handle is good for at the gateway (seconds): longer than
/// the interval at which we give the server a new one ([`renew_at`]).
const HANDLE_LIFE_S: u64 = 45 * DAY_S;

/// A handle: `pusher`'s device sealed to its gateway (RFC 9180, X25519,
/// HKDF-SHA256, AES-128-GCM), so that the homeserver that passes it on
/// learns nothing from it, and no two are alike.
fn seal_handle(
    crypto: &impl openmls_traits::crypto::OpenMlsCrypto,
    pusher: &Pusher,
    until: u64,
) -> Result<String> {
    use openmls_traits::types::{HpkeAeadType, HpkeConfig, HpkeKdfType, HpkeKemType};
    let config =
        HpkeConfig(HpkeKemType::DhKem25519, HpkeKdfType::HkdfSha256, HpkeAeadType::AesGcm128);
    let key = Base64::<ruma::serde::base64::Standard>::parse(&pusher.gateway_key)
        .map_err(mls_err)?
        .into_inner();
    let device = json!({
        "app_id": pusher.app_id,
        "pushkey": pusher.pushkey,
        "data": pusher.data,
        "until": until,
    });
    let sealed = crypto
        .hpke_seal(config, &key, PUSH_INFO, &[], &serde_json::to_vec(&device)?)
        .map_err(mls_err)?;
    let bytes = [sealed.kem_output.as_slice(), sealed.ciphertext.as_slice()].concat();
    Ok(Base64::<ruma::serde::base64::Standard>::new(bytes).encode())
}

/// What this device keeps: the mailboxes it reads and its stock of tokens.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Held {
    boxes: BTreeMap<String, Read>,
    tokens: Vec<Token>,
    /// When the stock of tokens expires (seconds): the server accepts a
    /// token for at least a week after issuing it.
    #[serde(default)]
    tokens_until: u64,
    /// Mailboxes the server said it no longer has: not to be taken up
    /// again from the member event that still names them.
    #[serde(default)]
    gone: BTreeSet<String>,
    /// The lockers we wrote or read, by name, and when to renew each.
    #[serde(default)]
    lockers: BTreeMap<String, u64>,
    /// The key each locker's name and write key are derived from, for the
    /// lockers that follow the key their content is sealed under (the
    /// rest are derived from the pointer key, `Photon::pointer_key`).
    #[serde(default)]
    locker_roots: BTreeMap<String, Vec<u8>>,
    /// Where a wake-up for this device goes, if the app said.
    #[serde(default)]
    pusher: Option<Pusher>,
}

/// A day, in seconds.
const DAY_S: u64 = 86400;

/// When to renew a lease just taken out: somewhere in its last third
/// (the server gives thirty days), so those of one device do not fall
/// due together.
fn renew_at(secret: &[u8]) -> u64 {
    now_s() + 20 * DAY_S + spread(secret) % (10 * DAY_S)
}

/// A number the server cannot guess, different at each call.
fn spread(secret: &[u8]) -> u64 {
    let now = super::fermion::now_ms().to_be_bytes();
    let hash = Sha256::new().chain_update(secret).chain_update(now).finalize();
    u64::from_be_bytes(hash[..8].try_into().expect("8 bytes"))
}

/// In-memory state.
#[derive(Default)]
pub(crate) struct Mailboxes {
    held: tokio::sync::Mutex<Option<Held>>,
    /// Whether our server has mailboxes, once it has said.
    supported: std::sync::Mutex<Option<bool>>,
    /// One fetch at a time.
    fetching: tokio::sync::Mutex<()>,
    /// Whether the loop that fetches is running.
    looping: std::sync::atomic::AtomicBool,
    /// Set by a test to keep the fetch loop from running.
    no_loop: std::sync::atomic::AtomicBool,
    /// Whether a task is fetching more tokens.
    topping_up: std::sync::atomic::AtomicBool,
}

/// The seed of the read key of a mailbox with `nonce`, for a leaf signing
/// with `key`.
fn seed_of(key: &SignatureKeyPair, nonce: &[u8]) -> Result<[u8; 32]> {
    // Shortcut: derived from the key pair as it serialises, as the inbox
    // key is (`inbox::inbox_pair`).
    let key = rmp_serde::to_vec(key).map_err(mls_err)?;
    Ok(Sha256::new().chain_update(LABEL).chain_update(key).chain_update(nonce).finalize().into())
}

/// The ed25519 secret key with this 32-byte seed.
fn secret(seed: &[u8]) -> Option<Ed25519SecretKey> {
    Some(Ed25519SecretKey::from_slice(seed.try_into().ok()?))
}

/// Whether `period` is the token period at `now` (seconds), by a clock
/// within [`PERIOD_SKEW_S`] of ours.
fn period_is_now(period: u64, now: u64) -> bool {
    let at = |skew: i64| now.saturating_add_signed(skew) / PERIOD_S;
    period == at(-PERIOD_SKEW_S) || period == at(PERIOD_SKEW_S)
}

fn now_s() -> u64 {
    super::fermion::now_ms() / 1000
}

/// The `Authorization` header of a request whose body is a file's bytes,
/// so cannot carry `auth` (a token, or a mailbox's signature).
fn authorization(auth: &Value) -> String {
    format!(
        "Axion {}",
        Base64::<ruma::serde::base64::Standard>::new(auth.to_string().into_bytes()).encode()
    )
}

/// `(ts, signature)`: the signature over `message|ts` by the key with
/// seed `seed`, as the server checks it.
fn signed(seed: &[u8], message: &str) -> Option<(u64, String)> {
    let ts = now_s();
    let signature = secret(seed)?.sign(format!("{message}|{ts}").as_bytes());
    Some((ts, Base64::<ruma::serde::base64::Standard>::new(signature.to_bytes().to_vec()).encode()))
}

/// MGF1 (RFC 8017 §B.2.1) with SHA-384.
fn mgf1(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 48);
    let mut counter = 0u32;
    while out.len() < len {
        out.extend(Sha384::new().chain_update(seed).chain_update(counter.to_be_bytes()).finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// EMSA-PSS-ENCODE (RFC 8017 §9.1.1) of `message` for a modulus of `bits`
/// bits: SHA-384, MGF1, a 48-byte salt.
fn pss_encode(message: &[u8], bits: usize, salt: &[u8]) -> Vec<u8> {
    let em_bits = bits - 1;
    let em_len = em_bits.div_ceil(8);
    let hash = Sha384::new()
        .chain_update([0u8; 8])
        .chain_update(Sha384::digest(message))
        .chain_update(salt)
        .finalize();
    let mut db = vec![0u8; em_len - salt.len() - hash.len() - 2];
    db.push(1);
    db.extend_from_slice(salt);
    for (byte, mask) in db.iter_mut().zip(mgf1(&hash, em_len - hash.len() - 1)) {
        *byte ^= mask;
    }
    db[0] &= 0xff >> (8 * em_len - em_bits);
    db.extend_from_slice(&hash);
    db.push(0xbc);
    db
}

/// A token being made: what is sent to be signed, and what undoes the
/// blinding.
struct Blinded {
    nonce: [u8; 32],
    encoded: BigUint,
    blinded: BigUint,
    unblind: BigUint,
}

/// Blind a fresh nonce for the key `(n, e)`: the server signs
/// `encoded * r^e`, which tells it nothing of `encoded`, and its answer
/// times `r^-1` is a signature on `encoded`. `random` is 32 bytes for the
/// nonce, 48 for the salt and the rest (the modulus' length and 16 more,
/// so `r` is as good as uniform below `n`) for `r`.
fn blind(n: &BigUint, e: &BigUint, random: &[u8]) -> Option<Blinded> {
    let (nonce, rest) = random.split_at_checked(32)?;
    let (salt, r) = rest.split_at_checked(SALT_BYTES)?;
    let encoded = BigUint::from_bytes_be(&pss_encode(nonce, n.bits() as usize, salt));
    let r = BigUint::from_bytes_be(r) % n;
    let unblind = r.modinv(n)?;
    Some(Blinded {
        nonce: nonce.try_into().ok()?,
        blinded: (&encoded * r.modpow(e, n)) % n,
        encoded,
        unblind,
    })
}

/// The signature on a blinded token's nonce, from the server's answer;
/// `None` if the answer is not one.
fn unblind(n: &BigUint, e: &BigUint, made: &Blinded, answer: &[u8]) -> Option<Vec<u8>> {
    let signature = (BigUint::from_bytes_be(answer) * &made.unblind) % n;
    if signature.modpow(e, n) != made.encoded {
        return None;
    }
    let bytes = signature.to_bytes_be();
    let size = (n.bits() as usize).div_ceil(8);
    Some([vec![0u8; size.saturating_sub(bytes.len())], bytes].concat())
}

/// The id of the locker `name` is kept in, and the seed of its write key:
/// both derived from `root`, so they mean nothing to anyone without it.
fn locker_of(root: &[u8], name: &str) -> (String, [u8; 32]) {
    use hmac::{KeyInit as _, Mac as _};
    let derive = |label: &[u8]| -> [u8; 32] {
        let mut mac =
            hmac::Hmac::<Sha256>::new_from_slice(root).expect("HMAC takes any key length");
        mac.update(label);
        mac.update(name.as_bytes());
        mac.finalize().into_bytes().into()
    };
    let id = Base64::<ruma::serde::base64::UrlSafe>::new(derive(b"axion.locker.id").to_vec());
    (id.encode(), derive(b"axion.locker.key"))
}

/// Each member's mailbox, by every address of theirs, as the room's
/// current state gives it: their own member event's (`true`), or, for
/// one invited, the one their inviter was given with their KeyPackage.
/// Cached for each resolved state.
pub(crate) fn mailboxes_in(
    dag: &mut RoomDag,
) -> Result<Arc<BTreeMap<OwnedUserId, (Address, bool)>>> {
    let state = dag.current_state()?;
    if let Some((of, mailboxes)) = &dag.mailboxes
        && Arc::ptr_eq(of, &state)
    {
        return Ok(mailboxes.clone());
    }
    let ids: Vec<_> = state
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.room.member")
        .map(|(_, id)| id.clone())
        .collect();
    let mut out = BTreeMap::new();
    for pdu in dag.get_all(ids.iter())? {
        // Their own join event names it, or an invite names it for them.
        // (A wrong mailbox in an invite loses the invitee what the room
        // says until they join, which the inviter could bring about
        // anyway.)
        let Some(member) = pdu.wire.state_key.as_deref().and_then(|k| UserId::parse(k).ok()) else {
            continue;
        };
        let own = match membership_of(&pdu.wire.content) {
            Some(MembershipState::Join) if member == pdu.wire.sender => true,
            Some(MembershipState::Invite) => false,
            _ => continue,
        };
        #[derive(Deserialize)]
        struct Content {
            #[serde(rename = "io.element.axion.mailbox")]
            mailbox: Address,
        }
        let content = pdu.wire.content.get();
        let Ok(Content { mailbox }) = serde_json::from_str(content) else { continue };
        let users = match is_member_key(&member) {
            true => locators_in(content),
            false => vec![member],
        };
        for user in users {
            out.insert(user, (mailbox.clone(), own));
        }
    }
    let out = Arc::new(out);
    dag.mailboxes = Some((state, out.clone()));
    Ok(out)
}

impl Photon {
    fn mailboxes(&self) -> &Mailboxes {
        &self.state().fermion.mailboxes
    }

    /// `POST …/org.matrix.experimental.axion.v1/{what}`. Only `tokens`
    /// carries our access token.
    async fn post(&self, what: &str, body: Value) -> Result<Value> {
        let what = what.to_owned();
        Ok(match what == "tokens" {
            true => {
                self.client
                    .send(api::authed::Request { what, body: api::Body(body) })
                    .await
                    .map_err(crate::Error::from)?
                    .0
            }
            false => {
                self.client
                    .send(api::anon::Request { what, body: api::Body(body) })
                    .await
                    .map_err(crate::Error::from)?
                    .0
            }
        })
    }

    /// Whether our homeserver has mailboxes.
    pub(crate) async fn unlinkable(&self) -> bool {
        if !self.shared_leaf() {
            return false;
        }
        if let Some(known) = *self.mailboxes().supported.lock().unwrap() {
            return known;
        }
        // It had them once, so we take it to have them whatever it says
        // now: one refusal must not make us send everything as our account
        // from then on (`docs/axion/INVARIANTS.md` U16).
        let store = self.client.state_store();
        if matches!(store.get_custom_value(SUPPORTED_KEY).await, Ok(Some(_))) {
            *self.mailboxes().supported.lock().unwrap() = Some(true);
            return true;
        }
        let known = match self.post("tokens_key", json!({})).await {
            Ok(_) => {
                if let Err(error) = store.set_custom_value_no_read(SUPPORTED_KEY, vec![1]).await {
                    warn!(?error, "axion: could not note that our homeserver has mailboxes");
                }
                true
            }
            // The server says it has no such thing.
            Err(crate::photon::Error::Sdk(error))
                if error
                    .as_client_api_error()
                    .is_some_and(|e| matches!(e.status_code.as_u16(), 400 | 404 | 405)) =>
            {
                false
            }
            // It did not say: ask again next time.
            Err(_) => return false,
        };
        *self.mailboxes().supported.lock().unwrap() = Some(known);
        known
    }

    /// Run `f` on what this device keeps ([`Held`]), loading it first; it
    /// is stored again if `f` also returns true.
    async fn with_held<R>(&self, f: impl FnOnce(&mut Held) -> (R, bool)) -> Result<R> {
        let mut guard = self.mailboxes().held.lock().await;
        if guard.is_none() {
            let loaded = match self.client.state_store().get_custom_value(STORE_KEY).await? {
                Some(blob) => rmp_serde::from_slice(&blob).map_err(mls_err)?,
                None => Held::default(),
            };
            *guard = Some(loaded);
        }
        let held = guard.as_mut().expect("just loaded");
        let (result, changed) = f(held);
        if changed {
            let blob = rmp_serde::to_vec(held).map_err(mls_err)?;
            self.client.state_store().set_custom_value_no_read(STORE_KEY, blob).await?;
        }
        Ok(result)
    }

    /// Fetch a batch of tokens: the server blind-signs nonces it never
    /// sees, for our account, and counts them.
    async fn fetch_tokens(&self) -> Result<()> {
        let key = self.post("tokens_key", json!({})).await?;
        let number = |field: &str| {
            serde_json::from_value::<Base64>(key[field].clone())
                .map(|b| BigUint::from_bytes_be(b.as_bytes()))
                .map_err(mls_err)
        };
        let (n, e) = (number("n")?, number("e")?);
        let size = (n.bits() as usize).div_ceil(8);
        if size < 256 {
            return Err(mls_err("the token key is too short").into());
        }
        let random = self
            .with_loaded(|mls| {
                (0..TOKEN_BATCH)
                    .map(|_| mls.provider.rand().random_vec(32 + SALT_BYTES + size + 16))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(mls_err)
            })
            .await?;
        let made: Vec<Blinded> = random.iter().filter_map(|r| blind(&n, &e, r)).collect();
        let padded = |x: &BigUint| {
            let bytes = x.to_bytes_be();
            Base64::<ruma::serde::base64::Standard>::new(
                [vec![0u8; size.saturating_sub(bytes.len())], bytes].concat(),
            )
        };
        let blinded: Vec<_> = made.iter().map(|b| padded(&b.blinded)).collect();
        let answer = self.post("tokens", json!({ "blinded": blinded })).await?;
        #[derive(Deserialize)]
        struct Issued {
            period: u64,
            signed: Vec<Base64>,
        }
        let Issued { period, signed } = serde_json::from_value(answer)?;
        // The period is the week by anybody's clock: a server that made
        // one up for each account would have every token name its owner.
        if !period_is_now(period, now_s()) {
            return Err(mls_err("the server's token period is not this week").into());
        }
        let tokens: Vec<Token> = made
            .iter()
            .zip(&signed)
            .filter_map(|(made, answer)| {
                Some(Token {
                    period,
                    nonce: Base64::new(made.nonce.to_vec()),
                    signature: Base64::new(unblind(&n, &e, made, answer.as_bytes())?),
                })
            })
            .collect();
        if tokens.is_empty() {
            return Err(mls_err("the server signed no token").into());
        }
        debug!(count = tokens.len(), "axion: fetched tokens");
        // What was left of the last stock is discarded: it is a few at
        // most, and one expiry date then covers the whole stock.
        self.with_held(|held| {
            held.tokens = tokens;
            held.tokens_until = now_s() + 7 * DAY_S;
            ((), true)
        })
        .await
    }

    /// A token to spend. Stock is fetched ahead of need, so a token's
    /// issue and its use are not a moment apart.
    // Shortcut: the first use on a device, and one that finds the stock
    // empty, fetches and spends at once; fetch at login if that shows.
    async fn token(&self) -> Result<Token> {
        for _ in 0..2 {
            let (token, left) = self
                .with_held(|held| {
                    if held.tokens_until < now_s() {
                        held.tokens.clear();
                    }
                    ((held.tokens.pop(), held.tokens.len()), true)
                })
                .await?;
            let had_one = token.is_some();
            if left < TOKEN_LOW && !self.mailboxes().topping_up.swap(true, Ordering::Relaxed) {
                let client = self.client.downgrade();
                matrix_sdk_common::executor::spawn(async move {
                    let Some(client) = client.get() else { return };
                    let photon = client.photon();
                    if had_one {
                        // Not right after the use that found the stock low.
                        matrix_sdk_common::sleep::sleep(Duration::from_secs(60)).await;
                    }
                    if let Err(error) = photon.fetch_tokens().await {
                        debug!(?error, "axion: could not fetch tokens");
                    }
                    photon.mailboxes().topping_up.store(false, Ordering::Relaxed);
                });
            }
            if let Some(token) = token {
                return Ok(token);
            }
            self.fetch_tokens().await?;
        }
        Err(mls_err("no tokens").into())
    }

    /// Ask the homeserver for something that names another user "as
    /// nobody": with no access token, for a blind token, so it does not
    /// learn who asked. `None` where the server has no such endpoint or
    /// refuses: the caller then asks as our account.
    pub(crate) async fn ask_as_nobody(&self, what: &str, mut body: Value) -> Option<Value> {
        if !self.unlinkable().await {
            return None;
        }
        let asked = async {
            body["token"] = serde_json::to_value(self.token().await?)?;
            self.post(what, body).await
        };
        asked
            .await
            .inspect_err(|error| {
                warn!(what, ?error, "axion: could not ask as nobody; asking as ourselves")
            })
            .ok()
    }

    /// Fetch `users`' keys as nobody: a query by our account says who we
    /// are about to invite, whose invite we just opened, and who is in
    /// our rooms. False where the server would not, and nothing was asked.
    /// One user to a request, so no request says who is asked about
    /// together (the members of a room), and so a token each: callers do
    /// not ask again for one whose keys we hold ([`Self::keys_held`]).
    pub(crate) async fn query_keys_as_nobody(&self, users: &[OwnedUserId]) -> Result<bool> {
        // Concurrently, so a user whose server cannot be reached delays
        // the others no longer than itself.
        let asked = users.iter().map(|user| self.query_one_as_nobody(std::slice::from_ref(user)));
        let mut all = true;
        for answered in futures_util::future::join_all(asked).await {
            all &= answered?;
        }
        Ok(all)
    }

    /// Have the homeserver wake this device when a mailbox of ours is
    /// written to by a send that asks (`docs/axion/DESIGN.md` §12), by
    /// way of `pusher`; `None`: no longer. The server is given a handle
    /// for each mailbox, which only the gateway can open and which matches
    /// no other; the gateway is never told a mailbox.
    pub async fn set_pusher(&self, pusher: Option<Pusher>) -> Result<()> {
        let was = self
            .with_held(|held| {
                if held.pusher == pusher {
                    return (None, false);
                }
                held.boxes.values_mut().for_each(|read| read.wake_at = 0);
                (Some(std::mem::replace(&mut held.pusher, pusher.clone())), true)
            })
            .await?;
        // The pusher was removed, or its gateway changed: clear what the
        // server holds for the old gateway.
        if let Some(Some(was)) = was
            && pusher.as_ref().is_none_or(|now| now.gateway != was.gateway)
        {
            let boxes: Vec<(String, Vec<u8>)> = self
                .with_held(|held| {
                    (
                        held.boxes
                            .iter()
                            .map(|(id, read)| (id.clone(), read.seed.clone()))
                            .collect(),
                        false,
                    )
                })
                .await?;
            for (id, seed) in boxes {
                if let Err(error) = self.set_wake(&id, &seed, &was.gateway, None).await {
                    debug!(mailbox = %id, ?error, "axion: could not clear a wake-up");
                }
            }
        }
        self.register_wakes().await
    }

    /// Tell the server whom to wake for each mailbox it has not been
    /// told of, or was told long enough ago that the handle wants
    /// replacing.
    // Shortcut: one request a mailbox, one after another (a server that
    // watches sees them together, as it does the fetch that names them
    // all); and each device of ours has a slot of its own, so the server
    // sees how many of them take push. Share pushers in the device group
    // and write one padded set to hide that.
    async fn register_wakes(&self) -> Result<()> {
        let now = now_s();
        let (pusher, due): (Option<Pusher>, Vec<(String, Vec<u8>)>) = self
            .with_held(|held| {
                let due = held
                    .boxes
                    .iter()
                    .filter(|(_, read)| read.wake_at <= now)
                    .map(|(id, read)| (id.clone(), read.seed.clone()))
                    .collect();
                ((held.pusher.clone(), due), false)
            })
            .await?;
        let Some(pusher) = pusher else { return Ok(()) };
        for (id, seed) in due {
            let handle = self
                .with_loaded(|mls| seal_handle(mls.provider.crypto(), &pusher, now + HANDLE_LIFE_S))
                .await?;
            // If the server no longer has the mailbox, the fetch finds
            // that out; this is not tried again before then.
            if let Err(error) = self.set_wake(&id, &seed, &pusher.gateway, Some(handle)).await {
                debug!(mailbox = %id, ?error, "axion: could not say whom to wake");
            }
            let again = renew_at(&seed);
            self.with_held(|held| {
                if let Some(read) = held.boxes.get_mut(&id) {
                    read.wake_at = again;
                }
                ((), true)
            })
            .await?;
        }
        Ok(())
    }

    /// Tell the server the handle to wake this device by when `mailbox_id`
    /// is written to (`None`: none any longer), signed with the mailbox's
    /// read key.
    async fn set_wake(
        &self,
        mailbox_id: &str,
        seed: &[u8],
        gateway: &str,
        handle: Option<String>,
    ) -> Result<()> {
        let device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        // This device's slot at the mailbox: only this device writes it,
        // and its name cannot be linked to our slot at another mailbox.
        let slot = Sha256::new()
            .chain_update(b"axion.wake.slot")
            .chain_update(seed)
            .chain_update(device.as_bytes())
            .finalize();
        let slot = Base64::<ruma::serde::base64::UrlSafe>::new(slot.to_vec()).encode();
        let said = format!("{slot}|{gateway}|{}", handle.as_deref().unwrap_or_default());
        let digest =
            Base64::<ruma::serde::base64::Standard>::new(Sha256::digest(&said).to_vec()).encode();
        let (ts, signature) = signed(seed, &format!("axion.mailbox.wake|{mailbox_id}|{digest}"))
            .ok_or_else(|| mls_err("no mailbox key"))?;
        let body = json!({
            "mailbox_id": mailbox_id,
            "slot": slot,
            "gateway": gateway,
            "handle": handle,
            "ts": ts,
            "signature": signature,
        });
        self.post("mailboxes_wake", body).await?;
        Ok(())
    }

    /// Remember which room each file named in `pdus` was sent to: a
    /// fetch is vouched for by our mailbox there ([`Self::get_file`]).
    pub(crate) async fn note_files(&self, room_id: &RoomId, pdus: &[crate::photon::event::Pdu]) {
        for pdu in pdus {
            let content = pdu.content.get();
            for (at, _) in content.match_indices("mxc://") {
                let uri = content[at..].split(['"', '\\']).next().unwrap_or_default();
                let key = [FILE_ROOM_KEY, uri.as_bytes()].concat();
                let store = self.client.state_store();
                if let Err(error) =
                    store.set_custom_value_no_read(&key, room_id.as_bytes().to_vec()).await
                {
                    debug!(?error, "axion: could not note a file's room");
                }
            }
        }
    }

    /// Upload `bytes` to our homeserver as nobody, for a token. `None`
    /// where the server has no such endpoint or refuses: the caller
    /// uploads as our account.
    // Shortcut: the room it is for is not known here, so a room reached
    // by mailbox only cannot refuse the fallback.
    pub(crate) async fn put_file(&self, bytes: &[u8]) -> Option<ruma::OwnedMxcUri> {
        if !self.unlinkable().await {
            return None;
        }
        let asked = async {
            let authorization = authorization(&json!({ "token": self.token().await? }));
            let request = api::put_media::Request { authorization, file: bytes.to_vec() };
            let config = self
                .client
                .request_config()
                .timeout(crate::media::Media::reasonable_upload_timeout(bytes));
            let sent = self.client.send(request).with_request_config(config).await;
            Ok::<_, crate::photon::Error>(serde_json::from_value(
                sent.map_err(crate::Error::from)?.0["content_uri"].clone(),
            )?)
        };
        asked
            .await
            .inspect_err(|error| {
                warn!(?error, "axion: could not upload as nobody; uploading as ourselves")
            })
            .ok()
    }

    /// Fetch a file as nobody: vouched for by our mailbox in the room it
    /// was sent to, if we know of one, else for a token. `None` where the
    /// server will not (the caller fetches as our account), unless the
    /// room is reached by mailbox only: then that is an error.
    pub(crate) async fn get_file(&self, uri: &ruma::MxcUri) -> Result<Option<Vec<u8>>> {
        if !self.unlinkable().await {
            return Ok(None);
        }
        let key = [FILE_ROOM_KEY, uri.as_str().as_bytes()].concat();
        let room_id = self.client.state_store().get_custom_value(&key).await.ok().flatten();
        let room_id =
            room_id.and_then(|id| ruma::OwnedRoomId::try_from(String::from_utf8(id).ok()?).ok());
        match self.get_file_inner(uri, room_id.as_deref()).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) => match &room_id {
                Some(room_id) if self.axion_only(room_id).await => Err(error),
                _ => {
                    warn!(%uri, ?error, "axion: could not fetch a file as nobody; fetching as ourselves");
                    Ok(None)
                }
            },
        }
    }

    async fn get_file_inner(
        &self,
        uri: &ruma::MxcUri,
        room_id: Option<&RoomId>,
    ) -> Result<Vec<u8>> {
        let (server, media_id) = uri.parts().map_err(mls_err)?;
        let ours = match room_id {
            Some(room_id) => self.mailbox_said(room_id, false).await?,
            None => None,
        };
        let seed = match &ours {
            Some(ours) => {
                self.with_held(|held| {
                    (held.boxes.get(&ours.id).map(|read| read.seed.clone()), false)
                })
                .await?
            }
            None => None,
        };
        let auth = match ours.zip(seed) {
            Some((ours, seed)) => {
                let message = format!("axion.media.get|{}|{server}/{media_id}", ours.id);
                let (ts, signature) =
                    signed(&seed, &message).ok_or_else(|| mls_err("no mailbox key"))?;
                json!({ "from": ours.id, "ts": ts, "signature": signature })
            }
            None => json!({ "token": self.token().await? }),
        };
        let request = api::get_media::Request {
            authorization: authorization(&auth),
            server: server.to_string(),
            media_id: media_id.to_owned(),
        };
        Ok(self.client.send(request).await.map_err(crate::Error::from)?.0)
    }

    /// Whether `user`'s keys need not be asked for again: we hold their
    /// identity, and a change to it reaches us by the room (a member
    /// under another key, or a device we do not know, is looked up then).
    pub(crate) async fn keys_held(&self, user: &UserId) -> bool {
        self.unlinkable().await && self.master_key(user).await.ok().flatten().is_some()
    }

    /// One request of [`Self::query_keys_as_nobody`].
    async fn query_one_as_nobody(&self, users: &[OwnedUserId]) -> Result<bool> {
        use ruma::{
            api::{IncomingResponseExt as _, client::keys::get_keys},
            exports::http,
        };
        let me = self.client.user_id();
        if users.iter().all(|user| Some(&**user) == me) {
            return Ok(false);
        }
        let (id, request) = {
            let olm = self.client.olm_machine().await;
            let Some(olm) = olm.as_ref() else { return Ok(false) };
            olm.query_keys_for_users(users.iter().map(AsRef::as_ref))
        };
        let body = json!({ "device_keys": request.device_keys });
        let Some(answer) = self.ask_as_nobody("query", body).await else { return Ok(false) };
        let bytes = serde_json::to_vec(&answer)?;
        let response =
            get_keys::v3::Response::try_from_http_response(http::Response::new(bytes.as_slice()))
                .map_err(mls_err)?;
        self.client.mark_request_as_sent(&id, &response).await.map_err(crate::Error::from)?;
        self.client.encryption().update_state_after_keys_query(&response).await;
        Ok(true)
    }

    /// Make a mailbox for a room (`None`: one we are making), its read key
    /// derived from the key our leaf signs with there.
    async fn make_mailbox(&self, room_id: Option<&RoomId>, until: Option<u64>) -> Result<Address> {
        let nonce =
            self.with_loaded(|mls| mls.provider.rand().random_vec(16).map_err(mls_err)).await?;
        let seed = self.seed_in(room_id, &nonce).await?;
        let public = secret(&seed).expect("32 bytes").public_key();
        let public = Base64::new(public.as_bytes().to_vec());
        let token = self.token().await?;
        let made =
            self.post("mailboxes_create", json!({ "token": token, "read_key": public })).await?;
        #[derive(Deserialize)]
        struct Made {
            mailbox_id: String,
            server: OwnedServerName,
        }
        let Made { mailbox_id, server } = serde_json::from_value(made)?;
        info!(mailbox = %mailbox_id, "axion: made a mailbox");
        let read = Read {
            seed: seed.to_vec(),
            after: Some(0),
            renew: renew_at(&seed),
            until,
            wake_at: 0,
            superseded: None,
        };
        self.with_held(|held| (held.boxes.insert(mailbox_id.clone(), read), true)).await?;
        self.start_mailbox_loop();
        Ok(Address { id: mailbox_id, server, key: public, nonce: Base64::new(nonce) })
    }

    /// The read key's seed for a mailbox with `nonce`, of the key our leaf
    /// signs with in a room (`None`: one we are making).
    async fn seed_in(&self, room_id: Option<&RoomId>, nonce: &[u8]) -> Result<[u8; 32]> {
        self.with_loaded(|mls| {
            let key = room_id
                .and_then(|room_id| mls.groups.get(room_id))
                .and_then(|group| mls.leaf_key_of(group))
                .unwrap_or(&mls.signer);
            seed_of(key, nonce)
        })
        .await
    }

    /// The mailbox the room has for us: the one our member event names
    /// or, with `invited`, the one we were invited with.
    async fn mailbox_said(&self, room_id: &RoomId, invited: bool) -> Result<Option<Address>> {
        let Some(me) = self.client.user_id() else { return Ok(None) };
        let said = self.with_dag(room_id, |dag| Ok(mailboxes_in(dag)?.get(me).cloned())).await?;
        Ok(said.flatten().filter(|(_, own)| *own || invited).map(|(address, _)| address))
    }

    /// A mailbox to publish with a KeyPackage of ours that is good for
    /// `lifetime_s`: whoever invites us with the package names it, and the
    /// room writes there until we join and name another. `None` where the
    /// server has none to give.
    pub(crate) async fn reception_mailbox(&self, lifetime_s: u64) -> Option<Value> {
        if !self.unlinkable().await {
            return None;
        }
        let made = self.make_mailbox(None, Some(now_s() + lifetime_s)).await;
        made.and_then(|address| Ok(serde_json::to_value(address)?))
            .inspect_err(|error| warn!(?error, "axion: could not make a reception mailbox"))
            .ok()
    }

    /// Whether `address` is a mailbox of the key our leaf signs with in
    /// the room now, and one we read.
    async fn mailbox_is_current(&self, room_id: &RoomId, address: &Address) -> Result<bool> {
        let seed = self.seed_in(Some(room_id), address.nonce.as_bytes()).await?;
        let ours =
            secret(&seed).is_some_and(|s| s.public_key().as_bytes() == address.key.as_bytes());
        Ok(ours && self.with_held(|held| (held.boxes.contains_key(&address.id), false)).await?)
    }

    /// Read the mailbox our member event names, if another device of ours
    /// made it: its key is derived from a key our leaf signs or signed
    /// with, which we share.
    async fn take_up_mailbox(&self, address: &Address) -> Result<()> {
        let known = |held: &mut Held| {
            (held.boxes.contains_key(&address.id) || held.gone.contains(&address.id), false)
        };
        if self.with_held(known).await? {
            return Ok(());
        }
        let seed = self
            .with_loaded(|mls| {
                for key in mls.leaf_keys.iter().map(|(key, _)| key).chain([&mls.signer]) {
                    let seed = seed_of(key, address.nonce.as_bytes())?;
                    if secret(&seed)
                        .is_some_and(|s| s.public_key().as_bytes() == address.key.as_bytes())
                    {
                        return Ok(Some(seed));
                    }
                }
                Ok(None)
            })
            .await?;
        if let Some(seed) = seed {
            debug!(mailbox = %address.id, "axion: reading a mailbox another device of ours made");
            // We do not know how long its lease has left: renew within a day.
            let renew = now_s() + spread(&seed) % DAY_S;
            let read = Read {
                seed: seed.to_vec(),
                after: None,
                renew,
                until: None,
                wake_at: 0,
                superseded: None,
            };
            self.with_held(|held| (held.boxes.insert(address.id.clone(), read), true)).await?;
        }
        Ok(())
    }

    /// Read the mailboxes our member events name in the rooms we hold: a
    /// device given our leaf's key since it last looked can read them.
    // Shortcut: every room, at every fetch (a cached map per room's
    // state); keep a list of rooms to look at again if the rooms are many.
    // It starts where each log is, so what was written between our
    // entering the room and now comes by repair.
    async fn take_up_mailboxes(&self) {
        for room in self.client.rooms().into_iter().filter(|room| room.is_photon()) {
            let taken = async {
                match self.mailbox_said(room.room_id(), true).await? {
                    Some(address) => self.take_up_mailbox(&address).await,
                    None => Ok(()),
                }
            };
            if let Err(error) = taken.await {
                debug!(room_id = %room.room_id(), ?error, "axion: could not look for our mailbox");
            }
        }
    }

    /// Have the server delete the mailboxes we are done with, and stop
    /// reading them: one published with a KeyPackage that is good no
    /// longer, and one no member event of ours has named for as long as a
    /// key our leaf left is kept (our leaf moved and took a new mailbox,
    /// or we left the room). Whoever kept the old leaf key reads nothing
    /// there after.
    async fn retire_mailboxes(&self) -> Result<()> {
        let mut named = BTreeSet::new();
        for room in self.client.rooms().into_iter().filter(|room| room.is_photon()) {
            // A room we cannot look at: nothing is retired on a guess.
            named.extend(self.mailbox_said(room.room_id(), true).await?.map(|address| address.id));
        }
        let grace_s = self.state().fermion.leaf_key_grace_ms.load(Ordering::Relaxed) / 1000;
        let now = now_s();
        let done: Vec<(String, Vec<u8>)> = self
            .with_held(|held| {
                let mut changed = false;
                for (id, read) in held.boxes.iter_mut().filter(|(_, read)| read.until.is_none()) {
                    let superseded = match named.contains(id) {
                        true => None,
                        false => read.superseded.or(Some(now)),
                    };
                    changed |= superseded != read.superseded;
                    read.superseded = superseded;
                }
                let done: Vec<_> = held
                    .boxes
                    .iter()
                    .filter(|(_, read)| {
                        read.until.is_some_and(|until| until <= now)
                            || read.superseded.is_some_and(|at| now.saturating_sub(at) >= grace_s)
                    })
                    .map(|(id, read)| (id.clone(), read.seed.clone()))
                    .collect();
                for (id, _) in &done {
                    held.boxes.remove(id);
                    // Our member event in a room we left still names it.
                    held.gone.insert(id.clone());
                }
                (done.clone(), changed || !done.is_empty())
            })
            .await?;
        for (id, seed) in done {
            debug!(mailbox = %id, "axion: done with a mailbox; having it deleted");
            let Some((ts, signature)) = signed(&seed, &format!("axion.mailbox.delete|{id}")) else {
                continue;
            };
            let body = json!({ "mailbox_id": id, "ts": ts, "signature": signature });
            // Another device of ours may have: then it is gone already.
            if let Err(error) = self.post("mailboxes_delete", body).await {
                debug!(mailbox = %id, ?error, "axion: could not delete a mailbox");
            }
        }
        Ok(())
    }

    /// Whether our member event in the room should be sent again to
    /// change its mailbox: it names none we can read with the key our
    /// leaf signs with now, and our server has mailboxes.
    pub(crate) async fn mailbox_is_stale(&self, room_id: &RoomId) -> Result<bool> {
        if !self.unlinkable().await {
            return Ok(false);
        }
        match self.mailbox_said(room_id, false).await? {
            Some(address) => {
                self.take_up_mailbox(&address).await?;
                Ok(!self.mailbox_is_current(room_id, &address).await?)
            }
            None => Ok(true),
        }
    }

    /// Add our mailbox to our member content for a room (`None`: one we
    /// are creating): the one our member event names if it is still
    /// ours, else a new one. Nothing, where the server has none to give.
    pub(crate) async fn with_mailbox(&self, room_id: Option<&RoomId>, content: &mut Value) {
        if !self.unlinkable().await {
            return;
        }
        let made = async {
            if let Some(room_id) = room_id
                && let Some(said) = self.mailbox_said(room_id, false).await?
                && self.mailbox_is_current(room_id, &said).await?
            {
                return Ok(said);
            }
            self.make_mailbox(room_id, None).await
        };
        let made: Result<Address> = made.await;
        match made.and_then(|address| Ok(serde_json::to_value(address)?)) {
            Ok(address) => content[MAILBOX] = address,
            // Without one we are reached by to-device.
            Err(error) => warn!(?error, "axion: could not make a mailbox"),
        }
    }

    /// Write `content` to the mailboxes of those of `recipients` who have
    /// one in the room, vouched for by ours there. Returns who is left to
    /// reach another way: everyone, if we have no mailbox or the server
    /// would not take it.
    pub(crate) async fn deliver(
        &self,
        room_id: &RoomId,
        recipients: BTreeSet<Recipient>,
        event_type: &str,
        content: &Raw<Value>,
        wake: bool,
    ) -> Result<BTreeSet<Recipient>> {
        let only = self.axion_only(room_id).await;
        match self.deliver_inner(room_id, &recipients, event_type, content, wake).await {
            // A room reached by mailbox only: who has none is not sent
            // to (the room's repair is how they catch up, if they come to
            // have one), and a write that fails is not sent another way.
            Ok(left) if only => {
                if !left.is_empty() {
                    warn!(%room_id, ?left, "axion: not sent to those with no mailbox");
                }
                Ok(BTreeSet::new())
            }
            Err(error) if only => Err(error),
            Ok(left) => Ok(left),
            Err(error) => {
                warn!(%room_id, ?error, "axion: could not write to mailboxes; sending to devices");
                Ok(recipients)
            }
        }
    }

    async fn deliver_inner(
        &self,
        room_id: &RoomId,
        recipients: &BTreeSet<Recipient>,
        event_type: &str,
        content: &Raw<Value>,
        wake: bool,
    ) -> Result<BTreeSet<Recipient>> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        if !self.shared_in(room_id).await {
            return Ok(recipients.clone());
        }
        let all = self.with_dag(room_id, |dag| mailboxes_in(dag)).await?;
        let Some(all) = all.filter(|all| !all.is_empty()) else { return Ok(recipients.clone()) };
        let Some((ours, _)) = all.get(me) else { return Ok(recipients.clone()) };
        let seed = self
            .with_held(|held| (held.boxes.get(&ours.id).map(|read| read.seed.clone()), false))
            .await?;
        let Some(seed) = seed else { return Ok(recipients.clone()) };
        let mut left = BTreeSet::new();
        let mut to = BTreeSet::new();
        for recipient in recipients {
            match all.get(&recipient.0).filter(|_| recipient.1 == SHARED) {
                Some((address, _)) => {
                    to.insert((address.id.clone(), address.server.clone()));
                }
                None => {
                    left.insert(recipient.clone());
                }
            }
        }
        if to.is_empty() {
            return Ok(left);
        }
        let entry = serde_json::to_string(&json!({ "type": event_type, "content": content }))?;
        let digest =
            Base64::<ruma::serde::base64::Standard>::new(Sha256::digest(&entry).to_vec()).encode();
        let (ts, signature) = signed(&seed, &format!("axion.mailbox.send|{}|{digest}", ours.id))
            .ok_or_else(|| mls_err("no mailbox key"))?;
        let body = json!({
            "from": ours.id,
            "mailboxes": to,
            "content": entry,
            // Whether the server is to wake the devices that read these
            // mailboxes (`docs/axion/DESIGN.md` §12).
            "wake": wake,
            "ts": ts,
            "signature": signature,
        });
        self.post("mailboxes_send", body).await?;
        Ok(left)
    }

    /// Read what has arrived in our mailboxes since we last looked,
    /// waiting at the server up to `timeout_ms` if nothing has. Returns
    /// how many entries were taken in.
    pub(crate) async fn fetch_mailboxes(&self, timeout_ms: u64) -> Result<usize> {
        let _one_at_a_time = self.mailboxes().fetching.lock().await;
        self.take_up_mailboxes().await;
        if let Err(error) = self.retire_mailboxes().await {
            debug!(?error, "axion: could not retire mailboxes");
        }
        if let Err(error) = self.register_wakes().await {
            debug!(?error, "axion: could not say whom to wake");
        }
        let reading: Vec<(String, Read)> = self
            .with_held(|held| {
                (held.boxes.iter().map(|(k, v)| (k.clone(), v.clone())).collect(), false)
            })
            .await?;
        if reading.is_empty() {
            return Ok(0);
        }
        let mailboxes: Vec<Value> = reading
            .iter()
            .filter_map(|(id, read)| {
                let (ts, signature) = signed(&read.seed, &format!("axion.mailbox.fetch|{id}"))?;
                Some(json!({ "mailbox_id": id, "after": read.after, "ts": ts, "signature": signature }))
            })
            .collect();
        let answer = self
            .post("mailboxes_fetch", json!({ "mailboxes": mailboxes, "timeout": timeout_ms }))
            .await?;
        #[derive(Deserialize)]
        struct Fetched {
            #[serde(default)]
            entries: BTreeMap<String, Vec<(u64, String)>>,
            #[serde(default)]
            gone: Vec<String>,
            #[serde(default)]
            at: BTreeMap<String, u64>,
        }
        let Fetched { entries, gone, at } = serde_json::from_value(answer)?;
        let mut taken = 0;
        let mut after: BTreeMap<String, u64> = at;
        for (id, entries) in entries {
            for (seq, entry) in entries {
                self.receive_entry_of_mailbox(&entry).await;
                after.insert(id.clone(), seq);
                taken += 1;
            }
        }
        if !after.is_empty() || !gone.is_empty() {
            self.with_held(|held| {
                for (id, seq) in after {
                    if let Some(read) = held.boxes.get_mut(&id) {
                        read.after = Some(read.after.unwrap_or(0).max(seq));
                    }
                }
                for id in gone {
                    held.boxes.remove(&id);
                    held.gone.insert(id);
                }
                ((), true)
            })
            .await?;
        }
        Ok(taken)
    }

    /// Renew the lease of one mailbox or locker that is due, if any is:
    /// one at a time, so a request does not name several of ours.
    pub(crate) async fn renew_a_lease(&self) -> Result<()> {
        let now = now_s();
        let due = self
            .with_held(|held| {
                let mailbox = held.boxes.iter().find(|(_, read)| read.renew <= now);
                let due =
                    mailbox.map(|(id, read)| (true, id.clone(), read.seed.clone())).or_else(|| {
                        let locker = held.lockers.iter().find(|(_, at)| **at <= now);
                        locker.map(|(name, _)| (false, name.clone(), Vec::new()))
                    });
                (due, false)
            })
            .await?;
        let Some((is_mailbox, name, seed)) = due else { return Ok(()) };
        let renewed = async {
            if is_mailbox {
                let token = self.token().await?;
                // By its key: nobody else keeps a mailbox of ours alive.
                let (ts, signature) = signed(&seed, &format!("axion.mailbox.renew|{name}"))
                    .ok_or_else(|| mls_err("no mailbox key"))?;
                let body =
                    json!({ "mailbox_id": name, "token": token, "ts": ts, "signature": signature });
                self.post("mailboxes_renew", body).await?;
                return Ok(renew_at(&seed));
            }
            let root = match self
                .with_held(|held| (held.locker_roots.get(&name).cloned(), false))
                .await?
            {
                // One that went with a key we no longer save under: left
                // to lapse, with whatever a device that kept the key
                // may have put there since.
                Some(root) if self.snapshot_key().await?.as_ref() != Some(&root) => {
                    self.with_held(|held| {
                        held.lockers.remove(&name);
                        held.locker_roots.remove(&name);
                        ((), true)
                    })
                    .await?;
                    return Ok(now + 3600);
                }
                Some(root) => root,
                None => self.locker_root().await?.ok_or_else(|| mls_err("no locker key"))?,
            };
            let token = self.token().await?;
            let (id, seed) = locker_of(&root, &name);
            let (ts, signature) = signed(&seed, &format!("axion.locker.renew|{id}"))
                .ok_or_else(|| mls_err("no locker key"))?;
            let body = json!({ "locker_id": id, "token": token, "ts": ts, "signature": signature });
            self.post("lockers_renew", body).await?;
            Ok::<_, crate::photon::Error>(renew_at(&seed))
        }
        .await;
        // One that could not be renewed (gone, or no server) is left an
        // hour: a mailbox that is gone is dropped by the fetch that finds
        // it so, and a locker is made again by its next write.
        let next = *renewed.as_ref().unwrap_or(&(now + 3600));
        self.with_held(|held| {
            match is_mailbox {
                true => held.boxes.get_mut(&name).map(|read| read.renew = next),
                false => held.lockers.get_mut(&name).map(|at| *at = next),
            };
            ((), true)
        })
        .await?;
        renewed.map(|_| ())
    }

    /// Note a locker as ours to keep alive, when first seen.
    async fn keep_locker(
        &self,
        name: &str,
        seed: &[u8],
        under: Option<&[u8]>,
        written: bool,
    ) -> Result<()> {
        self.with_held(|held| {
            let known = held.lockers.contains_key(name)
                && held.locker_roots.get(name).map(Vec::as_slice) == under;
            match under {
                Some(root) => held.locker_roots.insert(name.to_owned(), root.to_vec()),
                None => held.locker_roots.remove(name),
            };
            if written || !known {
                // One only read may be near its end: renew within a day.
                let at = if written { renew_at(seed) } else { now_s() + spread(seed) % DAY_S };
                held.lockers.insert(name.to_owned(), at);
            }
            ((), written || !known)
        })
        .await
    }

    /// One entry of a mailbox: what a to-device event would have carried.
    /// Nothing says who wrote it but what it holds.
    async fn receive_entry_of_mailbox(&self, entry: &str) {
        #[derive(Deserialize)]
        struct Entry {
            #[serde(rename = "type")]
            event_type: String,
            content: Box<serde_json::value::RawValue>,
        }
        let outcome = async {
            let Entry { event_type, content } = serde_json::from_str(entry)?;
            if event_type == FermionEncryptedContent::TYPE {
                self.receive_mls_content(serde_json::from_str(content.get())?).await
            } else if event_type == SealedContent::TYPE {
                self.receive_sealed_content(serde_json::from_str(content.get())?, None).await
            } else {
                Ok(crate::photon::Ingested::Dropped("an entry of no kind we know".into()))
            }
        };
        match outcome.await {
            Ok(outcome) => debug!(?outcome, "axion: mailbox entry"),
            Err(error) => warn!(?error, "axion: could not take in a mailbox entry"),
        }
    }

    /// Fetch for as long as we read a mailbox, on a task of its own.
    pub(crate) fn start_mailbox_loop(&self) {
        let mailboxes = self.mailboxes();
        if mailboxes.no_loop.load(Ordering::Relaxed)
            || mailboxes.looping.swap(true, Ordering::Relaxed)
        {
            return;
        }
        let client = self.client.downgrade();
        matrix_sdk_common::executor::spawn(async move {
            loop {
                let Some(client) = client.get() else { return };
                let photon = client.photon();
                if photon.mailboxes().no_loop.load(Ordering::Relaxed) {
                    break;
                }
                if !photon.unlinkable().await {
                    break;
                }
                let fetched = photon.fetch_mailboxes(POLL_MS).await;
                if let Err(error) = photon.renew_a_lease().await {
                    debug!(?error, "axion: could not renew a lease");
                }
                let reading = photon.with_held(|held| (!held.boxes.is_empty(), false)).await;
                drop(photon);
                drop(client);
                match fetched {
                    // Nothing to wait at the server for: look again later
                    // for a mailbox to read.
                    Ok(_) if !matches!(reading, Ok(true)) => {
                        matrix_sdk_common::sleep::sleep(Duration::from_millis(POLL_MS)).await;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        debug!(?error, "axion: could not fetch our mailboxes");
                        matrix_sdk_common::sleep::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
            if let Some(client) = client.get() {
                client.photon().mailboxes().looping.store(false, Ordering::Relaxed);
            }
        });
    }

    /// The secret the names and keys of our lockers derive from: one every
    /// device of ours with the cross-signing keys holds, so a new device
    /// finds them. None where the server has no lockers.
    async fn locker_root(&self) -> Result<Option<Vec<u8>>> {
        match self.unlinkable().await {
            true => self.pointer_key().await,
            false => Ok(None),
        }
    }

    /// What we saved as `name`: read from a locker where the server has
    /// them (nothing there says whose it is). Account data is read if the
    /// server has no lockers or the locker is empty (a client whose server
    /// had none saved it there).
    pub(crate) async fn saved_get(
        &self,
        name: GlobalAccountDataEventType,
    ) -> Result<Option<Raw<AnyGlobalAccountDataEventContent>>> {
        self.saved_get_under(name, None).await
    }

    /// [`Self::saved_get`], for what is sealed under `under` (`None`: what
    /// is not sealed, or is sealed under the pointer key). The locker's
    /// name and write key are derived from that key, so they change when
    /// it does, and a device that was not given the new key can neither
    /// find the locker nor write to it (`docs/axion/INVARIANTS.md` U18).
    pub(crate) async fn saved_get_under(
        &self,
        name: GlobalAccountDataEventType,
        under: Option<&[u8]>,
    ) -> Result<Option<Raw<AnyGlobalAccountDataEventContent>>> {
        if let Some(pointer) = self.locker_root().await? {
            let under = under.filter(|key| *key != pointer.as_slice());
            let (id, seed) = locker_of(under.unwrap_or(&pointer), &name.to_string());
            let got = self.post("lockers_get", json!({ "locker_ids": [id] })).await?;
            if let Some(value) = got["lockers"][&id].as_str() {
                self.keep_locker(&name.to_string(), &seed, under, false).await?;
                return Ok(Some(Raw::from_json_string(value.to_owned())?));
            }
        }
        Ok(self.client.account().fetch_account_data(name).await?)
    }

    /// Save `content` as `name`: in a locker where the server has them,
    /// else in account data.
    pub(crate) async fn saved_put(
        &self,
        name: GlobalAccountDataEventType,
        content: Raw<AnyGlobalAccountDataEventContent>,
    ) -> Result<()> {
        self.saved_put_under(name, None, content).await
    }

    /// [`Self::saved_put`], as [`Self::saved_get_under`].
    pub(crate) async fn saved_put_under(
        &self,
        name: GlobalAccountDataEventType,
        under: Option<&[u8]>,
        content: Raw<AnyGlobalAccountDataEventContent>,
    ) -> Result<()> {
        let Some(pointer) = self.locker_root().await? else {
            self.client.account().set_account_data_raw(name, content).await?;
            return Ok(());
        };
        let under = under.filter(|key| *key != pointer.as_slice());
        let (id, seed) = locker_of(under.unwrap_or(&pointer), &name.to_string());
        let value = content.json().get();
        let digest =
            Base64::<ruma::serde::base64::Standard>::new(Sha256::digest(value).to_vec()).encode();
        let (ts, signature) = signed(&seed, &format!("axion.locker.put|{id}|{digest}"))
            .ok_or_else(|| mls_err("no locker key"))?;
        let write_key = Base64::<ruma::serde::base64::Standard>::new(
            secret(&seed).expect("32 bytes").public_key().as_bytes().to_vec(),
        );
        let mut body = json!({
            "locker_id": id,
            "value": value,
            "write_key": write_key,
            "ts": ts,
            "signature": signature,
        });
        match self.post("lockers_put", body.clone()).await {
            Ok(_) => self.keep_locker(&name.to_string(), &seed, under, true).await,
            // Its first write: a locker costs a token.
            Err(crate::photon::Error::Sdk(error))
                if error.as_client_api_error().is_some_and(|e| e.status_code == 401) =>
            {
                body["token"] = serde_json::to_value(self.token().await?)?;
                self.post("lockers_put", body).await?;
                self.keep_locker(&name.to_string(), &seed, under, true).await
            }
            Err(error) => Err(error),
        }
    }

    /// Test access: forget what this session learnt of whether our
    /// homeserver has mailboxes, as a restart does.
    #[cfg(any(test, feature = "testing"))]
    pub fn forget_mailboxes_known_for_testing(&self) {
        *self.mailboxes().supported.lock().unwrap() = None;
    }

    /// Test access: the ids of the lockers we keep that go with a key
    /// their content is sealed under (our saved rooms and their list).
    #[cfg(any(test, feature = "testing"))]
    pub async fn keyed_locker_ids_for_testing(&self) -> Vec<String> {
        self.with_held(|held| {
            let ids = held.locker_roots.iter().map(|(name, root)| locker_of(root, name).0);
            (ids.collect(), false)
        })
        .await
        .unwrap_or_default()
    }

    /// Test access: whether we take our homeserver to have mailboxes.
    #[cfg(any(test, feature = "testing"))]
    pub async fn has_mailboxes_for_testing(&self) -> bool {
        self.unlinkable().await
    }

    /// Test access: behave as on a homeserver with no mailboxes.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_no_mailboxes_for_testing(&self) {
        *self.mailboxes().supported.lock().unwrap() = Some(false);
    }

    /// Test access: fetch only when asked
    /// ([`Self::fetch_mailboxes_for_testing`]).
    #[cfg(any(test, feature = "testing"))]
    pub fn stop_mailbox_loop_for_testing(&self) {
        self.mailboxes().no_loop.store(true, Ordering::Relaxed);
    }

    /// Test access: renew every lease we hold, as if all were due.
    #[cfg(any(test, feature = "testing"))]
    pub async fn renew_leases_for_testing(&self) -> Result<usize> {
        let count = self
            .with_held(|held| {
                held.boxes.values_mut().for_each(|read| read.renew = 0);
                held.lockers.values_mut().for_each(|at| *at = 0);
                (held.boxes.len() + held.lockers.len(), true)
            })
            .await?;
        for _ in 0..count {
            self.renew_a_lease().await?;
        }
        Ok(count)
    }

    /// Test access: read our mailboxes once, without waiting.
    #[cfg(any(test, feature = "testing"))]
    pub async fn fetch_mailboxes_for_testing(&self) -> Result<usize> {
        self.fetch_mailboxes(0).await
    }

    /// Test access: the mailbox our member event in the room names.
    #[cfg(any(test, feature = "testing"))]
    pub async fn mailbox_for_testing(&self, room_id: &RoomId) -> Option<Address> {
        self.mailbox_said(room_id, true).await.ok().flatten()
    }
}

/// The requests: one path, a JSON object each way.
pub mod api {
    use serde::{Deserialize, Serialize};

    /// A JSON body.
    #[derive(Clone, Debug, Serialize, Deserialize, ruma::api::OutgoingBodyJson)]
    #[serde(transparent)]
    pub struct Body(pub serde_json::Value);

    macro_rules! endpoint {
        ($name:ident, $auth:ident) => {
            /// `POST …/org.matrix.experimental.axion.v1/{what}`.
            pub mod $name {
                use ruma::{
                    api::{
                        IncomingResponse, Metadata, OutgoingRequest,
                        auth_scheme::$auth,
                        error::{DeserializationError, IntoHttpError},
                        path_builder::PathBuilder,
                    },
                    exports::http,
                    metadata,
                };

                use super::Body;
                use crate::RumaApiError;

                metadata! {
                    @for Request,
                    method: POST,
                    rate_limited: false,
                    authentication: $auth,
                    history: {
                        unstable => "/_matrix/client/unstable/org.matrix.experimental.axion.v1/{what}",
                    },
                }

                /// The request.
                #[derive(Clone, Debug)]
                pub struct Request {
                    /// Which operation.
                    pub what: String,
                    /// Its body.
                    pub body: Body,
                }

                impl OutgoingRequest for Request {
                    type Body = Body;
                    type EndpointError = RumaApiError;
                    type IncomingResponse = Response;

                    fn try_into_http_request_inner(
                        self,
                        base_url: &str,
                        path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
                    ) -> Result<http::Request<Self::Body>, IntoHttpError> {
                        let url = Self::make_endpoint_url(
                            path_builder_input,
                            base_url,
                            &[&self.what],
                            "",
                        )?;
                        Ok(http::Request::builder().method(Self::METHOD).uri(url).body(self.body)?)
                    }
                }

                /// The response.
                #[derive(Clone, Debug)]
                pub struct Response(pub serde_json::Value);

                impl IncomingResponse for Response {
                    type EndpointError = RumaApiError;

                    fn try_from_http_response_inner(
                        response: http::Response<&[u8]>,
                    ) -> Result<Self, DeserializationError> {
                        Ok(Self(serde_json::from_slice(response.body())?))
                    }
                }
            }
        };
    }

    /// `POST …/org.matrix.experimental.axion.v1/media`: the body is the file.
    pub mod put_media {
        use ruma::{
            api::{
                BytesBody, IncomingResponse, Metadata, OutgoingRequest,
                auth_scheme::NoAuthentication,
                error::{DeserializationError, IntoHttpError},
                path_builder::PathBuilder,
            },
            exports::http::{self, header::AUTHORIZATION},
            metadata,
        };

        use crate::RumaApiError;

        metadata! {
            @for Request,
            method: POST,
            rate_limited: false,
            authentication: NoAuthentication,
            history: {
                unstable => "/_matrix/client/unstable/org.matrix.experimental.axion.v1/media",
            },
        }

        /// The request.
        #[derive(Clone, Debug)]
        pub struct Request {
            /// `Axion <base64 of a JSON object>`: who may.
            pub authorization: String,
            /// The file.
            pub file: Vec<u8>,
        }

        impl OutgoingRequest for Request {
            type Body = BytesBody;
            type EndpointError = RumaApiError;
            type IncomingResponse = Response;

            fn try_into_http_request_inner(
                self,
                base_url: &str,
                path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
            ) -> Result<http::Request<Self::Body>, IntoHttpError> {
                let url = Self::make_endpoint_url(path_builder_input, base_url, &[], "")?;
                Ok(http::Request::builder()
                    .method(Self::METHOD)
                    .uri(url)
                    .header(AUTHORIZATION, self.authorization)
                    .body(BytesBody(self.file))?)
            }
        }

        /// The response: what the server answers.
        #[derive(Clone, Debug)]
        pub struct Response(pub serde_json::Value);

        impl IncomingResponse for Response {
            type EndpointError = RumaApiError;

            fn try_from_http_response_inner(
                response: http::Response<&[u8]>,
            ) -> Result<Self, DeserializationError> {
                Ok(Self(serde_json::from_slice(response.body())?))
            }
        }
    }

    /// `GET …/org.matrix.experimental.axion.v1/media/{server}/{media_id}`.
    pub mod get_media {
        use ruma::{
            api::{
                EmptyBody, IncomingResponse, Metadata, OutgoingRequest,
                auth_scheme::NoAuthentication,
                error::{DeserializationError, IntoHttpError},
                path_builder::PathBuilder,
            },
            exports::http::{self, header::AUTHORIZATION},
            metadata,
        };

        use crate::RumaApiError;

        metadata! {
            @for Request,
            method: GET,
            rate_limited: false,
            authentication: NoAuthentication,
            history: {
                unstable => "/_matrix/client/unstable/org.matrix.experimental.axion.v1/media/{server}/{media_id}",
            },
        }

        /// The request.
        #[derive(Clone, Debug)]
        pub struct Request {
            /// `Axion <base64 of a JSON object>`: who may.
            pub authorization: String,
            /// The file's server.
            pub server: String,
            /// The file's id there.
            pub media_id: String,
        }

        impl OutgoingRequest for Request {
            type Body = EmptyBody;
            type EndpointError = RumaApiError;
            type IncomingResponse = Response;

            fn try_into_http_request_inner(
                self,
                base_url: &str,
                path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
            ) -> Result<http::Request<Self::Body>, IntoHttpError> {
                let url = Self::make_endpoint_url(
                    path_builder_input,
                    base_url,
                    &[&self.server, &self.media_id],
                    "",
                )?;
                Ok(http::Request::builder()
                    .method(Self::METHOD)
                    .uri(url)
                    .header(AUTHORIZATION, self.authorization)
                    .body(EmptyBody)?)
            }
        }

        /// The response: the file.
        #[derive(Clone, Debug)]
        pub struct Response(pub Vec<u8>);

        impl IncomingResponse for Response {
            type EndpointError = RumaApiError;

            fn try_from_http_response_inner(
                response: http::Response<&[u8]>,
            ) -> Result<Self, DeserializationError> {
                Ok(Self(response.body().to_vec()))
            }
        }
    }

    endpoint!(authed, AccessToken);
    endpoint!(anon, NoAuthentication);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `sygnal/axion.py` sealed (`SUITE.encrypt`, to the key whose
    /// private half is the bytes 0 to 31) opens here, and what we seal
    /// opens as it would there: one HPKE.
    #[test]
    fn test_a_handle_is_what_the_gateway_opens() {
        use openmls_traits::{
            crypto::OpenMlsCrypto as _,
            types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType},
        };
        let crypto = crate::photon::fermion::new_crypto();
        let config = || {
            HpkeConfig(HpkeKemType::DhKem25519, HpkeKdfType::HkdfSha256, HpkeAeadType::AesGcm128)
        };
        let private: Vec<u8> = (0..32).collect();
        let open = |handle: &str| {
            let bytes =
                Base64::<ruma::serde::base64::Standard>::parse(handle).unwrap().into_inner();
            let sealed = HpkeCiphertext {
                kem_output: bytes[..32].to_vec().into(),
                ciphertext: bytes[32..].to_vec().into(),
            };
            let plain = crypto.hpke_open(config(), &sealed, &private, PUSH_INFO, &[]).unwrap();
            serde_json::from_slice::<Value>(&plain).unwrap()
        };
        let theirs = "P4EsB5vXlSM2snCtp+HqMc1R3vUn1QZl4oryY3Sypivfp7JyCsmOmXlk7AU7g0LdgZ5rznYQzNxZn+Rb8HtLUwHjbHghCbSk3FO8sOS4clqLHgEDFS4=";
        assert_eq!(open(theirs), json!({ "app_id": "a", "pushkey": "p", "until": 1 }));
        let pusher = Pusher {
            gateway: "https://push.example.org/_matrix/push/v1/notify".to_owned(),
            gateway_key: "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8=".to_owned(),
            app_id: "app".to_owned(),
            pushkey: "key".to_owned(),
            data: None,
        };
        let (one, two) =
            (seal_handle(&crypto, &pusher, 7).unwrap(), seal_handle(&crypto, &pusher, 7).unwrap());
        assert_ne!(one, two);
        assert_eq!(open(&one)["pushkey"], "key");
        assert_eq!(open(&two)["until"], 7);
    }

    #[test]
    fn test_a_blinded_token_hides_what_is_signed_and_unblinds_to_its_signature() {
        // A 1024-bit key (two primes from `openssl prime -generate`).
        let p = BigUint::parse_bytes(b"c8c462e47b792e4a4931b8600877dd36d4a72ba83ce3adfa8fa77b0ef67a72aa6b57256935e5164cc363b7d4b4497d0ab1eb1965e7a1696dab06166e854baf5d", 16).unwrap();
        let q = BigUint::parse_bytes(b"f27b1146df8374d6867f55063c15b880d22961736e27aeb7bfeb3cb4ce7b97f42c0b1db8d26a239066c98039430564e412a3f5e77675d56b099856ee43757f43", 16).unwrap();
        let n = &p * &q;
        let one = BigUint::from(1u8);
        let e = BigUint::from(65537u32);
        let d = e.modinv(&((&p - &one) * (&q - &one))).unwrap();
        let size = (n.bits() as usize).div_ceil(8);
        let random: Vec<u8> =
            (0..32 + SALT_BYTES + size + 16).map(|i| (i * 37 + 11) as u8).collect();
        let made = blind(&n, &e, &random).unwrap();
        // What the server is sent is not what it signs.
        assert_ne!(made.blinded, made.encoded);
        // Its private operation on that, unblinded, is a signature on the
        // encoding of the nonce.
        let answer = made.blinded.modpow(&d, &n).to_bytes_be();
        let signature = unblind(&n, &e, &made, &answer).unwrap();
        assert_eq!(signature.len(), size);
        assert_eq!(BigUint::from_bytes_be(&signature).modpow(&e, &n), made.encoded);
        // An answer that is not one is refused.
        assert!(unblind(&n, &e, &made, &[1, 2, 3]).is_none());
    }

    #[test]
    fn test_a_token_period_is_the_week_and_no_number_of_the_servers() {
        let week = 7 * 24 * 60 * 60;
        let now = 2900 * week + 3 * 24 * 60 * 60;
        assert!(period_is_now(2900, now));
        for marked in [0, 1, 2899, 2901, 123_456] {
            assert!(!period_is_now(marked, now));
        }
        // Within an hour of the week's turn, either side of it.
        assert!(period_is_now(2900, 2901 * week + 60) && period_is_now(2901, 2901 * week + 60));
        assert!(period_is_now(2901, 2901 * week - 60));
    }

    #[test]
    fn test_pss_encoding_has_its_shape() {
        let encoded = pss_encode(b"nonce", 2048, &[7u8; SALT_BYTES]);
        assert_eq!(encoded.len(), 256);
        assert_eq!(encoded[255], 0xbc);
        assert_eq!(encoded[0] & 0x80, 0);
        assert_ne!(encoded, pss_encode(b"other", 2048, &[7u8; SALT_BYTES]));
    }
}
