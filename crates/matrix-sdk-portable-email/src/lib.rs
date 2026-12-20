//! Hadron over email: SMTP out, IMAP in, a mailbox standing in for the
//! homeserver. Keys are handled the way Autocrypt (and Delta Chat) handle
//! them: there is no key server, so every mail carries its sender's
//! directory, and readers remember what they have seen. What Autocrypt does
//! not need and we do (a first contact before the peer has ever written,
//! keys that are consumed) is done with a request mail and its reply.
//!
//! `@alice:mail.example` is `alice@mail.example`. Every mail has the subject
//! `hadron` and a JSON body, an [`Envelope`]:
//!
//! | Homeserver endpoint | Mail |
//! |---|---|
//! | `/keys/upload` device keys, `/keys/signatures/upload`, cross-signing keys | the directory rides in the body of every mail we send; a change is also mailed to ourselves (`keys`), which is how our other devices hear of it |
//! | `/keys/upload` one-time and fallback keys (KeyPackages among them) | stay with the device until claimed |
//! | `/keys/query` | what the user's mails told us; a `keys-request` mail, answered by a `keys` mail, when we have nothing |
//! | `/keys/claim` | a `claim-request` mail naming the device (`*`: any of the user's) and algorithm; a device answers with one of its one-time keys (gone once given), else its fallback key |
//! | account data | an `account-data` mail to ourselves; the last one of a type is its value |
//! | `/sendToDevice` | a `to-device` mail carrying a [`Letter`] |
//! | `/sync` | the mails of our inbox after the last one this device read; device-list changes whenever a mail's directory differs from what we knew |
//!
//! A mailbox is shared by its user's devices: each keeps its own place in
//! it (nothing is flagged or deleted), and a new device first reads the
//! mailbox through for what its user mailed themselves.
//!
//! Nothing authenticates a sender (the From line is as good as the SMTP
//! server makes it): Olm, MLS and the DAG's signatures bind a message to
//! its sender. The wire format is `docs/transports/MSC-email.md`.

#![recursion_limit = "256"]

use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use futures_util::StreamExt;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    transport::smtp::authentication::Credentials,
};
use mail_parser::MessageParser;
use matrix_sdk::{
    Client, WeakClient,
    photon::portable::{
        Answer, Batch, Directory, KeyPool, Letter, Transport, TransportError, now_ms,
    },
};
use matrix_sdk_common::{executor::spawn, timeout::timeout};
use ruma::{
    OwnedDeviceId, OwnedUserId, TransactionId, UserId,
    api::client::{
        config::{get_global_account_data, set_global_account_data},
        keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
        to_device::send_event_to_device,
    },
    to_device::DeviceIdOrAllDevices,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::{
    net::TcpStream,
    sync::{Mutex, mpsc, oneshot},
};
use tracing::{debug, warn};

/// How often the inbox is read.
// ponytail: polling; IMAP IDLE when a second of latency matters.
const POLL: Duration = Duration::from_secs(1);
/// How long a request mail waits for its reply: the peer must be online
/// and polling (a bridge's answer takes two polls and a federation call).
const WAIT: Duration = Duration::from_secs(15);
/// Pause before reconnecting a dropped IMAP session.
const RECONNECT: Duration = Duration::from_secs(3);
/// How often a mail is offered to the SMTP server before giving up: more
/// than the connections the pool keeps (lettre: ten).
const SEND_TRIES: usize = 12;
const SUBJECT: &str = "hadron";

/// Where our mail is.
#[derive(Clone, Debug)]
pub struct Config {
    /// `host:port` of the IMAP server.
    // ponytail: clear text and PLAIN auth, for a dev server; TLS before
    // this meets a real one.
    pub imap: String,
    /// `host:port` of the SMTP submission server (clear text, PLAIN auth).
    pub smtp: String,
    /// The mailbox login; the address we send as is derived from the user id.
    pub login: String,
    /// The mailbox password.
    pub password: String,
    /// A directory of this device's for the keys it holds, its place in the
    /// mailbox and what it has read there.
    pub state: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    ToDevice,
    KeysRequest,
    Keys,
    ClaimRequest,
    Claim,
    AccountData,
}

/// The body of a mail.
#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    #[serde(rename = "type")]
    kind: Kind,
    /// The sending device.
    device: String,
    /// The sender's directory: every device of theirs the sending device
    /// knows (Autocrypt's header, in effect).
    directory: Directory,
    /// Set on a request, and echoed as `reply` by its answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    letter: Option<Letter>,
    /// `{device, algorithm}` on a claim request, `{id, key}` on its answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claim: Option<Value>,
    /// `{type, content}` on account data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_data: Option<Value>,
}

/// What survives a restart.
#[derive(Default, Serialize, Deserialize)]
struct State {
    /// Our own device's directory item.
    directory: Directory,
    pool: KeyPool,
    /// Every user's directories (our own other devices' too), by the
    /// device that sent them.
    known: HashMap<OwnedUserId, BTreeMap<String, Directory>>,
    /// Our account data, by type.
    account_data: BTreeMap<String, Value>,
    /// The UID of the last mail this device read.
    // ponytail: UIDVALIDITY is not checked; a mailbox that is rebuilt
    // needs the state directory cleared.
    cursor: Option<u32>,
}

type Session = async_imap::Session<TcpStream>;

/// The email transport of a [`Client`].
pub struct EmailTransport {
    config: Config,
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,
    client: WeakClient,
    state: Mutex<State>,
    pending: Mutex<HashMap<String, oneshot::Sender<Envelope>>>,
    smtp: AsyncSmtpTransport<Tokio1Executor>,
    inbound: mpsc::UnboundedSender<Batch>,
    stopped: AtomicBool,
}

impl std::fmt::Debug for EmailTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailTransport")
            .field("imap", &self.config.imap)
            .field("user", &self.user_id)
            .finish()
    }
}

fn error(e: impl std::fmt::Display) -> TransportError {
    TransportError(format!("email: {e}"))
}

/// Carry `client`'s hadron traffic by email. Returns once a new device has
/// read what its user's mailbox holds for it and the crypto queue has been
/// flushed; reads the inbox in the background.
pub async fn connect(client: &Client, config: Config) -> matrix_sdk::Result<Arc<EmailTransport>> {
    let user_id = client.user_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let device_id = client.device_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let (host, port) = config
        .smtp
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h.to_owned(), p.parse::<u16>().ok()?)))
        .ok_or_else(|| error("smtp is host:port"))?;
    let smtp = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
        .port(port)
        .credentials(Credentials::new(config.login.clone(), config.password.clone()))
        .build();
    let state = std::fs::read(config.state.join("email.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let (inbound, inbound_rx) = mpsc::unbounded_channel();
    let transport = Arc::new(EmailTransport {
        config,
        user_id,
        device_id,
        client: client.downgrade(),
        state: Mutex::new(state),
        pending: Mutex::new(HashMap::new()),
        smtp,
        inbound,
        stopped: AtomicBool::new(false),
    });
    // A device with no place in the mailbox takes what its user mailed
    // themselves (their devices, their account data) and starts at the end.
    if transport.state.lock().await.cursor.is_none() {
        let mut session = transport.session().await.map_err(error)?;
        transport.read(&mut session).await.map_err(error)?;
        let _ = session.logout().await;
    }
    spawn(transport.clone().pump(inbound_rx));
    client.photon().connect_portable(transport.clone()).await?;
    spawn(transport.clone().run());
    Ok(transport)
}

/// `alice@mail.example` for `@alice:mail.example`.
fn address(user: &UserId) -> String {
    format!("{}@{}", user.localpart(), user.server_name())
}

fn user_of(address: &str) -> Option<OwnedUserId> {
    let (local, domain) = address.split_once('@')?;
    UserId::parse(format!("@{local}:{domain}")).ok()
}

/// SASL PLAIN for async-imap.
struct Plain(String, String);

impl async_imap::Authenticator for Plain {
    type Response = String;
    fn process(&mut self, _: &[u8]) -> String {
        format!("\0{}\0{}", self.0, self.1)
    }
}

/// The device that asks for `wanted` (a device id, or `*` for any of the
/// user's) means `ours`.
fn names(wanted: Option<&str>, ours: &str) -> bool {
    wanted.is_some_and(|w| w == "*" || w == ours)
}

impl EmailTransport {
    async fn save(&self) {
        let state = self.state.lock().await;
        let path = self.config.state.join("email.json");
        let written = std::fs::create_dir_all(&self.config.state)
            .and_then(|()| Ok(std::fs::write(path.with_extension("tmp"), serde_json::to_vec(&*state)?)?))
            .and_then(|()| std::fs::rename(path.with_extension("tmp"), &path));
        if let Err(e) = written {
            warn!(error = %e, "email: state not saved");
        }
    }

    fn note_own_change(&self) {
        let _ =
            self.inbound.send(Batch { changed: vec![self.user_id.clone()], ..Default::default() });
    }

    /// What `user`'s mails have told us, merged across their devices; for
    /// our own user, with this device's item on top.
    async fn directory(&self, user: &UserId) -> Directory {
        let state = self.state.lock().await;
        let mut directory = Directory::default();
        for item in state.known.get(user).into_iter().flat_map(|d| d.values()) {
            directory.merge(item.clone());
        }
        if *user == self.user_id {
            directory.merge(state.directory.clone());
        }
        directory
    }

    async fn envelope(&self, kind: Kind) -> Envelope {
        Envelope {
            kind,
            device: self.device_id.to_string(),
            directory: self.directory(&self.user_id).await,
            request: None,
            reply: None,
            letter: None,
            claim: None,
            account_data: None,
        }
    }

    async fn send(&self, to: &UserId, envelope: &Envelope) -> Result<(), TransportError> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(error("disconnected"));
        }
        let mail = Message::builder()
            .from(address(&self.user_id).parse().map_err(error)?)
            .to(address(to).parse().map_err(error)?)
            .subject(SUBJECT)
            .body(serde_json::to_string(envelope).map_err(error)?)
            .map_err(error)?;
        // A server takes only so many mails on one connection (Stalwart:
        // ten) and refuses the next; the pool drops a connection that
        // failed, so trying again gets to a fresh one.
        let mut tries = 0;
        while let Err(e) = self.smtp.send(mail.clone()).await {
            tries += 1;
            if tries == SEND_TRIES {
                return Err(error(e));
            }
            debug!(error = %e, "email: send failed, retrying");
        }
        debug!(%to, kind = ?envelope.kind, "email: sent");
        Ok(())
    }

    /// Our directory changed: mail it to ourselves, for our other devices
    /// now and those to come.
    async fn publish(&self) {
        self.save().await;
        let envelope = self.envelope(Kind::Keys).await;
        if let Err(e) = self.send(&self.user_id, &envelope).await {
            warn!(error = %e.0, "email: directory not mailed");
        }
        self.note_own_change();
    }

    /// Send a request to `to` and wait for its reply.
    async fn ask(&self, to: &UserId, mut envelope: Envelope) -> Option<Envelope> {
        let id = TransactionId::new().to_string();
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id.clone(), tx);
        envelope.request = Some(id.clone());
        let reply = match self.send(to, &envelope).await {
            Ok(()) => timeout(rx, WAIT).await.ok().and_then(Result::ok),
            Err(e) => {
                warn!(%to, error = %e.0, "email: request not sent");
                None
            }
        };
        self.pending.lock().await.remove(&id);
        if reply.is_none() {
            debug!(%to, kind = ?envelope.kind, "email: no reply");
        }
        reply
    }

    /// One of this device's keys of `algorithm`, as `{id, key}`: a
    /// one-time key, which leaves with the answer, else the fallback key,
    /// which stays.
    async fn give(&self, algorithm: &str) -> Option<Value> {
        let mut state = self.state.lock().await;
        let one_time =
            state.pool.one_time_keys.keys().find(|id| id.algorithm().as_str() == algorithm).cloned();
        let given = match one_time {
            Some(id) => {
                let key = state.pool.one_time_keys.remove(&id);
                Some(json!({ "id": id, "key": key }))
            }
            None => state
                .pool
                .fallback_keys
                .iter()
                .find(|(id, _)| id.algorithm().as_str() == algorithm)
                .map(|(id, key)| json!({ "id": id, "key": key })),
        };
        drop(state);
        self.save().await;
        given
    }

    // ---- the inbox -----------------------------------------------------

    /// One mail from the inbox: not ours to read, or an envelope to act
    /// on. With `history`, a mail from before this device existed: only
    /// what our user told themselves counts.
    async fn handle(&self, raw: &[u8], history: bool, batch: &mut Batch) {
        let Some(mail) = MessageParser::default().parse(raw) else { return };
        if mail.subject() != Some(SUBJECT) {
            return;
        }
        let Some(sender) =
            mail.from().and_then(|f| f.first()).and_then(|a| a.address()).and_then(user_of)
        else {
            return;
        };
        let Some(body) = mail.body_text(0) else { return };
        let envelope: Envelope = match serde_json::from_str(&body) {
            Ok(e) => e,
            Err(e) => {
                debug!(%sender, error = %e, "email: not a hadron mail");
                return;
            }
        };
        let own = sender == self.user_id;
        if (own && envelope.device == self.device_id.as_str()) || (history && !own) {
            return;
        }
        debug!(%sender, kind = ?envelope.kind, "email: received");
        // Autocrypt: whatever anyone sends us tells us their keys.
        {
            let mut state = self.state.lock().await;
            let items = state.known.entry(sender.clone()).or_default();
            let changed = items.get(&envelope.device).is_none_or(|old| {
                serde_json::to_value(old).ok() != serde_json::to_value(&envelope.directory).ok()
            });
            if changed {
                items.insert(envelope.device.clone(), envelope.directory.clone());
                if !batch.changed.contains(&sender) {
                    batch.changed.push(sender.clone());
                }
            }
        }
        match envelope.kind {
            Kind::AccountData => {
                if own
                    && let Some(data) = &envelope.account_data
                    && let Some(event_type) = data.get("type").and_then(Value::as_str)
                {
                    let content = data.get("content").cloned().unwrap_or_default();
                    self.state.lock().await.account_data.insert(event_type.to_owned(), content);
                }
            }
            _ if history => {}
            Kind::ToDevice => {
                if let Some(letter) = envelope.letter
                    && letter.is_for(self.device_id.as_str())
                    && let Some(event) = letter.event()
                {
                    batch.events.push(event);
                }
            }
            Kind::KeysRequest => {
                let mut reply = self.envelope(Kind::Keys).await;
                reply.reply = envelope.request;
                if let Err(e) = self.send(&sender, &reply).await {
                    warn!(%sender, error = %e.0, "email: keys not sent");
                }
            }
            Kind::ClaimRequest => {
                let wanted = envelope.claim.unwrap_or_default();
                if !names(wanted.get("device").and_then(Value::as_str), self.device_id.as_str()) {
                    return;
                }
                let algorithm = wanted.get("algorithm").and_then(Value::as_str).unwrap_or_default();
                let mut reply = self.envelope(Kind::Claim).await;
                reply.reply = envelope.request;
                reply.claim = self.give(algorithm).await;
                // With nothing to give, say nothing: another device of ours
                // may have a key.
                if reply.claim.is_some()
                    && let Err(e) = self.send(&sender, &reply).await
                {
                    warn!(%sender, error = %e.0, "email: claim not answered");
                }
            }
            Kind::Keys | Kind::Claim => {
                if let Some(id) = &envelope.reply
                    && let Some(tx) = self.pending.lock().await.remove(id)
                {
                    let _ = tx.send(envelope);
                }
            }
        }
    }

    async fn session(&self) -> Result<Session, String> {
        let stream = TcpStream::connect(&self.config.imap).await.map_err(|e| e.to_string())?;
        let mut client = async_imap::Client::new(stream);
        // The greeting, which `Client::new` leaves unread.
        client.read_response().await.ok_or("no greeting")?.map_err(|e| e.to_string())?;
        let auth = Plain(self.config.login.clone(), self.config.password.clone());
        let mut session =
            client.authenticate("PLAIN", auth).await.map_err(|(e, _)| e.to_string())?;
        session.select("INBOX").await.map_err(|e| e.to_string())?;
        debug!(imap = %self.config.imap, "email: inbox open");
        Ok(session)
    }

    /// Read the inbox from our place in it to its end. A device with no
    /// place reads all of it as history.
    // ponytail: a new device fetches the whole inbox, a mail at a time; a
    // folder of its own for what a user mails themselves would bound that.
    async fn read(&self, session: &mut Session) -> Result<(), String> {
        // A session's view of the mailbox moves on NOOP, not on its own.
        session.noop().await.map_err(|e| e.to_string())?;
        let cursor = self.state.lock().await.cursor;
        let history = cursor.is_none();
        let from = cursor.unwrap_or(0);
        // `n:*` always names the last mail, even one before `n`.
        let mut uids: Vec<u32> = session
            .uid_search(format!("UID {}:*", from + 1))
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|uid| *uid > from)
            .collect();
        uids.sort_unstable();
        let mut batch = Batch::default();
        for uid in &uids {
            let raw = {
                let mut fetched = session
                    .uid_fetch(uid.to_string(), "BODY.PEEK[]")
                    .await
                    .map_err(|e| e.to_string())?;
                let mut raw = None;
                while let Some(item) = fetched.next().await {
                    if let Ok(item) = item {
                        raw = item.body().map(<[u8]>::to_vec);
                    }
                }
                raw
            };
            if let Some(raw) = raw {
                self.handle(&raw, history, &mut batch).await;
            }
        }
        if history || !uids.is_empty() {
            self.state.lock().await.cursor = Some(uids.last().copied().unwrap_or(from));
            self.save().await;
        }
        if !batch.is_empty() {
            let _ = self.inbound.send(batch);
        }
        Ok(())
    }

    /// Keep an IMAP session open and read the new mail every [`POLL`] for
    /// as long as the client lives, reconnecting when it drops.
    async fn run(self: Arc<Self>) {
        let over = || self.client.get().is_none() || self.stopped.load(Ordering::SeqCst);
        while !over() {
            let ended = async {
                let mut session = self.session().await?;
                while !over() {
                    self.read(&mut session).await?;
                    tokio::time::sleep(POLL).await;
                }
                let _ = session.logout().await;
                Ok::<(), String>(())
            };
            if let Err(e) = ended.await {
                warn!(error = %e, "email: imap session ended");
                tokio::time::sleep(RECONNECT).await;
            }
        }
    }

    /// Process inbound batches in order, off the mailbox loop.
    async fn pump(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Batch>) {
        while let Some(batch) = rx.recv().await {
            let Some(client) = self.client.get() else { return };
            let (counts, fallback) = {
                let state = self.state.lock().await;
                (state.pool.counts(), state.pool.fallback_algorithms())
            };
            if let Err(e) =
                client.photon().portable_receive(batch.events, batch.changed, counts, fallback).await
            {
                warn!(error = ?e, "email: processing inbound traffic failed");
            }
        }
    }
}

#[async_trait]
impl Transport for EmailTransport {
    async fn keys_upload(&self, r: &upload_keys::v3::Request) -> Answer {
        let (counts, changed) = {
            let mut state = self.state.lock().await;
            let mut changed = false;
            if let Some(device_keys) = &r.device_keys {
                let value = serde_json::to_value(device_keys).map_err(error)?;
                changed =
                    state.directory.device_keys.insert(self.device_id.clone(), value.clone())
                        != Some(value);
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
            (state.pool.counts(), changed)
        };
        if changed {
            self.publish().await;
        } else {
            self.save().await;
        }
        Ok(json!({ "one_time_key_counts": counts }))
    }

    async fn upload_signing_keys(&self, r: &upload_signing_keys::v3::Request) -> Answer {
        self.state.lock().await.directory.set_cross_signing(r, now_ms());
        self.publish().await;
        Ok(json!({}))
    }

    async fn upload_signatures(&self, r: &upload_signatures::v3::Request) -> Answer {
        let signed = serde_json::to_value(&r.signed_keys).map_err(error)?;
        self.state.lock().await.directory.absorb_signatures(&self.user_id, &signed);
        self.publish().await;
        Ok(json!({ "failures": {} }))
    }

    async fn keys_query(&self, r: &get_keys::v3::Request) -> Answer {
        let mut device_keys = Map::new();
        let mut master = Map::new();
        let mut self_signing = Map::new();
        let mut user_signing = Map::new();
        for (user, wanted) in &r.device_keys {
            let mut directory = self.directory(user).await;
            if directory.device_keys.is_empty() && *user != self.user_id {
                // First contact: ask, and the reply (which carries their
                // directory like any mail) is taken in on the way.
                self.ask(user, self.envelope(Kind::KeysRequest).await).await;
                directory = self.directory(user).await;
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

    async fn keys_claim(&self, r: &claim_keys::v3::Request) -> Answer {
        let mut claimed = Map::new();
        for (user, devices) in &r.one_time_keys {
            let mut per_device = Map::new();
            for (device, algorithm) in devices {
                // A key of our own device's needs no mail.
                let mut key = None;
                if *user == self.user_id && names(Some(device.as_str()), self.device_id.as_str()) {
                    key = self.give(algorithm.as_str()).await;
                }
                if key.is_none() && !(*user == self.user_id && device == &self.device_id) {
                    let mut envelope = self.envelope(Kind::ClaimRequest).await;
                    envelope.claim = Some(json!({ "device": device, "algorithm": algorithm }));
                    key = self.ask(user, envelope).await.and_then(|reply| reply.claim);
                }
                match key
                    .and_then(|k| Some((k.get("id")?.as_str()?.to_owned(), k.get("key")?.clone())))
                {
                    Some((id, key)) => {
                        per_device.insert(device.to_string(), json!({ id: key }));
                    }
                    None => debug!(%user, %device, %algorithm, "email: no key claimed"),
                }
            }
            claimed.insert(user.to_string(), Value::Object(per_device));
        }
        Ok(json!({ "one_time_keys": claimed, "failures": {} }))
    }

    async fn send_to_device(&self, r: &send_event_to_device::v3::Request) -> Answer {
        let event_type = r.event_type.to_string();
        for (user, devices) in &r.messages {
            // One mail per distinct content, naming every device it is for.
            let mut groups: Vec<(Vec<String>, Value)> = Vec::new();
            for (target, content) in devices {
                let json: Value = serde_json::from_str(content.json().get()).map_err(error)?;
                let name = match target {
                    DeviceIdOrAllDevices::DeviceId(d) => d.to_string(),
                    DeviceIdOrAllDevices::AllDevices => "*".to_owned(),
                };
                match groups.iter_mut().find(|(_, j)| *j == json) {
                    Some((names, _)) => names.push(name),
                    None => groups.push((vec![name], json)),
                }
            }
            for (names, content) in groups {
                let mut envelope = self.envelope(Kind::ToDevice).await;
                envelope.letter = Some(Letter {
                    sender: self.user_id.clone(),
                    event_type: event_type.clone(),
                    device: names.join(","),
                    content,
                });
                self.send(user, &envelope).await?;
            }
        }
        Ok(json!({}))
    }

    async fn account_data_set(&self, r: &set_global_account_data::v3::Request) -> Answer {
        let content: Value = serde_json::from_str(r.data.json().get()).map_err(error)?;
        let event_type = r.event_type.to_string();
        self.state.lock().await.account_data.insert(event_type.clone(), content.clone());
        self.save().await;
        let mut envelope = self.envelope(Kind::AccountData).await;
        envelope.account_data = Some(json!({ "type": event_type, "content": content }));
        self.send(&self.user_id, &envelope).await?;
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
    }
}

#[cfg(test)]
mod tests {
    use super::{address, names, user_of};

    #[test]
    fn test_addresses_and_claims() {
        let user = user_of("alice@mail.example").unwrap();
        assert_eq!(user, "@alice:mail.example");
        assert_eq!(address(&user), "alice@mail.example");
        assert!(user_of("not an address").is_none());
        assert!(names(Some("*"), "DEV") && names(Some("DEV"), "DEV"));
        assert!(!names(Some("OTHER"), "DEV") && !names(None, "DEV"));
    }
}
