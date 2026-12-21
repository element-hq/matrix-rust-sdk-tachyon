//! Hadron over ActivityPub: a Mastodon server (with the patch of
//! `docs/transports/MSC-activitypub.md`) stands in for the homeserver. The
//! server keeps and forwards texts it does not read; hadron supplies the
//! encryption.
//!
//! `alice@example.social` is the Matrix user
//! `@alice.example.social:activitypub.invalid` (as Bridgy Fed names a
//! fediverse user `alice.example.social.ap.brid.gy` elsewhere).
//!
//! The client speaks ActivityPub's client-to-server API where "Messaging
//! Layer Security in ActivityPub" (swicg/activitypub-e2ee) does: it POSTs
//! activities to its actor's outbox, and reads its actor's `messages`.
//!
//! | Homeserver endpoint | What we do | Between servers |
//! |---|---|---|
//! | `/keys/upload`, `/keys/signatures/upload`, cross-signing keys | POST the outbox a `Create` of a `Device`: the per-device directory item of the other transports, plus the device's key pool. The last-resort KeyPackage also as the draft's `KeyPackage` (`Create`, then `Add` to `keyPackages`) | a `Device` in the collection the actor's `portableDevices` names |
//! | `/keys/query` | read that collection of the user's actor (through `endpoints.proxyUrl` when it is another server's) | our server fetches it |
//! | `/keys/claim` | the fallback key from the same record | |
//! | `/sendToDevice` | POST the outbox a `Create` of a `Letter`, `to` the recipient's actor | the same `Create`, to the recipient's inbox |
//! | `/sync` to-device | read `messages` from where we were (`seekItem`) | |
//! | `/sync`'s long poll | Mastodon's streaming API, the `user` stream | |
//! | account data | `GET`/`PUT /api/v1/portable/account_data/<type>` (not ActivityPub) | never leaves our server |
//! | a handle's actor, an actor's handle | Mastodon's `GET /api/v2/search?resolve=true` | WebFinger |
//!
//! Users of other networks are reached through a bridge
//! ([`ActivityPubConfig::bridge`]): an account that passes letters on, and
//! answers requests for their keys with letters of its own.

#![recursion_limit = "256"]

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use futures_util::StreamExt as _;
use matrix_sdk::{
    Client, WeakClient,
    photon::portable::{Answer, Batch, Directory, KeyPool, Letter, Transport, TransportError, now_ms},
};
use matrix_sdk_common::{executor::spawn, sleep::sleep};
use ruma::{
    OneTimeKeyAlgorithm, OwnedDeviceId, OwnedUserId, UInt, UserId,
    api::client::{
        config::{get_global_account_data, set_global_account_data},
        keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
        to_device::send_event_to_device,
    },
    to_device::DeviceIdOrAllDevices,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tracing::{debug, warn};

/// The server name of every ActivityPub user's Matrix id.
pub const DOMAIN: &str = "activitypub.invalid";
/// Letters to a bridge that are for the bridge itself, and its answers.
const KEYS_REQUEST: &str = "io.element.portable.keys_request";
const CLAIM_REQUEST: &str = "io.element.portable.claim_request";
const KEYS: &str = "io.element.portable.keys";
const CLAIM: &str = "io.element.portable.claim";
/// How long a bridge has to answer a request.
const BRIDGE_PATIENCE: Duration = Duration::from_secs(10);
const STORE_CURSOR: &[u8] = b"portable.activitypub.cursor";
const ACTIVITY_JSON: &str = "application/activity+json";
/// The MLS ciphersuite registered as 1; others go unnamed.
const SUITE_1: &str = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";
/// How often the mailbox is read while the streaming API cannot be reached.
/// A token is allowed 300 requests in five minutes, so not much oftener.
const POLL: Duration = Duration::from_secs(5);
/// How often to look for device changes of the users we know.
// ponytail: polling, and slowly (the request allowance again); a streaming
// event when an account's devices change would tell us at once.
const WATCH: Duration = Duration::from_secs(60);

/// Where and as whom to connect.
#[derive(Clone, Debug)]
pub struct ActivityPubConfig {
    /// Our server, `https://example.social`.
    pub server: String,
    /// Our handle, `alice@example.social`.
    pub acct: String,
    /// An OAuth token of our server with the `read` and `write` scopes.
    pub token: String,
    /// The handle of a bridge (`portable-matrix/bridge`), through which
    /// users of other networks are reached; without one there are none.
    pub bridge: Option<String>,
}

/// `alice@example.social` (or `@alice@example.social`) as a Matrix user id:
/// the name and the domain joined by a dot. A port's colon, which a
/// localpart cannot hold, is written `/`.
// ponytail: the first dot ends the name, so a name with a dot of its own
// (Mastodon makes none) has no user id; a table of such names if they
// matter.
pub fn user_of_acct(acct: &str) -> Option<OwnedUserId> {
    let (name, domain) = acct.trim_start_matches('@').split_once('@')?;
    if name.contains('.') {
        return None;
    }
    let localpart = format!("{name}.{}", domain.replace(':', "/")).to_lowercase();
    UserId::parse(format!("@{localpart}:{DOMAIN}")).ok()
}

/// The handle of a Matrix user id made by [`user_of_acct`].
pub fn acct_of(user: &UserId) -> Result<String, TransportError> {
    user.localpart()
        .split_once('.')
        .filter(|_| user.server_name().as_str() == DOMAIN)
        .map(|(name, domain)| format!("{name}@{}", domain.replace('/', ":")))
        .ok_or_else(|| err(format!("{user} is not an ActivityPub user")))
}

fn err(e: impl std::fmt::Display) -> TransportError {
    TransportError(format!("activitypub: {e}"))
}

/// What a device publishes of itself.
#[derive(Default, Serialize, Deserialize)]
struct DeviceRecord {
    directory: Directory,
    keys: KeyPool,
}

/// Our actor, and what it names.
#[derive(Debug, Default)]
struct Me {
    /// Where our server's documents say they are (`https://example.social`).
    origin: String,
    outbox: String,
    /// `endpoints.proxyUrl`.
    proxy: String,
    /// `keyPackages`.
    key_packages: String,
    /// The first page of `messages`, and its `seekItem` endpoint.
    first: String,
    seek: String,
}

/// The ActivityPub transport of a [`Client`].
pub struct ActivityPubTransport {
    http: reqwest::Client,
    config: ActivityPubConfig,
    me: Me,
    /// Accounts our server has resolved, by handle and by actor id: the
    /// handle and the actor id.
    accounts: StdMutex<HashMap<String, (String, String)>>,
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,
    client: WeakClient,
    record: Mutex<DeviceRecord>,
    /// Users whose keys we asked for, and what their records looked like.
    watched: StdMutex<HashMap<OwnedUserId, String>>,
    /// Told when the mailbox may have changed.
    mail: Notify,
    /// Requests the bridge has yet to answer, by nonce.
    asked: StdMutex<HashMap<String, oneshot::Sender<Value>>>,
    inbound: mpsc::UnboundedSender<Batch>,
    stopped: AtomicBool,
}

impl std::fmt::Debug for ActivityPubTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActivityPubTransport").field("acct", &self.config.acct).finish()
    }
}

/// Carry `client`'s hadron traffic over ActivityPub. The session's user id
/// must be [`user_of_acct`] of `config.acct`. Returns once our keys are
/// published and the crypto queue has been flushed; reads the mailbox in the
/// background.
pub async fn connect(
    client: &Client,
    mut config: ActivityPubConfig,
) -> matrix_sdk::Result<Arc<ActivityPubTransport>> {
    let user_id = client.user_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    if user_of_acct(&config.acct).as_ref() != Some(&user_id) {
        return Err(err(format!("{user_id} is not {}", config.acct)).into());
    }
    let device_id = client.device_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    config.server = config.server.trim_end_matches('/').to_owned();
    let (inbound, inbound_rx) = mpsc::unbounded_channel();
    // Redirects are followed by hand (`get`), where they can be seen.
    #[cfg(not(target_family = "wasm"))]
    let http =
        reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().map_err(err)?;
    #[cfg(target_family = "wasm")]
    let http = reqwest::Client::new();
    let mut transport = ActivityPubTransport {
        http,
        config,
        me: Me::default(),
        accounts: StdMutex::new(HashMap::new()),
        user_id,
        device_id,
        client: client.downgrade(),
        record: Mutex::new(DeviceRecord::default()),
        watched: StdMutex::new(HashMap::new()),
        mail: Notify::new(),
        asked: StdMutex::new(HashMap::new()),
        inbound,
        stopped: AtomicBool::new(false),
    };
    transport.find_me().await?;
    let transport = Arc::new(transport);
    // Our record from the last run, if any.
    if let Some((_, record)) = transport
        .device_records(&transport.config.acct)
        .await?
        .into_iter()
        .find(|(device, _)| *device == transport.device_id.as_str())
    {
        *transport.record.lock().await = record;
    }
    spawn(transport.clone().pump(inbound_rx));
    client.photon().connect_portable(transport.clone()).await?;
    spawn(transport.clone().watch());
    spawn(transport.clone().listen());
    spawn(transport.clone().run());
    Ok(transport)
}

/// The ActivityPub transport a client was connected with ([`of`]).
#[derive(Debug)]
pub struct Connected(Arc<dyn Transport>);

impl std::ops::Deref for Connected {
    type Target = ActivityPubTransport;

    fn deref(&self) -> &ActivityPubTransport {
        let any: &dyn std::any::Any = &*self.0;
        any.downcast_ref().expect("checked by `of`")
    }
}

/// The ActivityPub transport `client` was connected with, if any.
pub fn of(client: &Client) -> Option<Connected> {
    let transport = client.photon().portable()?;
    let any: &dyn std::any::Any = &*transport;
    any.is::<ActivityPubTransport>().then(|| Connected(transport))
}

impl ActivityPubTransport {
    /// Publish the account's cross-signing identity from this device too,
    /// once it has been given it (the recovery key opened secret storage):
    /// the account then keeps it when the device that made it is gone.
    pub async fn publish_identity(&self) -> Result<(), TransportError> {
        let (merged, _) = self.directory_of(&self.user_id).await?;
        let mut record = self.record.lock().await;
        record.directory.ts = merged.ts;
        record.directory.master_key = merged.master_key;
        record.directory.self_signing_key = merged.self_signing_key;
        record.directory.user_signing_key = merged.user_signing_key;
        drop(record);
        self.publish().await
    }

    // ---- our server's API ----------------------------------------------

    fn bearer(&self) -> String {
        format!("Bearer {}", self.config.token)
    }

    /// A request of our server's own API (`/api/<path>`), as us.
    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<reqwest::RequestBuilder, TransportError> {
        let url = format!("{}/api/{path}", self.config.server);
        let url = url::Url::parse_with_params(&url, query).map_err(err)?;
        Ok(self.http.request(method, url).header("authorization", self.bearer()))
    }

    /// The same, with a JSON body.
    fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Value,
    ) -> Result<reqwest::RequestBuilder, TransportError> {
        let request = self.request(method, path, &[])?;
        Ok(request.header("content-type", "application/json").body(body.to_string()))
    }

    async fn finish(
        &self,
        what: &str,
        request: reqwest::RequestBuilder,
    ) -> Result<Value, TransportError> {
        let response = request.send().await.map_err(|e| err(format!("{what}: {e}")))?;
        self.read(what, response).await
    }

    async fn read(&self, what: &str, response: reqwest::Response) -> Result<Value, TransportError> {
        let status = response.status();
        let text = response.text().await.map_err(err)?;
        if !status.is_success() {
            return Err(err(format!("{what}: {status} {text}")));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn put(&self, path: &str, body: String) -> Result<(), TransportError> {
        let request = self.send(reqwest::Method::PUT, path, json!({ "body": body }))?;
        self.finish(path, request).await?;
        Ok(())
    }

    // ---- ActivityPub, client to server ---------------------------------

    /// Where to ask for `url`. Our server may be reached at another address
    /// than the one its documents name (a test rig's, behind a proxy).
    fn local(&self, url: &str) -> String {
        match url.strip_prefix(&self.me.origin) {
            Some(rest) if !self.me.origin.is_empty() => format!("{}{rest}", self.config.server),
            _ => url.to_owned(),
        }
    }

    /// A document of our own server, as us.
    async fn get(&self, url: &str) -> Result<Value, TransportError> {
        let mut url = url.to_owned();
        for _ in 0..4 {
            let request = self
                .http
                .get(self.local(&url))
                .header("authorization", self.bearer())
                .header("accept", ACTIVITY_JSON);
            let response = request.send().await.map_err(|e| err(format!("{url}: {e}")))?;
            let to = response.headers().get("location").and_then(|l| l.to_str().ok());
            match to.filter(|_| response.status().is_redirection()) {
                Some(to) => url = to.to_owned(),
                None => return self.read(&url, response).await,
            }
        }
        Err(err(format!("{url}: too many redirects")))
    }

    /// Any actor or collection: ours directly, another server's through
    /// our server (`proxyUrl`), which signs the request.
    // ponytail: another account of our own server is read directly too,
    // which a server in authorized-fetch mode refuses a token; send those
    // through the proxy when one is met.
    async fn fetch(&self, url: &str) -> Result<Value, TransportError> {
        if url.starts_with(&self.me.origin) {
            return self.get(url).await;
        }
        let body = url::form_urlencoded::Serializer::new(String::new()).append_pair("id", url).finish();
        let request = self
            .http
            .post(self.local(&self.me.proxy))
            .header("authorization", self.bearer())
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body);
        self.finish(url, request).await
    }

    /// POST an activity to our outbox. Our server gives it its id, which is
    /// returned if the answer names it.
    async fn post(&self, activity: Value) -> Result<Option<String>, TransportError> {
        let request = self
            .http
            .post(self.local(&self.me.outbox))
            .header("authorization", self.bearer())
            .header("content-type", ACTIVITY_JSON)
            .body(activity.to_string());
        let response = request.send().await.map_err(|e| err(format!("outbox: {e}")))?;
        let id = response.headers().get("location").and_then(|l| l.to_str().ok()).map(str::to_owned);
        self.read("outbox", response).await?;
        Ok(id)
    }

    /// Our actor, from our server.
    async fn find_me(&mut self) -> Result<(), TransportError> {
        let request = self.request(reqwest::Method::GET, "v1/accounts/verify_credentials", &[])?;
        let account = self.finish("verify_credentials", request).await?;
        let id = account["uri"].as_str().ok_or_else(|| err("our account has no actor"))?;
        self.me.origin = url::Url::parse(id).map_err(err)?.origin().ascii_serialization();
        let actor = self.get(id).await?;
        let named = |value: &Value, what: &str| {
            value.as_str().map(str::to_owned).ok_or_else(|| err(format!("our server has no {what}")))
        };
        self.me.outbox = named(&actor["outbox"], "outbox")?;
        self.me.proxy = named(&actor["endpoints"]["proxyUrl"], "proxyUrl")?;
        self.me.key_packages = named(&actor["keyPackages"], "keyPackages")?;
        let messages = self.get(&named(&actor["messages"], "messages")?).await?;
        self.me.first = named(&messages["first"], "messages")?;
        self.me.seek = named(&messages["seekItem"], "seekItem")?;
        Ok(())
    }

    /// The account our server knows by `q`, a handle or an actor's id: its
    /// handle and its actor's id. Our server resolves it (WebFinger and
    /// all), so the pairing is its word, as a letter's sender is.
    async fn account(&self, q: &str) -> Result<(String, String), TransportError> {
        if let Some(known) = self.accounts.lock().unwrap().get(q) {
            return Ok(known.clone());
        }
        let domain = self.config.acct.rsplit('@').next().unwrap_or_default();
        let found = if q.starts_with(&self.me.origin) {
            // An actor of our own server, which Mastodon's search does not
            // find by id: its own document names it.
            let actor = self.get(q).await?;
            json!({ "acct": actor["preferredUsername"], "uri": actor["id"] })
        } else {
            let query = [("q", q), ("resolve", "true"), ("type", "accounts"), ("limit", "1")];
            let request = self.request(reqwest::Method::GET, "v2/search", &query)?;
            self.finish("search", request).await?["accounts"][0].take()
        };
        let (Some(acct), Some(uri)) = (found["acct"].as_str(), found["uri"].as_str()) else {
            return Err(err(format!("no account {q}")));
        };
        // One of our own server's comes without its domain.
        let acct = if acct.contains('@') { acct.to_owned() } else { format!("{acct}@{domain}") };
        if !acct.eq_ignore_ascii_case(q.trim_start_matches('@')) && uri != q {
            return Err(err(format!("no account {q}")));
        }
        let account = (acct, uri.to_owned());
        let mut accounts = self.accounts.lock().unwrap();
        accounts.insert(account.0.clone(), account.clone());
        accounts.insert(account.1.clone(), account.clone());
        Ok(account)
    }

    /// Every device record of `acct`, by device id.
    async fn device_records(&self, acct: &str) -> Result<Vec<(String, DeviceRecord)>, TransportError> {
        let (_, actor) = self.account(acct).await?;
        let actor = self.fetch(&actor).await?;
        let Some(devices) = actor["portableDevices"].as_str() else { return Ok(Vec::new()) };
        let listed = self.fetch(devices).await?;
        Ok(listed["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                Some((
                    r["deviceId"].as_str()?.to_owned(),
                    serde_json::from_str(r["content"].as_str()?).ok()?,
                ))
            })
            .collect())
    }

    async fn publish(&self) -> Result<(), TransportError> {
        let content = serde_json::to_string(&*self.record.lock().await).map_err(err)?;
        let device = json!({
            "type": ["Object", "Device"],
            "deviceId": self.device_id,
            "mediaType": "application/json",
            "content": content,
        });
        self.post(json!({ "type": "Create", "to": "as:Public", "object": device })).await?;
        Ok(())
    }

    /// Publish our last-resort KeyPackage (`package`, base64) as the draft
    /// has it too: an MLSMessage in a `KeyPackage` object, created and then
    /// added to `keyPackages`; this device's earlier ones are removed.
    /// Nothing of ours reads it (a claim needs the signature beside the
    /// package in our device record): it is there for whoever speaks the
    /// draft.
    async fn publish_key_package(&self, package: &str) -> Result<(), TransportError> {
        use ruma::serde::{Base64, base64::Standard};
        let package = Base64::<Standard, Vec<u8>>::parse(package).map_err(err)?.into_inner();
        // MLSMessage: version mls10, wire format mls_key_package.
        let message = [&[0, 1, 0, 5][..], &package].concat();
        let mut content = Base64::<Standard, _>::new(message).encode();
        content.push_str(&"=".repeat((4 - content.len() % 4) % 4));
        let mut object = json!({
            "type": ["Object", "KeyPackage"],
            "mediaType": "message/mls",
            "encoding": "base64",
            "content": content,
            "generator": { "type": "Application", "name": self.device_id },
        });
        if package.get(2..4) == Some(&[0, 1]) {
            object["ciphersuite"] = json!(SUITE_1);
        }
        let target = &self.me.key_packages;
        let created = self.post(json!({ "type": "Create", "to": "as:Public", "object": object })).await?;
        let Some(id) = created else { return Ok(()) };
        self.post(json!({ "type": "Add", "to": "as:Public", "object": id, "target": target })).await?;
        let listed = self.get(target).await?;
        for old in listed["items"].as_array().into_iter().flatten() {
            let ours = old["generator"]["name"] == self.device_id.as_str();
            if let Some(old) = old["id"].as_str().filter(|old| ours && **old != id) {
                self.post(json!({ "type": "Remove", "object": old, "target": target })).await?;
            }
        }
        Ok(())
    }

    /// Our own device list changed (a homeserver's next sync would say so).
    fn note_own_change(&self) {
        let _ =
            self.inbound.send(Batch { changed: vec![self.user_id.clone()], ..Default::default() });
    }

    /// The merged directory of `user`, and a fingerprint of the records it
    /// came from.
    async fn directory_of(&self, user: &UserId) -> Result<(Directory, String), TransportError> {
        if self.bridge_for(user).is_some() {
            let answer = self.ask_bridge(KEYS_REQUEST, json!({ "user": user })).await?;
            let record: DeviceRecord = serde_json::from_value(answer["record"].clone())
                .map_err(|_| err(format!("the bridge has no keys for {user}")))?;
            let fingerprint = serde_json::to_string(&record.directory).unwrap_or_default();
            return Ok((record.directory, fingerprint));
        }
        let records = self.device_records(&acct_of(user)?).await?;
        let mut directory = Directory::default();
        let mut fingerprint = String::new();
        for (_, record) in records {
            fingerprint.push_str(&serde_json::to_string(&record.directory).unwrap_or_default());
            directory.merge(record.directory);
        }
        Ok((directory, fingerprint))
    }

    // ---- users of other networks, through the bridge -------------------

    /// The bridge to reach `user` through, if they are not an ActivityPub
    /// user.
    fn bridge_for(&self, user: &UserId) -> Option<&str> {
        self.config.bridge.as_deref().filter(|_| user.server_name().as_str() != DOMAIN)
    }

    /// Send `letter` to the account `to`: a `Create` of a `Letter`, to
    /// their actor alone.
    async fn post_letter(&self, to: &str, letter: Value) -> Result<(), TransportError> {
        let (_, actor) = self.account(to).await?;
        let object = json!({
            "type": ["Object", "Letter"],
            "mediaType": "application/json",
            "content": letter.to_string(),
        });
        self.post(json!({ "type": "Create", "to": [actor], "object": object })).await?;
        Ok(())
    }

    /// What the rest of this file calls a letter, `{sender, body}`, from a
    /// `Create` of a `Letter` in our `messages`: the handle of the actor
    /// our server saw deliver it, and the object's content.
    async fn letter_of(&self, activity: &Value) -> Option<Value> {
        let kind = &activity["object"]["type"];
        let is_letter = kind == "Letter" || kind.as_array().is_some_and(|k| k.contains(&json!("Letter")));
        let body = activity["object"]["content"].as_str().filter(|_| is_letter)?;
        let (sender, _) = self.account(activity["actor"].as_str()?).await.ok()?;
        Some(json!({ "sender": sender, "body": body }))
    }

    /// Ask the bridge something in a letter, and wait for the letter it
    /// answers with (which carries our nonce).
    async fn ask_bridge(&self, event_type: &str, mut content: Value) -> Result<Value, TransportError> {
        let bridge = self.config.bridge.as_deref().ok_or_else(|| err("no bridge"))?;
        let nonce = ruma::TransactionId::new().to_string();
        content["nonce"] = json!(nonce);
        let (tx, rx) = oneshot::channel();
        self.asked.lock().unwrap().insert(nonce.clone(), tx);
        let letter = json!({
            "sender": self.user_id, "type": event_type, "device": "*", "content": content,
        });
        let answer = match self.post_letter(bridge, letter).await {
            Ok(()) => matrix_sdk_common::timeout::timeout(rx, BRIDGE_PATIENCE)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or_else(|| err("the bridge did not answer")),
            Err(e) => Err(e),
        };
        self.asked.lock().unwrap().remove(&nonce);
        answer
    }

    /// Whether `letter` is the bridge's answer to a request of ours, which
    /// then has it.
    fn answered(&self, letter: &Value) -> bool {
        let from_bridge = self.config.bridge.as_deref().is_some_and(|bridge| {
            letter["sender"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(bridge))
        });
        let Some(body) = letter["body"].as_str().filter(|_| from_bridge) else { return false };
        let Ok(body) = serde_json::from_str::<Value>(body) else { return false };
        if !matches!(body["type"].as_str(), Some(KEYS | CLAIM)) {
            return false;
        }
        let waiting = body["content"]["nonce"].as_str().and_then(|n| self.asked.lock().unwrap().remove(n));
        if let Some(waiting) = waiting {
            let _ = waiting.send(body["content"].clone());
        }
        true
    }

    // ---- reading -------------------------------------------------------

    fn running(&self) -> bool {
        self.client.get().is_some() && !self.stopped.load(Ordering::SeqCst)
    }

    /// Hold the streaming API's `user` stream open, and say so whenever
    /// anything arrives on it: an event, or the heartbeat every few
    /// seconds, which makes a missed event a short delay. With no stream to
    /// hold, say so every [`POLL`].
    async fn listen(self: Arc<Self>) {
        while self.running() {
            let Ok(request) = self.request(reqwest::Method::GET, "v1/streaming/user", &[]) else {
                return;
            };
            match request.send().await {
                Ok(response) if response.status().is_success() => {
                    let mut chunks = response.bytes_stream();
                    while let Some(Ok(_)) = chunks.next().await {
                        if !self.running() {
                            return;
                        }
                        self.mail.notify_one();
                    }
                }
                Ok(response) => debug!(status = %response.status(), "activitypub: no stream"),
                Err(e) => debug!(error = %e, "activitypub: no stream"),
            }
            sleep(POLL).await;
            self.mail.notify_one();
        }
    }

    /// Look for device changes of the users we know, for as long as we run.
    async fn watch(self: Arc<Self>) {
        loop {
            sleep(WATCH).await;
            if !self.running() {
                return;
            }
            let mut batch = Batch::default();
            let watched: Vec<_> = self.watched.lock().unwrap().keys().cloned().collect();
            for user in watched {
                if let Ok((_, now)) = self.directory_of(&user).await
                    && self.watched.lock().unwrap().insert(user.clone(), now.clone()) != Some(now)
                {
                    batch.changed.push(user);
                }
            }
            if !batch.is_empty() {
                let _ = self.inbound.send(batch);
            }
        }
    }

    /// A page of the activities in our `messages` after the one `cursor`
    /// names, oldest first: `seekItem` leads to the page that holds it and
    /// what came next. With no cursor (or one our server no longer has),
    /// the latest page.
    // ponytail: one page behind the seek; a server whose seek answers with
    // a page that ends at the item needs its `prev` followed.
    async fn letters(&self, cursor: Option<&str>) -> Result<Vec<Value>, TransportError> {
        let mut page = None;
        if let Some(item) = cursor.filter(|c| !c.is_empty()) {
            let seek = url::Url::parse_with_params(&self.me.seek, [("item", item)]).map_err(err)?;
            match self.get(seek.as_str()).await {
                Ok(found) => page = Some(found),
                Err(e) if e.0.contains(" 404 ") => {}
                Err(e) => return Err(e),
            }
        }
        let page = match page {
            Some(page) => page,
            None => self.get(&self.me.first).await?,
        };
        let mut items = page["orderedItems"].as_array().cloned().unwrap_or_default();
        items.reverse();
        if let Some(at) = cursor.and_then(|c| items.iter().position(|i| i["id"] == c)) {
            items.drain(..=at);
        }
        Ok(items)
    }

    async fn run(self: Arc<Self>) {
        let stored = match self.client.get() {
            Some(client) => client.state_store().get_custom_value(STORE_CURSOR).await.ok().flatten(),
            None => return,
        };
        let mut cursor = stored.and_then(|b| String::from_utf8(b).ok());
        while self.running() {
            // A device with no position starts at the end: letters written
            // before it existed are not for it.
            let read = self.letters(cursor.as_deref()).await;
            let fresh = cursor.is_none();
            let mut batch = Batch::default();
            let mut more = false;
            match read {
                Ok(letters) => {
                    more = !fresh && !letters.is_empty();
                    let last = letters.last().and_then(|l| l["id"].as_str()).map(str::to_owned);
                    for activity in letters.iter().filter(|_| !fresh) {
                        let Some(letter) = self.letter_of(activity).await else { continue };
                        if self.answered(&letter) {
                            continue;
                        }
                        if let Some(event) = self.event_of(&letter) {
                            batch.events.push(event);
                        }
                    }
                    if let Some(last) = last.or_else(|| fresh.then(String::new)) {
                        if let Some(client) = self.client.get() {
                            let _ = client
                                .state_store()
                                .set_custom_value_no_read(STORE_CURSOR, last.clone().into_bytes())
                                .await;
                        }
                        cursor = Some(last);
                    }
                }
                Err(e) => warn!(error = %e.0, "activitypub: reading the mailbox failed"),
            }
            if !batch.is_empty() {
                let _ = self.inbound.send(batch);
            }
            // A full page may have another behind it.
            if !more {
                self.mail.notified().await;
            }
        }
    }

    /// The to-device event in a letter of our mailbox, if it is for this
    /// device. Our server vouches for the account that sent it; a letter
    /// claiming another sender is dropped. A bridge speaks for the users of
    /// other networks.
    fn event_of(
        &self,
        letter: &Value,
    ) -> Option<ruma::serde::Raw<ruma::events::AnyToDeviceEvent>> {
        let acct = letter["sender"].as_str()?;
        let sender = user_of_acct(acct)?;
        let letter: Letter = serde_json::from_str(letter["body"].as_str()?).ok()?;
        let relayed = self.config.bridge.as_deref().is_some_and(|b| b.eq_ignore_ascii_case(acct))
            && letter.sender.server_name().as_str() != DOMAIN;
        ((letter.sender == sender || relayed) && letter.is_for(self.device_id.as_str()))
            .then(|| letter.event())
            .flatten()
    }

    /// Process inbound batches in order, off the reading loop.
    async fn pump(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Batch>) {
        while let Some(batch) = rx.recv().await {
            let Some(client) = self.client.get() else { return };
            let (counts, fallback): (BTreeMap<OneTimeKeyAlgorithm, UInt>, _) = {
                let record = self.record.lock().await;
                (record.keys.counts(), record.keys.fallback_algorithms())
            };
            if let Err(error) =
                client.photon().portable_receive(batch.events, batch.changed, counts, fallback).await
            {
                warn!(?error, "activitypub: processing inbound traffic failed");
            }
        }
    }
}

#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
impl Transport for ActivityPubTransport {
    async fn keys_upload(&self, r: &upload_keys::v3::Request) -> Answer {
        let counts = {
            let mut record = self.record.lock().await;
            if let Some(device_keys) = &r.device_keys {
                let value = serde_json::to_value(device_keys).map_err(err)?;
                record.directory.device_keys.insert(self.device_id.clone(), value);
            }
            for (id, key) in &r.one_time_keys {
                let key = serde_json::to_value(key).map_err(err)?;
                record.keys.one_time_keys.insert(id.clone(), key);
            }
            for (id, key) in &r.fallback_keys {
                let key = serde_json::to_value(key).map_err(err)?;
                record.keys.fallback_keys.retain(|k, _| k.algorithm() != id.algorithm());
                record.keys.fallback_keys.insert(id.clone(), key);
            }
            record.keys.counts()
        };
        self.publish().await?;
        for key in r.fallback_keys.values() {
            let key = serde_json::to_value(key).map_err(err)?;
            if let Some(package) = key["key"].as_str()
                && let Err(e) = self.publish_key_package(package).await
            {
                debug!(error = %e.0, "activitypub: KeyPackage not published");
            }
        }
        Ok(json!({ "one_time_key_counts": counts }))
    }

    async fn upload_signing_keys(&self, r: &upload_signing_keys::v3::Request) -> Answer {
        self.record.lock().await.directory.set_cross_signing(r, now_ms());
        self.publish().await?;
        self.note_own_change();
        Ok(json!({}))
    }

    async fn upload_signatures(&self, r: &upload_signatures::v3::Request) -> Answer {
        let signed = serde_json::to_value(&r.signed_keys).map_err(err)?;
        self.record.lock().await.directory.absorb_signatures(&self.user_id, &signed);
        self.publish().await?;
        self.note_own_change();
        Ok(json!({ "failures": {} }))
    }

    /// Global account data is a text per event type that our server keeps
    /// for us alone. What goes there (secret storage, saved rooms) is
    /// encrypted before it gets here.
    async fn account_data_set(&self, r: &set_global_account_data::v3::Request) -> Answer {
        let path = format!("v1/portable/account_data/{}", r.event_type);
        self.put(&path, r.data.json().get().to_owned()).await?;
        Ok(json!({}))
    }

    async fn account_data_get(
        &self,
        r: &get_global_account_data::v3::Request,
    ) -> Result<Option<Value>, TransportError> {
        let path = format!("v1/portable/account_data/{}", r.event_type);
        match self.finish(&path, self.request(reqwest::Method::GET, &path, &[])?).await {
            Ok(record) => {
                Ok(Some(serde_json::from_str(record["body"].as_str().unwrap_or_default()).map_err(err)?))
            }
            Err(e) if e.0.contains(" 404 ") => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn keys_query(&self, r: &get_keys::v3::Request) -> Answer {
        let mut device_keys = Map::new();
        let mut master = Map::new();
        let mut self_signing = Map::new();
        let mut user_signing = Map::new();
        let mut failures = Map::new();
        for (user, wanted) in &r.device_keys {
            let mut directory = match self.directory_of(user).await {
                Ok((directory, fingerprint)) => {
                    // Ourselves too: our other devices come and go.
                    self.watched.lock().unwrap().insert(user.clone(), fingerprint);
                    directory
                }
                Err(e) => {
                    debug!(%user, error = %e.0, "activitypub: no keys");
                    failures.insert(user.server_name().to_string(), json!({}));
                    continue;
                }
            };
            // Ours last: an upload made while the read was in flight (the
            // cross-signing bootstrap, say) must show in the answer.
            if *user == self.user_id {
                directory.merge(self.record.lock().await.directory.clone());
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
            "failures": failures,
        }))
    }

    async fn keys_claim(&self, r: &claim_keys::v3::Request) -> Answer {
        let mut claimed = Map::new();
        for (user, devices) in &r.one_time_keys {
            if self.bridge_for(user).is_some() {
                let mut per_device = Map::new();
                for (device, algorithm) in devices {
                    // The bridge claims from the user's own network, where
                    // a one-time key can be one-time.
                    let request = json!({ "user": user, "device": device, "algorithm": algorithm });
                    match self.ask_bridge(CLAIM_REQUEST, request).await?.get("key") {
                        Some(key) if key.is_object() => {
                            per_device.insert(device.to_string(), key.clone());
                        }
                        _ => debug!(%user, %device, "activitypub: the bridge had no key to claim"),
                    }
                }
                claimed.insert(user.to_string(), Value::Object(per_device));
                continue;
            }
            let records = self.device_records(&acct_of(user)?).await?;
            let mut per_device = Map::new();
            for (device, algorithm) in devices {
                // Fallback keys only: ActivityPub has no way to take a key
                // out of someone else's collection, so a one-time key would
                // not be one-time. `*`: any device's will do, since they
                // all publish for the user's one leaf.
                let key = records
                    .iter()
                    .filter(|(d, _)| device.as_str() == "*" || d == device.as_str())
                    .find_map(|(_, record)| record.keys.claim(algorithm));
                match key {
                    Some((id, key)) => {
                        per_device.insert(device.to_string(), json!({ id.as_str(): key }));
                    }
                    None => debug!(%user, %device, %algorithm, "activitypub: no key to claim"),
                }
            }
            claimed.insert(user.to_string(), Value::Object(per_device));
        }
        Ok(json!({ "one_time_keys": claimed, "failures": {} }))
    }

    async fn send_to_device(&self, r: &send_event_to_device::v3::Request) -> Answer {
        let event_type = r.event_type.to_string();
        for (user, devices) in &r.messages {
            let bridge = self.bridge_for(user);
            let to = match bridge {
                Some(bridge) => bridge.to_owned(),
                None => acct_of(user)?,
            };
            // One letter per distinct content, naming every device it is for.
            let mut groups: Vec<(Vec<String>, Value)> = Vec::new();
            for (target, content) in devices {
                let json: Value = serde_json::from_str(content.json().get()).map_err(err)?;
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
                let letter = Letter {
                    sender: self.user_id.clone(),
                    event_type: event_type.clone(),
                    device: names.join(","),
                    content,
                };
                let mut letter = serde_json::to_value(&letter).map_err(err)?;
                if bridge.is_some() {
                    // Whom the bridge is to pass it on to.
                    letter["recipient"] = json!(user);
                }
                self.post_letter(&to, letter).await?;
            }
        }
        Ok(json!({}))
    }

    async fn display_name(&self) -> Option<String> {
        Some(format!("@{}", self.config.acct.trim_start_matches('@')))
    }

    fn disconnect(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.mail.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_map_to_user_ids_and_back() {
        let user = user_of_acct("@Alice@Example.social:8443").unwrap();
        assert_eq!(user.as_str(), "@alice.example.social/8443:activitypub.invalid");
        assert_eq!(acct_of(&user).unwrap(), "alice@example.social:8443");
        assert!(user_of_acct("alice").is_none());
        assert!(user_of_acct("al.ice@example.social").is_none());
        assert!(acct_of(&UserId::parse("@alice:example.org").unwrap()).is_err());
    }
}
