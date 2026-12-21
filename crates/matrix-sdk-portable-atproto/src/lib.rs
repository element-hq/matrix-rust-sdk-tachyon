//! Hadron over atproto: a user's PDS stands in for the homeserver, with
//! atproto spaces (permissioned data, proposal 0016) as the pipe. Spaces are
//! access-controlled but not encrypted; hadron supplies the encryption.
//!
//! `did:plc:abc` is the Matrix user `@abc:plc.atproto.invalid`.
//!
//! | Homeserver endpoint | atproto |
//! |---|---|
//! | `/keys/upload`, `/keys/signatures/upload`, cross-signing keys | a public record `io.element.portable.device/<DEVICE>` in the user's ordinary repo: the per-device directory item of the other transports, plus the device's key pool |
//! | `/keys/query` | `com.atproto.repo.listRecords` of that collection on the user's PDS, unauthenticated |
//! | `/keys/claim` | the fallback key from the same record |
//! | `/sendToDevice` | a record `io.element.portable.letter` in *our* repo of the *recipient's* inbox space `at://<their did>/space/io.element.portable.inbox/self` (anyone may write, only the owner reads) |
//! | `/sync` to-device | `com.atproto.space.listWriters` on our own inbox space, then `listRepoOps` on each writer's PDS, with a space credential |
//! | `/sync`'s long poll | a long poll of a notify relay ([`AtprotoConfig::notify`]), which our PDS tells of each write to the inbox |
//!
//! Owning the space we read is what makes this simple: the authority learns
//! of every writer, so there is no invite to discover, and only the reader
//! needs a credential. Writers need nothing but their session.
//!
//! Records are JSON strings inside a one-field record: the atproto data
//! model has no floats and gives `$type`/`$bytes` keys a meaning, and what
//! we carry is somebody else's JSON.

#![recursion_limit = "256"]

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use matrix_sdk_common::{executor::spawn, sleep::sleep};
use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};
use ruma::{
    OneTimeKeyAlgorithm, OwnedDeviceId, OwnedUserId, UInt, UserId,
    api::client::{
        config::{get_global_account_data, set_global_account_data},
        keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
        to_device::send_event_to_device,
    },
    serde::{Base64, base64::Standard},
    time::Instant,
    to_device::DeviceIdOrAllDevices,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, warn};

use async_trait::async_trait;
use matrix_sdk::{
    Client, WeakClient,
    photon::portable::{Answer, Batch, Directory, KeyPool, Letter, Transport, TransportError, now_ms},
};

/// The server name of every atproto user's Matrix id.
// ponytail: did:plc only; a did:web needs another spelling (its dots and
// colons do not fit a localpart).
pub const DOMAIN: &str = "plc.atproto.invalid";
const INBOX_TYPE: &str = "io.element.portable.inbox";
const ACCOUNT_TYPE: &str = "io.element.portable.account";
const ACCOUNT_DATA: &str = "io.element.portable.accountData";
const LETTER: &str = "io.element.portable.letter";
const DEVICE: &str = "io.element.portable.device";
/// In a bridge's ordinary repo: a user of another network, as a device
/// record, under their user id less its `@`.
const FOREIGN: &str = "io.element.portable.foreign";
/// In a bridge's ordinary repo: the answer to a claim request, under the
/// request's nonce.
const CLAIM: &str = "io.element.portable.claim";
/// Letters to a bridge that are for the bridge itself.
const KEYS_REQUEST: &str = "io.element.portable.keys_request";
const CLAIM_REQUEST: &str = "io.element.portable.claim_request";
/// How long a bridge has to answer a request, in half seconds.
const BRIDGE_PATIENCE: u32 = 20;
const STORE_CURSOR: &[u8] = b"portable.atproto.cursor";
/// What our proof of identity to a notify relay is good for.
const NOTIFY_SUBSCRIBE: &str = "io.element.portable.notify.subscribe";
/// How often the inbox is read while nothing tells us it changed: there is
/// no relay, or our PDS cannot reach it.
const POLL: Duration = Duration::from_secs(1);
/// How often to look for device changes of the users we know.
// ponytail: polling; these records are public, so Jetstream filtered on the
// collection would tell us at once.
const WATCH: Duration = Duration::from_secs(10);
/// Credentials live for ten minutes; get a new one after eight.
const CREDENTIAL_AGE: Duration = Duration::from_secs(480);

/// The handle a DID document claims, as `@alice.bsky.social`.
// ponytail: not checked the other way (that the handle resolves to the
// DID), as a Bluesky app would; do that if the name is ever trusted.
fn handle_of(doc: &Value) -> Option<String> {
    let known = doc["alsoKnownAs"].as_array()?;
    let handle = known.iter().find_map(|a| a.as_str()?.strip_prefix("at://"))?;
    Some(format!("@{handle}"))
}

/// Where and as whom to connect.
#[derive(Clone, Debug)]
pub struct AtprotoConfig {
    /// Our PDS, `https://pds.example`.
    pub pds: String,
    /// The PLC directory, `https://plc.directory`.
    pub plc: String,
    /// Our DID.
    pub did: String,
    /// A full-access session token of our PDS (an app password's will not
    /// do: space methods refuse it).
    pub access_jwt: String,
    /// The DID of a bridge (`portable-matrix/bridge`), through which users
    /// of other networks are reached; without one there are none.
    pub bridge: Option<String>,
    /// A notify relay (`portable-matrix/bridge` runs one), `https://host`:
    /// our PDS pushes there when our inbox changes and we hold a long poll
    /// on it, for want of a URL of our own to be pushed at. It learns when
    /// our inbox changes, and nothing else; we prove to it that the inbox
    /// is ours. Without one the inbox is polled.
    pub notify: Option<String>,
}

/// `did:plc:abc` as a Matrix user id.
pub fn user_of_did(did: &str) -> Option<OwnedUserId> {
    UserId::parse(format!("@{}:{DOMAIN}", did.strip_prefix("did:plc:")?)).ok()
}

fn did_of(user: &UserId) -> Result<String, TransportError> {
    if user.server_name().as_str() != DOMAIN {
        return Err(TransportError(format!("atproto: {user} is not an atproto user")));
    }
    Ok(format!("did:plc:{}", user.localpart()))
}

fn inbox(did: &str) -> String {
    format!("at://{did}/space/{INBOX_TYPE}/self")
}

fn err(e: impl std::fmt::Display) -> TransportError {
    TransportError(format!("atproto: {e}"))
}

/// What a device publishes of itself.
#[derive(Default, Serialize, Deserialize)]
struct DeviceRecord {
    directory: Directory,
    keys: KeyPool,
}

/// How far we have read: the writer set's revision, and each writer's.
#[derive(Default, Serialize, Deserialize)]
struct Cursor {
    space_rev: Option<String>,
    repos: HashMap<String, String>,
}

/// The atproto transport of a [`Client`].
pub struct AtprotoTransport {
    http: reqwest::Client,
    config: AtprotoConfig,
    token: StdMutex<String>,
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,
    client: WeakClient,
    /// The key our space credentials are bound to.
    key: SigningKey,
    key_did: String,
    credential: Mutex<Option<(String, Instant)>>,
    record: Mutex<DeviceRecord>,
    /// DID to PDS.
    hosts: StdMutex<HashMap<String, String>>,
    /// Users whose keys we asked for, and what their records looked like.
    watched: StdMutex<HashMap<OwnedUserId, String>>,
    /// Our token at the notify relay, and how many updates we have seen.
    relay: StdMutex<Option<(String, u64)>>,
    /// Whether our PDS took the last registration of that token.
    notified: AtomicBool,
    inbound: mpsc::UnboundedSender<Batch>,
    stopped: AtomicBool,
}

impl std::fmt::Debug for AtprotoTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtprotoTransport").field("did", &self.config.did).finish()
    }
}

/// Carry `client`'s hadron traffic over atproto. The session's user id
/// must be [`user_of_did`] of `config.did`. Returns once our keys are
/// published and the crypto queue has been flushed; reads the inbox in the
/// background.
pub async fn connect(
    client: &Client,
    config: AtprotoConfig,
) -> matrix_sdk::Result<Arc<AtprotoTransport>> {
    let user_id = client.user_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    if user_of_did(&config.did).as_ref() != Some(&user_id) {
        return Err(err(format!("{user_id} is not {}", config.did)).into());
    }
    let device_id = client.device_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let key = loop {
        if let Ok(key) = SigningKey::from_slice(&rand::random::<[u8; 32]>()) {
            break key;
        }
    };
    // did:key of a P-256 key: multicodec 0x1200, then the compressed point.
    let mut multikey = vec![0x80, 0x24];
    multikey.extend_from_slice(key.verifying_key().to_encoded_point(true).as_bytes());
    let key_did = format!("did:key:z{}", bs58::encode(multikey).into_string());
    let (inbound, inbound_rx) = mpsc::unbounded_channel();
    let transport = Arc::new(AtprotoTransport {
        http: reqwest::Client::new(),
        token: StdMutex::new(config.access_jwt.clone()),
        config,
        user_id,
        device_id,
        client: client.downgrade(),
        key,
        key_did,
        credential: Mutex::new(None),
        record: Mutex::new(DeviceRecord::default()),
        hosts: StdMutex::new(HashMap::new()),
        watched: StdMutex::new(HashMap::new()),
        relay: StdMutex::new(None),
        notified: AtomicBool::new(false),
        inbound,
        stopped: AtomicBool::new(false),
    });
    transport
        .hosts
        .lock()
        .unwrap()
        .insert(transport.config.did.clone(), transport.config.pds.clone());
    // Our record from the last run, if any.
    if let Some((_, record)) = transport
        .device_records(&transport.config.did)
        .await?
        .into_iter()
        .find(|(device, _)| *device == transport.device_id.as_str())
    {
        *transport.record.lock().await = record;
    }
    // Our inbox: anyone may write to it, nobody else reads it. Our
    // account data: ours alone.
    for (space_type, policy) in [
        (INBOX_TYPE, json!({ "$type": "com.atproto.memberspace.policy", "publicWrite": true })),
        (ACCOUNT_TYPE, json!({ "$type": "com.atproto.personalspace.policy" })),
    ] {
        let created = transport
            .post(
                "com.atproto.space.createSpace",
                json!({ "spaceType": space_type, "skey": "self", "policy": policy }),
            )
            .await;
        if let Err(e) = created
            && !e.0.contains("SpaceAlreadyExists")
        {
            return Err(e.into());
        }
    }
    spawn(transport.clone().pump(inbound_rx));
    client.photon().connect_portable(transport.clone()).await?;
    spawn(transport.clone().watch());
    spawn(transport.clone().run());
    Ok(transport)
}

/// The atproto transport a client was connected with ([`of`]).
#[derive(Debug)]
pub struct Connected(Arc<dyn Transport>);

impl std::ops::Deref for Connected {
    type Target = AtprotoTransport;

    fn deref(&self) -> &AtprotoTransport {
        let any: &dyn std::any::Any = &*self.0;
        any.downcast_ref().expect("checked by `of`")
    }
}

/// The atproto transport `client` was connected with, if any.
pub fn of(client: &Client) -> Option<Connected> {
    let transport = client.photon().portable()?;
    let any: &dyn std::any::Any = &*transport;
    any.is::<AtprotoTransport>().then(|| Connected(transport))
}

impl AtprotoTransport {
    /// Publish the account's cross-signing identity from this device too,
    /// once it has been given it (the recovery key opened secret storage):
    /// the account then keeps it when the device that made it is gone.
    pub async fn publish_identity(&self) -> Result<(), TransportError> {
        let t = self;
        let (merged, _) = t.directory_of(&t.user_id).await?;
        let mut record = t.record.lock().await;
        record.directory.ts = merged.ts;
        record.directory.master_key = merged.master_key;
        record.directory.self_signing_key = merged.self_signing_key;
        record.directory.user_signing_key = merged.user_signing_key;
        drop(record);
        t.publish().await
    }

    /// Whether our PDS tells the notify relay of changes to our inbox; if
    /// not, the inbox is polled.
    pub fn is_pushed(&self) -> bool {
        self.notified.load(Ordering::SeqCst)
    }

    /// A fresh session token (they expire within
    /// hours; whoever owns the atproto session refreshes it).
    pub fn set_token(&self, access_jwt: String) {
        *self.token.lock().unwrap() = access_jwt;
    }

    // ---- XRPC ----------------------------------------------------------

    async fn finish(
        &self,
        nsid: &str,
        request: reqwest::RequestBuilder,
    ) -> Result<Value, TransportError> {
        let response = request.send().await.map_err(|e| err(format!("{nsid}: {e}")))?;
        let status = response.status();
        let text = response.text().await.map_err(err)?;
        if !status.is_success() {
            return Err(err(format!("{nsid}: {status} {text}")));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// `host/xrpc/nsid?query`.
    fn url(host: &str, nsid: &str, query: &[(&str, &str)]) -> Result<url::Url, TransportError> {
        url::Url::parse_with_params(&format!("{host}/xrpc/{nsid}"), query).map_err(err)
    }

    fn json(request: reqwest::RequestBuilder, body: &Value) -> reqwest::RequestBuilder {
        request.header("content-type", "application/json").body(body.to_string())
    }

    fn bearer(&self) -> String {
        format!("Bearer {}", self.token.lock().unwrap())
    }

    /// A procedure on our PDS, as us.
    async fn post(&self, nsid: &str, body: Value) -> Result<Value, TransportError> {
        let url = Self::url(&self.config.pds, nsid, &[])?;
        let request = self.http.post(url).header("authorization", self.bearer());
        self.finish(nsid, Self::json(request, &body)).await
    }

    /// The PDS of `did`, from its DID document.
    async fn host(&self, did: &str) -> Result<String, TransportError> {
        if let Some(host) = self.hosts.lock().unwrap().get(did) {
            return Ok(host.clone());
        }
        let doc = self.finish("plc", self.http.get(format!("{}/{did}", self.config.plc))).await?;
        let host = doc["service"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["id"].as_str().is_some_and(|id| id.ends_with("#atproto_pds")))
            .and_then(|s| s["serviceEndpoint"].as_str())
            .ok_or_else(|| err(format!("{did} has no PDS")))?
            .trim_end_matches('/')
            .to_owned();
        self.hosts.lock().unwrap().insert(did.to_owned(), host.clone());
        Ok(host)
    }

    /// A credential for our own inbox space, from our PDS (which is both
    /// our repo host and the space's authority).
    async fn credential(&self) -> Result<String, TransportError> {
        let mut cached = self.credential.lock().await;
        if let Some((credential, since)) = &*cached
            && since.elapsed() < CREDENTIAL_AGE
        {
            return Ok(credential.clone());
        }
        let space = inbox(&self.config.did);
        let nsid = "com.atproto.space.getDelegationToken";
        let url = Self::url(&self.config.pds, nsid, &[("space", &space)])?;
        let request = self.http.get(url).header("authorization", self.bearer());
        let token = self.finish(nsid, request).await?;
        let nsid = "com.atproto.space.authorizeSpaceSync";
        let url = Self::url(&self.config.pds, nsid, &[])?;
        let mut body = json!({
            "space": space,
            "credentialKey": self.key_did,
            "delegationToken": token["token"],
        });
        // Each authorization renews the registration, which otherwise
        // lapses with the credential.
        let relay = self.relay.lock().unwrap().clone();
        if let (Some(endpoint), Some((token, _))) = (&self.config.notify, relay) {
            body["notify"] = json!({ "endpoint": endpoint.trim_end_matches('/'), "token": token });
        }
        let authorize =
            |body: &Value| self.finish(nsid, Self::json(self.http.post(url.clone()), body));
        let granted = match authorize(&body).await {
            Err(e) if e.0.contains("RegistrationNotConfirmed") => {
                warn!("atproto: our PDS cannot reach the notify relay: polling");
                self.notified.store(false, Ordering::SeqCst);
                body.as_object_mut().map(|b| b.remove("notify"));
                authorize(&body).await?
            }
            granted => {
                self.notified.store(body.get("notify").is_some(), Ordering::SeqCst);
                granted?
            }
        };
        let credential =
            granted["credential"].as_str().ok_or_else(|| err("no credential"))?.to_owned();
        *cached = Some((credential.clone(), Instant::now()));
        Ok(credential)
    }

    /// A query on `host` with our space credential, the request signed by
    /// the key the credential is bound to (RFC 9421), so a host cannot
    /// replay the credential elsewhere.
    async fn signed_get(
        &self,
        host: &str,
        nsid: &str,
        query: &[(&str, &str)],
        audience: &str,
    ) -> Result<Value, TransportError> {
        let authorization = format!("Atproto-Space-Credential {}", self.credential().await?);
        let params = r#"("authorization" "atproto-space-audience");tag="atproto-space-credential""#;
        let base = format!(
            "\"authorization\": {authorization}\n\"atproto-space-audience\": {audience}\n\"@signature-params\": {params}"
        );
        let signature: Signature = self.key.sign(base.as_bytes());
        let signature = Base64::<Standard, _>::new(signature.to_bytes().to_vec()).encode();
        // The host insists we ask for a MAC over the commit, keyed by an
        // HPKE encapsulation against its KEM key. We do not check it (Olm
        // and the DAG's signatures are what bind a letter to its sender),
        // so any P-256 point will do for the encapsulation.
        // ponytail: verify the MAC if a PDS withholding or reordering
        // letters ever matters more than it does for to-device traffic.
        let mac = format!(
            r#"mac=("atproto-space-commit";sf);keyid="{}";tag="atproto-space-commit""#,
            self.key_did
        );
        let request = self
            .http
            .get(Self::url(host, nsid, query)?)
            .header("authorization", authorization)
            .header("atproto-space-audience", audience)
            .header("signature-input", format!("sig={params}"))
            .header("signature", format!("sig=:{signature}:"))
            .header("accept-signature", mac);
        let result = self.finish(nsid, request).await;
        if result.as_ref().is_err_and(|e| e.0.contains(" 401 ")) {
            // Revoked or expired early: the next call gets a new one.
            *self.credential.lock().await = None;
        }
        result
    }

    // ---- the device record ---------------------------------------------

    /// Every device record of `did`, by device id.
    async fn device_records(&self, did: &str) -> Result<Vec<(String, DeviceRecord)>, TransportError> {
        let nsid = "com.atproto.repo.listRecords";
        let query = [("repo", did), ("collection", DEVICE), ("limit", "100")];
        let url = Self::url(&self.host(did).await?, nsid, &query)?;
        let listed = match self.finish(nsid, self.http.get(url)).await {
            Ok(listed) => listed,
            // An account that has never published anything here.
            Err(e) if e.0.contains(" 400 ") => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        Ok(listed["records"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let device = r["uri"].as_str()?.rsplit('/').next()?.to_owned();
                Some((device, serde_json::from_str(r["value"]["body"].as_str()?).ok()?))
            })
            .collect())
    }

    async fn publish(&self) -> Result<(), TransportError> {
        let body = serde_json::to_string(&*self.record.lock().await).map_err(err)?;
        self.post(
            "com.atproto.repo.putRecord",
            json!({
                "repo": self.config.did,
                "collection": DEVICE,
                "rkey": self.device_id,
                "record": { "$type": DEVICE, "body": body },
            }),
        )
        .await?;
        Ok(())
    }

    /// Our own device list changed (a homeserver's next sync would say so).
    fn note_own_change(&self) {
        let _ =
            self.inbound.send(Batch { changed: vec![self.user_id.clone()], ..Default::default() });
    }

    // ---- the endpoints -------------------------------------------------

    fn account_space(&self) -> String {
        format!("at://{}/space/{ACCOUNT_TYPE}/self", self.config.did)
    }

    /// The merged directory of `user`, and a fingerprint of the records it
    /// came from.
    async fn directory_of(&self, user: &UserId) -> Result<(Directory, String), TransportError> {
        if let Some(bridge) = self.bridge_for(user) {
            let record = self.foreign_record(bridge, user).await?;
            let fingerprint = serde_json::to_string(&record.directory).unwrap_or_default();
            return Ok((record.directory, fingerprint));
        }
        let records = self.device_records(&did_of(user)?).await?;
        let mut directory = Directory::default();
        let mut fingerprint = String::new();
        for (_, record) in records {
            fingerprint.push_str(&serde_json::to_string(&record.directory).unwrap_or_default());
            directory.merge(record.directory);
        }
        Ok((directory, fingerprint))
    }

    /// Write `letter` to an inbox space; `recipient` names who a letter in
    /// a bridge's inbox is to be passed on to.
    async fn post_letter(
        &self,
        space: &str,
        letter: &Letter,
        recipient: Option<&UserId>,
    ) -> Result<(), TransportError> {
        let mut body = serde_json::to_value(letter).map_err(err)?;
        if let Some(recipient) = recipient {
            body["recipient"] = json!(recipient);
        }
        // ponytail: letters stay in our repo for good; delete those older
        // than the recipient could still want, as MAM expires.
        self.post(
            "com.atproto.space.createRecord",
            json!({
                "space": space,
                "repo": self.config.did,
                "collection": LETTER,
                "record": { "$type": LETTER, "body": body.to_string() },
            }),
        )
        .await?;
        Ok(())
    }

    // ---- users of other networks, through the bridge -------------------

    /// The bridge to reach `user` through, if they are not an atproto user.
    fn bridge_for(&self, user: &UserId) -> Option<&str> {
        self.config.bridge.as_deref().filter(|_| user.server_name().as_str() != DOMAIN)
    }

    /// A letter for the bridge itself.
    async fn ask_bridge(
        &self,
        bridge: &str,
        event_type: &str,
        recipient: Option<&UserId>,
        content: Value,
    ) -> Result<(), TransportError> {
        let letter = Letter {
            sender: self.user_id.clone(),
            event_type: event_type.to_owned(),
            device: "*".to_owned(),
            content,
        };
        self.post_letter(&inbox(bridge), &letter, recipient).await
    }

    /// A record the bridge published in its ordinary repo, parsed.
    async fn bridge_record<T: serde::de::DeserializeOwned>(
        &self,
        bridge: &str,
        collection: &str,
        rkey: &str,
    ) -> Option<T> {
        let nsid = "com.atproto.repo.getRecord";
        let query = [("repo", bridge), ("collection", collection), ("rkey", rkey)];
        let url = Self::url(&self.host(bridge).await.ok()?, nsid, &query).ok()?;
        let record = self.finish(nsid, self.http.get(url)).await.ok()?;
        serde_json::from_str(record["value"]["body"].as_str()?).ok()
    }

    /// [`Self::bridge_record`], giving the bridge time to write it.
    async fn await_bridge_record<T: serde::de::DeserializeOwned>(
        &self,
        bridge: &str,
        collection: &str,
        rkey: &str,
    ) -> Option<T> {
        for _ in 0..BRIDGE_PATIENCE {
            if let Some(found) = self.bridge_record(bridge, collection, rkey).await {
                return Some(found);
            }
            sleep(Duration::from_millis(500)).await;
        }
        None
    }

    /// What the bridge publishes of a user of another network, asking it to
    /// if it has not yet.
    async fn foreign_record(&self, bridge: &str, user: &UserId) -> Result<DeviceRecord, TransportError> {
        // A record key cannot hold `=`, `/` or `+`, which a user id can
        // (an ActivityPub user's has `=`); `~` is in no user id.
        let rkey = user.as_str()[1..].replace('=', "~e").replace('/', "~s").replace('+', "~p");
        let rkey = rkey.as_str();
        if let Some(record) = self.bridge_record(bridge, FOREIGN, rkey).await {
            return Ok(record);
        }
        self.ask_bridge(bridge, KEYS_REQUEST, None, json!({ "user": user })).await?;
        self.await_bridge_record(bridge, FOREIGN, rkey)
            .await
            .ok_or_else(|| err(format!("the bridge does not know {user}")))
    }

    // ---- reading -------------------------------------------------------

    /// Return when the inbox is worth reading again: the relay says it
    /// changed, or enough time has passed (a host notifies best-effort, so
    /// the relay's own timeout is our fallback poll).
    async fn wait(&self) {
        let Some(relay) = self.config.notify.as_deref().map(|r| r.trim_end_matches('/')) else {
            return sleep(POLL).await;
        };
        let subscribed = self.relay.lock().unwrap().clone();
        let Some((token, seq)) = subscribed else {
            let subscribed = self.subscribe(relay).await;
            match subscribed.as_ref().map(|v| v["token"].as_str()) {
                Ok(Some(token)) => {
                    *self.relay.lock().unwrap() = Some((token.to_owned(), 0));
                    // The next read asks for a credential, which registers
                    // the token; what is written from then on moves `seq`.
                    *self.credential.lock().await = None;
                    return;
                }
                _ => debug!(?subscribed, "atproto: no notify relay at {relay}: polling"),
            }
            return sleep(POLL).await;
        };
        if !self.notified.load(Ordering::SeqCst) {
            return sleep(POLL).await;
        }
        // ponytail: no timeout of ours (reqwest has none on wasm); a relay
        // that accepts and never answers stalls us until the connection dies.
        let url = format!("{relay}/wait?token={token}&since={seq}");
        match self.finish("notify relay", self.http.get(url)).await {
            Ok(answer) => {
                if let Some(seq) = answer["seq"].as_u64() {
                    *self.relay.lock().unwrap() = Some((token, seq));
                }
            }
            Err(e) => {
                if e.0.contains(" 404 ") {
                    // The relay forgot us (it restarted, say): subscribe anew.
                    *self.relay.lock().unwrap() = None;
                }
                sleep(POLL).await;
            }
        }
    }

    /// Ask `relay` for a token for our inbox, proving the inbox is ours with
    /// a service auth JWT from our PDS, addressed to the relay.
    async fn subscribe(&self, relay: &str) -> Result<Value, TransportError> {
        // The relay's name in a JWT: `did:web` of its host (and port).
        let url = url::Url::parse(relay).map_err(err)?;
        let mut audience = format!("did:web:{}", url.host_str().unwrap_or_default());
        if let Some(port) = url.port() {
            audience.push_str(&format!("%3A{port}"));
        }
        let nsid = "com.atproto.server.getServiceAuth";
        let query = [("aud", audience.as_str()), ("lxm", NOTIFY_SUBSCRIBE)];
        let request = self
            .http
            .get(Self::url(&self.config.pds, nsid, &query)?)
            .header("authorization", self.bearer());
        let proof = self.finish(nsid, request).await?;
        let proof = proof["token"].as_str().ok_or_else(|| err("no service auth"))?;
        let space = inbox(&self.config.did);
        let url = url::Url::parse_with_params(&format!("{relay}/subscribe"), [("space", &space)])
            .map_err(err)?;
        let request = self.http.post(url).header("authorization", format!("Bearer {proof}"));
        self.finish("notify relay", request).await
    }

    /// Look for device changes of the users we know, for as long as we run.
    async fn watch(self: Arc<Self>) {
        loop {
            sleep(WATCH).await;
            if self.client.get().is_none() || self.stopped.load(Ordering::SeqCst) {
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

    async fn run(self: Arc<Self>) {
        let stored = match self.client.get() {
            Some(client) => {
                client.state_store().get_custom_value(STORE_CURSOR).await.ok().flatten()
            }
            None => return,
        };
        // A device with no position starts at the end: letters written
        // before it existed are not for it.
        let mut fresh = stored.is_none();
        let mut cursor: Cursor =
            stored.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        loop {
            if self.client.get().is_none() || self.stopped.load(Ordering::SeqCst) {
                return;
            }
            let mut batch = Batch::default();
            match self.read_inbox(&mut cursor, fresh, &mut batch).await {
                Ok(moved) => {
                    fresh = false;
                    if moved
                        && let Some(client) = self.client.get()
                        && let Ok(bytes) = serde_json::to_vec(&cursor)
                    {
                        let _ = client
                            .state_store()
                            .set_custom_value_no_read(STORE_CURSOR, bytes)
                            .await;
                    }
                }
                Err(e) => warn!(error = %e.0, "atproto: reading the inbox failed"),
            }
            if !batch.is_empty() {
                let _ = self.inbound.send(batch);
            }
            self.wait().await;
        }
    }

    /// Read what was written to our inbox since `cursor`; true if it moved.
    async fn read_inbox(
        &self,
        cursor: &mut Cursor,
        fresh: bool,
        batch: &mut Batch,
    ) -> Result<bool, TransportError> {
        let space = inbox(&self.config.did);
        let mut query = vec![("space", space.as_str()), ("limit", "1000")];
        let since = cursor.space_rev.clone();
        if let Some(since) = &since {
            query.push(("cursor", since));
        }
        // ponytail: one page; an inbox gaining more than 1000 writers
        // between two reads catches up over the following ones.
        let writers = self
            .signed_get(&self.config.pds, "com.atproto.space.listWriters", &query, &self.config.did)
            .await?;
        let mut moved = false;
        for writer in writers["repos"].as_array().into_iter().flatten() {
            let (Some(repo), Some(space_rev)) =
                (writer["repo"].as_str(), writer["spaceRev"].as_str())
            else {
                continue;
            };
            moved = true;
            cursor.space_rev = Some(space_rev.to_owned());
            let Some(repo_rev) = writer["repoRev"].as_str() else { continue };
            if fresh {
                cursor.repos.insert(repo.to_owned(), repo_rev.to_owned());
                continue;
            }
            if let Err(e) = self.read_repo(&space, repo, cursor, batch).await {
                warn!(repo, error = %e.0, "atproto: reading a writer failed");
            }
        }
        Ok(moved)
    }

    /// The letters `repo` wrote to our inbox since we last read it.
    async fn read_repo(
        &self,
        space: &str,
        repo: &str,
        cursor: &mut Cursor,
        batch: &mut Batch,
    ) -> Result<(), TransportError> {
        let host = self.host(repo).await?;
        let sender = user_of_did(repo);
        let mut page: Option<String> = None;
        loop {
            let mut query = vec![("space", space), ("repo", repo), ("limit", "1000")];
            let since = cursor.repos.get(repo).cloned();
            if let Some(since) = &since {
                query.push(("since", since));
            }
            if let Some(page) = &page {
                query.push(("cursor", page));
            }
            let ops = self.signed_get(&host, "com.atproto.space.listRepoOps", &query, repo).await?;
            for op in ops["ops"].as_array().into_iter().flatten() {
                let Some(letter) = op["value"]["body"]
                    .as_str()
                    .filter(|_| op["collection"] == LETTER)
                    .and_then(|body| serde_json::from_str::<Letter>(body).ok())
                else {
                    continue;
                };
                // The PDS vouches for whose repo this is; a letter claiming
                // another sender is dropped.
                // A bridge speaks for the users of other networks.
                let relayed = self.config.bridge.as_deref() == Some(repo)
                    && letter.sender.server_name().as_str() != DOMAIN;
                if (Some(&letter.sender) == sender.as_ref() || relayed)
                    && letter.is_for(self.device_id.as_str())
                    && let Some(event) = letter.event()
                {
                    batch.events.push(event);
                }
            }
            page = ops["cursor"].as_str().map(str::to_owned);
            if page.is_none() {
                if let Some(rev) = ops["commit"]["rev"].as_str() {
                    cursor.repos.insert(repo.to_owned(), rev.to_owned());
                }
                return Ok(());
            }
        }
    }

    fn fallback_algorithms(record: &DeviceRecord) -> Vec<OneTimeKeyAlgorithm> {
        record.keys.fallback_algorithms()
    }

    /// Process inbound batches in order, off the reading loop.
    async fn pump(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Batch>) {
        while let Some(batch) = rx.recv().await {
            let Some(client) = self.client.get() else { return };
            let (counts, fallback): (BTreeMap<OneTimeKeyAlgorithm, UInt>, _) = {
                let record = self.record.lock().await;
                (record.keys.counts(), Self::fallback_algorithms(&record))
            };
            if let Err(error) =
                client.photon().portable_receive(batch.events, batch.changed, counts, fallback).await
            {
                warn!(?error, "atproto: processing inbound traffic failed");
            }
        }
    }
}

#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
impl Transport for AtprotoTransport {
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
        Ok(json!({ "one_time_key_counts": counts }))
    }

    async fn upload_signing_keys(
        &self,
        r: &upload_signing_keys::v3::Request,
    ) -> Answer {
        self.record.lock().await.directory.set_cross_signing(r, now_ms());
        self.publish().await?;
        self.note_own_change();
        Ok(json!({}))
    }

    async fn upload_signatures(
        &self,
        r: &upload_signatures::v3::Request,
    ) -> Answer {
        let signed = serde_json::to_value(&r.signed_keys).map_err(err)?;
        self.record.lock().await.directory.absorb_signatures(&self.user_id, &signed);
        self.publish().await?;
        self.note_own_change();
        Ok(json!({ "failures": {} }))
    }

    /// Global account data is a record per event type in a space of our
    /// own. What goes there (secret storage) is encrypted before it gets
    /// here.
    async fn account_data_set(
        &self,
        r: &set_global_account_data::v3::Request,
    ) -> Answer {
        self.post(
            "com.atproto.space.putRecord",
            json!({
                "space": self.account_space(),
                "repo": self.config.did,
                "collection": ACCOUNT_DATA,
                "rkey": r.event_type.to_string(),
                "record": { "$type": ACCOUNT_DATA, "body": r.data.json().get() },
            }),
        )
        .await?;
        Ok(json!({}))
    }

    async fn account_data_get(
        &self,
        r: &get_global_account_data::v3::Request,
    ) -> Result<Option<Value>, TransportError> {
        let nsid = "com.atproto.space.getRecord";
        let url = Self::url(
            &self.config.pds,
            nsid,
            &[
                ("space", &self.account_space()),
                ("repo", &self.config.did),
                ("collection", ACCOUNT_DATA),
                ("rkey", &r.event_type.to_string()),
            ],
        )?;
        let request = self.http.get(url).header("authorization", self.bearer());
        match self.finish(nsid, request).await {
            Ok(record) => {
                let body = record["value"]["body"].as_str().unwrap_or_default();
                Ok(Some(serde_json::from_str(body).map_err(err)?))
            }
            Err(e) if e.0.contains("RecordNotFound") => Ok(None),
            Err(e) => Err(e.into()),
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
                    debug!(%user, error = %e.0, "atproto: no keys");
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
            if let Some(bridge) = self.bridge_for(user) {
                let mut per_device = Map::new();
                for (device, algorithm) in devices {
                    // The bridge claims from the user's own network, where
                    // a one-time key can be one-time.
                    let nonce = ruma::TransactionId::new().to_string();
                    let request = json!({
                        "user": user, "device": device, "algorithm": algorithm, "nonce": nonce,
                    });
                    self.ask_bridge(bridge, CLAIM_REQUEST, None, request).await?;
                    match self.await_bridge_record(bridge, CLAIM, &nonce).await {
                        Some(key) => {
                            per_device.insert(device.to_string(), key);
                        }
                        None => debug!(%user, %device, "atproto: the bridge had no key to claim"),
                    }
                }
                claimed.insert(user.to_string(), Value::Object(per_device));
                continue;
            }
            let records = self.device_records(&did_of(user)?).await?;
            let mut per_device = Map::new();
            for (device, algorithm) in devices {
                // Fallback keys only: nobody can take a key out of someone
                // else's repo, so a one-time key would not be one-time.
                // `*`: any device's will do, since they all publish for
                // the user's one leaf.
                let key = records
                    .iter()
                    .filter(|(d, _)| device.as_str() == "*" || d == device.as_str())
                    .find_map(|(_, record)| record.keys.claim(algorithm));
                match key {
                    Some((id, key)) => {
                        per_device.insert(device.to_string(), json!({ id.as_str(): key }));
                    }
                    None => debug!(%user, %device, %algorithm, "atproto: no key to claim"),
                }
            }
            claimed.insert(user.to_string(), Value::Object(per_device));
        }
        Ok(json!({ "one_time_keys": claimed, "failures": {} }))
    }

    async fn send_to_device(
        &self,
        r: &send_event_to_device::v3::Request,
    ) -> Answer {
        let event_type = r.event_type.to_string();
        for (user, devices) in &r.messages {
            let bridge = self.bridge_for(user);
            let space = match bridge {
                Some(bridge) => inbox(bridge),
                None => inbox(&did_of(user)?),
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
                self.post_letter(&space, &letter, bridge.map(|_| user.as_ref())).await?;
            }
        }
        Ok(json!({}))
    }

    async fn display_name(&self) -> Option<String> {
        let url = format!("{}/{}", self.config.plc, self.config.did);
        handle_of(&self.finish("plc", self.http.get(url)).await.ok()?)
    }

    fn disconnect(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}
