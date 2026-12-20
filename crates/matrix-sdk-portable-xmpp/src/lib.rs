//! Hadron over XMPP: an XMPP server stands in for the homeserver, with PEP
//! (personal pubsub) holding what a homeserver would store and plain
//! messages, archived by MAM, carrying to-device events.
//!
//! The mapping, with a JID `alice@host` being
//! the Matrix user `@alice:host` and the device id the XMPP resource:
//!
//! | Homeserver endpoint | XMPP |
//! |---|---|
//! | `/keys/upload` device keys, `/keys/signatures/upload`, cross-signing keys | PEP node [`NODE_DIRECTORY`], one item per device: the device keys and cross-signing keys that device knows, kept by the publisher and republished on every change; a reader merges the items (a homeserver merges uploads the same way) |
//! | `/keys/upload` one-time and fallback keys | PEP node [`NODE_KEYS`], one item per device: the device's pool |
//! | `/keys/query` | fetch the directory item of each user |
//! | `/keys/claim` | fetch the device's pool and take its fallback key (nothing can consume a one-time key from someone else's node, so claims never use them); a claim for device `*` (a KeyPackage of the user's one leaf) takes from whichever device has one |
//! | account data | PEP node [`NODE_ACCOUNT`], one item per type, private to the account (XEP-0223: access model `whitelist`) |
//! | `/sendToDevice` | one `<message type="chat">` per recipient user with a `<pm>` payload naming the event type and the target device(s), stored by MAM |
//! | `/sync` to-device | live messages plus a MAM catch-up from the last archive id on every connect |
//!
//! The key nodes are published with `pubsub#access_model` open so that
//! anyone may read them, as OMEMO does. Each device's own node items are
//! the complete published set, so a reconnect republishes them
//! idempotently. Account data (secret storage, the saved rooms) is sealed
//! before it gets here; the server sees its types and sizes.
//!
//! Needs of the server: a WebSocket (RFC 7395), SASL PLAIN, PEP with
//! persistent multi-item nodes and publish-options, MAM archiving every
//! message, carbons.
// ponytail: a claim for `*` takes the first device item that has a key. An
// item left by a device that is gone may hold a KeyPackage of a leaf key
// since replaced, and the invite made with it is refused. Delete a
// device's items when it is removed if that bites.

#![recursion_limit = "256"]

mod socket;

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    str::FromStr,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use matrix_sdk_common::{executor::spawn, sleep::sleep, timeout::timeout};
use minidom::{Element, ElementBuilder, rxml::NcName};
use ruma::{
    OwnedUserId, TransactionId, UserId,
    api::client::{
        config::{get_global_account_data, set_global_account_data},
        keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
        to_device::send_event_to_device,
    },
    events::AnyToDeviceEvent,
    serde::{Base64, Raw},
    to_device::DeviceIdOrAllDevices,
};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, mpsc, oneshot};
use tracing::{debug, info, instrument, warn};

use async_trait::async_trait;
use matrix_sdk::{
    Client, WeakClient,
    photon::portable::{
        Answer, Directory, KeyPool, Transport, TransportError, TransportError as XmppError,
    },
};

/// Our payload namespace.
pub const NS: &str = "urn:xmpp:portable-matrix:0";
/// The PEP node holding a user's device directory.
pub const NODE_DIRECTORY: &str = "urn:xmpp:portable-matrix:0:directory";
/// The PEP node holding each device's one-time and fallback keys.
pub const NODE_KEYS: &str = "urn:xmpp:portable-matrix:0:keys";
/// The private PEP node holding the user's account data.
pub const NODE_ACCOUNT: &str = "urn:xmpp:portable-matrix:0:account";

const NS_CLIENT: &str = "jabber:client";
const NS_FRAMING: &str = "urn:ietf:params:xml:ns:xmpp-framing";
const NS_STREAMS: &str = "http://etherx.jabber.org/streams";
const NS_SASL: &str = "urn:ietf:params:xml:ns:xmpp-sasl";
const NS_BIND: &str = "urn:ietf:params:xml:ns:xmpp-bind";
const NS_PUBSUB: &str = "http://jabber.org/protocol/pubsub";
const NS_PUBSUB_EVENT: &str = "http://jabber.org/protocol/pubsub#event";
const NS_PUBSUB_OPTIONS: &str = "http://jabber.org/protocol/pubsub#publish-options";
const NS_DATA: &str = "jabber:x:data";
const NS_CARBONS: &str = "urn:xmpp:carbons:2";
const NS_FORWARD: &str = "urn:xmpp:forward:0";
const NS_MAM: &str = "urn:xmpp:mam:2";
const NS_RSM: &str = "http://jabber.org/protocol/rsm";
const NS_HINTS: &str = "urn:xmpp:hints";
const NS_SID: &str = "urn:xmpp:sid:0";

/// What the socket layer reports when the connection closes.
pub(crate) const CLOSE_FRAME: &str = "<close xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\"/>";

const IQ_TIMEOUT: Duration = Duration::from_secs(20);
/// How long `connect_xmpp` waits for the first session to be up.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const MAM_PAGE: usize = 100;
/// Stanza ids remembered for de-duplication (live delivery and MAM overlap).
const SEEN: usize = 2048;
const STORE_DIRECTORY: &[u8] = b"portable.xmpp.directory";
const STORE_KEYS: &[u8] = b"portable.xmpp.keys";
const STORE_ARCHIVE: &[u8] = b"portable.xmpp.archive";

/// Inbound traffic of one read of the stream, handed to the processing
/// task.
#[derive(Default)]
struct Batch {
    events: Vec<Raw<AnyToDeviceEvent>>,
    changed: Vec<OwnedUserId>,
    /// The archive id of the last message in it.
    archive: Option<String>,
    /// Whether to send what the crypto stack has queued, even with nothing
    /// received.
    flush: bool,
}

impl Batch {
    fn is_empty(&self) -> bool {
        self.events.is_empty() && self.changed.is_empty() && self.archive.is_none() && !self.flush
    }
}

/// The XMPP transport of a [`Client`].
pub struct XmppTransport {
    ws_url: String,
    local: String,
    domain: String,
    password: String,
    resource: String,
    user_id: OwnedUserId,
    client: WeakClient,
    /// The writer of the current connection.
    link: StdMutex<Option<socket::Outgoing>>,
    /// Outstanding IQs by id.
    iqs: StdMutex<HashMap<String, oneshot::Sender<Element>>>,
    directory: Mutex<Directory>,
    keys: Mutex<KeyPool>,
    seen: StdMutex<VecDeque<String>>,
    /// The last MAM archive id processed.
    archive: StdMutex<Option<String>>,
    inbound: mpsc::UnboundedSender<Batch>,
    ids: AtomicU64,
    /// Set by [`Self::disconnect`]: close and do not reconnect.
    stopped: std::sync::atomic::AtomicBool,
    /// Fired once the first connection has published our state.
    ready: StdMutex<Option<oneshot::Sender<()>>>,
}

impl fmt::Debug for XmppTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmppTransport")
            .field("jid", &format!("{}@{}/{}", self.local, self.domain, self.resource))
            .field("ws_url", &self.ws_url)
            .finish()
    }
}

/// Carry `client`'s hadron traffic over XMPP: `ws_url` is the server's
/// WebSocket, `jid` is `local@domain` and must match the client's user id
/// `@local:domain`; the device id is the resource. Returns once the first
/// session is up and the crypto queue has been flushed through it (a
/// cross-signing bootstrap racing the first keys query would lose its
/// private keys to the stale answer); reconnects on loss in the
/// background.
pub async fn connect(
    client: &Client,
    ws_url: String,
    jid: String,
    password: String,
) -> matrix_sdk::Result<Arc<XmppTransport>> {
    let (local, domain) =
        jid.split_once('@').ok_or_else(|| XmppError(format!("not a bare jid: {jid}")))?;
    let user_id = client.user_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    if user_id.localpart() != local || user_id.server_name().as_str() != domain {
        return Err(XmppError(format!("jid {jid} is not the session's user {user_id}")).into());
    }
    let device_id = client.device_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let load = |key: &[u8]| {
        let client = client.clone();
        let key = key.to_vec();
        async move { client.state_store().get_custom_value(&key).await.ok().flatten() }
    };
    let directory: Directory = load(STORE_DIRECTORY)
        .await
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let keys: KeyPool =
        load(STORE_KEYS).await.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let archive = load(STORE_ARCHIVE).await.and_then(|b| String::from_utf8(b).ok());
    let (inbound, inbound_rx) = mpsc::unbounded_channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let transport = Arc::new(XmppTransport {
        ws_url,
        local: local.to_owned(),
        domain: domain.to_owned(),
        password,
        resource: device_id.to_string(),
        user_id,
        client: client.downgrade(),
        link: StdMutex::new(None),
        iqs: StdMutex::new(HashMap::new()),
        directory: Mutex::new(directory),
        keys: Mutex::new(keys),
        seen: StdMutex::new(VecDeque::new()),
        archive: StdMutex::new(archive),
        inbound,
        ids: AtomicU64::new(1),
        stopped: std::sync::atomic::AtomicBool::new(false),
        ready: StdMutex::new(Some(ready_tx)),
    });
    spawn(transport.clone().pump(inbound_rx));
    spawn(transport.clone().run());
    if timeout(ready_rx, CONNECT_TIMEOUT).await.is_err() {
        transport.stop();
        return Err(XmppError("xmpp: not connected".into()).into());
    }
    client.photon().connect_portable(transport.clone()).await?;
    Ok(transport)
}

/// The XMPP transport a client was connected with ([`of`]).
#[derive(Debug)]
pub struct Connected(Arc<dyn Transport>);

impl std::ops::Deref for Connected {
    type Target = XmppTransport;

    fn deref(&self) -> &XmppTransport {
        let any: &dyn std::any::Any = &*self.0;
        any.downcast_ref().expect("checked by `of`")
    }
}

/// The XMPP transport `client` was connected with, if any.
pub fn of(client: &Client) -> Option<Connected> {
    let transport = client.photon().portable()?;
    let any: &dyn std::any::Any = &*transport;
    any.is::<XmppTransport>().then(|| Connected(transport))
}

fn jid_of(user: &UserId) -> String {
    format!("{}@{}", user.localpart(), user.server_name())
}

fn user_of(jid: &str) -> Option<OwnedUserId> {
    let bare = jid.split('/').next()?;
    let (local, domain) = bare.split_once('@')?;
    UserId::parse(format!("@{local}:{domain}")).ok()
}

/// minidom's builder wants a validated name; ours are static literals.
trait Attr {
    fn a(self, name: &str, value: &str) -> Self;
}

impl Attr for ElementBuilder {
    fn a(self, name: &str, value: &str) -> Self {
        self.attr(NcName::try_from(name).expect("a static attribute name"), value)
    }
}

/// SASL wants padded base64; ruma's encoder leaves padding off.
fn padded_base64(bytes: Vec<u8>) -> String {
    let mut out = Base64::<ruma::serde::base64::Standard>::new(bytes).encode();
    while out.len() % 4 != 0 {
        out.push('=');
    }
    out
}

fn serialize(el: &Element) -> String {
    let mut buf = Vec::new();
    // Writing to a Vec cannot fail.
    let _ = el.write_to(&mut buf);
    String::from_utf8(buf).unwrap_or_default()
}

fn form(fields: &[(&str, &str)]) -> Element {
    let mut x = Element::builder("x", NS_DATA).a("type", "submit");
    for (var, value) in fields {
        let mut field = Element::builder("field", NS_DATA).a("var", *var);
        if *var == "FORM_TYPE" {
            field = field.a("type", "hidden");
        }
        x = x.append(
            field.append(Element::builder("value", NS_DATA).append(*value).build()).build(),
        );
    }
    x.build()
}

/// The `<pm>` payload of a PEP item or message.
fn payload(el: &Element) -> Option<Value> {
    serde_json::from_str(&el.get_child("pm", NS)?.text()).ok()
}

impl XmppTransport {
    fn me(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }

    async fn persist(&self, key: &[u8], value: Vec<u8>) {
        if let Some(client) = self.client.get()
            && let Err(error) = client.state_store().set_custom_value_no_read(key, value).await
        {
            warn!(?error, "xmpp: persisting transport state failed");
        }
    }

    /// Close for good.
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        // Close the stream properly (the server then drops the resource at
        // once, rather than when the socket times out), then drop the
        // writer; the reader loop ends on the server's close.
        if let Some(link) = self.link.lock().unwrap().take() {
            let _ = link.send(CLOSE_FRAME.to_owned());
        }
        self.iqs.lock().unwrap().clear();
    }

    fn send(&self, el: Element) -> Result<(), XmppError> {
        let link = self.link.lock().unwrap().clone().ok_or("not connected")?;
        link.send(serialize(&el)).map_err(|_| XmppError("connection gone".into()))
    }

    /// Send an IQ and await its result.
    async fn iq(
        &self,
        to: Option<&str>,
        kind: &str,
        payload: Element,
    ) -> Result<Element, XmppError> {
        let id = format!("pm{}", self.ids.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        self.iqs.lock().unwrap().insert(id.clone(), tx);
        let mut iq = Element::builder("iq", NS_CLIENT).a("type", kind).a("id", id.as_str());
        if let Some(to) = to {
            iq = iq.a("to", to);
        }
        if let Err(e) = self.send(iq.append(payload).build()) {
            self.iqs.lock().unwrap().remove(&id);
            return Err(e);
        }
        match timeout(rx, IQ_TIMEOUT).await {
            Ok(Ok(el)) if el.attr("type") == Some("error") => {
                Err(XmppError(format!("iq error: {}", serialize(&el))))
            }
            Ok(Ok(el)) => Ok(el),
            _ => {
                self.iqs.lock().unwrap().remove(&id);
                Err("iq unanswered".into())
            }
        }
    }

    /// Whether the server lets us read any account data of `user`: of
    /// ours it must, of anyone else's it must not (a test's question).
    #[doc(hidden)]
    pub async fn reads_account_data_of(&self, user: &UserId) -> bool {
        self.fetch_items(&jid_of(user), NODE_ACCOUNT, None).await.is_ok_and(|i| !i.is_empty())
    }

    /// Publish an item anyone may read.
    async fn publish(&self, node: &str, item_id: &str, json: &Value) -> Result<(), XmppError> {
        self.publish_as(node, item_id, json, "open").await
    }

    /// Publish an item of a node with the access model `access`.
    async fn publish_as(
        &self,
        node: &str,
        item_id: &str,
        json: &Value,
        access: &str,
    ) -> Result<(), XmppError> {
        let item = Element::builder("item", NS_PUBSUB)
            .a("id", item_id)
            .append(Element::builder("pm", NS).append(json.to_string()).build())
            .build();
        let publish = Element::builder("publish", NS_PUBSUB).a("node", node).append(item).build();
        let options = Element::builder("publish-options", NS_PUBSUB)
            .append(form(&[
                ("FORM_TYPE", NS_PUBSUB_OPTIONS),
                ("pubsub#access_model", access),
                ("pubsub#persist_items", "true"),
                ("pubsub#max_items", "max"),
            ]))
            .build();
        let pubsub = Element::builder("pubsub", NS_PUBSUB).append(publish).append(options).build();
        self.iq(None, "set", pubsub).await?;
        Ok(())
    }

    /// Fetch one PEP item's payload; `None` if the node or item is absent.
    async fn fetch(&self, jid: &str, node: &str, item: &str) -> Result<Option<Value>, XmppError> {
        Ok(self.fetch_items(jid, node, Some(item)).await?.pop())
    }

    /// Fetch the payloads of one item of a PEP node, or of all its items;
    /// empty if the node or item is absent.
    async fn fetch_items(
        &self,
        jid: &str,
        node: &str,
        item: Option<&str>,
    ) -> Result<Vec<Value>, XmppError> {
        let mut items = Element::builder("items", NS_PUBSUB).a("node", node);
        if let Some(item) = item {
            items = items.append(Element::builder("item", NS_PUBSUB).a("id", item).build());
        }
        let pubsub = Element::builder("pubsub", NS_PUBSUB).append(items.build()).build();
        match self.iq(Some(jid), "get", pubsub).await {
            Ok(result) => Ok(result
                .get_child("pubsub", NS_PUBSUB)
                .and_then(|p| p.get_child("items", NS_PUBSUB))
                .map(|items| {
                    items
                        .children()
                        .filter(|c| c.is("item", NS_PUBSUB))
                        .filter_map(payload)
                        .collect()
                })
                .unwrap_or_default()),
            Err(e) if e.0.contains("item-not-found") => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    async fn publish_directory(&self) {
        let directory = {
            let mut directory = self.directory.lock().await;
            directory.ts = matrix_sdk::photon::portable::now_ms();
            directory.clone()
        };
        self.persist(STORE_DIRECTORY, serde_json::to_vec(&directory).unwrap_or_default()).await;
        let json = serde_json::to_value(&directory).unwrap_or_default();
        if let Err(e) = self.publish(NODE_DIRECTORY, &self.resource, &json).await {
            debug!(error = %e.0, "xmpp: directory not published (yet)");
        }
    }

    /// Our own device list changed (a homeserver's next sync would say so):
    /// the crypto layer re-queries us, and photon's eligible-device cache
    /// picks up our freshly cross-signed device. Not sent for the republish
    /// on connect: a query in flight while the cross-signing bootstrap runs
    /// answers without the new keys, and the bootstrap's private keys are
    /// dropped for it.
    fn note_own_change(&self) {
        let _ =
            self.inbound.send(Batch { changed: vec![self.user_id.clone()], ..Default::default() });
    }

    async fn publish_keys(&self) {
        let keys = self.keys.lock().await.clone();
        self.persist(STORE_KEYS, serde_json::to_vec(&keys).unwrap_or_default()).await;
        let json = serde_json::to_value(&keys).unwrap_or_default();
        if let Err(e) = self.publish(NODE_KEYS, &self.resource, &json).await {
            debug!(error = %e.0, "xmpp: keys not published (yet)");
        }
    }

    // ---- the connection ------------------------------------------------

    /// Connect, and reconnect for as long as the client lives.
    async fn run(self: Arc<Self>) {
        let mut backoff = 1u64;
        loop {
            if self.client.get().is_none() || self.stopped.load(Ordering::SeqCst) {
                return;
            }
            let started = ruma::time::Instant::now();
            match self.session().await {
                Ok(()) => info!("xmpp: stream closed"),
                Err(error) => warn!(error = %error.0, "xmpp: connection failed"),
            }
            *self.link.lock().unwrap() = None;
            self.iqs.lock().unwrap().clear();
            // A session that lasted resets the backoff.
            if started.elapsed() > Duration::from_secs(60) {
                backoff = 1;
            }
            sleep(Duration::from_secs(backoff)).await;
            backoff = (backoff * 2).min(60);
        }
    }

    /// Read frames until one satisfies `want`, handling nothing else (used
    /// during the handshake, before the reader loop runs).
    async fn expect(
        &self,
        rx: &mut socket::Incoming,
        want: impl Fn(&Element) -> bool,
    ) -> Result<Element, XmppError> {
        loop {
            let frame = timeout(rx.recv(), IQ_TIMEOUT)
                .await
                .map_err(|_| XmppError("handshake timed out".into()))?
                .ok_or("socket closed")?;
            let Ok(el) = Element::from_str(&frame) else { continue };
            if el.is("close", NS_FRAMING) || el.is("error", NS_STREAMS) {
                return Err(XmppError(format!("stream closed: {frame}")));
            }
            if want(&el) {
                return Ok(el);
            }
        }
    }

    #[instrument(skip(self), fields(jid = %self.me(), resource = %self.resource))]
    async fn session(self: &Arc<Self>) -> Result<(), XmppError> {
        let (tx, mut rx) = socket::connect(&self.ws_url).await?;
        let open = || {
            serialize(
                &Element::builder("open", NS_FRAMING)
                    .a("to", self.domain.as_str())
                    .a("version", "1.0")
                    .build(),
            )
        };
        let send =
            |el: Element| tx.send(serialize(&el)).map_err(|_| XmppError("socket gone".into()));
        tx.send(open()).map_err(|_| XmppError("socket gone".into()))?;
        self.expect(&mut rx, |e| e.is("features", NS_STREAMS)).await?;
        let plain = padded_base64(format!("\0{}\0{}", self.local, self.password).into_bytes());
        send(Element::builder("auth", NS_SASL).a("mechanism", "PLAIN").append(plain).build())?;
        let outcome =
            self.expect(&mut rx, |e| e.is("success", NS_SASL) || e.is("failure", NS_SASL)).await?;
        if outcome.is("failure", NS_SASL) {
            return Err(XmppError(format!("authentication failed: {}", serialize(&outcome))));
        }
        tx.send(open()).map_err(|_| XmppError("socket gone".into()))?;
        self.expect(&mut rx, |e| e.is("features", NS_STREAMS)).await?;
        let bind = Element::builder("bind", NS_BIND)
            .append(Element::builder("resource", NS_BIND).append(self.resource.as_str()).build())
            .build();
        send(
            Element::builder("iq", NS_CLIENT).a("type", "set").a("id", "bind").append(bind).build(),
        )?;
        let bound =
            self.expect(&mut rx, |e| e.is("iq", NS_CLIENT) && e.attr("id") == Some("bind")).await?;
        if bound.attr("type") != Some("result") {
            return Err(XmppError(format!("bind failed: {}", serialize(&bound))));
        }
        *self.link.lock().unwrap() = Some(tx.clone());
        info!("xmpp: connected");

        // Carbons for our other resources, presence so the server delivers
        // to this one, then our published state and the archive catch-up.
        send(
            Element::builder("iq", NS_CLIENT)
                .a("type", "set")
                .a("id", "carbons")
                .append(Element::builder("enable", NS_CARBONS).build())
                .build(),
        )?;
        send(Element::builder("presence", NS_CLIENT).build())?;
        let me = self.clone();
        spawn(async move {
            me.publish_directory().await;
            me.publish_keys().await;
            // The first session: `connect` flushes what the crypto stack
            // has queued. A later one: flush what queued while we were
            // away, by an empty batch.
            let ready = me.ready.lock().unwrap().take();
            match ready {
                Some(ready) => {
                    let _ = ready.send(());
                }
                None => {
                    let _ = me.inbound.send(Batch { flush: true, ..Default::default() });
                }
            }
            me.catch_up().await;
        });

        loop {
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            let Some(frame) = rx.recv().await else { break };
            let mut batch = Batch::default();
            let mut closed = self.handle(&frame, &mut batch);
            while !closed && let Ok(frame) = rx.try_recv() {
                closed = self.handle(&frame, &mut batch);
            }
            if !batch.is_empty() {
                let _ = self.inbound.send(batch);
            }
            if closed {
                break;
            }
        }
        Ok(())
    }

    /// Handle one frame of the live stream. Returns whether the stream ended.
    fn handle(&self, frame: &str, batch: &mut Batch) -> bool {
        let Ok(el) = Element::from_str(frame) else {
            debug!(frame, "xmpp: unparseable frame");
            return false;
        };
        if el.is("close", NS_FRAMING) || el.is("error", NS_STREAMS) {
            return true;
        }
        if el.is("iq", NS_CLIENT) {
            match el.attr("type") {
                Some("result" | "error") => {
                    if let Some(id) = el.attr("id")
                        && let Some(waiter) = self.iqs.lock().unwrap().remove(id)
                    {
                        let _ = waiter.send(el);
                    }
                }
                _ => {
                    // Nothing we serve: answer so the peer does not wait.
                    let error = Element::builder("error", NS_CLIENT)
                        .a("type", "cancel")
                        .append(
                            Element::builder(
                                "service-unavailable",
                                "urn:ietf:params:xml:ns:xmpp-stanzas",
                            )
                            .build(),
                        )
                        .build();
                    let mut reply = Element::builder("iq", NS_CLIENT).a("type", "error");
                    if let Some(id) = el.attr("id") {
                        reply = reply.a("id", id);
                    }
                    if let Some(from) = el.attr("from") {
                        reply = reply.a("to", from);
                    }
                    let _ = self.send(reply.append(error).build());
                }
            }
        } else if el.is("message", NS_CLIENT) {
            self.handle_message(el, batch);
        }
        false
    }

    /// Unwrap MAM results and carbons, de-duplicate, and turn a `<pm>` into
    /// a to-device event.
    fn handle_message(&self, el: Element, batch: &mut Batch) {
        let forwarded = |wrapper: &Element| {
            wrapper
                .get_child("forwarded", NS_FORWARD)
                .and_then(|f| f.get_child("message", NS_CLIENT))
                .cloned()
        };
        let (inner, archive_id) = if let Some(result) = el.get_child("result", NS_MAM) {
            let Some(inner) = forwarded(result) else { return };
            (inner, result.attr("id").map(ToOwned::to_owned))
        } else if let Some(received) = el.get_child("received", NS_CARBONS) {
            let Some(inner) = forwarded(received) else { return };
            (inner, None)
        } else if el.has_child("sent", NS_CARBONS) {
            return;
        } else {
            (el, None)
        };
        let me = self.me();
        let archive_id = archive_id.or_else(|| {
            inner
                .children()
                .find(|c| c.is("stanza-id", NS_SID) && c.attr("by") == Some(me.as_str()))
                .and_then(|c| c.attr("id").map(ToOwned::to_owned))
        });
        let dedup = archive_id.clone().or_else(|| inner.attr("id").map(ToOwned::to_owned));
        if let Some(key) = dedup {
            let mut seen = self.seen.lock().unwrap();
            if seen.contains(&key) {
                return;
            }
            if seen.len() >= SEEN {
                seen.pop_front();
            }
            seen.push_back(key);
        }
        if let Some(id) = archive_id {
            batch.archive = Some(id);
        }
        let Some(sender) = inner.attr("from").and_then(user_of) else { return };
        if let Some(event) = inner.get_child("event", NS_PUBSUB_EVENT)
            && event
                .get_child("items", NS_PUBSUB_EVENT)
                .is_some_and(|i| i.attr("node") == Some(NODE_DIRECTORY))
        {
            batch.changed.push(sender);
            return;
        }
        let Some(pm) = inner.get_child("pm", NS) else { return };
        let for_us =
            pm.attr("device").is_none_or(|d| d == "*" || d.split(',').any(|d| d == self.resource));
        if !for_us {
            return;
        }
        let (Some(event_type), Ok(content)) =
            (pm.attr("type"), serde_json::from_str::<Value>(&pm.text()))
        else {
            return;
        };
        let event = json!({ "type": event_type, "sender": sender, "content": content });
        match serde_json::value::to_raw_value(&event) {
            Ok(raw) => batch.events.push(Raw::from_json(raw)),
            Err(error) => warn!(?error, "xmpp: to-device event not serialisable"),
        }
    }

    /// Read the archive forward from the last id processed; a device with no
    /// position starts at the end (history before it existed is not for it).
    async fn catch_up(&self) {
        let mut after = self.archive.lock().unwrap().clone();
        if after.is_none() {
            match self.mam_page(None, Some(1)).await {
                Ok((Some(last), _)) => {
                    *self.archive.lock().unwrap() = Some(last.clone());
                    self.persist(STORE_ARCHIVE, last.into_bytes()).await;
                }
                Ok((None, _)) => {}
                Err(e) => warn!(error = %e.0, "xmpp: archive position unknown"),
            }
            return;
        }
        loop {
            match self.mam_page(after.as_deref(), None).await {
                Ok((last, complete)) => {
                    if complete || last.is_none() {
                        break;
                    }
                    after = last;
                }
                Err(e) if e.0.contains("item-not-found") => {
                    // Our position expired from the archive: start over at the end.
                    warn!("xmpp: archive position expired");
                    *self.archive.lock().unwrap() = None;
                    self.persist(STORE_ARCHIVE, Vec::new()).await;
                    return;
                }
                Err(e) => {
                    warn!(error = %e.0, "xmpp: archive catch-up failed");
                    return;
                }
            }
        }
    }

    /// One MAM query: forward from `after`, or the last `before` items from
    /// the end. Results arrive as messages through the reader loop; this
    /// returns the page's last id and whether the archive was exhausted.
    async fn mam_page(
        &self,
        after: Option<&str>,
        before: Option<usize>,
    ) -> Result<(Option<String>, bool), XmppError> {
        let mut set = Element::builder("set", NS_RSM).append(
            Element::builder("max", NS_RSM).append(before.unwrap_or(MAM_PAGE).to_string()).build(),
        );
        if let Some(after) = after {
            set = set.append(Element::builder("after", NS_RSM).append(after).build());
        }
        if before.is_some() {
            set = set.append(Element::builder("before", NS_RSM).build());
        }
        let query = Element::builder("query", NS_MAM)
            .a("queryid", TransactionId::new().as_str())
            .append(set.build())
            .build();
        let result = self.iq(None, "set", query).await?;
        let fin = result.get_child("fin", NS_MAM).ok_or("no fin")?;
        let complete = fin.attr("complete") == Some("true");
        let last = fin
            .get_child("set", NS_RSM)
            .and_then(|s| s.get_child("last", NS_RSM))
            .map(|l| l.text());
        Ok((last, complete))
    }

    /// Process inbound batches in order, off the reader loop (processing may
    /// itself ask the server for keys, which the reader loop answers).
    async fn pump(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Batch>) {
        while let Some(batch) = rx.recv().await {
            let Some(client) = self.client.get() else { return };
            let (counts, fallback) = {
                let keys = self.keys.lock().await;
                (keys.counts(), keys.fallback_algorithms())
            };
            if (!batch.events.is_empty() || !batch.changed.is_empty() || batch.flush)
                && let Err(error) = client
                    .photon()
                    .portable_receive(batch.events, batch.changed, counts, fallback)
                    .await
            {
                warn!(?error, "xmpp: processing inbound traffic failed");
            }
            if let Some(id) = batch.archive {
                *self.archive.lock().unwrap() = Some(id.clone());
                self.persist(STORE_ARCHIVE, id.into_bytes()).await;
            }
        }
    }
}

#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
impl Transport for XmppTransport {
    async fn keys_upload(&self, r: &upload_keys::v3::Request) -> Answer {
        if let Some(device_keys) = &r.device_keys {
            let value = serde_json::to_value(device_keys).map_err(|e| XmppError(e.to_string()))?;
            self.directory.lock().await.device_keys.insert(self.resource.as_str().into(), value);
            self.publish_directory().await;
        }
        let counts = {
            let mut keys = self.keys.lock().await;
            for (id, key) in &r.one_time_keys {
                let value = serde_json::to_value(key).map_err(|e| XmppError(e.to_string()))?;
                keys.one_time_keys.insert(id.clone(), value);
            }
            for (id, key) in &r.fallback_keys {
                let value = serde_json::to_value(key).map_err(|e| XmppError(e.to_string()))?;
                keys.fallback_keys.retain(|k, _| k.algorithm() != id.algorithm());
                keys.fallback_keys.insert(id.clone(), value);
            }
            keys.counts()
        };
        if !r.one_time_keys.is_empty() || !r.fallback_keys.is_empty() {
            self.publish_keys().await;
        }
        Ok(json!({ "one_time_key_counts": counts }))
    }

    async fn upload_signing_keys(&self, r: &upload_signing_keys::v3::Request) -> Answer {
        self.directory.lock().await.set_cross_signing(r, 0);
        self.publish_directory().await;
        self.note_own_change();
        Ok(json!({}))
    }

    async fn upload_signatures(&self, r: &upload_signatures::v3::Request) -> Answer {
        let signed = serde_json::to_value(&r.signed_keys).map_err(|e| XmppError(e.to_string()))?;
        self.directory.lock().await.absorb_signatures(&self.user_id, &signed);
        self.publish_directory().await;
        self.note_own_change();
        Ok(json!({ "failures": {} }))
    }

    async fn keys_query(&self, r: &get_keys::v3::Request) -> Answer {
        let mut device_keys = Map::new();
        let mut master = Map::new();
        let mut self_signing = Map::new();
        let mut user_signing = Map::new();
        let mut failures = Map::new();
        for (user, wanted) in &r.device_keys {
            // Every device's item, ours included (another device of ours may
            // have signed us), merged into one view.
            let items = match self.fetch_items(&jid_of(user), NODE_DIRECTORY, None).await {
                Ok(items) => items,
                Err(e) => {
                    failures.insert(user.server_name().to_string(), json!(e.0));
                    continue;
                }
            };
            let mut directory = Directory::default();
            for item in items {
                let Ok(other) = serde_json::from_value::<Directory>(item) else { continue };
                directory.merge(other);
            }
            // Ours last: an upload made while the fetch was in flight (the
            // cross-signing bootstrap, say) must show in the answer, or the
            // crypto store drops the private keys it just made.
            if *user == self.user_id {
                directory.merge(self.directory.lock().await.clone());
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
        let mut failures = Map::new();
        for (user, devices) in &r.one_time_keys {
            let mut per_device = Map::new();
            for (device, algorithm) in devices {
                // `*`: any device's will do, since they all publish for
                // the one leaf.
                let item = (device.as_str() != "*").then_some(device.as_str());
                let pools = if *user == self.user_id && item == Some(self.resource.as_str()) {
                    vec![serde_json::to_value(&*self.keys.lock().await).unwrap_or_default()]
                } else {
                    match self.fetch_items(&jid_of(user), NODE_KEYS, item).await {
                        Ok(pools) => pools,
                        Err(e) => {
                            failures.insert(user.server_name().to_string(), json!(e.0));
                            continue;
                        }
                    }
                };
                let pool = pools
                    .into_iter()
                    .filter_map(|pool| serde_json::from_value::<KeyPool>(pool).ok())
                    .find(|pool| pool.claim(algorithm).is_some())
                    .unwrap_or_default();
                if let Some((id, key)) = pool.claim(algorithm) {
                    per_device.insert(device.to_string(), json!({ id.to_string(): key.clone() }));
                } else {
                    debug!(%user, %device, %algorithm, "xmpp: no key to claim");
                }
            }
            claimed.insert(user.to_string(), Value::Object(per_device));
        }
        Ok(json!({ "one_time_keys": claimed, "failures": failures }))
    }

    async fn send_to_device(&self, r: &send_event_to_device::v3::Request) -> Answer {
        let event_type = r.event_type.to_string();
        for (user, devices) in &r.messages {
            // One stanza per distinct content, naming every device it is for.
            let mut groups: Vec<(Vec<String>, String)> = Vec::new();
            for (target, content) in devices {
                let json = content.json().get().to_owned();
                let name = match target {
                    DeviceIdOrAllDevices::DeviceId(d) => d.to_string(),
                    DeviceIdOrAllDevices::AllDevices => "*".to_owned(),
                };
                match groups.iter_mut().find(|(_, j)| *j == json) {
                    Some((names, _)) => names.push(name),
                    None => groups.push((vec![name], json)),
                }
            }
            for (names, json) in groups {
                let pm = Element::builder("pm", NS)
                    .a("type", event_type.as_str())
                    .a("device", names.join(",").as_str())
                    .append(json)
                    .build();
                let message = Element::builder("message", NS_CLIENT)
                    .a("to", jid_of(user).as_str())
                    .a("type", "chat")
                    .a("id", TransactionId::new().as_str())
                    .append(pm)
                    .append(Element::builder("store", NS_HINTS).build())
                    .build();
                self.send(message)?;
            }
        }
        Ok(json!({}))
    }

    async fn account_data_set(&self, r: &set_global_account_data::v3::Request) -> Answer {
        let content: Value =
            serde_json::from_str(r.data.json().get()).map_err(|e| XmppError(e.to_string()))?;
        self.publish_as(NODE_ACCOUNT, &r.event_type.to_string(), &content, "whitelist").await?;
        Ok(json!({}))
    }

    async fn account_data_get(
        &self,
        r: &get_global_account_data::v3::Request,
    ) -> Result<Option<Value>, TransportError> {
        self.fetch(&self.me(), NODE_ACCOUNT, &r.event_type.to_string()).await
    }

    fn disconnect(&self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_auth_frame_is_the_base64_of_nul_user_nul_password() {
        let plain = padded_base64(b"\0alice\0secret".to_vec());
        let frame = serialize(
            &Element::builder("auth", NS_SASL).a("mechanism", "PLAIN").append(plain).build(),
        );
        assert_eq!(
            frame,
            "<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>AGFsaWNlAHNlY3JldA==</auth>"
        );
    }
}
