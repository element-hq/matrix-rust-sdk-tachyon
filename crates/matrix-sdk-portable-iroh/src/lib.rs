//! A direct route between devices, over [iroh](https://iroh.computer): QUIC
//! connections dialled by public key, hole-punched where they can be and
//! relayed where they cannot. It is a [`Route`] of `matrix-sdk`'s hadron
//! (`matrix_sdk::photon::portable::route` says what a route is and when the
//! server is skipped): beside whichever homeserver or transport the client
//! has, it carries to-device messages, key queries and KeyPackage claims
//! between devices that have told each other where they are, and whatever
//! it cannot carry goes by the server.
//!
//! **Finding a device.** A device learns another's endpoint id and
//! addresses from the announcement sealed to it in a room, and remembers
//! them across restarts. Addresses go stale; the id does not, and is looked
//! up again:
//!
//! - on the local network by mDNS, always: two devices that have met find
//!   each other there with no server of any kind;
//! - through n0's DNS and relays, if [`connect`] is given `relay`.
//!
//! mDNS tells the local network that an endpoint with our id is here, not
//! whose it is: only the members of our rooms were told the id is ours.
//!
//! **Being discoverable** ([`set_discoverable`], off unless turned on) is
//! for meeting someone on the local network with no server, as being
//! discoverable is on Bluetooth. While it is on:
//!
//! - our user id is advertised with our endpoint (to the local network
//!   and, with `relay`, in n0's DNS for whoever knows the endpoint id);
//! - we answer any endpoint's key query or claim, and take messages from
//!   any endpoint, under whatever sender it names;
//! - for a user no device of whom has announced itself to us, we use the
//!   endpoints advertising that user id ([`nearby`]).
//!
//! Nothing proves an advert: whoever is on the network can advertise any
//! user id, answer for it and swallow what is sent to it. That is what a
//! user's homeserver can do, and the same checks stand against it
//! (cross-signing, the pinned identity, the leaf's signature). Once two
//! devices share a room they announce themselves there and adverts are
//! no longer used between them.
//!
//! **Who is answered.** Unless discoverable, only endpoints announced to
//! us. A message is taken from the endpoint its sender's device announced;
//! a key query or a claim from any endpoint announced to us, and answered
//! for our own user only.

#![cfg(not(target_family = "wasm"))]
#![recursion_limit = "256"]

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use futures_util::StreamExt as _;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, SecretKey,
    endpoint::{Connection, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use matrix_sdk::{
    Client, WeakClient,
    photon::portable::{Directory, TransportError, route::Route},
};
use matrix_sdk_common::{executor::spawn, timeout::timeout};
use ruma::{
    DeviceId, OneTimeKeyAlgorithm, OwnedDeviceId, OwnedUserId, UserId,
    api::client::to_device::send_event_to_device, events::AnyToDeviceEvent, serde::Raw,
    time::Instant, to_device::DeviceIdOrAllDevices,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{debug, warn};

const ALPN: &[u8] = b"io.element.hadron.direct/1";
/// The mDNS service our endpoints are found under.
const SERVICE: &str = "hadron";
/// Where the endpoint's secret key is kept, so its id outlives a restart.
const STORE_KEY: &[u8] = b"hadron.direct.key";
/// Where the devices that announced themselves are kept.
const STORE_PEERS: &[u8] = b"hadron.direct.peers";
/// How long a connection or an answer is waited for.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long an endpoint that did not answer is left alone.
const REST: Duration = Duration::from_secs(30);
/// How long after an endpoint last answered or sent its user counts as
/// reachable ([`Route::reachable`]): the members of a room exchange heads
/// about once a minute.
const ALIVE: Duration = Duration::from_secs(150);
/// The largest message taken.
const MAX_FRAME: usize = 16 << 20;
/// The most devices of one user whose endpoints we keep.
const MAX_DEVICES: usize = 32;

/// What one device asks another, one a stream. The answer is JSON too.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Ask {
    /// Take this to-device event. Answer: how many devices the receiver's
    /// device group holds (0 if it does not know).
    Event {
        sender: OwnedUserId,
        device: OwnedDeviceId,
        #[serde(rename = "type")]
        event_type: String,
        content: Value,
    },
    /// What `/keys/query` says of your user. Answer: a [`Directory`], or
    /// null.
    Query,
    /// A key of yours for me. Answer: `[id, key]`, or null.
    Claim { device: String, algorithm: OneTimeKeyAlgorithm },
}

type Peers = HashMap<OwnedUserId, BTreeMap<OwnedDeviceId, EndpointAddr>>;

/// What the accepting side needs.
struct Shared {
    client: WeakClient,
    /// The devices that announced themselves, by user.
    peers: Mutex<Peers>,
    /// What arrived, for the task that acts on it: a connection only
    /// reads and acknowledges, so that two devices answering each other
    /// never wait on each other's acknowledgement.
    inbound: tokio::sync::mpsc::Sender<Raw<AnyToDeviceEvent>>,
    received: AtomicU64,
    /// Whether we advertise our user id and deal with endpoints that only
    /// advertised theirs ([`set_discoverable`]).
    discoverable: AtomicBool,
    /// The endpoints on the local network advertising a user id.
    nearby: Mutex<HashMap<EndpointId, (OwnedUserId, EndpointAddr)>>,
    /// When each endpoint last answered us or sent us something.
    alive: Mutex<HashMap<EndpointId, Instant>>,
}

impl Shared {
    /// Whether `id` is the endpoint `device` of `sender` announced to us.
    fn is_of(&self, id: EndpointId, sender: &UserId, device: &DeviceId) -> bool {
        let peers = self.peers.lock().unwrap();
        peers.get(sender).and_then(|devices| devices.get(device)).is_some_and(|addr| addr.id == id)
    }

    /// Whether `id` is an endpoint anyone announced to us.
    fn knows(&self, id: EndpointId) -> bool {
        let peers = self.peers.lock().unwrap();
        peers.values().flat_map(BTreeMap::values).any(|addr| addr.id == id)
    }

    fn discoverable(&self) -> bool {
        self.discoverable.load(Ordering::Relaxed)
    }

    /// While we are discoverable, the endpoints advertising `user`, if no
    /// device of theirs has announced itself to us.
    fn adverts(&self, user: &UserId) -> Vec<EndpointAddr> {
        if !self.discoverable() || self.peers.lock().unwrap().contains_key(user) {
            return Vec::new();
        }
        let nearby = self.nearby.lock().unwrap();
        nearby.values().filter(|(u, _)| u == user).map(|(_, addr)| addr.clone()).collect()
    }

    /// The endpoints of `user` to ask for `device` (`*`: any of them).
    fn endpoints(&self, user: &UserId, device: &str) -> Vec<EndpointAddr> {
        let peers = self.peers.lock().unwrap();
        let known = peers.get(user).into_iter().flatten();
        let known: Vec<_> =
            known.filter(|(d, _)| device == "*" || *d == device).map(|(_, a)| a.clone()).collect();
        drop(peers);
        // An advert does not say which device it is.
        if known.is_empty() && device == "*" { self.adverts(user) } else { known }
    }
}

/// The direct route of a [`Client`].
pub struct Direct {
    router: Router,
    shared: Arc<Shared>,
    me: (OwnedUserId, OwnedDeviceId),
    connections: Mutex<HashMap<EndpointId, Connection>>,
    /// Endpoints that did not answer, and when.
    resting: Mutex<HashMap<EndpointId, Instant>>,
    sent: AtomicU64,
}

impl std::fmt::Debug for Direct {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Direct").field("id", &self.router.endpoint().id()).finish()
    }
}

fn err(e: impl std::fmt::Display) -> matrix_sdk::Error {
    TransportError(format!("iroh: {e}")).into()
}

/// An endpoint of ours: found on the local network by mDNS (also returned,
/// where there is any) and, with `relay`, through n0's relays and address
/// lookup.
async fn bind(
    key: SecretKey,
    relay: bool,
) -> matrix_sdk::Result<(Endpoint, Option<MdnsAddressLookup>)> {
    let builder = match relay {
        true => Endpoint::builder(presets::N0),
        false => Endpoint::builder(presets::Minimal),
    };
    let endpoint = builder.secret_key(key).bind().await.map_err(err)?;
    // Without it we still work wherever the addresses we were told do.
    let mdns = MdnsAddressLookup::builder()
        .service_name(SERVICE)
        .build(endpoint.id())
        .inspect_err(
            |error| warn!(%error, "direct: no mDNS; devices here are found by address only"),
        )
        .ok();
    if let Some(mdns) = &mdns {
        endpoint.address_lookup().map_err(err)?.add(mdns.clone());
    }
    if relay {
        // So that the address we announce names our relay.
        let _ = timeout(endpoint.online(), PATIENCE).await;
    }
    Ok((endpoint, mdns))
}

/// Open a direct route for `client`'s hadron traffic and announce it to
/// the members of its rooms. Devices that know each other find each other
/// on the local network; with `relay`, n0's public relays and address
/// lookup are used too, so that devices behind NATs do. Returns our
/// endpoint id. Close it with `client.photon().disconnect_route()`.
pub async fn connect(client: &Client, relay: bool) -> matrix_sdk::Result<String> {
    let user_id = client.user_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let device_id = client.device_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let store = client.state_store();
    let key = match store.get_custom_value(STORE_KEY).await?.map(<[u8; 32]>::try_from) {
        Some(Ok(bytes)) => SecretKey::from_bytes(&bytes),
        _ => {
            let key = SecretKey::generate();
            store.set_custom_value(STORE_KEY, key.to_bytes().to_vec()).await?;
            key
        }
    };
    let peers: Peers = store
        .get_custom_value(STORE_PEERS)
        .await?
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let (endpoint, mdns) = bind(key, relay).await?;
    let id = endpoint.id().to_string();
    // Full: what arrives is not acknowledged, and goes by the server.
    let (inbound, mut arrived) = tokio::sync::mpsc::channel(256);
    let shared = Arc::new(Shared {
        client: client.downgrade(),
        peers: Mutex::new(peers),
        inbound,
        received: Default::default(),
        discoverable: Default::default(),
        nearby: Default::default(),
        alive: Default::default(),
    });
    // Who advertises a user id here. Kept whether or not we are
    // discoverable, used only while we are.
    if let Some(mdns) = mdns {
        let shared = Arc::downgrade(&shared);
        spawn(async move {
            let mut events = mdns.subscribe().await;
            while let Some(event) = events.next().await {
                let Some(shared) = shared.upgrade() else { return };
                let mut nearby = shared.nearby.lock().unwrap();
                match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. } => {
                        let user = endpoint_info.data.user_data().map(ToString::to_string);
                        match user.and_then(|user| UserId::parse(user).ok()) {
                            Some(user) => {
                                let addr = endpoint_info.into_endpoint_addr();
                                nearby.insert(addr.id, (user, addr));
                            }
                            None => {
                                nearby.remove(&endpoint_info.endpoint_id);
                            }
                        }
                    }
                    DiscoveryEvent::Expired { endpoint_id } => {
                        nearby.remove(&endpoint_id);
                    }
                    _ => {}
                }
            }
        });
    }
    let weak = client.downgrade();
    spawn(async move {
        while let Some(event) = arrived.recv().await {
            let Some(client) = weak.get() else { return };
            if let Err(error) = client.photon().route_receive(event).await {
                warn!(?error, "direct: a message could not be handled");
            }
        }
    });
    let router = Router::builder(endpoint).accept(ALPN, Accept(shared.clone())).spawn();
    let direct = Arc::new(Direct {
        router,
        shared,
        me: (user_id, device_id),
        connections: Default::default(),
        resting: Default::default(),
        sent: Default::default(),
    });
    client.photon().connect_route(direct).await?;
    Ok(id)
}

/// The direct route `client` was connected with, if any, given to `f`.
fn with<T>(client: &Client, f: impl FnOnce(&Direct) -> T) -> Option<T> {
    let route = client.photon().route()?;
    let any: &dyn std::any::Any = &*route;
    any.downcast_ref::<Direct>().map(f)
}

/// Turn being discoverable on or off (it starts off): see the crate's
/// documentation for what it shows and to whom. False if `client` has no
/// direct route.
pub fn set_discoverable(client: &Client, on: bool) -> bool {
    with(client, |direct| {
        direct.shared.discoverable.store(on, Ordering::Relaxed);
        let user = on.then(|| direct.me.0.as_str().parse().ok()).flatten();
        direct.router.endpoint().set_user_data_for_address_lookup(user);
    })
    .is_some()
}

/// The users advertising themselves on the local network, while we are
/// discoverable too. Nothing proves an advert.
pub fn nearby(client: &Client) -> Vec<OwnedUserId> {
    let users = with(client, |direct| {
        if !direct.shared.discoverable() {
            return Vec::new();
        }
        let nearby = direct.shared.nearby.lock().unwrap();
        let mut users: Vec<_> = nearby.values().map(|(user, _)| user.clone()).collect();
        users.sort();
        users.dedup();
        users
    });
    users.unwrap_or_default()
}

impl Direct {
    /// Ask the endpoint at `addr` and wait for its answer.
    async fn ask(&self, addr: &EndpointAddr, ask: &Ask) -> Option<Value> {
        let id = addr.id;
        if self.resting.lock().unwrap().get(&id).is_some_and(|since| since.elapsed() < REST) {
            return None;
        }
        let frame = serde_json::to_vec(ask).ok()?;
        let attempt = async {
            let cached = self.connections.lock().unwrap().get(&id).cloned();
            let connection = match cached {
                Some(connection) if connection.close_reason().is_none() => connection,
                _ => {
                    let endpoint = self.router.endpoint();
                    let connection = endpoint.connect(addr.clone(), ALPN).await.ok()?;
                    self.connections.lock().unwrap().insert(id, connection.clone());
                    connection
                }
            };
            let (mut send, mut recv) = connection.open_bi().await.ok()?;
            send.write_all(&frame).await.ok()?;
            send.finish().ok()?;
            serde_json::from_slice(&recv.read_to_end(MAX_FRAME).await.ok()?).ok()
        };
        let answer = timeout(attempt, PATIENCE).await.ok().flatten();
        if answer.is_none() {
            debug!(id = %id.fmt_short(), "direct: a device did not answer; resting it");
            self.connections.lock().unwrap().remove(&id);
            self.resting.lock().unwrap().insert(id, Instant::now());
            self.shared.alive.lock().unwrap().remove(&id);
        } else {
            self.shared.alive.lock().unwrap().insert(id, Instant::now());
        }
        answer
    }

    /// The first answer that is not null, asking `user`'s endpoints for
    /// `device` one at a time.
    async fn ask_user(&self, user: &UserId, device: &str, ask: &Ask) -> Option<Value> {
        for addr in self.shared.endpoints(user, device) {
            if let Some(answer) = self.ask(&addr, ask).await.filter(|answer| !answer.is_null()) {
                return Some(answer);
            }
        }
        None
    }
}

/// Put `device` of `user` at `addr` in `peers`, if its word for that is
/// taken.
fn place(
    peers: &mut Peers,
    user: &UserId,
    device: &DeviceId,
    addr: EndpointAddr,
    signed: bool,
) -> bool {
    // The device id is the announcer's own word, and an endpoint known is
    // one we dial and answer: one user's word is not taken for another's
    // endpoint, nor for devices without end.
    let taken =
        peers.iter().any(|(of, devices)| of != user && devices.values().any(|a| a.id == addr.id));
    let devices = peers.entry(user.to_owned()).or_default();
    // Nor an unsigned word for a device we know at another endpoint: any
    // device of the user's can say it.
    let moved = !signed && devices.get(device).is_some_and(|known| known.id != addr.id);
    if taken || moved || (!devices.contains_key(device) && devices.len() >= MAX_DEVICES) {
        return false;
    }
    // One device, one endpoint: an endpoint that moves to another device
    // id leaves the old one.
    devices.retain(|of, a| of == device || a.id != addr.id);
    devices.insert(device.to_owned(), addr);
    true
}

#[async_trait]
impl Route for Direct {
    fn address(&self) -> String {
        serde_json::to_string(&self.router.endpoint().addr()).unwrap_or_default()
    }

    fn learn(&self, user: &UserId, device: &DeviceId, address: &str, signed: bool) -> bool {
        let Ok(addr) = serde_json::from_str::<EndpointAddr>(address) else { return false };
        debug!(%user, %device, id = %addr.id.fmt_short(), "direct: a device's address");
        self.resting.lock().unwrap().remove(&addr.id);
        let peers = {
            let mut peers = self.shared.peers.lock().unwrap();
            if !place(&mut peers, user, device, addr, signed) {
                debug!(%user, %device, "direct: an address not taken");
                return true;
            }
            serde_json::to_vec(&*peers)
        };
        // Kept, so that after a restart we reach them (and take what they
        // send) before any server has told us of them again.
        if let (Ok(peers), Some(client)) = (peers, self.shared.client.get()) {
            spawn(async move {
                if let Err(error) = client.state_store().set_custom_value(STORE_PEERS, peers).await
                {
                    warn!(?error, "direct: the devices we know were not saved");
                }
            });
        }
        true
    }

    async fn send(&self, request: &mut send_event_to_device::v3::Request) {
        let event_type = request.event_type.to_string();
        if event_type == "m.room.encrypted" {
            return;
        }
        let own_devices = match self.shared.client.get() {
            Some(client) => client.photon().own_device_count(),
            None => return,
        };
        for (user, targets) in request.messages.iter_mut() {
            let mut known =
                self.shared.peers.lock().unwrap().get(user).cloned().unwrap_or_default();
            let mine = *user == self.me.0;
            if mine {
                known.remove(&self.me.1);
            }
            // Someone met on the local network only (none where a device
            // of theirs has announced itself).
            let adverts = if mine { Vec::new() } else { self.shared.adverts(user) };
            let mut done = Vec::new();
            for (target, content) in targets.iter() {
                let to: Vec<&EndpointAddr> = match target {
                    DeviceIdOrAllDevices::DeviceId(device) => {
                        known.get(device).into_iter().collect()
                    }
                    DeviceIdOrAllDevices::AllDevices => known.values().chain(&adverts).collect(),
                };
                // Of our own devices we know the count ourselves.
                let mut all = if mine { own_devices } else { 0 };
                let everyone = matches!(target, DeviceIdOrAllDevices::AllDevices);
                // With nobody to send to, only "all of our devices" where
                // this is the only one needs no copy by the server.
                if to.is_empty() && !(mine && everyone && all == 1) {
                    continue;
                }
                let Ok(content) = serde_json::from_str::<Value>(content.json().get()) else {
                    continue;
                };
                let ask = Ask::Event {
                    sender: self.me.0.clone(),
                    device: self.me.1.clone(),
                    event_type: event_type.clone(),
                    content,
                };
                let mut reached = 0;
                let answers =
                    futures_util::future::join_all(to.iter().map(|addr| self.ask(addr, &ask)));
                for answer in answers.await.into_iter().flatten() {
                    reached += 1;
                    // Every device of theirs, by their own count (which
                    // counts this device where they are ours).
                    all = all.max(answer.as_u64().unwrap_or(0) as u32);
                }
                self.sent.fetch_add(reached.into(), Ordering::Relaxed);
                let whole = !everyone || (all > 0 && reached + u32::from(mine) >= all);
                debug!(%user, ?target, reached, known = to.len(), all, "direct: sent");
                if whole && reached as usize == to.len() {
                    done.push(target.clone());
                }
            }
            for target in done {
                targets.remove(&target);
            }
        }
        request.messages.retain(|_, targets| !targets.is_empty());
    }

    async fn query(&self, user: &UserId) -> Option<Directory> {
        serde_json::from_value(self.ask_user(user, "*", &Ask::Query).await?).ok()
    }

    async fn claim(
        &self,
        user: &UserId,
        device: &str,
        algorithm: &OneTimeKeyAlgorithm,
    ) -> Option<(String, Value)> {
        let ask = Ask::Claim { device: device.to_owned(), algorithm: algorithm.clone() };
        serde_json::from_value(self.ask_user(user, device, &ask).await?).ok()
    }

    async fn close(&self) {
        self.connections.lock().unwrap().clear();
        let _ = self.router.shutdown().await;
    }

    fn counts(&self) -> (u64, u64) {
        (self.sent.load(Ordering::Relaxed), self.shared.received.load(Ordering::Relaxed))
    }

    fn keep(&self, keep: &dyn Fn(&UserId, &DeviceId) -> bool) {
        let peers = {
            let mut peers = self.shared.peers.lock().unwrap();
            let before: usize = peers.values().map(BTreeMap::len).sum();
            for (user, devices) in peers.iter_mut() {
                devices.retain(|device, _| keep(user, device));
            }
            peers.retain(|_, devices| !devices.is_empty());
            if before == peers.values().map(BTreeMap::len).sum::<usize>() {
                return;
            }
            serde_json::to_vec(&*peers)
        };
        if let (Ok(peers), Some(client)) = (peers, self.shared.client.get()) {
            spawn(async move {
                let _ = client.state_store().set_custom_value(STORE_PEERS, peers).await;
            });
        }
    }

    fn reachable(&self) -> Vec<OwnedUserId> {
        let alive = self.shared.alive.lock().unwrap();
        let peers = self.shared.peers.lock().unwrap();
        let lately =
            |addr: &EndpointAddr| alive.get(&addr.id).is_some_and(|at| at.elapsed() < ALIVE);
        peers
            .iter()
            .filter(|(user, devices)| **user != self.me.0 && devices.values().any(lately))
            .map(|(user, _)| user.clone())
            .collect()
    }
}

/// The accepting side.
#[derive(Clone)]
struct Accept(Arc<Shared>);

impl std::fmt::Debug for Accept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Accept")
    }
}

impl ProtocolHandler for Accept {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let id = connection.remote_id();
        let shared = &self.0;
        // Nothing is read from an endpoint nobody announced to us (unless
        // we are discoverable): a frame is buffered whole.
        if !shared.knows(id) && !shared.discoverable() {
            debug!(id = %id.fmt_short(), "direct: an endpoint nobody announced");
            return Ok(());
        }
        // One ask a stream; events in order.
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let Ok(bytes) = recv.read_to_end(MAX_FRAME).await else { break };
            let Ok(ask) = serde_json::from_slice::<Ask>(&bytes) else { break };
            let answer = match ask {
                Ask::Event { sender, device, event_type, content } => {
                    // Only from the endpoint its sender announced to us
                    // (unless we are discoverable). Without this anyone
                    // who can reach us could hand us to-device events
                    // under any sender's name, which so far only our
                    // server could.
                    if !shared.is_of(id, &sender, &device) && !shared.discoverable() {
                        debug!(id = %id.fmt_short(), %sender, "direct: not an endpoint of theirs");
                        break;
                    }
                    let event = json!({ "type": event_type, "sender": sender, "content": content });
                    let Ok(raw) = serde_json::value::to_raw_value(&event) else { break };
                    // Acknowledged once it is queued, not once it is acted on.
                    let Some(client) = shared.client.get() else { break };
                    if shared.inbound.try_send(Raw::from_json(raw)).is_err() {
                        break;
                    }
                    shared.received.fetch_add(1, Ordering::Relaxed);
                    shared.alive.lock().unwrap().insert(id, Instant::now());
                    json!(client.photon().own_device_count())
                }
                // Our keys are for those we share a room with (and, while
                // we are discoverable, for whoever asks).
                _ if !shared.knows(id) && !shared.discoverable() => {
                    debug!(id = %id.fmt_short(), "direct: asked by an endpoint nobody announced");
                    break;
                }
                ask => {
                    // Not in line: making a KeyPackage must not hold up the
                    // events behind it.
                    let weak = shared.client.clone();
                    spawn(async move {
                        let Some(client) = weak.get() else { return };
                        let answer = match ask {
                            Ask::Claim { device, algorithm } => {
                                json!(client.photon().fresh_key(&device, &algorithm).await)
                            }
                            _ => json!(client.photon().own_keys().await),
                        };
                        if let Ok(answer) = serde_json::to_vec(&answer)
                            && send.write_all(&answer).await.is_ok()
                        {
                            let _ = send.finish();
                        }
                    });
                    continue;
                }
            };
            let Ok(answer) = serde_json::to_vec(&answer) else { break };
            if send.write_all(&answer).await.is_err() || send.finish().is_err() {
                break;
            }
        }
        connection.close(0u32.into(), b"done");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone)]
    struct Nobody;

    impl ProtocolHandler for Nobody {
        async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
            connection.closed().await;
            Ok(())
        }
    }

    /// Whose word moves a device: its own key's, not another device's of
    /// the same user, and never another user's.
    #[test]
    fn test_an_unsigned_address_moves_no_device_we_know() {
        let addr = || EndpointAddr::from(SecretKey::generate().public());
        let (bob, carl) = (ruma::user_id!("@bob:x"), ruma::user_id!("@carl:x"));
        let (phone, laptop) = (ruma::device_id!("PHONE"), ruma::device_id!("LAPTOP"));
        let mut peers = Peers::new();
        let (first, second, third) = (addr(), addr(), addr());
        assert!(place(&mut peers, bob, phone, first.clone(), false));
        assert!(!place(&mut peers, bob, phone, second.clone(), false));
        assert_eq!(peers[bob][phone].id, first.id);
        assert!(place(&mut peers, bob, phone, second.clone(), true));
        assert_eq!(peers[bob][phone].id, second.id);
        assert!(place(&mut peers, bob, laptop, third, false));
        assert!(!place(&mut peers, carl, phone, second, true));
    }

    /// Two endpoints on this network find each other by id alone: no
    /// address is given, and there is no relay or DNS to ask.
    #[tokio::test]
    #[ignore = "needs multicast on the local network"]
    async fn test_an_endpoint_is_found_on_the_local_network_by_its_id() {
        let (alice, _) = bind(SecretKey::generate(), false).await.unwrap();
        let (bob, _mdns) = bind(SecretKey::generate(), false).await.unwrap();
        let _router = Router::builder(bob.clone()).accept(ALPN, Nobody).spawn();
        let found = timeout(alice.connect(EndpointAddr::from(bob.id()), ALPN), PATIENCE * 2).await;
        assert!(found.is_ok_and(|connection| connection.is_ok()), "bob was not found by mDNS");
    }
}
