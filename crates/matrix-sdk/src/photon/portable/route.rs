//! A second route to a user's devices, beside whichever homeserver or
//! [`super::Transport`] the client has: what a [`Route`] carries is never
//! shown to the server, and whatever it cannot carry goes the usual way.
//!
//! A route carries three things: to-device messages, key queries (a
//! user's device and cross-signing keys, answered by a device of theirs
//! from what it holds) and KeyPackage claims (answered with a package made
//! for the asker). Keys are still uploaded to the server, so that whoever
//! cannot reach us directly finds them there.
//!
//! **Who learns an address.** There is no directory of addresses. A device
//! announces its address to the members of its rooms (and to its user's
//! other devices) in a control message sealed to them
//! ([`SyncBody::Direct`]), and a route accepts only what comes from an
//! address announced to it the same way. A server learns nobody's address;
//! a room's members learn each other's.
//!
//! **When the server is skipped.** A message to one named device is
//! skipped once that device acknowledges it. A message to all of a user's
//! devices (`*`) is skipped only if every device we know of theirs
//! acknowledges it and they are as many as the user's devices: each
//! acknowledgement says how many devices its sender's device group holds
//! ([`Photon::own_device_count`]). Otherwise the server's copy is sent as
//! well, and devices reached both ways see it twice (hadron drops what it
//! has seen). A key query or claim is answered by the route for the users
//! it reaches and by the server for the rest.
//!
//! Olm messages (`m.room.encrypted`) and Olm one-time keys stay with the
//! server: the crypto stack wants them through sync.
// ponytail: a device counts its device group every `COUNT`, so for that
// long after a device of the user's is admitted a message may reach the
// others directly and the new one only by repair. Count on device group
// changes if it matters.

use std::{
    any::Any,
    collections::BTreeSet,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use matrix_sdk_common::{
    SendOutsideWasm, SyncOutsideWasm, deserialized_responses::ProcessedToDeviceEvent,
    executor::spawn, sleep::sleep,
};
use ruma::{
    DeviceId, OneTimeKeyAlgorithm, OwnedUserId, RoomId, UserId,
    api::{
        OutgoingRequest,
        client::{
            keys::{claim_keys, get_keys},
            to_device::send_event_to_device,
        },
        error::FromHttpResponseError,
    },
    events::{AnyToDeviceEvent, room::member::MembershipState},
    serde::Raw,
    time::Instant,
};
use serde_json::{Map, Value, json};
use tracing::{debug, warn};

use super::{Directory, TransportError, respond};
use crate::{
    Client, HttpError, HttpResult,
    photon::{
        Ingested, Peer, Photon, Result,
        fermion::keys::KEY_PACKAGE_ALGORITHM,
        transport::{PhotonSyncContent, SyncBody},
    },
};

/// How often our address is announced again.
const AGAIN: Duration = Duration::from_secs(600);
/// How often we count the devices in our device group.
const COUNT: Duration = Duration::from_secs(10);
/// How many KeyPackages we make for askers in one [`MINT_WINDOW`]: each
/// one is private key material we keep for weeks.
const MINT_LIMIT: u32 = 20;
const MINT_WINDOW: Duration = Duration::from_secs(60);

/// A second route to devices. Give one to [`Photon::connect_route`]; it
/// hands what it receives to [`Photon::route_receive`] and answers what it
/// is asked from [`Photon::own_keys`] and [`Photon::fresh_key`].
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
pub trait Route: Any + fmt::Debug + SendOutsideWasm + SyncOutsideWasm {
    /// Where this device can be reached, as told to the members of its
    /// rooms.
    fn address(&self) -> String;

    /// `device` of `user` said it can be reached at `address`, in a
    /// control message that vouches for the user. `signed` if the
    /// device's own key signed for the address; one that is not signed is
    /// the word of any device of the user's, and must not move a device
    /// we know to another endpoint. False if the address cannot be read.
    fn learn(&self, user: &UserId, device: &DeviceId, address: &str, signed: bool) -> bool;

    /// Send what we can of `request`, removing from it every message that
    /// needs no copy by the server.
    async fn send(&self, request: &mut send_event_to_device::v3::Request);

    /// Ask a device of `user` for the user's device and cross-signing
    /// keys.
    async fn query(&self, user: &UserId) -> Option<Directory>;

    /// Ask `device` of `user` (`*`: any of them) for a key of `algorithm`
    /// made for us: its id and the key.
    async fn claim(
        &self,
        user: &UserId,
        device: &str,
        algorithm: &OneTimeKeyAlgorithm,
    ) -> Option<(String, Value)>;

    /// Close the route: everything goes by the server again.
    async fn close(&self);

    /// Forget the devices `keep` does not hold for.
    fn keep(&self, _keep: &dyn Fn(&UserId, &DeviceId) -> bool) {}

    /// How many messages went, and came, by this route.
    fn counts(&self) -> (u64, u64);

    /// The users a device of whom answered or sent by this route lately:
    /// for an application to show.
    fn reachable(&self) -> Vec<OwnedUserId> {
        Vec::new()
    }
}

/// Where the ids of the events that came by the route are kept.
const BY_ROUTE: &[u8] = b"hadron.direct.arrived";

#[cfg(not(target_family = "wasm"))]
tokio::task_local! {
    /// Set while what a route received is being handled.
    static ARRIVING: ();
}

/// Whether what is being handled now came by the route.
#[cfg(not(target_family = "wasm"))]
pub(crate) fn arriving() -> bool {
    ARRIVING.try_with(|_| ()).is_ok()
}

/// A client's route and what hadron keeps about it.
#[derive(Debug)]
pub(crate) struct RouteState {
    route: Arc<dyn Route>,
    /// How many devices our own device group held when last counted (0:
    /// not known).
    own_devices: AtomicU32,
    /// The users we told our address since we connected.
    told: Mutex<BTreeSet<OwnedUserId>>,
    /// When the current [`MINT_WINDOW`] began, and the KeyPackages made
    /// in it.
    minted: Mutex<(Instant, u32)>,
    /// Addresses announced by users the room did not yet say were
    /// members (an announcement can outrun the join it follows): learnt
    /// if the room comes to say so ([`Photon::greet_direct`]).
    waiting: Mutex<Vec<(ruma::OwnedRoomId, OwnedUserId, ruma::OwnedDeviceId, String, bool)>>,
    /// Closed ([`Photon::disconnect_route`]): nothing more is sent,
    /// announced or learnt by it.
    closed: std::sync::atomic::AtomicBool,
}

impl RouteState {
    pub(crate) fn closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
}

impl Photon {
    /// Send this client's hadron traffic by `route` where it reaches, and
    /// announce its address to the members of our rooms.
    pub async fn connect_route(&self, route: Arc<dyn Route>) -> crate::Result<()> {
        let state = RouteState {
            route,
            own_devices: Default::default(),
            told: Default::default(),
            minted: Mutex::new((Instant::now(), 0)),
            waiting: Default::default(),
            closed: Default::default(),
        };
        if self.state().route.set(state).is_err() {
            return Err(TransportError("already connected".into()).into());
        }
        // Handlers before traffic.
        let _ = self.client.photon();
        if let Ok(Some(saved)) = self.client.state_store().get_custom_value(BY_ROUTE).await {
            let saved: Vec<ruma::OwnedEventId> = serde_json::from_slice(&saved).unwrap_or_default();
            self.state().by_route.lock().expect("not poisoned").extend(saved);
        }
        self.count_devices().await;
        let weak = self.client.downgrade();
        spawn(async move {
            let mut announced: Option<Instant> = None;
            while let Some(client) = weak.get() {
                let photon = client.photon();
                if photon.state().route.get().is_none_or(RouteState::closed) {
                    return;
                }
                photon.count_devices().await;
                if announced.is_none_or(|at| at.elapsed() >= AGAIN) {
                    // The first asks for theirs; the rest only refresh ours.
                    let reply = announced.is_some();
                    if let Err(error) = photon.announce_direct(None, reply).await {
                        warn!(?error, "route: could not announce our address");
                    }
                    announced = Some(Instant::now());
                }
                drop(client);
                sleep(COUNT).await;
            }
        });
        Ok(())
    }

    /// The route beside this client's homeserver, if any.
    pub fn route(&self) -> Option<Arc<dyn Route>> {
        self.state().route.get().map(|state| state.route.clone())
    }

    /// Close the route: everything goes by the server again.
    pub async fn disconnect_route(&self) {
        if let Some(state) = self.state().route.get() {
            state.closed.store(true, Ordering::Relaxed);
            state.route.close().await;
        }
    }

    /// How many messages this client sent and received by its route.
    pub fn route_counts(&self) -> (u64, u64) {
        self.state().route.get().map_or((0, 0), |state| state.route.counts())
    }

    /// A to-device event the route received. The route vouches for its
    /// sender as a homeserver would: it came from an address that sender
    /// announced to us.
    pub async fn route_receive(&self, event: Raw<AnyToDeviceEvent>) -> crate::Result<()> {
        let event = ProcessedToDeviceEvent::PlainText(event);
        let events = [event];
        let handling = self.client.handle_sync_to_device_events(&events);
        // The handlers run in this task, so they can tell (`arriving`).
        #[cfg(not(target_family = "wasm"))]
        let handling = ARRIVING.scope((), handling);
        Ok(handling.await?)
    }

    /// Remember, across restarts, that an event first reached us by the
    /// route.
    // ponytail: the whole list (up to EPOCH_OF_CAP ids, then it starts over)
    // is written again for each event; stamp the stored event instead if the
    // writes show up.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn note_by_route(&self, event_id: ruma::OwnedEventId) {
        self.state().set_by_route(event_id);
        let ids: Vec<_> =
            self.state().by_route.lock().expect("not poisoned").iter().cloned().collect();
        let saved = serde_json::to_vec(&ids).expect("event ids serialize");
        if let Err(error) = self.client.state_store().set_custom_value(BY_ROUTE, saved).await {
            warn!(?error, "route: could not save which events came by it");
        }
    }

    /// Whether `event_id` first reached this device by its route, not by
    /// the server.
    pub fn arrived_by_route(&self, event_id: &ruma::EventId) -> bool {
        self.state().by_route.lock().expect("not poisoned").contains(event_id)
    }

    /// The users reachable by the route now ([`Route::reachable`]).
    pub fn route_reachable(&self) -> Vec<OwnedUserId> {
        self.state().route.get().map(|state| state.route.reachable()).unwrap_or_default()
    }

    /// How many devices hold our leaf (those in our device group), 0 if
    /// not known. A route sends it with each acknowledgement: a sender that
    /// reached fewer of ours than this leaves the rest to the server.
    pub fn own_device_count(&self) -> u32 {
        self.state().route.get().map_or(0, |state| state.own_devices.load(Ordering::Relaxed))
    }

    /// What `/keys/query` says of our user, from what this device holds:
    /// the answer to a [`Route::query`].
    pub async fn own_keys(&self) -> Option<Directory> {
        let me = self.client.user_id()?;
        let mut directory = Directory::default();
        let devices = self.client.encryption().get_user_devices(me).await.ok()?;
        for device in devices.devices() {
            let keys = serde_json::to_value(device.inner.as_device_keys()).ok()?;
            directory.device_keys.insert(device.device_id().to_owned(), keys);
        }
        let olm = self.client.olm_machine().await;
        let identity = olm.as_ref()?.get_identity(me, None).await.ok()?;
        // Not the user-signing key: a server gives that to its owner only.
        if let Some(identity) = identity.and_then(|identity| identity.own()) {
            directory.master_key = serde_json::to_value(identity.master_key().as_ref()).ok();
            directory.self_signing_key =
                serde_json::to_value(identity.self_signing_key().as_ref()).ok();
        }
        Some(directory)
    }

    /// A KeyPackage made now for whoever asked: the answer to a
    /// [`Route::claim`] for `device` (`*`, or this one) and `algorithm`.
    /// None for anything else, and once too many were asked for.
    pub async fn fresh_key(
        &self,
        device: &str,
        algorithm: &OneTimeKeyAlgorithm,
    ) -> Option<(String, Value)> {
        let state = self.state().route.get()?;
        let ours = Some(device) == self.client.device_id().map(DeviceId::as_str);
        if algorithm.as_str() != KEY_PACKAGE_ALGORITHM
            || !(ours || (device == "*" && self.shared_leaf()))
        {
            return None;
        }
        {
            let mut minted = state.minted.lock().unwrap();
            if minted.0.elapsed() >= MINT_WINDOW {
                *minted = (Instant::now(), 0);
            }
            if minted.1 >= MINT_LIMIT {
                return None;
            }
            minted.1 += 1;
        }
        let (id, key, _) = self.make_key_packages(1, false).await.ok()?.pop()?;
        Some((id.to_string(), serde_json::to_value(key).ok()?))
    }

    /// Count the devices that hold our leaf.
    async fn count_devices(&self) {
        let Some(state) = self.state().route.get() else { return };
        let devices = match self.device_group().await {
            Some(group) => self
                .with_group(&group, |g, _, _| Ok(g.members().count() as u32))
                .await
                .ok()
                .flatten()
                .unwrap_or(0),
            None => 0,
        };
        state.own_devices.store(devices, Ordering::Relaxed);
    }

    /// Tell `to` (or, with `None`, every member of every room of ours) our
    /// address. `reply` is set on an answer, which is not answered again.
    async fn announce_direct(&self, to: Option<(&RoomId, &UserId)>, reply: bool) -> Result<()> {
        let Some(state) = self.state().route.get().filter(|state| !state.closed()) else {
            return Ok(());
        };
        let addr = state.route.address();
        let signature = match (self.client.user_id(), self.client.device_id()) {
            (Some(me), Some(device)) => {
                self.sign(&direct_statement(me, device, &addr)).await.ok().and_then(|by| {
                    by.into_values().flat_map(std::collections::BTreeMap::into_values).next()
                })
            }
            _ => None,
        };
        let body = SyncBody::Direct { addr, signature, reply };
        if let Some((room_id, user)) = to {
            if !self.direct_reaches(room_id, user).await {
                return Ok(());
            }
            state.told.lock().unwrap().insert(user.to_owned());
            let content = PhotonSyncContent { room_id: room_id.to_owned(), body };
            return self.send_sync_to_users(&[user.to_owned()], &content).await;
        }
        // Each user once, by the first room we share. Our own devices are
        // members of every room of ours, so they are told too.
        let mut told = BTreeSet::new();
        let mut met = BTreeSet::new();
        state.told.lock().unwrap().clear();
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            let room_id = room.room_id();
            let members = self
                .with_dag(room_id, |dag| Ok(crate::photon::members(dag, &[MembershipState::Join])?))
                .await?
                .unwrap_or_default();
            met.extend(members.iter().cloned());
            let mut new = Vec::new();
            for user in members {
                if !told.contains(&user) && self.direct_reaches(room_id, &user).await {
                    told.insert(user.clone());
                    new.push(user);
                }
            }
            if new.is_empty() {
                continue;
            }
            state.told.lock().unwrap().extend(new.iter().cloned());
            let content = PhotonSyncContent { room_id: room_id.to_owned(), body: body.clone() };
            if let Err(error) = self.send_sync_to_users(&new, &content).await {
                warn!(%room_id, ?error, "route: could not announce our address to a room");
            }
        }
        // Forget the endpoints of whoever we share no room with any more,
        // and of devices of ours that left our device group: a known
        // endpoint is sent our traffic and answered.
        let me = self.client.user_id().map(ToOwned::to_owned);
        let ours = match self.device_group().await {
            Some(group) => self
                .with_group(&group, |g, _, _| {
                    Ok(g.members()
                        .filter_map(|m| crate::photon::fermion::device_of(&m.credential))
                        .map(|(_, device)| device)
                        .collect::<BTreeSet<_>>())
                })
                .await
                .ok()
                .flatten(),
            None => None,
        };
        state.route.keep(&|user, device| {
            if Some(user) == me.as_deref() {
                ours.as_ref().is_none_or(|ours| ours.contains(device))
            } else {
                met.contains(user)
            }
        });
        Ok(())
    }

    /// Whether a control message can be sealed to `user` in the room: they
    /// are us, or their member event there gives an inbox key (an invitee's
    /// does not yet). Nobody is counted as told before that.
    async fn direct_reaches(&self, room_id: &RoomId, user: &UserId) -> bool {
        Some(user) == self.client.user_id()
            || self.inboxes_of(room_id, user).await.is_ok_and(|inboxes| !inboxes.is_empty())
    }

    /// `sender` was heard from over the control channel: tell them our
    /// address if we have not yet (a room made, or a member met, since we
    /// connected).
    pub(crate) async fn greet_direct(&self, room_id: &RoomId, sender: &UserId) {
        let waited = self.state().route.get().is_some_and(|state| {
            let waiting = state.waiting.lock().unwrap();
            waiting.iter().any(|(room, user, ..)| room == room_id && user == sender)
        });
        if !waited && !self.direct_untold(sender) {
            return;
        }
        // Only a member of the room: the name on a message is its
        // transport's word, and our address is for members.
        let joined = self
            .with_dag(room_id, |dag| Ok(crate::photon::members(dag, &[MembershipState::Join])?))
            .await;
        if !joined.ok().flatten().is_some_and(|members| members.iter().any(|m| m == sender)) {
            return;
        }
        if let Some(state) = self.state().route.get().filter(|state| !state.closed()) {
            let mut waiting = state.waiting.lock().unwrap();
            for (_, _, device, addr, signed) in
                waiting.iter().filter(|(room, user, ..)| room == room_id && user == sender)
            {
                state.route.learn(sender, device, addr, *signed);
            }
            waiting.retain(|(room, user, ..)| !(room == room_id && user == sender));
        }
        if !self.direct_untold(sender) {
            return;
        }
        if let Err(error) = self.announce_direct(Some((room_id, sender)), false).await {
            warn!(%sender, ?error, "route: could not tell a user our address");
        }
    }

    /// Whether we have a route and have not told `user` of it.
    pub(crate) fn direct_untold(&self, user: &UserId) -> bool {
        let state = self.state().route.get();
        state.is_some_and(|state| !state.closed() && !state.told.lock().unwrap().contains(user))
    }

    /// A device announced its address. The control channel has vouched
    /// for `sender`: the message was signed by their leaf's key, or by a
    /// device of ours.
    pub(crate) async fn on_direct(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        device: &Peer,
        addr: String,
        signature: Option<String>,
        reply: bool,
    ) -> Result<Ingested> {
        let Some(state) = self.state().route.get().filter(|state| !state.closed()) else {
            return Ok(Ingested::Ignored("no route here".into()));
        };
        let device = device.device_id();
        if (Some(sender), Some(device)) == (self.client.user_id(), self.client.device_id()) {
            return Ok(Ingested::Ignored("our own address".into()));
        }
        // The device named is the sender's word, and the sender is any
        // device that holds the user's leaf key: the device's own key
        // signs for the address. A device of another user's whose key we
        // do not hold cannot be checked (no guarantee rests on their
        // device list, S17): its address is taken unsigned, and then only
        // if it moves no device we know (`Route::learn`).
        let key = match self.client.encryption().get_device(sender, device).await {
            Ok(Some(known)) => known.ed25519_key(),
            _ => None,
        };
        let signed = match (&key, &signature) {
            (Some(key), Some(signature)) => {
                let statement = direct_statement(sender, device, &addr);
                if !vodozemac::Ed25519Signature::from_base64(signature)
                    .is_ok_and(|by| key.verify(statement.as_bytes(), &by).is_ok())
                {
                    return Ok(Ingested::Dropped("an address its device did not sign".into()));
                }
                true
            }
            (Some(_), None) => {
                return Ok(Ingested::Dropped("an address its device did not sign".into()));
            }
            (None, _) if Some(sender) == self.client.user_id() => {
                return Ok(Ingested::Dropped("an address of no device of ours".into()));
            }
            (None, _) => false,
        };
        // Only from a device of ours or a member of a room we are in: a
        // known endpoint is one we answer key queries and claims for and
        // take events from, and anyone can seal a message to us.
        if Some(sender) != self.client.user_id() {
            let joined = self
                .with_dag(room_id, |dag| Ok(crate::photon::members(dag, &[MembershipState::Join])?))
                .await;
            if !joined.ok().flatten().is_some_and(|members| members.iter().any(|m| m == sender)) {
                // Kept a while, in case the room is about to say so.
                let mut waiting = state.waiting.lock().unwrap();
                if waiting.len() >= 64 {
                    waiting.remove(0);
                }
                waiting.push((
                    room_id.to_owned(),
                    sender.to_owned(),
                    device.to_owned(),
                    addr,
                    signed,
                ));
                return Ok(Ingested::Dropped(
                    "an address from nobody we share the room with".into(),
                ));
            }
        }
        debug!(%sender, %device, "route: a device's address");
        if !state.route.learn(sender, device, &addr, signed) {
            return Ok(Ingested::Dropped("an address we cannot read".into()));
        }
        if !reply {
            self.announce_direct(Some((room_id, sender)), true).await?;
        }
        Ok(Ingested::Accepted)
    }
}

/// What a device's key signs to say it is reached at `addr`.
pub(crate) fn direct_statement(user: &UserId, device: &DeviceId, addr: &str) -> String {
    format!("hadron.direct|{user}|{device}|{addr}")
}

/// Take from `request` what the client's route can do itself, before the
/// server sees it: the whole answer if nothing was left for the server,
/// else `None` with what the route did removed from the request.
pub(crate) async fn divert<R>(
    client: &Client,
    request: &mut R,
) -> HttpResult<Option<R::IncomingResponse>>
where
    R: OutgoingRequest + 'static,
    HttpError: From<FromHttpResponseError<R::EndpointError>>,
{
    let Some(state) = client.inner.photon.route.get().filter(|state| !state.closed()) else {
        return Ok(None);
    };
    let request: &mut dyn Any = request;
    let body = if let Some(r) = request.downcast_mut::<send_event_to_device::v3::Request>() {
        // Only our own traffic: what a route receives goes to photon's
        // handlers, not to the crypto machine, so a verification or a key
        // request sent by it would be acknowledged and lost.
        let ours = [
            "io.element.hadron.",
            "org.matrix.experimental.photon.",
            "org.matrix.experimental.fermion.",
        ];
        let event_type = r.event_type.to_string();
        if !ours.iter().any(|prefix| event_type.starts_with(prefix)) {
            return Ok(None);
        }
        let named = r.messages.keys().cloned().collect();
        state.route.send(r).await;
        crate::photon::delivery::carried(named, r.messages.keys().cloned());
        r.messages.is_empty().then(|| json!({}))
    } else if let Some(r) = request.downcast_mut::<get_keys::v3::Request>() {
        query(client, &*state.route, r).await
    } else if let Some(r) = request.downcast_mut::<claim_keys::v3::Request>() {
        claim(client, &*state.route, r).await
    } else {
        None
    };
    body.map(|body| respond::<R>(200, &body)).transpose()
}

/// Name the servers of `users` as having failed to answer.
fn failed<'a>(users: impl Iterator<Item = &'a OwnedUserId>) -> Value {
    Value::Object(users.map(|user| (user.server_name().to_string(), json!({}))).collect())
}

/// Answer a key query from the route for the users it reaches and from
/// the server for the rest. `None` if the route reached nobody.
async fn query(client: &Client, route: &dyn Route, r: &mut get_keys::v3::Request) -> Option<Value> {
    // Our own keys are the server's to say: it is where we put them.
    let me = client.user_id();
    let users: Vec<_> = r.device_keys.keys().filter(|user| Some(&***user) != me).cloned().collect();
    let answers = futures_util::future::join_all(users.iter().map(|user| route.query(user))).await;
    let answered: Vec<_> =
        users.into_iter().zip(answers).filter_map(|(user, answer)| Some((user, answer?))).collect();
    if answered.is_empty() {
        return None;
    }
    let wanted: Vec<_> =
        answered.iter().filter_map(|(user, _)| r.device_keys.remove(user)).collect();
    let mut body = json!({});
    if !r.device_keys.is_empty() {
        // Boxed: this is `send_inner` calling itself.
        match Box::pin(client.send_inner(r.clone(), None, Default::default())).await {
            Ok(rest) => {
                body = json!({
                    "device_keys": rest.device_keys,
                    "master_keys": rest.master_keys,
                    "self_signing_keys": rest.self_signing_keys,
                    "user_signing_keys": rest.user_signing_keys,
                    "failures": rest.failures,
                });
            }
            Err(error) => {
                debug!(?error, "route: the server did not answer for the other users");
                body["failures"] = failed(r.device_keys.keys());
            }
        }
    }
    for ((user, directory), wanted) in answered.into_iter().zip(wanted) {
        let devices: Map<String, Value> = directory
            .device_keys
            .into_iter()
            .filter(|(device, _)| wanted.is_empty() || wanted.contains(device))
            .map(|(device, keys)| (device.to_string(), keys))
            .collect();
        body["device_keys"][user.as_str()] = devices.into();
        if let Some(key) = directory.master_key {
            body["master_keys"][user.as_str()] = key;
        }
        if let Some(key) = directory.self_signing_key {
            body["self_signing_keys"][user.as_str()] = key;
        }
    }
    Some(body)
}

/// Answer a key claim from the route for the devices it reaches and from
/// the server for the rest. `None` if the route reached nobody.
async fn claim(
    client: &Client,
    route: &dyn Route,
    r: &mut claim_keys::v3::Request,
) -> Option<Value> {
    let me = client.user_id();
    let mut claimed = Vec::new();
    for (user, devices) in r.one_time_keys.iter_mut().filter(|(user, _)| Some(&***user) != me) {
        for (device, algorithm) in devices.clone() {
            if let Some((id, key)) = route.claim(user, device.as_str(), &algorithm).await {
                devices.remove(&device);
                claimed.push((user.clone(), device, id, key));
            }
        }
    }
    if claimed.is_empty() {
        return None;
    }
    r.one_time_keys.retain(|_, devices| !devices.is_empty());
    let mut body = json!({});
    if !r.one_time_keys.is_empty() {
        match Box::pin(client.send_inner(r.clone(), None, Default::default())).await {
            Ok(rest) => {
                body = json!({ "one_time_keys": rest.one_time_keys, "failures": rest.failures });
            }
            Err(error) => {
                debug!(?error, "route: the server did not answer for the other devices");
                body["failures"] = failed(r.one_time_keys.keys());
            }
        }
    }
    for (user, device, id, key) in claimed {
        body["one_time_keys"][user.as_str()][device.as_str()] = json!({ id: key });
    }
    Some(body)
}
