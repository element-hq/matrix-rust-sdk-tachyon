//! Portable transports: hadron rooms carried by something other than a
//! Matrix homeserver (`docs/hadron/TRANSPORTS.md`).
//!
//! The transports themselves live in crates of their own
//! (`matrix-sdk-portable-fs`, `-atproto`, `-iroh`): this module is the seam
//! they plug into, the [`Transport`] and [`route::Route`] traits.
//!
//! Hadron asks its homeserver for six things: device and cross-signing keys,
//! one-time keys and KeyPackages, to-device delivery, account data (secret
//! storage and the saved rooms), large payloads, and optionally an arbiter.
//! A portable transport supplies the first four itself; payloads are always
//! inlined and a portable room has no arbiter. Nothing in the room model or
//! in matrix-sdk-crypto changes: the transport answers the ruma requests the
//! client sends (`intercept`, from [`Client::send_inner`]) and feeds what
//! arrives back in as a sync response ([`Client::portable_receive`]).
//!
//! A [`route::Route`] is a different thing: a second way to a user's
//! devices, beside whichever transport (or homeserver) the client has.

pub mod route;

use std::{
    any::Any,
    collections::{BTreeMap, HashSet},
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use matrix_sdk_common::{SendOutsideWasm, SyncOutsideWasm};

use ruma::{
    DeviceId, OneTimeKeyAlgorithm, OwnedDeviceId, OwnedEventId, OwnedOneTimeKeyId, OwnedRoomId,
    OwnedUserId, RoomId, TransactionId, UInt, UserId,
    api::{
        IncomingResponseExt as _, OutgoingRequest,
        client::{
            config::{get_global_account_data, set_global_account_data},
            keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
            sync::sync_events,
            to_device::send_event_to_device,
        },
        error::FromHttpResponseError,
    },
    events::AnyToDeviceEvent,
    events::StaticEventContent as _,
    events::room::member::MembershipState,
    exports::http,
    serde::Raw,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{debug, instrument};

use super::{
    Photon,
    event::Pdu,
    identity,
    transport::{PhotonEventContent, PhotonInviteContent},
};
use crate::{Client, HttpError, HttpResult, Result};

/// A transport error, surfaced as [`HttpError::Transport`].
#[derive(Debug, Clone)]
pub struct TransportError(pub String);

impl From<&str> for TransportError {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<TransportError> for super::Error {
    fn from(e: TransportError) -> Self {
        Self::Sdk(crate::Error::Http(Box::new(HttpError::Transport(e.0))))
    }
}

impl From<TransportError> for HttpError {
    fn from(e: TransportError) -> Self {
        HttpError::Transport(e.0)
    }
}

impl From<TransportError> for crate::Error {
    fn from(e: TransportError) -> Self {
        crate::Error::Http(Box::new(HttpError::Transport(e.0)))
    }
}

impl From<String> for TransportError {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportError {}

/// What a transport answers a request with: the body a homeserver would
/// have answered with.
pub type Answer = Result<Value, TransportError>;

/// The state event (with an empty state key) that says where a room its
/// transport carries is to be found: the content is the transport's own.
/// Any member may set it (the room's power levels say so from the start),
/// and where two do at once the room's state settles on one, so everyone
/// ends up in the same place.
pub const PLACE: &str = "org.matrix.experimental.photon.place";

/// A room's [`PLACE`] event.
#[derive(Clone, Debug)]
pub struct Place {
    /// Its id: which place this is.
    pub event_id: OwnedEventId,
    /// Who set it.
    pub sender: OwnedUserId,
    /// What the transport put there.
    pub content: Value,
}

/// Who a room its transport carries is for, and where it is.
#[derive(Clone, Debug, Default)]
pub struct Carriage {
    /// The users joined or invited.
    pub users: Vec<OwnedUserId>,
    /// Those of them who are joined.
    pub joined: Vec<OwnedUserId>,
    /// Where the room is, if it has been put anywhere.
    pub place: Option<Place>,
    /// Who has left or been removed, and by whom, by an event that
    /// `place` was not set after: they may still be able to read there.
    pub left: Vec<(OwnedUserId, OwnedUserId)>,
    /// The room's newest events here.
    pub heads: Vec<OwnedEventId>,
}

/// A transport standing in for the homeserver: it answers the requests
/// hadron would have sent one, and hands what arrives to
/// [`Photon::portable_receive`]. Give one to [`Photon::connect_portable`].
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
pub trait Transport: Any + fmt::Debug + SendOutsideWasm + SyncOutsideWasm {
    /// `/keys/upload`: our device keys, one-time keys and fallback keys
    /// (MLS KeyPackages among them, by algorithm).
    async fn keys_upload(&self, request: &upload_keys::v3::Request) -> Answer;
    /// `/keys/query`.
    async fn keys_query(&self, request: &get_keys::v3::Request) -> Answer;
    /// `/keys/claim`. A claim for device `*` is for a KeyPackage of the
    /// user's one leaf, whichever device published it.
    async fn keys_claim(&self, request: &claim_keys::v3::Request) -> Answer;
    /// `/keys/device_signing/upload`.
    async fn upload_signing_keys(&self, request: &upload_signing_keys::v3::Request) -> Answer;
    /// `/keys/signatures/upload`.
    async fn upload_signatures(&self, request: &upload_signatures::v3::Request) -> Answer;
    /// `/sendToDevice`.
    async fn send_to_device(&self, request: &send_event_to_device::v3::Request) -> Answer;
    /// Set global account data.
    async fn account_data_set(&self, request: &set_global_account_data::v3::Request) -> Answer;
    /// Global account data, `None` where there is none of the type.
    async fn account_data_get(
        &self,
        request: &get_global_account_data::v3::Request,
    ) -> Result<Option<Value>, TransportError>;
    /// Stop for good: sends after this fail.
    fn disconnect(&self);
    /// What our own network calls us (`@alice.bsky.social`,
    /// `@alice@example.social`), where our Matrix user id is not it: the
    /// `displayname` of our member events, so that other networks' apps
    /// show a name a person would know. Ours to claim, as any Matrix
    /// display name is: nobody checks it against the id.
    async fn display_name(&self) -> Option<String> {
        None
    }

    /// Whether this transport carries rooms itself: a room made over it
    /// has no MLS group, and its events go to [`Self::room_post`] as they
    /// are (signed, not encrypted). Who can read such a room, and who can
    /// write to it, is then the transport's to keep
    /// (`docs/hadron/TRANSPORTS.md` §2.4).
    fn carries_rooms(&self) -> bool {
        false
    }
    /// A room of ours was created: make somewhere to carry it.
    async fn room_create(&self, _room_id: &RoomId) -> Result<(), TransportError> {
        Err(TransportError("this transport carries no rooms".into()))
    }
    /// Hand `user` the invite `bundle` (a [`PhotonInviteContent`]), to give
    /// their [`Photon::portable_room_invite`].
    async fn room_invite(
        &self,
        _room_id: &RoomId,
        _user: &UserId,
        _bundle: Value,
    ) -> Result<(), TransportError> {
        Err(TransportError("this transport carries no rooms".into()))
    }
    /// We are about to invite `user` to the room: the last moment to
    /// change where it is carried (see [`PLACE`]) so that the invite's
    /// bundle says where that is.
    async fn room_opening(&self, _room_id: &RoomId, _user: &UserId) -> Result<(), TransportError> {
        Ok(())
    }
    /// We accept an invite to the room: get to where it is carried. What
    /// is posted to the room before we are there waits.
    async fn room_join(&self, _room_id: &RoomId) -> Result<(), TransportError> {
        Err(TransportError("this transport carries no rooms".into()))
    }
    /// Give `content` (of type `event_type`) to everyone the room is
    /// carried to, for their [`Photon::portable_room_receive`].
    async fn room_post(
        &self,
        _room_id: &RoomId,
        _event_type: &str,
        _content: Value,
    ) -> Result<(), TransportError> {
        Err(TransportError("this transport carries no rooms".into()))
    }
}

/// Answer `request` from the transport if it is one of the endpoints a
/// transport stands in for, else `None` and the request goes to the
/// homeserver. The transport produces the response body as JSON; it is parsed
/// exactly as an HTTP response would be.
pub(crate) async fn intercept<R>(
    transport: &dyn Transport,
    request: &R,
) -> HttpResult<Option<R::IncomingResponse>>
where
    R: OutgoingRequest + 'static,
    HttpError: From<FromHttpResponseError<R::EndpointError>>,
{
    let any: &dyn Any = request;
    let mut status = 200;
    let body = if let Some(r) = any.downcast_ref::<upload_keys::v3::Request>() {
        transport.keys_upload(r).await?
    } else if let Some(r) = any.downcast_ref::<get_keys::v3::Request>() {
        transport.keys_query(r).await?
    } else if let Some(r) = any.downcast_ref::<claim_keys::v3::Request>() {
        transport.keys_claim(r).await?
    } else if let Some(r) = any.downcast_ref::<upload_signing_keys::v3::Request>() {
        transport.upload_signing_keys(r).await?
    } else if let Some(r) = any.downcast_ref::<upload_signatures::v3::Request>() {
        transport.upload_signatures(r).await?
    } else if let Some(r) = any.downcast_ref::<send_event_to_device::v3::Request>() {
        transport.send_to_device(r).await?
    } else if let Some(r) = any.downcast_ref::<set_global_account_data::v3::Request>() {
        transport.account_data_set(r).await?
    } else if let Some(r) = any.downcast_ref::<get_global_account_data::v3::Request>() {
        match transport.account_data_get(r).await? {
            Some(content) => content,
            None => {
                status = 404;
                json!({ "errcode": "M_NOT_FOUND", "error": "no such account data" })
            }
        }
    } else {
        debug!(
            request = std::any::type_name::<R>(),
            "portable: request not served by the transport"
        );
        return Ok(None);
    };
    respond::<R>(status, &body).map(Some)
}

/// The response to `R` that a homeserver answering `status` and `body`
/// would have given.
pub(crate) fn respond<R>(status: u16, body: &Value) -> HttpResult<R::IncomingResponse>
where
    R: OutgoingRequest,
    HttpError: From<FromHttpResponseError<R::EndpointError>>,
{
    let bytes = serde_json::to_vec(body).map_err(|e| HttpError::Transport(e.to_string()))?;
    let response = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(bytes.as_slice())
        .map_err(|e| HttpError::Transport(e.to_string()))?;
    Ok(R::IncomingResponse::try_from_http_response(response)?)
}

static BATCH: AtomicU64 = AtomicU64::new(0);

impl Client {
    /// Feed to-device events and device-list changes the transport received
    /// through the sync pipeline, as a sync response carrying nothing else,
    /// then send whatever the crypto stack wants to send in return.
    #[instrument(skip_all, fields(events = events.len(), changed = changed.len()))]
    pub(crate) async fn portable_receive(
        &self,
        events: Vec<Raw<AnyToDeviceEvent>>,
        changed: Vec<OwnedUserId>,
        one_time_key_counts: BTreeMap<OneTimeKeyAlgorithm, UInt>,
        unused_fallback_keys: Vec<OneTimeKeyAlgorithm>,
    ) -> Result<()> {
        let n = BATCH.fetch_add(1, Ordering::Relaxed);
        let mut response =
            sync_events::v3::Response::new(format!("portable_{n}_{}", TransactionId::new()));
        response.to_device.events = events;
        response.device_lists.changed = changed;
        response.device_one_time_keys_count = one_time_key_counts;
        response.device_unused_fallback_key_types = Some(unused_fallback_keys);
        self.process_sync(response).await?;
        self.send_outgoing_requests().await?;
        Ok(())
    }
}

impl Photon {
    /// Carry this client's hadron traffic through `transport` instead of
    /// its homeserver, for good. Returns once whatever the crypto stack
    /// had queued (its first key upload, say) has been sent through it.
    pub async fn connect_portable(&self, transport: Arc<dyn Transport>) -> Result<()> {
        if self.state().portable.set(transport).is_err() {
            return Err(TransportError("already connected".into()).into());
        }
        // Handlers before traffic.
        let _ = self.client.photon();
        self.client.send_outgoing_requests().await?;
        Ok(())
    }

    /// The transport standing in for this client's homeserver, if any.
    pub fn portable(&self) -> Option<Arc<dyn Transport>> {
        self.state().portable.get().cloned()
    }

    /// What a transport received: to-device events and the users whose
    /// device lists changed, with how many one-time keys of ours are left
    /// to claim (a homeserver's sync says all of these).
    pub async fn portable_receive(
        &self,
        events: Vec<Raw<AnyToDeviceEvent>>,
        changed: Vec<OwnedUserId>,
        one_time_key_counts: BTreeMap<OneTimeKeyAlgorithm, UInt>,
        unused_fallback_keys: Vec<OneTimeKeyAlgorithm>,
    ) -> Result<()> {
        self.client
            .portable_receive(events, changed, one_time_key_counts, unused_fallback_keys)
            .await
    }

    /// The transport, if it carries rooms itself.
    pub(crate) fn carrier(&self) -> Option<Arc<dyn Transport>> {
        self.portable().filter(|transport| transport.carries_rooms())
    }

    /// What [`Transport::room_post`] was given by a member of a room the
    /// transport carries. Only for such a room: anywhere else an event in
    /// the clear is nobody's to hand us.
    pub async fn portable_room_receive(
        &self,
        room_id: &RoomId,
        event_type: &str,
        content: Value,
    ) -> super::Result<()> {
        if event_type != PhotonEventContent::TYPE || !self.carried(room_id).await {
            debug!(%room_id, event_type, "portable: not an event of a room carried to us");
            return Ok(());
        }
        let content: PhotonEventContent = serde_json::from_value(content)?;
        let pdu = Pdu::from_wire(content.event)?;
        // Its sender is whoever signed it, which the DAG checks: the
        // transport's word for who posted it is not asked.
        if pdu.room_id() != room_id || !identity::is_member_key(&pdu.wire.sender) {
            debug!(%room_id, "portable: an event that is not this room's, or is unsigned");
            return Ok(());
        }
        let sender = pdu.wire.sender.clone();
        let outcome = self.ingest(&sender, pdu).await?;
        debug!(%room_id, ?outcome, "portable: an event of a carried room");
        Ok(())
    }

    /// Whether `user` is invited to, or in, a room the transport carries:
    /// whether the transport should let a device of theirs in to where
    /// the room is.
    pub async fn portable_room_admits(&self, room_id: &RoomId, user: &UserId) -> bool {
        use ruma::events::room::member::MembershipState::{Invite, Join};
        self.carried(room_id).await
            && self
                .with_dag(room_id, |dag| Ok(super::members(dag, &[Join, Invite])?))
                .await
                .ok()
                .flatten()
                .is_some_and(|users| users.iter().any(|u| u == user))
    }

    /// What [`Transport::room_invite`] was given, from `sender` (their
    /// Matrix ID, as the transport knows them).
    pub async fn portable_room_invite(&self, sender: &UserId, bundle: Value) -> super::Result<()> {
        let bundle: PhotonInviteContent = serde_json::from_value(bundle)?;
        let sender = self.member_id_for(sender).await?;
        let outcome = self.ingest_invite(&sender, bundle).await?;
        debug!(?outcome, "portable: an invite to a carried room");
        Ok(())
    }

    /// A room the transport carries, for another device of ours to take
    /// up with [`Self::portable_room_adopt`]: its state.
    pub async fn portable_room_bundle(&self, room_id: &RoomId) -> Option<Value> {
        if !self.carried(room_id).await {
            return None;
        }
        let events = self.state_wires(room_id).await.ok()?;
        let bundle = PhotonInviteContent { room_id: room_id.to_owned(), events, group: None };
        serde_json::to_value(&bundle).ok()
    }

    /// Take up a room that a device of ours handed us
    /// ([`Self::portable_room_bundle`]): one the transport carries that
    /// our user is joined to and this device does not hold. Returns the
    /// room if we hold it now. Fails while we do not know who we are (our
    /// own identity has yet to arrive): try again then.
    pub async fn portable_room_adopt(&self, bundle: Value) -> super::Result<Option<OwnedRoomId>> {
        let bundle: PhotonInviteContent = serde_json::from_value(bundle)?;
        let room_id = bundle.room_id;
        let me = self.member_id().await?;
        if !identity::is_member_key(&me) {
            return Err(super::Error::NotAuthorized("we have no identity yet".into()));
        }
        // A room we hold (we were invited, and another device of ours
        // joined): what it has of the room's state that we lack.
        if self.with_dag(&room_id, |_| Ok(())).await?.is_some() {
            if !self.carried(&room_id).await {
                return Ok(None);
            }
            for wire in bundle.events {
                let Ok(pdu) = Pdu::from_wire(wire) else { continue };
                let sender = pdu.wire.sender.clone();
                if pdu.room_id() == room_id
                    && identity::is_member_key(&sender)
                    && let Err(error) = self.ingest(&sender, pdu).await
                {
                    debug!(%room_id, ?error, "portable: an event of a room handed to us, not taken");
                }
            }
            // An invite that another device of ours accepted: the room
            // is ours to show whole, as when we accept one here.
            let invited = self.client.get_room(&room_id).map(|room| room.state())
                == Some(crate::RoomState::Invited);
            let joined = self
                .with_dag(&room_id, |dag| Ok(super::members(dag, &[MembershipState::Join])?))
                .await?
                .is_some_and(|users| {
                    self.client.user_id().is_some_and(|me| users.iter().any(|u| u == me))
                });
            if invited && joined {
                let all: Vec<Pdu> = self
                    .with_dag(&room_id, |dag| Ok(dag.linearize()?.into_iter().cloned().collect()))
                    .await?
                    .unwrap_or_default();
                self.inject(&room_id, &all.iter().collect::<Vec<_>>()).await?;
            }
            return Ok(Some(room_id));
        }
        let (mut dag, _) = super::dag::RoomDag::from_wires(bundle.events)?;
        let state = dag.current_state()?;
        let member = state.get(&("m.room.member".to_owned(), me.to_string())).cloned();
        let create = dag.create_id().to_owned();
        let carried = dag.get(&create)?.is_some_and(|pdu| {
            serde_json::from_str::<Value>(pdu.content.get())
                .is_ok_and(|content| content[super::CARRIED] == true)
        });
        let joined = match member {
            Some(id) => dag.get(&id)?.and_then(|pdu| super::membership_of(&pdu.wire.content)),
            None => None,
        } == Some(MembershipState::Join);
        if dag.room_id() != room_id || !carried || !joined {
            debug!(%room_id, "portable: a room that is not ours to take up");
            return Ok(None);
        }
        let all: Vec<Pdu> = dag.linearize()?.into_iter().cloned().collect();
        self.insert_dag(dag).await?;
        self.inject(&room_id, &all.iter().collect::<Vec<_>>()).await?;
        debug!(%room_id, "portable: took up a room from a device of ours");
        Ok(Some(room_id))
    }

    /// Who a room the transport carries is for, and where its [`PLACE`]
    /// event says it is. `None` for a room that is not carried.
    pub async fn portable_room_carriage(&self, room_id: &RoomId) -> Option<Carriage> {
        use MembershipState::{Ban, Invite, Join, Leave};
        if !self.carried(room_id).await {
            return None;
        }
        self.with_dag(room_id, |dag| {
            let state = dag.current_state()?;
            let users = super::members(dag, &[Join, Invite])?;
            let joined = super::members(dag, &[Join])?;
            let mut place = None;
            let mut before = HashSet::new();
            if let Some(id) = state.get(&(PLACE.to_owned(), String::new()))
                && let Some(pdu) = dag.get(id)?
            {
                let sender = pdu.wire.sender.clone();
                let content = serde_json::from_str(pdu.wire.content.get())?;
                before = dag.state_ancestors(std::slice::from_ref(id))?;
                if let Some(sender) = identity::locators_of(dag, &sender)?.into_iter().next() {
                    place = Some(Place { event_id: id.clone(), sender, content });
                }
            }
            // Whoever is out now by an event the place does not build on
            // may have been where the room is.
            let mut left = Vec::new();
            let members: Vec<_> = state
                .iter()
                .filter(|((kind, _), id)| kind == "m.room.member" && !before.contains(*id))
                .map(|(_, id)| id.clone())
                .collect();
            for id in members {
                let Some(pdu) = dag.get(&id)? else { continue };
                if !matches!(super::membership_of(&pdu.wire.content), Some(Leave | Ban)) {
                    continue;
                }
                let (by, who) = (pdu.wire.sender.clone(), pdu.wire.content.get().to_owned());
                let who = match pdu.wire.state_key.as_deref().map(UserId::parse) {
                    Some(Ok(member)) if !identity::is_member_key(&member) => Some(member),
                    _ => identity::locators_in(&who).into_iter().next(),
                };
                let by = identity::locators_of(dag, &by)?.into_iter().next();
                if let (Some(who), Some(by)) = (who, by) {
                    left.push((who, by));
                }
            }
            Ok(Carriage { users, joined, place, left, heads: dag.event_extremities() })
        })
        .await
        .ok()
        .flatten()
    }

    /// The events of a room the transport carries that someone whose
    /// newest events are `heads` lacks, oldest first, each as
    /// [`Transport::room_post`] takes it (a type and a content).
    pub async fn portable_room_missing(
        &self,
        room_id: &RoomId,
        heads: &[OwnedEventId],
    ) -> Vec<(String, Value)> {
        if !self.carried(room_id).await {
            return Vec::new();
        }
        self.with_dag(room_id, |dag| {
            let mut has = HashSet::new();
            let mut stack = heads.to_vec();
            while let Some(id) = stack.pop() {
                if !has.insert(id.clone()) {
                    continue;
                }
                // (A head we do not hold ourselves has nothing under it
                // that we could say they have.)
                if let Ok(Some(pdu)) = dag.get(&id) {
                    stack.extend(pdu.wire.prev_events.iter().cloned());
                    stack.extend(pdu.wire.prev_state_events.iter().cloned());
                }
            }
            let mut missing = Vec::new();
            for pdu in dag.linearize()? {
                if !has.contains(&pdu.event_id) {
                    let content = PhotonEventContent { event: pdu.wire.clone() };
                    missing.push((
                        PhotonEventContent::TYPE.to_owned(),
                        serde_json::to_value(content)?,
                    ));
                }
            }
            Ok(missing)
        })
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
    }

    /// Our member's signature over `message`, for a member of the room
    /// to check with [`Self::portable_room_signer`]: any device of ours
    /// makes it, and nobody else.
    pub async fn portable_room_sign(
        &self,
        room_id: &RoomId,
        message: &str,
    ) -> super::Result<String> {
        let me = self.my_member_in(room_id).await?;
        let signer = self.signer(Some(room_id), &me).await?.ok_or_else(|| {
            super::Error::NotAuthorized("we have no key to sign as a member with".into())
        })?;
        Ok(signer.sign(message))
    }

    /// The user joined to the room whose member key made `signature`
    /// over `message` ([`Self::portable_room_sign`]), if one did.
    pub async fn portable_room_signer(
        &self,
        room_id: &RoomId,
        message: &str,
        signature: &str,
    ) -> Option<OwnedUserId> {
        self.with_dag(room_id, |dag| {
            let state = dag.current_state()?;
            let ids: Vec<_> = state
                .iter()
                .filter(|((kind, _), _)| kind == "m.room.member")
                .map(|(_, id)| id.clone())
                .collect();
            for pdu in dag.get_all(ids.iter())? {
                let content = pdu.wire.content.get();
                let Some(Ok(member)) = pdu.wire.state_key.as_deref().map(UserId::parse) else {
                    continue;
                };
                // Their own join, which delegates the key they sign with.
                if pdu.wire.sender == member
                    && super::membership_of(&pdu.wire.content) == Some(MembershipState::Join)
                    && identity::delegated_key(&member, content)
                        .is_some_and(|key| identity::verifies(&key, message, signature))
                {
                    return Ok(identity::locators_in(content).into_iter().next());
                }
            }
            Ok(None)
        })
        .await
        .ok()
        .flatten()
        .flatten()
    }

    /// Whether a portable transport stands in for this client's homeserver.
    pub fn is_portable(&self) -> bool {
        self.state().portable.get().is_some()
    }

    /// Close the transport for good (logout, or a test taking a device
    /// offline). Sends after this fail; the client is not usable over it
    /// again.
    pub fn disconnect_portable(&self) {
        if let Some(transport) = self.state().portable.get() {
            transport.disconnect();
        }
    }
}

/// A user's published device directory: what `/keys/query` returns for them.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Directory {
    /// When the publishing device last changed it (ms): on a merge the
    /// newest item's cross-signing keys win, so a cross-signing reset by a
    /// newer device is not mixed with keys left by older ones.
    #[serde(default)]
    pub ts: u64,
    /// Each device's keys, as it uploaded them.
    #[serde(default)]
    pub device_keys: BTreeMap<OwnedDeviceId, Value>,
    /// The user's master cross-signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key: Option<Value>,
    /// The user's self-signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_signing_key: Option<Value>,
    /// The user's user-signing key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_signing_key: Option<Value>,
}

impl Directory {
    /// Fold another device's item in: a device present in both keeps the
    /// union of its signatures (another device signing it uploads the
    /// signature under its own item).
    pub fn merge(&mut self, other: Directory) {
        for (device, keys) in other.device_keys {
            match self.device_keys.get_mut(&device) {
                Some(mine) => merge_signatures(mine, &keys),
                None => {
                    self.device_keys.insert(device, keys);
                }
            }
        }
        if other.ts >= self.ts && other.master_key.is_some() {
            self.ts = other.ts;
            self.master_key = other.master_key;
            self.self_signing_key = other.self_signing_key;
            self.user_signing_key = other.user_signing_key;
        }
    }

    /// Take the cross-signing keys of an upload as ours, dated now.
    pub fn set_cross_signing(&mut self, r: &upload_signing_keys::v3::Request, now: u64) {
        let to_value = |k: &Option<Raw<_>>| k.as_ref().and_then(|k| serde_json::to_value(k).ok());
        if let Some(v) = to_value(&r.master_key) {
            self.master_key = Some(v);
        }
        if let Some(v) = to_value(&r.self_signing_key) {
            self.self_signing_key = Some(v);
        }
        if let Some(v) = to_value(&r.user_signing_key) {
            self.user_signing_key = Some(v);
        }
        self.ts = now;
    }

    /// Fold in what `me` uploaded to `/keys/signatures/upload`: signatures
    /// on my own devices and cross-signing keys (other users' keys are not
    /// published by me).
    pub fn absorb_signatures(&mut self, me: &UserId, signed: &Value) {
        let mine = signed.get(me.as_str()).and_then(Value::as_object);
        for (key_id, object) in mine.into_iter().flatten() {
            if object.get("device_id").and_then(Value::as_str) == Some(key_id) {
                match self.device_keys.get_mut(<&DeviceId>::from(key_id.as_str())) {
                    Some(target) => merge_signatures(target, object),
                    None => {
                        self.device_keys.insert(key_id.as_str().into(), object.clone());
                    }
                }
            } else if let Some(usage) = object.get("usage").and_then(Value::as_array) {
                let slot = if usage.iter().any(|u| u == "master") {
                    &mut self.master_key
                } else if usage.iter().any(|u| u == "self_signing") {
                    &mut self.self_signing_key
                } else {
                    &mut self.user_signing_key
                };
                match slot {
                    Some(target) => merge_signatures(target, object),
                    None => *slot = Some(object.clone()),
                }
            }
        }
    }
}

/// Add the signatures of `signed` to those of `target`.
pub fn merge_signatures(target: &mut Value, signed: &Value) {
    let Some(new) = signed.get("signatures").and_then(Value::as_object) else { return };
    let Some(target) = target.as_object_mut() else { return };
    let Some(sigs) = target.entry("signatures").or_insert_with(|| json!({})).as_object_mut() else {
        return;
    };
    for (user, keys) in new {
        let Some(mine) = sigs.entry(user.clone()).or_insert_with(|| json!({})).as_object_mut()
        else {
            continue;
        };
        if let Some(keys) = keys.as_object() {
            for (key_id, sig) in keys {
                mine.insert(key_id.clone(), sig.clone());
            }
        }
    }
}

/// A device's published one-time and fallback keys (Olm keys and MLS
/// KeyPackages alike, by algorithm).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeyPool {
    /// Keys for one claimer each.
    #[serde(default)]
    pub one_time_keys: BTreeMap<OwnedOneTimeKeyId, Value>,
    /// Keys for any number of claimers, one an algorithm.
    #[serde(default)]
    pub fallback_keys: BTreeMap<OwnedOneTimeKeyId, Value>,
}

impl KeyPool {
    /// How many one-time keys there are of each algorithm.
    pub fn counts(&self) -> BTreeMap<OneTimeKeyAlgorithm, UInt> {
        let mut counts = BTreeMap::new();
        for id in self.one_time_keys.keys() {
            *counts.entry(id.algorithm()).or_insert(UInt::MIN) += UInt::from(1u32);
        }
        counts
    }

    /// The algorithms there is a fallback key for.
    pub fn fallback_algorithms(&self) -> Vec<OneTimeKeyAlgorithm> {
        self.fallback_keys.keys().map(|id| id.algorithm()).collect()
    }

    /// The key a claimer gets: the fallback for the algorithm, which can be
    /// used by any number of claimers, or failing that a one-time key (which
    /// nobody can consume, so two claimers may share it).
    pub fn claim(&self, algorithm: &OneTimeKeyAlgorithm) -> Option<(&OwnedOneTimeKeyId, &Value)> {
        self.fallback_keys
            .iter()
            .chain(self.one_time_keys.iter())
            .find(|(id, _)| id.algorithm() == *algorithm)
    }
}

/// Inbound traffic of one read of the transport, handed to the processing
/// task.
#[derive(Debug, Default)]
pub struct Batch {
    /// To-device events for us.
    pub events: Vec<Raw<AnyToDeviceEvent>>,
    /// Users whose device lists changed.
    pub changed: Vec<OwnedUserId>,
}

impl Batch {
    /// Whether nothing arrived.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty() && self.changed.is_empty()
    }
}

/// A to-device message as a store-and-forward transport keeps it.
#[derive(Debug, Serialize, Deserialize)]
pub struct Letter {
    /// Who sent it (the transport's word).
    pub sender: OwnedUserId,
    /// The event's type.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Target device ids joined by commas, or `*`.
    pub device: String,
    /// The event's content.
    pub content: Value,
}

impl Letter {
    /// Whether `device` is among those the letter is for.
    pub fn is_for(&self, device: &str) -> bool {
        self.device == "*" || self.device.split(',').any(|d| d == device)
    }

    /// The to-device event this is.
    pub fn event(&self) -> Option<Raw<AnyToDeviceEvent>> {
        let event =
            json!({ "type": self.event_type, "sender": self.sender, "content": self.content });
        serde_json::value::to_raw_value(&event).ok().map(Raw::from_json)
    }
}

/// Now, in milliseconds since the epoch.
pub fn now_ms() -> u64 {
    // Not `SystemTime`: std has no clock on wasm.
    ruma::MilliSecondsSinceUnixEpoch::now().get().into()
}
