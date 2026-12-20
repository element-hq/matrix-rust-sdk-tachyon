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
    collections::BTreeMap,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use matrix_sdk_common::{SendOutsideWasm, SyncOutsideWasm};

use ruma::{
    DeviceId, OneTimeKeyAlgorithm, OwnedDeviceId, OwnedOneTimeKeyId, OwnedUserId, TransactionId,
    UInt, UserId,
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
    exports::http,
    serde::Raw,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{debug, instrument};

use super::Photon;
use crate::{Client, HttpError, HttpResult, Result};

/// A transport error, surfaced as [`HttpError::Transport`].
#[derive(Debug, Clone)]
pub struct TransportError(pub String);

impl From<&str> for TransportError {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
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
    pub fn claim(
        &self,
        algorithm: &OneTimeKeyAlgorithm,
    ) -> Option<(&OwnedOneTimeKeyId, &Value)> {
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
