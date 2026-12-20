//! Commits, and the arbiter that orders them.
//!
//! Nobody proposes: every member *reconciles*, diffing the group's leaves
//! against the eligible devices of the room's resolved joined and invited
//! members after every injection, device-list change and resync, and
//! commits the difference. The member at the lowest leaf commits at once,
//! the others a delay later if the difference is still there, so the
//! common case is one commit per change. Each commit is authored into the
//! DAG as `org.matrix.experimental.fermion.v1.commit` after the membership
//! and device changes it reacts to, and each added device is sent a
//! Welcome, Olm-encrypted (or, with one leaf per user, sealed to the init
//! key of the KeyPackage that added the leaf).
//!
//! The arbiter is the homeserver named in the room's arbiter state event,
//! which counts only if the room's creator sent it. It judges nothing: a
//! committer reports its commit's name before fanning out and gets back a
//! signed *ruling*, the arbiter's receipt saying the commit is the Nth it
//! has heard of in the room, which rides in the commit's event
//! ([`CommitContent::ruling`]) so every member who receives the commit
//! holds it. A commit made cut off from the arbiter carries no ruling, and
//! whoever receives it reports it. Concurrent commits fork; the fork is
//! resolved by the author of its lowest extremity, on the branch the
//! arbiter heard of first ([`super::Epochs::winner`]), and a branch
//! without a ruling loses to any with one. A ruling's authority is its
//! signature, checked against the arbiter's federation signing key, not
//! its courier; rulings that contradict each other are an equivocation,
//! after which the arbiter's rulings are ignored for the room. The arbiter
//! never joins the group and cannot read a commit; every receiver
//! validates every commit's membership changes itself (see
//! [`super::member`]), so a commit from a stranger or a kicked device gets
//! a ruling like any other and is refused by everyone.
//!
//! In a room sequenced for vanilla MLS ([`ArbiterContent::vanilla_mls`])
//! the arbiter keeps a log instead: a committer reports its commit event
//! as the ciphertext it will fan out, the arbiter stores and rules it, and
//! members apply the log's entries in order and never fork. See
//! `docs/boson/DESIGN.md` §3.

use std::{collections::BTreeMap, sync::atomic::Ordering, time::Duration};

use matrix_sdk_common::{executor::spawn, sleep::sleep};
use openmls::prelude::*;
use openmls_traits::{dmls_traits::DmlsEpoch, types::SignatureScheme};
use ruma::{
    OwnedRoomId, OwnedServerName, OwnedUserId, RoomId, ServerName,
    canonical_json::to_canonical_value,
    events::{StaticEventContent as _, macros::EventContent, room::member::MembershipState},
    serde::Base64,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, instrument, warn};
use vodozemac::{Ed25519PublicKey, Ed25519Signature};

use super::{Wanted, blob::Blob, device_of, member::LeafDevice, mls_err, now_ms};
use crate::{
    encryption::identities::Device,
    photon::{Photon, Result, event::PduWire, members},
};

/// The state event naming the arbiter server; sent by the creator at
/// genesis and honoured only if the creator sent it.
pub const ARBITER_TYPE: &str = "org.matrix.experimental.fermion.v1.arbiter";

/// A commit, as a room event.
pub const COMMIT_TYPE: &str = "org.matrix.experimental.fermion.v1.commit";

/// How much of the commit's ancestry a Welcome carries (JSON bytes, before
/// packing): the same as one repair answer.
const WELCOME_HISTORY_BYTES: usize = 40 * 1024;

/// The arbiter's receipt for a commit, signed with its federation key (a
/// signed JSON object: `signatures` maps the server to key ids to
/// signatures over the canonical JSON of the rest).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ruling {
    /// The room, as the arbiter knows it ([`super::arbiter_room`]).
    pub room_id: OwnedRoomId,
    /// Its number in the room: the order the arbiter heard of the commits.
    pub index: u64,
    /// The commit's name (its hash, see [`super::commit_name`]).
    pub canonical: String,
    /// The previous ruling's name (see [`ruling_name`]): the rulings of a
    /// room form a hash chain, so one that is not the next link of the one
    /// held is an equivocation. Absent at index 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// The signatures, by server and key id.
    pub signatures: BTreeMap<OwnedServerName, BTreeMap<String, String>>,
    /// The rest (`ts`), covered by the signatures.
    #[serde(flatten)]
    pub rest: BTreeMap<String, serde_json::Value>,
}

/// The canonical JSON a signed object's signatures cover.
fn signable(object: &impl Serialize) -> Option<String> {
    let serde_json::Value::Object(mut object) = serde_json::to_value(object).ok()? else {
        return None;
    };
    object.remove("signatures");
    object.remove("unsigned");
    Some(to_canonical_value(object).ok()?.to_string())
}

/// A ruling's name, as the next one's `prev` carries it: the hash of its
/// canonical JSON, signatures included, encoded like a commit's name.
pub fn ruling_name(ruling: &Ruling) -> Option<String> {
    Some(super::commit_name(to_canonical_value(ruling).ok()?.to_string().as_bytes()))
}

/// Whether `server` signed `object` with one of `keys`.
pub(super) fn signed_by(
    object: &impl Serialize,
    server: &ServerName,
    keys: &[Ed25519PublicKey],
) -> bool {
    let Ok(serde_json::Value::Object(object)) = serde_json::to_value(object) else {
        return false;
    };
    let Some(sigs) = object.get("signatures").and_then(|s| s.get(server.as_str())) else {
        return false;
    };
    let Some(signable) = signable(&object) else { return false };
    sigs.as_object()
        .into_iter()
        .flatten()
        .filter_map(|(_, s)| Ed25519Signature::from_base64(s.as_str()?).ok())
        .any(|sig| keys.iter().any(|key| key.verify(signable.as_bytes(), &sig).is_ok()))
}

/// The content of [`ARBITER_TYPE`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArbiterContent {
    /// The homeserver that orders the room's commits.
    pub server_name: OwnedServerName,
    /// Whether the room is sequenced for vanilla MLS: the arbiter keeps a
    /// log of the room's commits as ciphertext, members apply its entries
    /// in order and hold one epoch (no siblings, no resolutions), as a
    /// vanilla MLS client would. A committer discards a commit the arbiter
    /// did not log, so without the arbiter nobody commits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vanilla_mls: bool,
}

/// The content of [`COMMIT_TYPE`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitContent {
    /// The MLS epoch number this commit starts.
    pub epoch: u64,
    /// The TLS-serialised `MLSMessage` carrying the commit; empty if it
    /// is `packed`.
    pub commit: Base64,
    /// The commit instead, when it is too big for an event (it carries a
    /// ciphertext for every member under a node of the tree nobody has
    /// committed beneath): the event's hash covers the file's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packed: Option<Blob>,
    /// The DMLS epoch id it is built on: the partition to apply it to.
    pub base: Base64,
    /// The extremities it closes besides `base` (a fork's other branches).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolves: Vec<Base64>,
    /// The arbiter's ruling on this commit, if its author could ask; a
    /// commit without one was made cut off from the arbiter and loses any
    /// fork to one with. The commit's event id covers the ruling, so the
    /// ruling names the commit by its hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruling: Option<Ruling>,
    /// Hadron: set on an external commit, the device that added itself
    /// with it. A hint: a receiver that does not know the device yet looks
    /// at its user's device list again before judging the commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner: Option<ruma::OwnedDeviceId>,
    /// Hadron: on an external commit into its user's device group by a
    /// device with no leaf there, who let it in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admit: Option<super::shared::Admit>,
}

/// A Welcome for a device just added to a room's group, Olm-encrypted from
/// the committer's device, whose leaf signed its GroupInfo. It carries the
/// commit event that added the device, which went out under the epoch
/// before, which the device never had, and the history the device may
/// read; Olm keeps both from the server. All of it travels as one
/// [`Blob`], since the Welcome carries the ratchet tree.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.fermion.v1.welcome", kind = ToDevice)]
pub struct FermionWelcomeContent {
    /// The room.
    pub room_id: OwnedRoomId,
    /// A [`WelcomePayload`], packed.
    pub payload: Blob,
}

/// What a [`FermionWelcomeContent`] carries.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WelcomePayload {
    /// The TLS-serialised `MLSMessage` carrying the Welcome.
    pub welcome: Base64,
    /// The [`COMMIT_TYPE`] event of the epoch the Welcome starts.
    pub commit: PduWire,
    /// The commit's ancestors, latest first, as many as
    /// [`WELCOME_HISTORY_BYTES`] hold: the joiner's invite bundle predates
    /// them and it cannot read what went out under epochs it never held.
    #[serde(default)]
    pub history: Vec<PduWire>,
    /// Whether `history` stopped short of what the committer holds.
    #[serde(default)]
    pub history_cut: bool,
    /// In a vanilla-MLS room, the arbiter's ruling on the commit: the log
    /// entry we start at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruling: Option<Ruling>,
}

/// `POST …/hadron.v1/witness`: have our homeserver sign that a session of
/// ours, logged in now, said `statement` ([`super::Witness`]).
pub mod witness {
    use ruma::{
        api::{
            IncomingResponse, Metadata, OutgoingBodyJson, OutgoingRequest,
            auth_scheme::AccessToken,
            error::{DeserializationError, IntoHttpError},
            path_builder::PathBuilder,
        },
        exports::http,
        metadata,
    };
    use serde::{Deserialize, Serialize};

    use crate::RumaApiError;

    metadata! {
        @for Request,
        method: POST,
        rate_limited: false,
        authentication: AccessToken,
        history: {
            unstable => "/_matrix/client/unstable/org.matrix.experimental.hadron.v1/witness",
        },
    }

    /// The request.
    #[derive(Clone, Debug, Serialize, OutgoingBodyJson)]
    pub struct Request {
        /// What to sign for.
        pub statement: String,
    }

    impl OutgoingRequest for Request {
        type Body = Self;
        type EndpointError = RumaApiError;
        type IncomingResponse = Response;

        fn try_into_http_request_inner(
            self,
            base_url: &str,
            path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
        ) -> Result<http::Request<Self::Body>, IntoHttpError> {
            let url = Self::make_endpoint_url(path_builder_input, base_url, &[], "")?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(self)?)
        }
    }

    /// The response.
    #[derive(Clone, Debug, Deserialize)]
    pub struct Response {
        /// The server's word.
        pub witness: super::super::Witness,
    }

    impl IncomingResponse for Response {
        type EndpointError = RumaApiError;

        fn try_from_http_response_inner(
            response: http::Response<&[u8]>,
        ) -> Result<Self, DeserializationError> {
            Ok(serde_json::from_slice(response.body())?)
        }
    }
}

/// `POST …/rooms/{room_id}/commits`: report a commit to the room's arbiter
/// through our own homeserver.
pub mod report {
    use ruma::{
        OwnedRoomId, OwnedServerName,
        api::{
            IncomingResponse, Metadata, OutgoingBodyJson, OutgoingRequest,
            auth_scheme::AccessToken,
            error::{DeserializationError, IntoHttpError},
            path_builder::PathBuilder,
        },
        exports::http,
        metadata,
    };
    use serde::{Deserialize, Serialize};

    use crate::RumaApiError;

    metadata! {
        @for Request,
        method: POST,
        rate_limited: false,
        authentication: AccessToken,
        history: {
            unstable => "/_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{room_id}/commits",
        },
    }

    /// The request.
    #[derive(Clone, Debug)]
    pub struct Request {
        /// The room.
        pub room_id: OwnedRoomId,
        /// The body.
        pub body: RequestBody,
    }

    /// The request body.
    #[derive(Clone, Debug, Serialize, OutgoingBodyJson)]
    pub struct RequestBody {
        /// The arbiter server.
        pub arbiter: OwnedServerName,
        /// The epoch the commit is built on.
        pub base: String,
        /// The epoch it starts: the commit's hash.
        pub epoch: String,
        /// The other extremities it resolves.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        pub resolves: Vec<String>,
        /// Whether the room is sequenced (see `ArbiterContent::vanilla_mls`).
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        pub vanilla_mls: bool,
        /// In a vanilla-MLS room, the commit as it is fanned out: the MLS
        /// application message carrying its event, encrypted under `base`.
        /// `epoch` is its hash. The arbiter keeps it and serves it.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub commit: Option<ruma::serde::Base64>,
    }

    impl OutgoingRequest for Request {
        type Body = RequestBody;
        type EndpointError = RumaApiError;
        type IncomingResponse = Response;

        fn try_into_http_request_inner(
            self,
            base_url: &str,
            path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
        ) -> Result<http::Request<Self::Body>, IntoHttpError> {
            let url = Self::make_endpoint_url(path_builder_input, base_url, &[&self.room_id], "")?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(self.body)?)
        }
    }

    /// The response.
    #[derive(Clone, Debug, Deserialize)]
    pub struct Response {
        /// The ruling on this commit.
        #[serde(default)]
        pub ruling: Option<super::Ruling>,
    }

    impl IncomingResponse for Response {
        type EndpointError = RumaApiError;

        fn try_from_http_response_inner(
            response: http::Response<&[u8]>,
        ) -> Result<Self, DeserializationError> {
            Ok(serde_json::from_slice(response.body())?)
        }
    }

    /// `GET …/rooms/{room_id}/commits?arbiter=…`: the room's latest
    /// rulings, newest last. A committer asks before building, and waits
    /// for a commit they name that it does not hold.
    #[derive(Clone, Debug)]
    pub struct Latest {
        /// The room.
        pub room_id: OwnedRoomId,
        /// The arbiter server.
        pub arbiter: OwnedServerName,
        /// The log entries after this index instead of the latest rulings.
        pub since: Option<i64>,
    }

    metadata! {
        @for Latest,
        method: GET,
        rate_limited: false,
        authentication: AccessToken,
        history: {
            unstable => "/_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{room_id}/commits",
        },
    }

    impl OutgoingRequest for Latest {
        type Body = ruma::api::EmptyBody;
        type EndpointError = RumaApiError;
        type IncomingResponse = LatestResponse;

        fn try_into_http_request_inner(
            self,
            base_url: &str,
            path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
        ) -> Result<http::Request<Self::Body>, IntoHttpError> {
            let mut query = format!("arbiter={}", self.arbiter);
            if let Some(since) = self.since {
                query.push_str(&format!("&since={since}"));
            }
            let url =
                Self::make_endpoint_url(path_builder_input, base_url, &[&self.room_id], &query)?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(ruma::api::EmptyBody)?)
        }
    }

    /// The latest rulings, oldest first.
    #[derive(Clone, Debug, Deserialize)]
    pub struct LatestResponse {
        /// The rulings.
        #[serde(default)]
        pub rulings: Vec<super::Ruling>,
        /// The blobs the log holds for them, by the ruling's `canonical`.
        #[serde(default)]
        pub commits: std::collections::BTreeMap<String, ruma::serde::Base64>,
    }

    impl IncomingResponse for LatestResponse {
        type EndpointError = RumaApiError;

        fn try_from_http_response_inner(
            response: http::Response<&[u8]>,
        ) -> Result<Self, DeserializationError> {
            Ok(serde_json::from_slice(response.body())?)
        }
    }
}

/// `GET /_matrix/key/v2/query/{server_name}`: a server's signing keys, as
/// our homeserver knows them (the federation key query, which a client can
/// make too).
pub mod server_keys {
    use ruma::{
        OwnedServerName,
        api::{
            EmptyBody, IncomingResponse, Metadata, OutgoingRequest,
            auth_scheme::NoAuthentication,
            error::{DeserializationError, IntoHttpError},
            path_builder::PathBuilder,
        },
        exports::http,
        metadata,
    };
    use serde::Deserialize;

    use crate::RumaApiError;

    metadata! {
        @for Request,
        method: GET,
        rate_limited: false,
        authentication: NoAuthentication,
        history: {
            unstable => "/_matrix/key/v2/query/{server_name}",
        },
    }

    /// The request.
    #[derive(Clone, Debug)]
    pub struct Request {
        /// The server whose keys are wanted.
        pub server_name: OwnedServerName,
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
            let url =
                Self::make_endpoint_url(path_builder_input, base_url, &[&self.server_name], "")?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(EmptyBody)?)
        }
    }

    /// The response: each entry a signed key object (`server_name`,
    /// `verify_keys`, `signatures`, …).
    #[derive(Clone, Debug, Deserialize)]
    pub struct Response {
        /// The keys.
        pub server_keys: Vec<serde_json::Value>,
    }

    impl IncomingResponse for Response {
        type EndpointError = RumaApiError;

        fn try_from_http_response_inner(
            response: http::Response<&[u8]>,
        ) -> Result<Self, DeserializationError> {
            Ok(serde_json::from_slice(response.body())?)
        }
    }

    /// `GET /_matrix/key/v2/server`: our homeserver's own key object.
    #[derive(Clone, Debug)]
    pub struct Own;

    metadata! {
        @for Own,
        method: GET,
        rate_limited: false,
        authentication: NoAuthentication,
        history: {
            unstable => "/_matrix/key/v2/server",
        },
    }

    impl OutgoingRequest for Own {
        type Body = EmptyBody;
        type EndpointError = RumaApiError;
        type IncomingResponse = OwnResponse;

        fn try_into_http_request_inner(
            self,
            base_url: &str,
            path_builder_input: <Self::PathBuilder as PathBuilder>::Input<'_>,
        ) -> Result<http::Request<Self::Body>, IntoHttpError> {
            let url = Self::make_endpoint_url(path_builder_input, base_url, &[], "")?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(EmptyBody)?)
        }
    }

    /// The signed key object.
    #[derive(Clone, Debug, Deserialize)]
    #[serde(transparent)]
    pub struct OwnResponse(pub serde_json::Value);

    impl IncomingResponse for OwnResponse {
        type EndpointError = RumaApiError;

        fn try_from_http_response_inner(
            response: http::Response<&[u8]>,
        ) -> Result<Self, DeserializationError> {
            Ok(serde_json::from_slice(response.body())?)
        }
    }
}

impl Photon {
    /// How long a member other than the lowest leaf waits before committing
    /// a difference itself.
    pub fn set_commit_delay_ms(&self, ms: u64) {
        self.state().fermion.commit_delay_ms.store(ms, Ordering::Relaxed);
    }

    /// The content of the room's arbiter event, if its creator sent one.
    pub(crate) async fn arbiter(&self, room_id: &RoomId) -> Result<Option<ArbiterContent>> {
        let found = self
            .with_dag(room_id, |dag| {
                let state = dag.current_state()?;
                let creator = dag.get(dag.create_id())?.map(|c| c.wire.sender.clone());
                let Some(id) = state.get(&(ARBITER_TYPE.to_owned(), String::new())) else {
                    return Ok(None);
                };
                let Some(pdu) = dag.get(id)? else { return Ok(None) };
                if Some(&pdu.wire.sender) != creator.as_ref() {
                    return Ok(None);
                }
                Ok(Some(serde_json::from_str::<ArbiterContent>(pdu.wire.content.get())?))
            })
            .await?;
        Ok(found.flatten())
    }

    /// Vanilla MLS rooms fail safe. Membership is frozen while the arbiter
    /// is unreachable: a membership change needs a commit only the arbiter
    /// can sequence, and a kick whose commit cannot land would leave the
    /// kicked leaf reading the room. The change fails instead, and the
    /// group never gets out of step with the state.
    pub(crate) async fn refuse_membership_change_if_arbiter_unreachable(
        &self,
        room_id: &RoomId,
    ) -> Result<()> {
        let Some(arbiter) = self.arbiter(room_id).await? else { return Ok(()) };
        if !arbiter.vanilla_mls {
            return Ok(());
        }
        let request = report::Latest {
            room_id: super::arbiter_room(room_id),
            arbiter: arbiter.server_name.clone(),
            since: None,
        };
        if let Err(error) = self.client.send(request).await {
            debug!(%room_id, ?error, "fermion: the arbiter is unreachable");
            return Err(mls_err("the arbiter is unreachable; membership is frozen"));
        }
        Ok(())
    }

    /// The backstop to the freeze above, for the moment between a kick
    /// going out and its commit landing (the arbiter lost in between, or
    /// the kick received before the commit): nothing new is encrypted
    /// while the live group holds a leaf of a user the room's state has
    /// removed, since the kicked device would read it. The send fails and
    /// a reconcile is asked for; the caller retries once the commit is
    /// through.
    pub(crate) async fn refuse_if_group_stale(&self, room_id: &RoomId) -> Result<()> {
        if !self.vanilla_mls(room_id).await {
            return Ok(());
        }
        let Some(users) = self
            .with_dag(room_id, |dag| {
                members(dag, &[MembershipState::Join, MembershipState::Invite])
            })
            .await?
        else {
            return Ok(());
        };
        let stale = self
            .with_group(room_id, |group, _, _| {
                Ok(group
                    .members()
                    .filter_map(|m| device_of(&m.credential))
                    .any(|(user, _)| !users.contains(&user)))
            })
            .await?
            .unwrap_or(false);
        if stale {
            self.reconcile_later(room_id);
            return Err(mls_err(
                "the group still holds a device the room removed; waiting for the commit",
            ));
        }
        Ok(())
    }

    /// Whether the room is sequenced for vanilla MLS.
    pub(crate) async fn vanilla_mls(&self, room_id: &RoomId) -> bool {
        self.arbiter(room_id).await.ok().flatten().is_some_and(|a| a.vanilla_mls)
    }

    /// Reconcile on a fresh task, so an injection (which may itself be a
    /// reconcile's commit landing) never waits on one.
    pub(crate) fn reconcile_later(&self, room_id: &RoomId) {
        self.reconcile_after(room_id, Duration::ZERO, false);
    }

    fn reconcile_after(&self, room_id: &RoomId, delay: Duration, elected: bool) {
        let client = self.client.downgrade();
        let room_id = room_id.to_owned();
        spawn(async move {
            sleep(delay).await;
            let Some(client) = client.get() else { return };
            let photon = client.photon();
            // A room its transport carries has no group to reconcile.
            if photon.carried(&room_id).await {
                return;
            }
            if elected {
                photon.state().fermion.delayed.lock().await.remove(&room_id);
            }
            if let Err(error) = photon.reconcile_as(&room_id, elected).await {
                warn!(%room_id, ?error, "fermion: reconcile failed");
            }
        });
    }

    /// The least commit delay of a member whose fork resolutions have
    /// crossed others' ([`Self::reconcile_delayed`]).
    const RESTLESS_FLOOR_MS: u64 = 20;

    /// Reconcile as the elected committer after `rank` commit delays, unless
    /// one such is already pending for the room.
    async fn reconcile_delayed(&self, room_id: &RoomId, rank: u32) {
        if self.state().fermion.delayed.lock().await.insert(room_id.to_owned()) {
            let delay = self.state().fermion.commit_delay_ms.load(Ordering::Relaxed);
            // Where our resolutions keep crossing others' (they take longer
            // to arrive than we wait), wait twice as long each time.
            let restless =
                self.state().fermion.restless.lock().unwrap().get(room_id).map(|(count, _)| *count);
            // From a floor, so that a client told not to wait at all (the
            // tests) still gets out of step with the others once its
            // resolutions cross theirs: doubling no wait is no wait, and
            // the members would resolve each other's resolutions for ever.
            let delay = if restless.is_some() { delay.max(Self::RESTLESS_FLOOR_MS) } else { delay };
            let delay = Duration::from_millis(delay)
                .saturating_mul(rank)
                .saturating_mul(1 << restless.unwrap_or(0).min(6));
            self.reconcile_after(room_id, delay, true);
        }
    }

    /// Reconcile every joined room (device-list changes, resync).
    pub(crate) fn reconcile_all_later(&self) {
        for room in self.client.joined_rooms().into_iter().filter(|r| r.is_photon()) {
            self.reconcile_later(room.room_id());
        }
    }

    /// The devices the room's group should have: the eligible devices of
    /// its joined and invited members, querying the device lists of users we
    /// never did (a member who did not invite them knows nothing yet).
    pub(crate) async fn wanted_devices(&self, room_id: &RoomId) -> Result<Option<Wanted>> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some((users, joined)) = self
            .with_dag(room_id, |dag| {
                Ok((
                    members(dag, &[MembershipState::Join, MembershipState::Invite])?,
                    members(dag, &[MembershipState::Join])?,
                ))
            })
            .await?
        else {
            return Ok(None);
        };
        let others: Vec<OwnedUserId> = users.iter().filter(|u| *u != me).cloned().collect();
        self.devices(&others).await?;
        let shared = self.shared_in(room_id).await;
        // Our device group takes only devices our self-signing key signed,
        // whatever is asked of other rooms: a leaf there is given our leaf
        // in every room. That is not what lets one in (the key is on every
        // device, so a stolen one signs its own): see `shared::admitted`.
        let signed_only = self.is_device_group(room_id).await
            && !self.state().fermion.unvetted.load(Ordering::Relaxed);
        let mut wanted = Wanted { masters: shared.then(BTreeMap::new), ..Default::default() };
        if shared {
            wanted.named = self
                .with_dag(room_id, |dag| {
                    let state = dag.current_state()?;
                    crate::photon::identity::named_leaves_in(dag, &state)
                })
                .await?
                .unwrap_or_default();
        }
        for user in users.iter().filter(|user| shared && !joined.contains(*user)) {
            let member = self.member_in(room_id, user).await?;
            let named = self
                .with_dag(room_id, |dag| crate::photon::identity::named_leaf(dag, &member))
                .await?
                .flatten();
            if let Some(named) = named {
                wanted.invited.insert(user.clone(), named.into_bytes());
            }
        }
        for user in &users {
            let eligible = self.eligible(user).await?;
            // One leaf per user: any one device stands for them, if we know
            // the master key their leaf chains to.
            let master = match shared {
                true => self.master_in(room_id, user).await?,
                false => None,
            };
            if shared {
                self.note_witness_keys(user.server_name()).await;
            }
            if let (Some(master), Some(masters)) = (master, &mut wanted.masters) {
                // No device of theirs is looked for: a leaf is checked
                // against the master key alone, and a KeyPackage of theirs
                // is claimed from whichever device has one.
                masters.insert(user.clone(), master);
                wanted.devices.insert(
                    (user.clone(), super::SHARED.into()),
                    super::Adding::User(user.clone()),
                );
                continue;
            }
            // A leaf per device, cross-signing required: a user's devices
            // are those their self-signing key certified under the master
            // key the room names them by (G1), so every device listed is
            // looked at, not only those the served identity signed.
            let roots = match !shared && self.require_cross_signed() {
                true => self.masters_named(room_id, user).await?,
                false => Vec::new(),
            };
            let rooted = !roots.is_empty();
            if rooted {
                wanted.roots.insert(user.clone(), roots);
            }
            let none =
                if rooted { eligible.listed.is_empty() } else { eligible.devices.is_empty() };
            if (none || shared) && user != me {
                // Nothing known (their server is unreachable, or they have
                // not uploaded keys yet): their leaves are taken on trust
                // until the list arrives, and we ask again next time.
                // Only for a member who joined: an invite is any member's to
                // send, so trusting an invitee's leaves would let a member
                // plant one of their own under a user nobody can reach.
                self.forget_queried(user).await;
                // Never where leaves are shared: the room names each
                // member's master key, and a leaf not under it is nobody's.
                // Nor, where cross-signing is required, for a member the
                // room names by no key: they have no cross-signing
                // identity, so no device of theirs is one we talk to
                // (MSC4153).
                if joined.contains(user) && !shared && (rooted || !self.require_cross_signed()) {
                    wanted.unknown.insert(user.clone());
                }
            }
            let vetted = |d: &Device| !signed_only || d.is_cross_signed_by_owner();
            let devices: Vec<Device> = match rooted {
                true => eligible.listed(&self.client).collect(),
                false => eligible.devices(&self.client).collect(),
            };
            for device in devices.into_iter().filter(|d| !shared && vetted(d)) {
                wanted.devices.insert(
                    (device.user_id().to_owned(), device.device_id().to_owned()),
                    super::Adding::Device(device),
                );
            }
        }
        Ok(Some(wanted))
    }

    /// Make the group's leaves the eligible devices of the room's joined and
    /// invited members, and resolve any fork, in one commit, if we are the
    /// member elected to; see the module docs.
    pub async fn reconcile(&self, room_id: &RoomId) -> Result<()> {
        self.reconcile_as(room_id, false).await
    }

    #[instrument(skip(self), fields(me = ?self.client.user_id()))]
    async fn reconcile_as(&self, room_id: &RoomId, elected: bool) -> Result<()> {
        self.refresh_inbox_later(room_id);
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        // A commit refused for want of state (an invite or a device list we
        // lacked) gets another look whenever the room moves.
        self.catch_up(room_id).await?;
        self.watch_devices_leave(room_id).await?;
        let own_device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let Some(wanted) = self.wanted_devices(room_id).await? else { return Ok(()) };
        // Membership is judged on the extremity the commit will build on.
        let Some(base) = self.epochs(room_id).await?.map(|h| h.winner().clone()) else {
            return Ok(());
        };
        // One leaf per user: our leaf here is still under a key ours has
        // moved on from (a device of ours left, and whoever changed the
        // key did not get to this room, or its commit was lost). Whichever
        // device of ours holds the new key moves it.
        let ours = match self.shared_in(room_id).await {
            true => Some(
                self.with_loaded(|mls| Ok((mls.signer.public().to_vec(), mls.identity.clone())))
                    .await?,
            ),
            false => None,
        };
        // One leaf per user: our leaf is as the package that added us made
        // it, so no commit of ours has filled the nodes above it, and every
        // commit carries a ciphertext for us alone (for every such leaf,
        // which is what makes commits grow with the room). One commit of
        // ours fills them. (A leaf per device adds itself by a commit.)
        let shared = ours.is_some();
        let Some((leaves, removed_users, rank, among_ours, behind, unfilled, stale)) = self
            .with_group_at(room_id, &base, |group, _, _| {
                let own = group.own_leaf_index();
                let unfilled = shared
                    && group.members().nth(1).is_some()
                    && group.own_leaf_node().is_some_and(|leaf| {
                        matches!(
                            leaf.leaf_node_source(),
                            openmls::treesync::LeafNodeSource::KeyPackage(_)
                        )
                    });
                let behind = ours.is_some_and(|(key, ours)| {
                    let ours: Credential = BasicCredential::new(ours).into();
                    group.member_at(own).is_some_and(|leaf| {
                        leaf.signature_key != key && super::succeeds(&leaf.credential, &ours)
                    })
                });
                let mut leaves = Vec::new();
                let mut removed_users = Vec::new();
                let mut stale = Vec::new();
                let mut rank = 0u32;
                // Our place among our own user's devices here: the slot we
                // send from in a leaf they share, else how many of their
                // leaves come before ours. An election by user is every
                // device of that user's to win, and all would commit at once.
                let mut among_ours = match group.configuration().sibling_slot() {
                    Some(slot) => u32::from(slot.min(dmls::SLOTS)),
                    None => 0,
                };
                for member in group.members() {
                    rank += u32::from(member.index < own);
                    if group.configuration().sibling_slot().is_none()
                        && member.index < own
                        && device_of(&member.credential).is_some_and(|(user, _)| user == me)
                    {
                        among_ours += 1;
                    }
                    if member.index == own {
                        continue;
                    }
                    // A leaf stays only if the device it names is wanted and
                    // vouched for it, or belongs to a member whose devices we
                    // cannot see yet; anything else (a kicked device, a leaf
                    // nobody's device signed) goes.
                    let standing = match wanted.bound(&member.credential, &member.signature_key) {
                        Some(device) => {
                            // One leaf per user: a leaf under a key the
                            // room's state has seen its user leave (the
                            // branch their move was on lost a fork).
                            if !wanted.follows_named_leaf(&wanted.named, &member.credential) {
                                stale.push((member.index, device.clone()));
                            }
                            Standing::Bound(device)
                        }
                        None if wanted.accepts(&member.credential, &member.signature_key) => {
                            Standing::Accepted
                        }
                        None => {
                            removed_users
                                .extend(device_of(&member.credential).map(|(user, _)| user));
                            Standing::Unwanted
                        }
                    };
                    leaves.push((member.index.u32(), standing));
                }
                // A leaf's devices share its rank: those not first among
                // them wait their turn behind it.
                // Shortcut: so they wait alongside the next leaves' devices.
                if group.configuration().sibling_slot().is_some() {
                    rank += among_ours;
                }
                Ok((leaves, removed_users, rank, among_ours, behind, unfilled, stale))
            })
            .await?
        else {
            return Ok(());
        };
        let own_leaf = wanted.leaf_of(me, own_device);
        let Difference { missing, removals } =
            difference(&leaves, wanted.devices.keys(), &own_leaf);
        let mut removals: Vec<LeafNodeIndex> =
            removals.into_iter().map(LeafNodeIndex::new).collect();
        let mut missing: Vec<super::Adding> =
            missing.iter().filter_map(|device| wanted.devices.get(device).cloned()).collect();
        // A fork, or a room in two parts that shows as none: a member is
        // on an epoch we refused (`maybe_mend_refusal`).
        let forked = !self.siblings(room_id).await?.is_empty() || self.disputed(room_id).await?;
        // Whoever mends a fork puts such a leaf back under the key its
        // user moved to, by a KeyPackage of theirs, as it adds a member
        // the branch lacks: the tree is a copy of the room's state, and
        // only the user's own device could move the leaf otherwise, which
        // may be long in coming (`docs/hadron/INVARIANTS.md` G8).
        let stale = if forked { stale } else { Vec::new() };
        missing.extend(stale.iter().filter_map(|(_, device)| wanted.devices.get(device).cloned()));
        // Hadron: whoever invites a user adds their leaf, so a leaf the
        // room's state wants and the tree lacks is on its way, or was lost
        // (taken out by a kick that crossed the invite or the join, or
        // its inviter went away before adding it). The tree is a copy of
        // the room's state, so a member puts it there, but late: after
        // the inviter has had every chance to.
        // Shortcut: never in our device group, where the KeyPackages we
        // publish are our shared leaf's; a device of ours left on a losing
        // branch there has to join again.
        if self.is_device_group(room_id).await {
            missing.clear();
        }
        let late = !forked && !missing.is_empty() && self.hadron(room_id).await;
        let lowest = self
            .with_loaded(|mls| {
                Ok(mls.epochs.get(room_id).and_then(|h| {
                    h.author_of(h.siblings.iter().chain([&h.current]).min().expect("current"))
                }))
            })
            .await?;
        // A state event of ours the seal's committer had not seen is sealed
        // by a commit of ours; one a seal voided is re-issued, unless its
        // slot has moved on since (see `photon::dag`).
        let mine = me.to_owned();
        let (voided, mut seal_mine) = self
            .with_dag(room_id, |dag| Ok((dag.take_voided_by(&mine)?, dag.has_unsealed_by(&mine))))
            .await?
            .unwrap_or_default();
        for pdu in voided {
            if self.with_dag(room_id, |dag| Ok(dag.superseded(&pdu)?)).await?.unwrap_or(true) {
                continue;
            }
            let state_key = pdu.wire.state_key.clone().unwrap_or_default();
            info!(%room_id, event_id = %pdu.event_id, event_type = pdu.wire.event_type, "fermion: re-issuing a state event a seal voided");
            match self
                .send_event(room_id, &pdu.wire.event_type, Some(&state_key), &pdu.wire.content)
                .await
            {
                Ok(_) => seal_mine |= crate::photon::dag::needs_sealing(&pdu),
                Err(error) => debug!(%room_id, ?error, "fermion: could not re-issue it"),
            }
        }
        // Forgotten only once the room has stayed whole for a while: two
        // resolutions that crossed arrive one after the other, and the
        // room is whole between them.
        {
            let delay = self.state().fermion.commit_delay_ms.load(Ordering::Relaxed);
            let mut restless = self.state().fermion.restless.lock().unwrap();
            if let Some((count, since)) = restless.get_mut(room_id) {
                let calm = Duration::from_millis(delay.max(Self::RESTLESS_FLOOR_MS))
                    .saturating_mul(8 << (*count).min(6));
                if forked {
                    *since = ruma::time::Instant::now();
                } else if since.elapsed() > calm {
                    restless.remove(room_id);
                }
            }
        }
        if missing.is_empty() && removals.is_empty() && !forked && !seal_mine {
            // Nothing but our own leaf to move: after a delay, since the
            // device that changed the key is on its way round the rooms.
            if behind && !elected {
                self.reconcile_delayed(room_id, among_ours + 1).await;
            } else if unfilled && !elected {
                // Shortcut: staggered by leaf over eight delays, so members
                // who come online in the same delay and share a place in
                // eight fork; stagger by the whole rank if rooms fill in
                // bursts.
                self.reconcile_delayed(room_id, rank % 8 + 1).await;
            } else if behind || unfilled {
                info!(%room_id, behind, unfilled, "hadron: committing for our own leaf");
                return self
                    .commit(room_id, Vec::new(), Vec::new(), Vec::new(), Vec::new(), false)
                    .await;
            }
            return Ok(());
        }
        // Who commits: for a fork, the author of its lowest extremity (an
        // election every member makes alike, whatever rulings it holds),
        // now, whatever else it has to commit (its commit carries the
        // difference too), and everyone else after one commit delay more
        // than its rank, in case that author is gone (a dead resolver costs
        // the delay; a live one's resolution lands first and the fork is
        // gone when the delay is up); for a difference, the lowest leaf
        // now and the rest staggered by rank, so a dead leaf costs one
        // delay. The resolution is built on the winning extremity
        // ([`super::Epochs::winner`]).
        // The author is named as the room knows us.
        let member = self.member_id().await?;
        let ours = lowest.as_deref().is_some_and(|author| author == me || author == member);
        if late && !elected {
            if removals.is_empty() && !seal_mine {
                self.reconcile_delayed(room_id, rank + 2).await;
                return Ok(());
            }
            // What cannot wait goes first; its commit brings us back here.
            missing.clear();
        }
        if !elected {
            if forked && ours && among_ours == 0 {
                // Resolve now.
            } else if forked && ours {
                self.reconcile_delayed(room_id, among_ours).await;
                return Ok(());
            } else if forked && missing.is_empty() && removals.is_empty() {
                self.reconcile_delayed(room_id, rank + 1).await;
                return Ok(());
            } else if rank > 0 && !seal_mine {
                self.reconcile_delayed(room_id, rank).await;
                return Ok(());
            }
        }
        if forked {
            let mut restless = self.state().fermion.restless.lock().unwrap();
            restless.entry(room_id.to_owned()).or_insert((0, ruma::time::Instant::now())).0 += 1;
        }
        let mut claimed = self.claim_key_packages(&missing).await?;
        // A package is checked against the master key the homeserver
        // serves; the leaf it adds, against the one the room names.
        claimed.retain(|(_, package)| {
            let node = package.leaf_node();
            wanted.bound(node.credential(), node.signature_key().as_slice()).is_some()
        });
        let claimed = self.current_packages(room_id, claimed).await?;
        // Such a leaf goes, and comes back by its user's package if one
        // is here that follows the key the state names; with none, their
        // device adds itself when it next comes by (as one does that is
        // joined and holds no group).
        let mut claimed = claimed;
        for (index, device) in &stale {
            let follows = |package: &KeyPackage| {
                wanted.follows_named_leaf(&wanted.named, package.leaf_node().credential())
            };
            claimed.retain(|(adding, package)| adding.user_id() != device.0 || follows(package));
            let back = claimed.iter().any(|(adding, _)| adding.user_id() == device.0);
            info!(%room_id, user = %device.0, back, "hadron: removing a leaf under a key its user left");
            removals.push(*index);
        }
        if claimed.is_empty() && removals.is_empty() && !forked && !seal_mine {
            return Ok(());
        }
        let added: Vec<super::Adding> = claimed.iter().map(|(d, _)| d.clone()).collect();
        let packages: Vec<KeyPackage> = claimed.into_iter().map(|(_, p)| p).collect();
        self.commit(room_id, packages, removals, added, removed_users, true).await
    }

    /// One leaf per user: the claimed packages whose leaf is one the
    /// user's leaf, as their own member events name it in the rooms we
    /// hold, may give way to. A package under a key the leaf has moved
    /// from is one a device that left can still open, and after the grace
    /// period only it can: the server serves what it likes.
    async fn current_packages(
        &self,
        room_id: &RoomId,
        claimed: Vec<(super::Adding, KeyPackage)>,
    ) -> Result<Vec<(super::Adding, KeyPackage)>> {
        if !self.shared_in(room_id).await {
            return Ok(claimed);
        }
        let mut current = Vec::new();
        for (device, package) in claimed {
            let member = self.member_in(room_id, device.user_id()).await?;
            let known = self
                .known_leaf(&member, device.user_id())
                .await?
                .map(|known| Credential::from(BasicCredential::new(known.into_bytes())));
            if known.is_none_or(|known| super::succeeds(&known, package.leaf_node().credential())) {
                current.push((device, package));
            } else {
                warn!(%room_id, user = %device.user_id(), "hadron: a key package under a key their leaf has left");
            }
        }
        Ok(current)
    }

    /// One leaf per user: a KeyPackage of the leaf of a user about to be
    /// invited. Their invite bundle and Welcome are sealed to its init key
    /// and it adds their leaf ([`Self::add_invited`]). It must be their
    /// master key's, and no step back from the leaf their own member
    /// events name.
    // Shortcut: a one-time package while they last, then the fallback,
    // whose key opens every invite sealed to it until it is replaced.
    pub(crate) async fn invited_package(
        &self,
        member: &ruma::UserId,
        user: &ruma::UserId,
        as_nobody_only: bool,
    ) -> Result<(KeyPackage, Option<serde_json::Value>)> {
        let master = self.master_key(user).await?;
        let known = self
            .known_leaf(member, user)
            .await?
            .map(|known| Credential::from(BasicCredential::new(known.into_bytes())));
        let leaf = (user.to_owned(), ruma::OwnedDeviceId::from(super::SHARED));
        // Any device of theirs may have published for the leaf, and each
        // holds what the others did: the server gives one of whichever
        // has one, and we need not know their devices.
        // Shortcut: one of a device left on a key the leaf has moved from
        // (still signed in, no longer given the key) is no use, so we
        // claim again, spending its packages until a current one comes;
        // its fallback, which is never spent, can still stand in the way
        // of another device's. Have the server keep packages per user,
        // replaced when the leaf moves, if that is met.
        let from = super::Adding::User(user.to_owned());
        for _ in 0..=super::keys::WANTED {
            let claimed = self.claim_published(std::slice::from_ref(&from), as_nobody_only).await?;
            let Some((_, package, mailbox)) = claimed.into_iter().next() else { break };
            let node = package.leaf_node();
            let bound = master.as_ref().is_some_and(|master| {
                super::verify_shared(node.credential(), node.signature_key().as_slice(), master)
                    .as_ref()
                    == Some(&leaf)
            });
            if bound && known.as_ref().is_none_or(|known| super::succeeds(known, node.credential()))
            {
                return Ok((package, mailbox));
            }
            warn!(%user, "hadron: a key package that is not their leaf's");
        }
        Err(crate::photon::Error::NotAuthorized(format!(
            "{user} has no key package to seal an invite to"
        )))
    }

    /// One leaf per user: add the leaf of a user we just invited, by an
    /// ordinary commit and a Welcome (`docs/hadron/VIRTUAL_CLIENTS.md`
    /// §3.5), so their join is no commit at all. Only the inviter does
    /// this, so nobody races to. `package` is the one their invite was
    /// sealed to ([`Self::invited_package`]).
    pub(crate) async fn add_invited(
        &self,
        room_id: &RoomId,
        user: &ruma::UserId,
        package: KeyPackage,
    ) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        let Some(wanted) = self.wanted_devices(room_id).await? else { return Ok(()) };
        let leaf = (user.to_owned(), ruma::OwnedDeviceId::from(super::SHARED));
        let Some(device) = wanted.devices.get(&leaf).cloned() else { return Ok(()) };
        let present = self
            .with_group(room_id, |group, _, _| {
                Ok(group.members().any(|m| device_of(&m.credential).as_ref() == Some(&leaf)))
            })
            .await?
            .unwrap_or(true);
        if present {
            return Ok(());
        }
        // Not the leaf their invite names: they add themselves.
        let node = package.leaf_node();
        if wanted.bound(node.credential(), node.signature_key().as_slice()).is_none() {
            warn!(%room_id, %user, "hadron: a key package that is not the invited leaf's");
            return Ok(());
        }
        self.commit(room_id, vec![package], Vec::new(), vec![device], Vec::new(), false).await
    }

    /// The other extremities of a room's group: the branches of a fork we
    /// are not on.
    pub(crate) async fn siblings(&self, room_id: &RoomId) -> Result<Vec<DmlsEpoch>> {
        self.with_loaded(|mls| {
            Ok(mls.epochs.get(room_id).map(|e| e.siblings.clone()).unwrap_or_default())
        })
        .await
    }

    /// Test access: reconcile now as the elected committer, whatever our
    /// rank, as a member whose turn has come would.
    #[cfg(any(test, feature = "testing"))]
    pub async fn reconcile_now_for_testing(&self, room_id: &RoomId) -> Result<()> {
        self.reconcile_as(room_id, true).await
    }

    /// Test access: commit adding `device`, whatever the room's membership
    /// says, as a misbehaving member would.
    #[cfg(any(test, feature = "testing"))]
    pub async fn commit_add_for_testing(&self, room_id: &RoomId, device: &Device) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        let adding = super::Adding::Device(device.clone());
        let claimed = self.claim_key_packages(std::slice::from_ref(&adding)).await?;
        let packages = claimed.into_iter().map(|(_, p)| p).collect();
        self.commit(room_id, packages, Vec::new(), vec![adding], Vec::new(), false).await
    }

    /// Test access: commit adding a leaf that claims `device` under a fresh
    /// MLS key of ours, its identity signed by our own device rather than
    /// the claimed one, as a member planting a leaf in someone else's name
    /// would.
    #[cfg(any(test, feature = "testing"))]
    pub async fn commit_forged_add_for_testing(
        &self,
        room_id: &RoomId,
        device: &Device,
    ) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        // A fresh MLS key, as a forger's would be (the group refuses a
        // duplicate of ours).
        let forged = openmls_basic_credential::SignatureKeyPair::new(SignatureScheme::ED25519)
            .map_err(mls_err)?;
        let key = forged.public().to_vec();
        let signable = super::Identity::signable(device.user_id(), device.device_id(), &key);
        let signatures = self.sign(&signable).await?;
        let identity =
            super::identity(device.user_id(), device.device_id(), &key, signatures, None);
        let package = self
            .with_mls(|provider, _, _| {
                let credential = CredentialWithKey {
                    credential: BasicCredential::new(identity).into(),
                    signature_key: forged.public().into(),
                };
                let bundle = KeyPackage::builder()
                    .leaf_node_capabilities(super::capabilities(false))
                    .build(super::CIPHERSUITE, provider, &forged, credential)
                    .map_err(mls_err)?;
                Ok(bundle.key_package().clone())
            })
            .await?;
        let adding = super::Adding::Device(device.clone());
        self.commit(room_id, vec![package], Vec::new(), vec![adding], Vec::new(), false).await
    }

    /// Test access: label the Welcomes we send as `room_id`'s, whatever
    /// room they are for, as a member relabelling a Welcome would.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_welcome_room_for_testing(&self, room_id: Option<OwnedRoomId>) {
        *self.state().fermion.welcome_room.lock().unwrap() = room_id;
    }

    /// A commit as its event carries it: inline, or packed if too big.
    pub(crate) async fn commit_parts(&self, commit: Vec<u8>) -> Result<(Base64, Option<Blob>)> {
        let limit = self.state().fermion.inline_limit.0.load(Ordering::Relaxed);
        Ok(match commit.len() > limit {
            true => (Base64::new(Vec::new()), Some(self.pack(&commit).await?)),
            false => (Base64::new(commit), None),
        })
    }

    /// The commit an event carries, fetched if it is packed.
    // Shortcut: fetched again by each caller (to name it, to apply it);
    // keep the last one if the downloads show.
    pub(crate) async fn commit_bytes(&self, content: &CommitContent) -> Result<Vec<u8>> {
        match &content.packed {
            Some(blob) => self.unpack(blob.clone()).await,
            None => Ok(content.commit.as_bytes().to_vec()),
        }
    }

    /// Rotate our leaf: a commit changing no membership.
    pub async fn rotate_leaf(&self, room_id: &RoomId) -> Result<()> {
        let _one_at_a_time = self.state().fermion.reconciling.lock().await;
        self.commit(room_id, Vec::new(), Vec::new(), Vec::new(), Vec::new(), false).await
    }

    /// Commit on the winning extremity ([`super::Epochs::winner`]),
    /// resolving every other extremity we hold: add `packages`, remove
    /// `removals`, and rotate our leaf. The arbiter is told first and the
    /// commit carries its ruling (none if it could not be reached). Then
    /// authored into the DAG and fanned out under the epoch it closes (so
    /// every current member can read it) before it is merged, whatever the
    /// fan-out did, since our DAG holds it now and peers can fetch it; then
    /// a Welcome to each added device. The removed get the commit too.
    async fn commit(
        &self,
        room_id: &RoomId,
        packages: Vec<KeyPackage>,
        removals: Vec<LeafNodeIndex>,
        added: Vec<super::Adding>,
        removed_users: Vec<OwnedUserId>,
        weighed: bool,
    ) -> Result<()> {
        let me = self.member_id().await?;
        // What each added user's Welcome is sealed to, where users share a
        // leaf: the init key of the package that adds it.
        let inits: BTreeMap<OwnedUserId, Vec<u8>> = added
            .iter()
            .zip(&packages)
            .map(|(device, package)| {
                (device.user_id().to_owned(), package.hpke_init_key().as_slice().to_vec())
            })
            .collect();
        let Some(held) = self.epochs(room_id).await? else { return Ok(()) };
        let arbiter = self.arbiter(room_id).await?;
        // Ask what the arbiter heard of last: a commit it names that we do
        // not hold is on its way, and committing now would fork it. Wait
        // one delay for it, unless we are already waiting (the budget is
        // one wait per commit that arrives, see `Epochs::waited`, so an
        // arbiter naming phantoms cannot stall us); the arbiter is
        // advisory here, its answer unverified, since the worst it can do
        // is cost a delay.
        if let Some(arbiter) = &arbiter
            && !held.waited
            && !arbiter.vanilla_mls
        {
            let request = report::Latest {
                room_id: super::arbiter_room(room_id),
                arbiter: arbiter.server_name.clone(),
                since: None,
            };
            match self.client.send(request).await {
                Ok(latest) => {
                    // Only what is newer than the latest ruling we hold:
                    // older ones we lack are from before we joined.
                    let known = held.rulings.iter().map(|r| r.index).max();
                    let unheld = latest
                        .rulings
                        .iter()
                        .filter(|r| known.is_none_or(|k| r.index > k))
                        .map(|r| &r.canonical)
                        .find(|c| !held.holds_named(c));
                    if let Some(name) = unheld {
                        info!(%room_id, %name, "fermion: a ruled commit is on its way; waiting");
                        self.with_loaded(|mls| {
                            if let Some(held) = mls.epochs.get_mut(room_id) {
                                held.waited = true;
                                mls.epochs_dirty = true;
                            }
                            Ok(())
                        })
                        .await?;
                        self.reconcile_delayed(room_id, 1).await;
                        return Ok(());
                    }
                }
                Err(error) => {
                    debug!(%room_id, ?error, "fermion: could not ask the arbiter what is latest")
                }
            }
        }
        // Sequenced: read the arbiter's log first, so we build on its
        // tip rather than learn we were behind by being refused.
        if arbiter.as_ref().is_some_and(|a| a.vanilla_mls) && !self.ignores_log() {
            self.pull_log(room_id).await;
        }
        // Read again: a commit may have landed while we asked.
        let Some(held) = self.epochs(room_id).await? else { return Ok(()) };
        // Sequenced: the log holds a commit we have yet to apply (its
        // event waits for its parents). Ours would be built on an epoch
        // the room has left, and logged all the same.
        if held.log_parked {
            info!(%room_id, "fermion: a logged commit is parked here; not committing on the epoch before it");
            self.reconcile_delayed(room_id, 1).await;
            return Ok(());
        }
        let base = held.winner().clone();
        let Some(base_name) = held.name_of(&base).map(str::to_owned) else {
            warn!(%room_id, "fermion: our epoch has no name for the arbiter");
            return Ok(());
        };
        // Weigh the changes again (`weighed`: they came from a reconcile).
        // Choosing them, claiming key packages and asking the arbiter took a
        // while, and the commit seals the room at the state we hold when it
        // is sent. A device kicked meanwhile would be a leaf that state does
        // not want, added or left in, and whoever knows of the kick would
        // drop our Welcome and have to find another way into the group.
        // Shortcut: the window is down to the commit's build and send; hold
        // the room's send lock across both if it still shows.
        if weighed {
            let Some(wanted) = self.wanted_devices(room_id).await? else { return Ok(()) };
            let adds = added
                .iter()
                .all(|d| wanted.devices.contains_key(&wanted.leaf_of(d.user_id(), d.device_id())));
            let leaves = self
                .with_group_at(room_id, &base, |group, _, _| {
                    let own = group.own_leaf_index();
                    Ok(group.members().all(|m| {
                        m.index == own
                            || removals.contains(&m.index)
                            || wanted.accepts(&m.credential, &m.signature_key)
                    }))
                })
                .await?
                .unwrap_or(true);
            if !adds || !leaves {
                info!(%room_id, adds, leaves, "fermion: the room moved while we prepared a commit; starting over");
                self.reconcile_later(room_id);
                return Ok(());
            }
        }
        // Commits we refused a while ago (long enough for the state they
        // wanted to have reached us): whoever holds one moves to us.
        let delay = self.state().fermion.commit_delay_ms.load(Ordering::Relaxed);
        let cutoff = u64::from(ruma::MilliSecondsSinceUnixEpoch::now().0).saturating_sub(delay);
        let (resolves, resolve_names) = held.resolved_from(&base, cutoff);
        // One leaf per user: a commit of ours gives this device a slot to
        // send from, if it has none.
        let slot_for = match self.shared_in(room_id).await {
            true => self.client.device_id().map(ToOwned::to_owned),
            false => None,
        };
        let shared = slot_for.is_some();
        // And moves the leaf to the key we make leaves with now, if the
        // leaf's is an earlier one (a device of ours left since).
        let newer = match shared {
            true => Some(self.with_loaded(|mls| mls.current_leaf_key()).await?),
            false => None,
        };
        // The room's seal from this commit on: the state heads its event
        // will have, fixed now since the commit carries them (G11).
        let heads = self
            .with_dag(room_id, |dag| Ok(dag.state_extremities()))
            .await?
            .ok_or_else(|| crate::photon::Error::UnknownRoom(room_id.to_owned()))?;
        let context = match self.state().fermion.misseal.load(Ordering::Relaxed) {
            true => super::seal_context(&[ruma::owned_event_id!("$not_the_heads")]),
            false => super::seal_context(&heads),
        };
        let Some((epoch, commit, welcome, listening, rekeyed)) = self
            .with_group_at(room_id, &base, |group, provider, signer| {
                let listening = group.configuration().sibling_slot() == Some(dmls::LISTEN);
                let newer = newer
                    .as_ref()
                    .filter(|(_, identity)| super::shared::is_behind(group, identity));
                let credential = slot_for.and_then(|device| match newer {
                    Some((_, identity)) => super::shared::rekeyed(group, &device, identity),
                    None => super::shared::with_slot(group, &device),
                });
                let key = newer.map_or(signer, |(key, _)| key);
                let credential = credential.map(|credential| CredentialWithKey {
                    credential,
                    signature_key: key.public().into(),
                });
                let leaf = credential
                    .clone()
                    .map(|c| LeafNodeParameters::builder().with_credential_with_key(c).build())
                    .unwrap_or_default();
                let new_signer = newer.zip(credential).map(|((signer, _), credential_with_key)| {
                    NewSignerBundle { signer, credential_with_key }
                });
                let rekeyed = new_signer.is_some();
                let bundle = group
                    .commit_changing_context(
                        provider,
                        signer,
                        packages,
                        removals.clone(),
                        Vec::new(),
                        leaf,
                        new_signer,
                        Some(context),
                    )
                    .map_err(mls_err)?;
                let welcome = bundle
                    .welcome
                    .map(|w| MlsMessageOut::from_welcome(w, ProtocolVersion::Mls10).to_bytes())
                    .transpose()
                    .map_err(mls_err)?;
                let commit = bundle.dmls_message.to_bytes().map_err(mls_err)?;
                Ok((group.epoch().as_u64() + 1, commit, welcome, listening, rekeyed))
            })
            .await?
        else {
            return Ok(());
        };
        let vanilla = arbiter.as_ref().is_some_and(|a| a.vanilla_mls);
        let mut names = (base_name, super::commit_name(&commit));
        let (commit, packed) = self.commit_parts(commit).await?;
        let mut content = CommitContent {
            epoch,
            commit,
            packed,
            base: Base64::new(base.0.clone()),
            resolves: resolves.iter().map(|e| Base64::new(e.0.clone())).collect(),
            ruling: None,
            joiner: None,
            admit: None,
        };
        // No event of ours is built on the old epoch and encrypted under
        // the new one: receivers apply commits after their parents.
        let sending = self.state().sending.lock().await;
        // Sequenced: the arbiter logs the commit as it is fanned out (the
        // encrypted event), named by its hash, so the event is built and
        // encrypted before the report and the ruling rides beside the
        // ciphertext, not inside it.
        let mut sealed = None;
        if vanilla {
            let pdu = self.build_event_on(room_id, COMMIT_TYPE, &content, heads.clone()).await?;
            // Not accepted into our DAG until it is logged: a refused
            // commit must leave no event behind.
            let Some(mut recipients) = self
                .with_dag(room_id, |dag| {
                    members(dag, &[MembershipState::Join, MembershipState::Invite])
                })
                .await?
            else {
                return Ok(());
            };
            // The removed get the commit too.
            for user in &removed_users {
                if !recipients.contains(user) {
                    recipients.push(user.clone());
                }
            }
            let (ciphertext, _, devices) = self.encrypt_event(room_id, &recipients, &pdu).await?;
            names.1 = super::commit_name(&ciphertext);
            sealed = Some((pdu, ciphertext, devices));
        }
        let mut ruling = None;
        if let Some(arbiter) = &arbiter {
            let blob = sealed.as_ref().map(|(_, c, _)| Base64::new(c.clone()));
            match self.report(room_id, arbiter, &names, &resolve_names, blob).await {
                // The commit carries the ruling, verified or not: receivers
                // verify it themselves, and our key fetch failing should not
                // keep it from them.
                Ok(response) => ruling = response.ruling,
                // Unreachable: commit anyway, without a ruling; the fork
                // this may make is resolved when it is back.
                Err(error) => warn!(%room_id, ?error, "fermion: could not ask the arbiter"),
            }
            // Sequenced: no ruling (refused as built on nothing the log
            // holds, or the arbiter unreachable) means no commit. Discard
            // it and try again after a delay, once what we lack has
            // arrived.
            if vanilla && ruling.is_none() {
                info!(%room_id, "fermion: the arbiter did not log our commit; discarding it");
                self.with_group_at(room_id, &base, |group, provider, _| {
                    group.clear_pending_commit(provider).map_err(mls_err)
                })
                .await?;
                drop(sending);
                self.reconcile_delayed(room_id, 1).await;
                return Ok(());
            }
            // Logged, but not next after the last entry we processed:
            // entries we have not seen precede ours. Read them first. If
            // one moved our epoch, ours is stale for everyone and is
            // discarded; if none did (garbage, or commits that did not
            // apply), ours applies for everyone and we go on.
            if let (true, Some(ruling)) = (vanilla, &ruling)
                && !self.ignores_log()
                && self.behind(room_id, ruling.index).await?
            {
                self.pull_log_until(room_id, arbiter, Some(ruling.index)).await;
                let moved = self.epochs(room_id).await?.is_none_or(|h| h.current != base);
                if moved {
                    info!(%room_id, index = ruling.index, "fermion: our commit was logged behind another's; discarding it");
                    self.with_group_at(room_id, &base, |group, provider, _| {
                        group.clear_pending_commit(provider).map_err(mls_err)
                    })
                    .await?;
                    if self.verified(room_id, arbiter, ruling).await {
                        self.note_ruling(room_id, ruling).await?;
                    }
                    drop(sending);
                    self.reconcile_delayed(room_id, 1).await;
                    return Ok(());
                }
            }
        }
        let (pdu, sent) = match sealed {
            Some((pdu, ciphertext, devices)) => {
                info!(%room_id, epoch, added = added.len(), removed = removals.len(), index = ruling.as_ref().map(|r| r.index), "fermion: committing (sequenced)");
                self.stamp_own(room_id, &pdu.event_id, Some(&base)).await?;
                self.accept_built(room_id, &pdu).await?;
                // Ours is applied by the merge below, not by the DAG walk
                // the injection starts.
                self.with_loaded(|mls| Ok(mls.note_applied(room_id, &pdu.event_id))).await?;
                self.inject(room_id, &[&pdu]).await?;
                let sent = self
                    .send_encrypted(room_id, devices, ciphertext, &base, ruling.clone(), false)
                    .await;
                (pdu, sent)
            }
            None => {
                content.ruling = ruling.clone();
                let pdu =
                    self.build_event_on(room_id, COMMIT_TYPE, &content, heads.clone()).await?;
                info!(%room_id, epoch, added = added.len(), removed = removals.len(), resolves = resolves.len(), ruled = content.ruling.is_some(), "fermion: committing");
                self.stamp_own(room_id, &pdu.event_id, Some(&base)).await?;
                let mut recipients = self.accept_built(room_id, &pdu).await?;
                // The removed get the commit too.
                for user in &removed_users {
                    if !recipients.contains(user) {
                        recipients.push(user.clone());
                    }
                }
                self.with_loaded(|mls| Ok(mls.note_applied(room_id, &pdu.event_id))).await?;
                self.inject(room_id, &[&pdu]).await?;
                // One leaf per user: a device with no slot yet cannot
                // encrypt to the epoch it closes, so its commit (which
                // gives it one) goes as an external joiner's does.
                // Shortcut: not in a sequenced room, whose commits are
                // logged as ciphertext; take the slot before the arbiter
                // is asked if the two are ever used together.
                let sent = if listening {
                    use crate::photon::transport::{PhotonSyncContent, SyncBody};
                    let body = SyncBody::Join { events: vec![pdu.wire.clone()] };
                    let content = PhotonSyncContent { room_id: room_id.to_owned(), body };
                    self.send_sync_to_users(&recipients, &content).await
                } else {
                    self.fan_out(&recipients, &pdu).await
                };
                (pdu, sent)
            }
        };
        let leaf_key = self
            .with_group_at_resolving(
                room_id,
                &base,
                &resolves,
                &me,
                &names.1,
                &pdu.event_id,
                |group, provider, _| {
                    group.merge_pending_commit(provider).map_err(mls_err)?;
                    Ok(shared.then(|| group.export_leaf_key(provider).ok()).flatten())
                },
            )
            .await?
            .flatten();
        if rekeyed {
            let commit = pdu.event_id.clone();
            self.with_loaded(|mls| {
                let identity = mls.identity.clone();
                if let Some(held) = mls.epochs.get_mut(room_id)
                    && let Some(epoch) = held.epoch_opened_by(&commit)
                {
                    held.note_moved(epoch, identity);
                    mls.epochs_dirty = true;
                }
                Ok(())
            })
            .await?;
        }
        // Our other devices follow the commit with the leaf's new key.
        let signer = match (rekeyed, &newer) {
            (true, Some(newer)) => Some(rmp_serde::to_vec(newer).map_err(mls_err)?),
            _ => None,
        };
        if let Some(key) = leaf_key
            && let Err(error) = self.share_leaf_key(room_id, key, signer).await
        {
            warn!(%room_id, ?error, "hadron: could not tell our devices our leaf's new key");
        }
        // The commit is merged, so whoever it adds must still be welcomed
        // if the server cannot be reached to save the room or to carry the
        // commit: without a welcome they join by an external commit on the
        // epoch before this one, a fork. The failure is returned after.
        let failed = self.reseal(room_id).await.and(sent);
        drop(sending);
        if failed.is_ok()
            && let (Some(arbiter), Some(ruling)) = (&arbiter, &ruling)
            && self.verified(room_id, arbiter, ruling).await
        {
            self.note_ruling(room_id, ruling).await?;
        }
        let Some(welcome) = welcome else { return failed };
        let want: Vec<_> = pdu.prev_events.iter().chain(&pdu.prev_state_events).cloned().collect();
        // The history is what each added user may read, so one payload per
        // user.
        let mut by_user: BTreeMap<OwnedUserId, Vec<super::Adding>> = BTreeMap::new();
        for device in added {
            by_user.entry(device.user_id().to_owned()).or_default().push(device);
        }
        #[cfg(any(test, feature = "testing"))]
        let labelled = self.state().fermion.welcome_room.lock().unwrap().clone();
        #[cfg(not(any(test, feature = "testing")))]
        let labelled: Option<OwnedRoomId> = None;
        let shared = self.shared_in(room_id).await;
        for (user, devices) in by_user {
            // Shortcut: the rows know a reader by its member id, so where
            // members are named by key this finds no row and the history
            // is state (and the commits asked for) only; the rest comes by
            // repair. Naming the reader properly fills the history with
            // messages, which crowd the state out of it.
            let (chunks, history_cut) = self
                .events_for(room_id, &want, &[], &[], WELCOME_HISTORY_BYTES, 1, Some(&user))
                .await?;
            let payload = WelcomePayload {
                welcome: Base64::new(welcome.clone()),
                commit: pdu.wire.clone(),
                history: chunks.into_iter().next().unwrap_or_default(),
                history_cut,
                ruling: if vanilla { ruling.clone() } else { None },
            };
            let to = labelled.clone().unwrap_or_else(|| room_id.to_owned());
            let payload = self.pack(&serde_json::to_vec(&payload)?).await?;
            debug!(%room_id, %user, devices = ?devices.iter().map(|d| d.device_id()).collect::<Vec<_>>(), "fermion: welcoming");
            // One leaf per user: sealed to the package's init key, so
            // whichever of their devices holds its private half reads it
            // (they share them) and nobody's device list is looked at.
            if let Some(init) = inits.get(&user).filter(|_| shared) {
                let body = crate::photon::transport::SyncBody::Welcome { payload };
                let content = crate::photon::transport::PhotonSyncContent { room_id: to, body };
                self.seal(&user, init, None, &content).await?;
                continue;
            }
            let content = FermionWelcomeContent { room_id: to, payload };
            let devices: Vec<Device> = devices.iter().filter_map(|d| d.device().cloned()).collect();
            self.send_to_devices(&devices, FermionWelcomeContent::TYPE, &content).await?;
        }
        failed
    }

    /// Report a commit to the arbiter by the names of the epoch it is built
    /// on and the one it starts: its ruling.
    pub(crate) async fn report(
        &self,
        room_id: &RoomId,
        arbiter: &ArbiterContent,
        (base, epoch): &(String, String),
        resolves: &[String],
        commit: Option<Base64>,
    ) -> Result<report::Response> {
        let request = report::Request {
            room_id: super::arbiter_room(room_id),
            body: report::RequestBody {
                arbiter: arbiter.server_name.clone(),
                base: base.clone(),
                epoch: epoch.clone(),
                resolves: resolves.to_vec(),
                vanilla_mls: arbiter.vanilla_mls,
                commit,
            },
        };
        Ok(self.client.send(request).await.map_err(crate::Error::from)?)
    }

    /// A commit arrived without a ruling (its author was cut off from the
    /// arbiter, or the arbiter would not rule it): report it ourselves.
    /// The arbiter receipts a commit once however many report it, so every
    /// member that holds it asks and gets the same ruling. A commit the
    /// arbiter will not rule is refused to every member that asks, so a
    /// censoring arbiter is seen by the whole room (each member counts the
    /// refusal in `unruled`).
    pub(crate) async fn rule_unruled(&self, room_id: &RoomId, content: &CommitContent) {
        let Ok(Some(arbiter)) = self.arbiter(room_id).await else { return };
        // A sequenced room's commits are ruled by their log entry, which
        // only the committer can write (the arbiter wants the blob): a
        // commit reaching us without one came by another route, and the
        // log has its ruling.
        if arbiter.vanilla_mls {
            self.pull_log_later(room_id);
            return;
        }
        let Ok(commit) = self.commit_bytes(content).await else { return };
        let name = super::commit_name(&commit);
        let Ok(Some(held)) = self.epochs(room_id).await else { return };
        if held.rulings.iter().any(|r| r.canonical == name) {
            return;
        }
        let epoch = |b: &Base64| DmlsEpoch(b.clone().into_inner());
        let base = held.name_of(&epoch(&content.base)).unwrap_or_default().to_owned();
        let names = (base, name.clone());
        let resolves: Vec<String> = content
            .resolves
            .iter()
            .filter_map(|e| held.name_of(&epoch(e)))
            .map(str::to_owned)
            .collect();
        match self.report(room_id, &arbiter, &names, &resolves, None).await {
            Ok(report::Response { ruling: Some(ruling) }) => {
                if let Err(error) = self.on_ruling(room_id, &ruling).await {
                    warn!(%room_id, ?error, "fermion: reading a relayed ruling failed");
                }
            }
            Ok(_) => {
                self.state().fermion.unruled.fetch_add(1, Ordering::Relaxed);
                warn!(%room_id, %name, "fermion: the arbiter would not rule a commit we hold");
            }
            Err(error) => debug!(%room_id, ?error, "fermion: could not report another's commit"),
        }
    }

    /// Sequenced rooms: read the arbiter's log past the last entry we hold
    /// a ruling for, in order, and apply each entry that applies to our
    /// epoch. One that does not decrypt or is not a commit is skipped for
    /// good (every member skips it alike: the verdict is a function of the
    /// log). One whose event waits for parents stops the read; the next
    /// commit to land resumes it. Called when a message from an epoch we
    /// do not hold arrives, before we commit, and on joining.
    pub(crate) async fn pull_log(&self, room_id: &RoomId) {
        let Ok(Some(arbiter)) = self.arbiter(room_id).await else { return };
        if !arbiter.vanilla_mls {
            return;
        }
        self.pull_log_until(room_id, &arbiter, None).await;
    }

    /// The index after the last entry we processed: what the next entry
    /// must be. Entries arrive by fan-out too, in any order, and one that
    /// is not next is not applied until the log has been read up to it.
    pub(crate) async fn next_index(&self, room_id: &RoomId) -> Result<Option<u64>> {
        Ok(self
            .epochs(room_id)
            .await?
            .map(|held| held.rulings.iter().map(|r| r.index + 1).max().unwrap_or(0)))
    }

    /// Whether entries we have not processed precede `index`.
    async fn behind(&self, room_id: &RoomId, index: u64) -> Result<bool> {
        Ok(self.next_index(room_id).await?.is_some_and(|next| index > next))
    }

    /// [`Self::pull_log`], stopping before `until` (our own entry, which
    /// we merge rather than read).
    async fn pull_log_until(&self, room_id: &RoomId, arbiter: &ArbiterContent, until: Option<u64>) {
        if !self.state().fermion.pulling.lock().await.insert(room_id.to_owned()) {
            return;
        }
        let result = self.pull_log_inner(room_id, arbiter, until).await;
        self.state().fermion.pulling.lock().await.remove(room_id);
        if let Err(error) = result {
            warn!(%room_id, ?error, "fermion: reading the arbiter's log failed");
        }
    }

    async fn pull_log_inner(
        &self,
        room_id: &RoomId,
        arbiter: &ArbiterContent,
        until: Option<u64>,
    ) -> Result<()> {
        loop {
            let Some(held) = self.epochs(room_id).await? else { return Ok(()) };
            let since = held.rulings.iter().map(|r| r.index).max();
            let request = report::Latest {
                room_id: super::arbiter_room(room_id),
                arbiter: arbiter.server_name.clone(),
                // A room we hold no ruling for: from the start.
                since: Some(since.map_or(-1, |s| s as i64)),
            };
            let latest = self.client.send(request).await.map_err(crate::Error::from)?;
            if latest.rulings.is_empty() {
                return Ok(());
            }
            let count = latest.rulings.len();
            for ruling in latest.rulings {
                if until.is_some_and(|until| ruling.index >= until) {
                    return Ok(());
                }
                if !self.verified(room_id, arbiter, &ruling).await {
                    warn!(%room_id, index = ruling.index, "fermion: a log entry's ruling does not verify");
                    return Ok(());
                }
                let Some(blob) = latest.commits.get(&ruling.canonical) else {
                    // Pruned. Either we took this commit as it was sent
                    // (only its ruling passed us by), or we are further
                    // behind than the log reaches. Read on past it either
                    // way: stopping here would read the same entry on every
                    // pull and never reach the ones still held.
                    // Shortcut: truly behind, a re-add is the remedy; not
                    // asked for here.
                    warn!(%room_id, index = ruling.index, "fermion: the log no longer holds an entry we lack");
                    self.note_ruling(room_id, &ruling).await?;
                    continue;
                };
                // Under our epoch as it is now: the entry before may have
                // moved it.
                let Some(held) = self.epochs(room_id).await? else { return Ok(()) };
                let current = held.current.clone();
                // An entry that fails to read is skipped like one that
                // fails to apply: not a commit for our epoch.
                let outcome = self
                    .receive_entry(room_id, current, blob.as_bytes().to_vec(), ruling.clone())
                    .await
                    .unwrap_or_else(|error| crate::photon::Ingested::Dropped(error.to_string()));
                debug!(%room_id, index = ruling.index, ?outcome, "fermion: log entry");
                // Its ruling is noted whatever became of it, so the next
                // read starts after it; parked, the entry's commit is in
                // the DAG and lands when its parents do.
                self.note_ruling(room_id, &ruling).await?;
                if outcome == crate::photon::Ingested::Parked {
                    self.with_loaded(|mls| {
                        if let Some(held) = mls.epochs.get_mut(room_id) {
                            held.log_parked = true;
                            mls.epochs_dirty = true;
                        }
                        Ok(())
                    })
                    .await?;
                    return Ok(());
                }
            }
            if count < 64 {
                return Ok(());
            }
        }
    }

    fn ignores_log(&self) -> bool {
        #[cfg(any(test, feature = "testing"))]
        return self.state().fermion.ignore_log.load(Ordering::Relaxed);
        #[cfg(not(any(test, feature = "testing")))]
        false
    }

    /// Test access: commit without reading the log, as a member trying to
    /// clobber the tip with a stale commit would.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_ignore_log_for_testing(&self, ignore: bool) {
        self.state().fermion.ignore_log.store(ignore, Ordering::Relaxed);
    }

    /// Test access: read the log now, waiting for a read in progress.
    #[cfg(any(test, feature = "testing"))]
    pub async fn pull_log_for_testing(&self, room_id: &RoomId) {
        while self.state().fermion.pulling.lock().await.contains(room_id) {
            sleep(Duration::from_millis(5)).await;
        }
        self.pull_log(room_id).await;
    }

    /// Have our homeserver witness the last link of `identity` (a shared
    /// leaf's, JSON): the key our leaf just moved to. Unchanged if it will
    /// not (no such endpoint, or unreachable after a few tries).
    // Shortcut: best effort. A move left unwitnessed loses to a fork of
    // the same key that a device got witnessed while it was still logged
    // in; witness the link again at resync if that bites.
    pub(crate) async fn witnessed(&self, identity: Vec<u8>) -> Vec<u8> {
        // A portable transport has no homeserver to witness anything
        // (`docs/hadron/TRANSPORTS.md`).
        #[cfg(feature = "experimental-portable")]
        if self.is_portable() {
            return identity;
        }
        let Ok(mut parsed) = serde_json::from_slice::<super::Identity>(&identity) else {
            return identity;
        };
        let Some(statement) = parsed.link_statement(parsed.chain.len().wrapping_sub(1)) else {
            return identity;
        };
        for attempt in 0..3u64 {
            let request = witness::Request { statement: statement.clone() };
            match self.client.send(request).await {
                Ok(response) => {
                    if let Some(link) = parsed.chain.last_mut() {
                        link.witness = Some(response.witness);
                    }
                    return serde_json::to_vec(&parsed).unwrap_or(identity);
                }
                // It answered, and will not: no such endpoint, most likely.
                Err(error) if error.as_client_api_error().is_some() => {
                    debug!(?error, "hadron: our homeserver witnesses nothing");
                    break;
                }
                Err(error) => {
                    warn!(
                        ?error,
                        attempt, "hadron: our homeserver did not witness our leaf's move"
                    );
                    let wait = Duration::from_millis(500 * (attempt + 1));
                    sleep(wait).await;
                }
            }
        }
        identity
    }

    /// Hold `server`'s keys where [`super::succeeds`] can read them: it
    /// judges witnesses, and cannot wait for a fetch.
    // Shortcut: asked for once a session per server; a key the server
    // rotates to after that is not known until restart.
    pub(crate) async fn note_witness_keys(&self, server: &ServerName) {
        if !self.state().fermion.witness_asked.lock().unwrap().insert(server.to_owned()) {
            return;
        }
        match self.server_keys(server, false).await {
            Ok(keys) => {
                let mut known = super::WITNESS_KEYS.lock().unwrap();
                let known = known.entry(server.to_owned()).or_default();
                for key in keys {
                    if !known.contains(&key) {
                        known.push(key);
                    }
                }
            }
            Err(error) => debug!(%server, ?error, "hadron: no keys to judge its witnesses by"),
        }
    }

    /// A server's ed25519 signing keys (the arbiter's, or a homeserver's
    /// whose witnesses we judge), fetched through our homeserver and kept
    /// until the key object's `valid_until_ts` (or until `fresh` asks
    /// again, after a signature failed against what we hold: a key rotated
    /// before the old one expired): the current and old keys of each key
    /// object that carries the server's own signature by a current key.
    async fn server_keys(&self, server: &ServerName, fresh: bool) -> Result<Vec<Ed25519PublicKey>> {
        let mut cache = self.state().fermion.server_keys.lock().await;
        if !fresh
            && let Some((keys, valid_until)) = cache.get(server)
            && now_ms() < *valid_until
        {
            return Ok(keys.clone());
        }
        debug!(%server, fresh, held = cache.contains_key(server), "fermion: fetching the arbiter's keys");
        let request = server_keys::Request { server_name: server.to_owned() };
        let mut objects = self.client.send(request).await.map_err(crate::Error::from)?.server_keys;
        // Synapse's notary answers nothing for its own name, which would
        // leave the arbiter's own users unable to verify a ruling. A
        // homeserver serves its own keys at `/server`, and the name check
        // below keeps out anyone else's.
        if objects.is_empty() {
            objects.push(self.client.send(server_keys::Own).await.map_err(crate::Error::from)?.0);
        }
        let mut keys = Vec::new();
        let mut valid_until = u64::MAX;
        let parse = |set: Option<&serde_json::Value>| -> Vec<Ed25519PublicKey> {
            set.and_then(|k| k.as_object())
                .into_iter()
                .flatten()
                .filter_map(|(_, k)| Ed25519PublicKey::from_base64(k.get("key")?.as_str()?).ok())
                .collect()
        };
        for object in &objects {
            if object.get("server_name").and_then(|n| n.as_str()) != Some(server.as_str()) {
                continue;
            }
            let current = parse(object.get("verify_keys"));
            if !signed_by(object, server, &current) {
                continue;
            }
            keys.extend(current);
            keys.extend(parse(object.get("old_verify_keys")));
            if let Some(until) = object.get("valid_until_ts").and_then(|t| t.as_u64()) {
                valid_until = valid_until.min(until);
            }
        }
        if keys.is_empty() {
            warn!(%server, "fermion: no verifiable signing key for the arbiter");
        } else {
            cache.insert(server.to_owned(), (keys.clone(), valid_until));
        }
        Ok(keys)
    }

    /// Whether a ruling is the room's arbiter's: for this room, and signed
    /// by the arbiter server.
    pub(crate) async fn verified(
        &self,
        room_id: &RoomId,
        arbiter: &ArbiterContent,
        ruling: &Ruling,
    ) -> bool {
        if ruling.room_id != super::arbiter_room(room_id) {
            return false;
        }
        for fresh in [false, true] {
            match self.server_keys(&arbiter.server_name, fresh).await {
                Ok(keys) if signed_by(ruling, &arbiter.server_name, &keys) => return true,
                Ok(_) => {}
                Err(error) => {
                    warn!(%room_id, ?error, "fermion: could not fetch the arbiter's keys");
                    return false;
                }
            }
        }
        self.state().fermion.dropped_rulings.fetch_add(1, Ordering::Relaxed);
        false
    }

    /// A ruling as the arbiter made it: without `unsigned`, and with only
    /// the arbiter's signatures that verify. Its name covers the
    /// signatures, so whoever carried it could otherwise add one, rename
    /// it, and have the arbiter's next ruling read as an equivocation.
    async fn only_arbiter_signed(&self, room_id: &RoomId, ruling: &Ruling) -> Ruling {
        let mut ruling = ruling.clone();
        ruling.rest.remove("unsigned");
        let Ok(Some(arbiter)) = self.arbiter(room_id).await else { return ruling };
        let keys = self.server_keys(&arbiter.server_name, false).await.unwrap_or_default();
        let Some(signable) = signable(&ruling) else { return ruling };
        ruling.signatures.retain(|server, _| *server == arbiter.server_name);
        for signatures in ruling.signatures.values_mut() {
            signatures.retain(|_, signature| {
                Ed25519Signature::from_base64(signature).is_ok_and(|signature| {
                    keys.iter().any(|key| key.verify(signable.as_bytes(), &signature).is_ok())
                })
            });
        }
        ruling
    }

    /// Remember a verified ruling: whether it is news. One with an index we
    /// hold naming another commit, or whose `prev` is not the name of the
    /// one before it (or which the one after it does not name), is an
    /// equivocation: no honest arbiter signs both, so its rulings are
    /// ignored from then on (the room resolves forks as it would without
    /// an arbiter, `docs/boson/MSC.md` §5.5).
    pub(crate) async fn note_ruling(&self, room_id: &RoomId, ruling: &Ruling) -> Result<bool> {
        enum Noted {
            Old,
            New,
            Equivocation,
        }
        let ruling = &self.only_arbiter_signed(room_id, ruling).await;
        let noted = self
            .with_loaded(|mls| {
                let Some(held) = mls.epochs.get_mut(room_id) else { return Ok(Noted::Old) };
                let name = ruling_name(ruling);
                let at = |index: u64| held.rulings.iter().find(|r| r.index == index);
                if let Some(same) = at(ruling.index) {
                    if same.canonical == ruling.canonical || held.equivocated {
                        return Ok(Noted::Old);
                    }
                    warn!(%room_id, index = ruling.index, held = %same.canonical, named = %ruling.canonical, "fermion: two rulings at one index");
                } else if ruling.index.checked_sub(1).and_then(at).is_some_and(|before| Some(&before.name) != ruling.prev.as_ref())
                    || at(ruling.index + 1).is_some_and(|after| after.prev != name)
                {
                    if held.equivocated {
                        return Ok(Noted::Old);
                    }
                    warn!(%room_id, index = ruling.index, named = %ruling.canonical, prev = ?ruling.prev, "fermion: a ruling off the chain");
                } else {
                    if held.rulings.len() >= super::APPLIED {
                        held.rulings.remove(0);
                    }
                    held.rulings.push(super::Ruled {
                        index: ruling.index,
                        name: name.unwrap_or_default(),
                        canonical: ruling.canonical.clone(),
                        prev: ruling.prev.clone(),
                    });
                    mls.epochs_dirty = true;
                    return Ok(Noted::New);
                }
                held.equivocated = true;
                mls.epochs_dirty = true;
                Ok(Noted::Equivocation)
            })
            .await?;
        match noted {
            Noted::Old => Ok(false),
            Noted::New => Ok(true),
            Noted::Equivocation => {
                self.state().fermion.equivocations.fetch_add(1, Ordering::Relaxed);
                warn!(%room_id, index = ruling.index, "fermion: the arbiter equivocated; ignoring its rulings");
                Ok(false)
            }
        }
    }

    /// A commit carrying a ruling landed in the DAG (ours included): keep
    /// the ruling if it is the arbiter's, and if it is news and the room is
    /// forked, look at the fork again, in case we are its resolver.
    pub(crate) async fn on_ruling(&self, room_id: &RoomId, ruling: &Ruling) -> Result<()> {
        let Some(arbiter) = self.arbiter(room_id).await? else { return Ok(()) };
        if !self.verified(room_id, &arbiter, ruling).await {
            warn!(%room_id, index = ruling.index, "fermion: a commit's ruling does not verify");
            return Ok(());
        }
        if self.note_ruling(room_id, ruling).await? && !self.siblings(room_id).await?.is_empty() {
            self.reconcile_later(room_id);
        }
        Ok(())
    }

    /// Test access: the index and commit name of the latest ruling we hold.
    #[cfg(any(test, feature = "testing"))]
    pub async fn ruling_for_testing(&self, room_id: &RoomId) -> Option<(u64, String)> {
        let held = self.epochs(room_id).await.unwrap()?;
        held.rulings.iter().max_by_key(|r| r.index).map(|r| (r.index, r.canonical.clone()))
    }
}

/// The raw content of the arbiter event for genesis.
/// How a leaf of the group stands with the room, to a reconcile: bound to
/// a device the room wants, taken on trust (its user's devices cannot be
/// seen yet), or neither.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Standing {
    Bound(LeafDevice),
    Accepted,
    Unwanted,
}

/// What a reconcile changes: the wanted devices with no leaf, and the
/// leaves, by index, that are not wanted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Difference {
    pub(crate) missing: Vec<LeafDevice>,
    pub(crate) removals: Vec<u32>,
}

/// The difference between a group's leaves other than our own (`leaves`,
/// by index) and the devices the room wants (`wanted`, of which
/// `own_leaf` is ours).
pub(crate) fn difference<'a>(
    leaves: &[(u32, Standing)],
    wanted: impl Iterator<Item = &'a LeafDevice>,
    own_leaf: &LeafDevice,
) -> Difference {
    let present = |device: &LeafDevice| {
        leaves.iter().any(|(_, standing)| matches!(standing, Standing::Bound(d) if d == device))
    };
    Difference {
        missing: wanted.filter(|d| *d != own_leaf && !present(d)).cloned().collect(),
        removals: leaves
            .iter()
            .filter(|(_, standing)| *standing == Standing::Unwanted)
            .map(|(index, _)| *index)
            .collect(),
    }
}

pub(crate) fn arbiter_content(
    server_name: &ServerName,
    vanilla_mls: bool,
) -> Result<Box<serde_json::value::RawValue>> {
    Ok(serde_json::value::to_raw_value(&ArbiterContent {
        server_name: server_name.to_owned(),
        vanilla_mls,
    })?)
}

#[cfg(test)]
mod tests {
    use ruma::{owned_room_id, server_name};
    use serde_json::json;
    use vodozemac::Ed25519Keypair;

    use super::*;

    #[test]
    fn a_ruling_counts_only_with_the_arbiters_signature() {
        let key = Ed25519Keypair::new();
        let server = server_name!("arbiter.example");
        let mut ruling = Ruling {
            room_id: owned_room_id!("!room:arbiter.example"),
            index: 3,
            canonical: "$commit".to_owned(),
            prev: None,
            signatures: BTreeMap::new(),
            rest: [("ts".to_owned(), json!(1))].into(),
        };
        let keys = [key.public_key()];
        assert!(!signed_by(&ruling, server, &keys));
        let signature = key.sign(signable(&ruling).unwrap().as_bytes()).to_base64();
        ruling.signatures.insert(server.to_owned(), [("ed25519:a".to_owned(), signature)].into());
        assert!(signed_by(&ruling, server, &keys));
        assert!(!signed_by(&ruling, server_name!("other.example"), &keys));
        assert!(!signed_by(&ruling, server, &[Ed25519Keypair::new().public_key()]));
        ruling.canonical = "$forged".to_owned();
        assert!(!signed_by(&ruling, server, &keys));
    }
}
