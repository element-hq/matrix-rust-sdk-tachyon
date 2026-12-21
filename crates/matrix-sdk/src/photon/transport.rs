//! The to-device wire types photon exchanges.

use ruma::{
    OwnedEventId, OwnedRoomId,
    events::{macros::EventContent, room::encrypted::RoomEncryptedEventContent},
    serde::Raw,
};
use serde::{Deserialize, Serialize};

use super::event::PduWire;

/// A room event: the Megolm plaintext inside [`PhotonEncryptedContent`], or
/// with fermion the plaintext of an MLS application message.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.photon.v1.event", kind = ToDevice)]
pub struct PhotonEventContent {
    /// The event.
    pub event: PduWire,
}

/// A Megolm-encrypted [`PhotonEventContent`], sent as a plaintext to-device
/// message with the same bytes to every recipient device. The Megolm
/// session's sender device authenticates the PDU's `sender`.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.photon.v1.encrypted", kind = ToDevice)]
pub struct PhotonEncryptedContent {
    /// The room the Megolm session belongs to.
    // Shortcut: visible to the server; drop it by looking sessions up by id.
    pub room_id: OwnedRoomId,
    /// The `m.room.encrypted` content.
    pub ciphertext: Raw<RoomEncryptedEventContent>,
}

/// An invite: the room's state DAG so far, so the invitee can verify the
/// invite and bootstrap the room. Olm-encrypted, or sealed to a KeyPackage
/// of the invitee inside a [`SyncBody::Invite`].
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.photon.v1.invite", kind = ToDevice)]
pub struct PhotonInviteContent {
    /// The room being invited to.
    pub room_id: OwnedRoomId,
    /// Every accepted state event of the room, any order; must contain the
    /// `m.room.create` and the invite itself.
    pub events: Vec<PduWire>,
    /// Hadron: what the invitee needs to add itself to the room's group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupTicket>,
}

/// Hadron: what a device needs to join a room's MLS group by an external
/// commit, as of one epoch. Never sent in the clear (it travels encrypted
/// to a member, or sealed in the user's account data): the GroupInfo
/// carries the ratchet tree, which lists the group's members.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GroupTicket {
    /// The TLS-serialised `MLSMessage` carrying the epoch's GroupInfo, with
    /// the ratchet tree.
    pub group_info: ruma::serde::Base64,
    /// The DMLS epoch id: the `base` of a commit built on it.
    pub epoch: ruma::serde::Base64,
    /// The epoch's name to the arbiter.
    pub name: String,
}

/// Repair traffic between two members' devices, addressed to one device
/// (except [`SyncBody::Heads`], which goes to every device of the room).
/// Olm-encrypted, or in hadron with one leaf per user sealed to an inbox
/// key.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.photon.v1.sync", kind = ToDevice)]
pub struct PhotonSyncContent {
    /// The room this is about.
    pub room_id: OwnedRoomId,
    /// What it says. Externally tagged: serde can't buffer the events'
    /// raw JSON through an internally tagged or flattened enum.
    pub body: SyncBody,
}

/// An MLS epoch extremity in a [`SyncBody::Heads`]: its id and the commit
/// event that opened it (absent for genesis or a Welcome's epoch).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EpochHead {
    /// The DMLS epoch id.
    pub epoch: ruma::serde::Base64,
    /// The commit event that opened it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<OwnedEventId>,
}

/// The messages of [`PhotonSyncContent`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncBody {
    /// "These are my extremities." Receivers fetch what they lack and, unless
    /// this is itself a reply, answer with their own if they differ.
    Heads {
        /// Event and state extremities.
        heads: Vec<OwnedEventId>,
        /// The MLS epoch extremities (fermion), so a peer that holds the
        /// DAG but not the group's epochs can tell.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        epochs: Vec<EpochHead>,
        /// Set on the answer, so it isn't answered again.
        #[serde(default)]
        reply: bool,
    },
    /// "Send me these events and their ancestors, back to what I have."
    GetMissing {
        /// The events wanted.
        want: Vec<OwnedEventId>,
        /// The requester's extremities: stop at their ancestors.
        have: Vec<OwnedEventId>,
        /// Events the requester holds without their ancestors (parked): not
        /// to be sent again, but no sign that it has what came before them.
        /// Without this a capped answer repeats itself for ever.
        // Shortcut: every parked id each ask (46 bytes each); send a filter
        // if rooms park thousands.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        parked: Vec<OwnedEventId>,
        /// The MLS epoch extremities the requester holds (fermion), where
        /// users share a leaf: the answer is an MLS message of one of
        /// them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        epochs: Vec<ruma::serde::Base64>,
    },
    /// The answer to [`SyncBody::GetMissing`], nearest first.
    Events {
        /// The events.
        events: Vec<PduWire>,
        /// Whether the size cap cut the walk short.
        more: bool,
        /// Whether another chunk of the same answer follows.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        continued: bool,
    },
    /// "I don't have this room": sent by a device that hears about a room it
    /// holds no DAG for (typically a member's new device).
    GetRoom,
    /// The answer to [`SyncBody::GetRoom`]: the room's state DAG, as in an
    /// invite bundle.
    Room {
        /// Every accepted state event.
        events: Vec<PduWire>,
        /// Hadron: the way into the room's group.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group: Option<GroupTicket>,
    },
    /// Hadron: "I added myself to the room's group": the external commit
    /// event, after the sender's join if this is how it joins the room. Its
    /// author holds no epoch the members do, so it cannot go out as an MLS
    /// message of the epoch it closes like any other commit.
    Join {
        /// The join (if any), then the commit.
        events: Vec<PduWire>,
    },
    /// Hadron: "Send me the way into the room's group."
    GetGroup,
    /// The answer to [`SyncBody::GetGroup`].
    Group {
        /// The answerer's winning epoch.
        group: GroupTicket,
    },
    /// Hadron, one leaf per user: an invite bundle (a packed
    /// [`PhotonInviteContent`]), sealed to the init key of a KeyPackage of
    /// the invitee's leaf.
    #[cfg(feature = "experimental-fermion")]
    Invite {
        /// The bundle.
        bundle: crate::photon::fermion::blob::Blob,
    },
    /// Hadron, one leaf per user: a Welcome and what comes with it (a
    /// packed `WelcomePayload`), sealed to the init key of the KeyPackage
    /// the Welcome is for.
    #[cfg(feature = "experimental-fermion")]
    Welcome {
        /// The payload.
        payload: crate::photon::fermion::blob::Blob,
    },
    /// Hadron, one leaf per user: "a device of ours replaced our leaf in
    /// this room and I share no device group with it: let me into
    /// yours." To the sender's own devices.
    Return,
    /// The answer, from the device that replaced the leaf, once the user
    /// has verified the asker from it: its device group (the message's
    /// room), which it has let the asker into.
    Returned {
        /// The identity of the leaf as it is now (JSON).
        identity: String,
        /// That leaf's key's signature over the admission.
        signature: ruma::serde::Base64,
        /// The device group's state.
        events: Vec<PduWire>,
        /// The way into its group.
        group: GroupTicket,
    },
    /// Hadron, one leaf per user: "the user gave me the recovery key: let
    /// me into our device group." To the sender's own devices.
    Enter {
        /// The succession key's signature over the sender's device and
        /// device key.
        signature: String,
    },
    /// The answer, from a device in the device group (the message's
    /// room), which has let the asker in.
    Entered {
        /// The leaf the sender holds (its identity, JSON): one pinned to
        /// the succession key the asker was given.
        identity: String,
        /// That leaf's key's signature for the asker in this group.
        signature: ruma::serde::Base64,
        /// The device group's state.
        events: Vec<PduWire>,
        /// The way into its group.
        group: GroupTicket,
    },
    /// "This device can be reached directly at this address"
    /// (`portable::direct`). To the members of a room and to the sender's
    /// own devices.
    Direct {
        /// The sender's iroh endpoint address, as JSON.
        addr: String,
        /// The sending device's key's signature over the address
        /// (`portable::route::direct_statement`): the message itself is
        /// signed by a key all the user's devices hold, which says nothing
        /// of which of them sent it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
        /// Set on the answer, so it isn't answered again.
        #[serde(default)]
        reply: bool,
    },
}

impl SyncBody {
    /// The message kind, for logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Heads { .. } => "heads",
            Self::GetMissing { .. } => "get_missing",
            Self::Events { .. } => "events",
            Self::GetRoom => "get_room",
            Self::Room { .. } => "room",
            Self::Join { .. } => "join",
            #[cfg(feature = "experimental-fermion")]
            Self::Invite { .. } => "invite",
            #[cfg(feature = "experimental-fermion")]
            Self::Welcome { .. } => "welcome",
            Self::GetGroup => "get_group",
            Self::Group { .. } => "group",
            Self::Return => "return",
            Self::Returned { .. } => "returned",
            Self::Enter { .. } => "enter",
            Self::Entered { .. } => "entered",
            Self::Direct { .. } => "direct",
        }
    }
}

/// Typing and read receipts: a Megolm plaintext like
/// [`PhotonEventContent`], sent to the joined members' devices only and never
/// part of the DAG.
#[derive(Clone, Debug, Deserialize, Serialize, EventContent)]
#[ruma_event(type = "org.matrix.experimental.photon.v1.ephemeral", kind = ToDevice)]
pub struct PhotonEphemeralContent {
    /// What it says.
    pub edu: Edu,
}

/// The ephemeral data photon carries.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Edu {
    /// The sender started or stopped typing.
    Typing {
        /// Whether they are typing.
        typing: bool,
        /// How long to show them as typing without an update.
        timeout_ms: u64,
    },
    /// The sender read up to an event.
    Receipt {
        /// `m.read` (private receipts are never sent).
        receipt_type: ruma::events::receipt::ReceiptType,
        /// The event read.
        event_id: OwnedEventId,
        /// The thread, if a threaded receipt.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thread_id: Option<String>,
        /// When.
        ts: ruma::MilliSecondsSinceUnixEpoch,
    },
}

/// The field every photon payload carries with [`device_list_hash`] of its
/// sender's own devices, so recipients notice device-list changes without
/// polling.
pub const DEVICES_FIELD: &str = "devices";

/// The field that, where leaves are shared, carries the sender's reply key
/// (base64; see `fermion::inbox`) in every plaintext payload. A request to
/// the device that sent the payload is sealed to this key, so it can be
/// reached even before the room's state gives its user an inbox key (a
/// joiner's first messages may arrive before its join).
pub const REPLY_FIELD: &str = "io.element.hadron.reply_to";

/// Unpadded standard base64 of the SHA-256 of the canonical JSON of the
/// sorted `[device_id, ed25519 key]` pairs of a user's eligible devices.
pub fn device_list_hash<'a>(devices: impl Iterator<Item = (&'a str, String)>) -> String {
    use sha2::{Digest, Sha256};
    let pairs: std::collections::BTreeSet<_> = devices.collect();
    let json = serde_json::to_vec(&pairs).expect("string pairs always serialize");
    ruma::serde::Base64::<ruma::serde::base64::Standard>::new(Sha256::digest(json).to_vec())
        .encode()
}

/// The `/versions` flag for [`shared_to_device`].
pub const SHARED_TO_DEVICE_FEATURE: &str = "org.matrix.experimental.photon.shared_to_device";

/// A recipient of a to-device message.
pub type Recipient = (ruma::OwnedUserId, ruma::OwnedDeviceId);

/// The hash a server caches a recipient set under: unpadded standard base64
/// of the SHA-256 of the canonical JSON of the sorted pairs.
pub fn recipient_set_hash(set: &std::collections::BTreeSet<Recipient>) -> String {
    use sha2::{Digest, Sha256};
    // A sorted array of string pairs is already canonical as serde_json
    // writes it.
    let json = serde_json::to_vec(set).expect("string pairs always serialize");
    ruma::serde::Base64::<ruma::serde::base64::Standard>::new(Sha256::digest(json).to_vec())
        .encode()
}

/// `PUT /sendToDevice` with the content once and the recipients as a delta
/// against a set the server has cached (see `docs/photon/MSC.md`).
pub mod shared_to_device {
    use ruma::{
        OwnedTransactionId,
        api::{
            IncomingResponse, Metadata, OutgoingBodyJson, OutgoingRequest,
            auth_scheme::AccessToken,
            error::{DeserializationError, IntoHttpError},
            path_builder::PathBuilder,
        },
        exports::http,
        metadata,
        serde::Raw,
    };
    use serde::{Deserialize, Serialize};

    use super::Recipient;
    use crate::RumaApiError;

    metadata! {
        @for Request,
        method: PUT,
        rate_limited: false,
        authentication: AccessToken,
        history: {
            unstable => "/_matrix/client/v3/sendToDevice/{event_type}/{txn_id}",
        },
    }

    /// The request.
    #[derive(Clone, Debug)]
    pub struct Request {
        /// The to-device event type.
        pub event_type: String,
        /// The transaction id.
        pub txn_id: OwnedTransactionId,
        /// The body.
        pub body: RequestBody,
    }

    /// The request body.
    #[derive(Clone, Debug, Serialize, OutgoingBodyJson)]
    pub struct RequestBody {
        /// Sent unchanged to every recipient.
        pub content: Raw<serde_json::Value>,
        /// Who gets it.
        pub recipients: Recipients,
    }

    /// The recipient set: `base`'s set, minus `remove`, plus `add`.
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct Recipients {
        /// The hash of a set the server has seen from this device.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub base: Option<String>,
        /// Recipients to add.
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        pub add: Vec<Recipient>,
        /// Recipients to remove.
        #[serde(skip_serializing_if = "Vec::is_empty", default)]
        pub remove: Vec<Recipient>,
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
            let url = Self::make_endpoint_url(
                path_builder_input,
                base_url,
                &[&self.event_type, &self.txn_id],
                "",
            )?;
            Ok(http::Request::builder().method(Self::METHOD).uri(url).body(self.body)?)
        }
    }

    /// The (empty) response.
    #[derive(Clone, Debug)]
    pub struct Response {}

    impl IncomingResponse for Response {
        type EndpointError = RumaApiError;

        fn try_from_http_response_inner(
            _response: http::Response<&[u8]>,
        ) -> Result<Self, DeserializationError> {
            Ok(Self {})
        }
    }
}
