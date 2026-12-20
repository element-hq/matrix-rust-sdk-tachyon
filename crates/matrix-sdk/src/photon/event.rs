//! The photon PDU: a room-version-12 event carrying MSC4242 state-DAG links.
//!
//! On the wire (inside the transport's encryption) an event is the plain
//! [`PduWire`] JSON: no `event_id` and no `auth_events`. Receivers derive the
//! event id as the v12 reference hash of the redacted canonical JSON, with
//! `prev_state_events` kept in the hashed form so that the id commits to the
//! state ancestry (MSC4242). As in federation, `hashes` makes the id commit
//! to the content, and `signatures` holds the sender's signature over the
//! id, made with the signing key their member event delegates (see
//! [`Delegation`](super::identity::Delegation)). The signature, not the
//! peer that relayed the event, establishes who wrote it.

use std::{collections::BTreeMap, ops::Deref};

use ruma::{
    CanonicalJsonObject, CanonicalJsonValue, EventId, MilliSecondsSinceUnixEpoch, OwnedEventId,
    OwnedRoomId, OwnedUserId, RoomVersionId, TransactionId,
    canonical_json::{CanonicalJsonError, redact},
    events::AnySyncTimelineEvent,
    room_version_rules::RoomVersionRules,
    serde::{Base64, Raw, base64::UrlSafe},
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue as RawJsonValue;
use sha2::{Digest, Sha256};

/// The room version photon rooms use.
pub const ROOM_VERSION: RoomVersionId = RoomVersionId::V12;

/// The rules of [`ROOM_VERSION`].
pub const RULES: &RoomVersionRules = &RoomVersionRules::V12;

/// Maximum size of a PDU's canonical JSON, as in the spec.
const MAX_PDU_BYTES: usize = 65_535;

/// Errors turning wire JSON into a [`Pdu`].
#[derive(Debug, thiserror::Error)]
pub enum PduError {
    /// Not valid JSON for a PDU.
    #[error("invalid PDU JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// Contains values canonical JSON can't represent (floats, huge ints).
    #[error("PDU is not canonical JSON: {0}")]
    Canonical(#[from] CanonicalJsonError),
    /// Redaction failed while hashing.
    #[error("PDU could not be redacted for hashing: {0}")]
    Redaction(#[from] ruma::canonical_json::CanonicalJsonFieldError),
    /// Larger than the spec allows.
    #[error("PDU is larger than {MAX_PDU_BYTES} bytes")]
    TooLarge,
    /// A `m.room.create` must not carry `room_id`; everything else must.
    #[error("room_id {0}")]
    RoomId(&'static str),
    /// A `m.room.create` must have no `prev_events`; everything else must.
    #[error("prev_events {0}")]
    PrevEvents(&'static str),
    /// A member event whose content is not what its id commits to: what
    /// it delegates or names (a signing key, an invited leaf) was removed.
    #[error("member event without the content its id commits to")]
    Stripped,
}

/// An event's content hash, as in federation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hashes {
    /// Unpadded base64 SHA-256 of the canonical event without `hashes` and
    /// `signatures`.
    pub sha256: String,
}

/// The key id of a sender's signature: `signatures[sender][SIGNING_KEY_ID]`.
pub const SIGNING_KEY_ID: &str = "ed25519:1";
/// The key under which an event carries its own delegation (as a JSON
/// string), if it does: `signatures[sender][CARRIED_ID]`. See
/// [`PduWire::sealed_carrying`].
pub const CARRIED_ID: &str = "delegation";

/// The wire form of a photon event: what the transport encrypts and
/// carries.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PduWire {
    /// The event type.
    #[serde(rename = "type")]
    pub event_type: String,
    /// The event content.
    pub content: Box<RawJsonValue>,
    /// The state key, for state events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_key: Option<String>,
    /// The sender's member id. Checked on receipt against the event's
    /// signature, or against the transport's sender in a room without
    /// member keys (see `RoomDag::authentic`).
    pub sender: OwnedUserId,
    /// Sender-asserted timestamp.
    pub origin_server_ts: MilliSecondsSinceUnixEpoch,
    /// Absent on `m.room.create` (the room id is its own hash).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room_id: Option<OwnedRoomId>,
    /// Room-DAG parents: the sender's forward extremities.
    #[serde(default)]
    pub prev_events: Vec<OwnedEventId>,
    /// State-DAG parents (MSC4242): the sender's state extremities.
    #[serde(default)]
    pub prev_state_events: Vec<OwnedEventId>,
    /// The content hash. Kept by redaction, so the id commits to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hashes: Option<Hashes>,
    /// The sender's signature over the event id. Not part of the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<BTreeMap<String, BTreeMap<String, String>>>,
}

/// A verified-shape photon event with its derived identity.
///
/// `auth_events`, `rejected` and `soft_failed` are derived by the DAG when
/// it accepts the event. They are never on the wire; the DAG's store keeps
/// them beside the event. The struct derefs to its [`PduWire`] so that the
/// vendored neutrino code can read `event.sender`, `event.state_key` etc.
/// unchanged.
#[derive(Clone, Debug)]
pub struct Pdu {
    /// The derived event id.
    pub event_id: OwnedEventId,
    /// The wire event.
    pub wire: PduWire,
    /// Derived: the auth events selected from the state before this event.
    pub auth_events: Vec<OwnedEventId>,
    /// Derived: whether the event failed the auth rules.
    pub rejected: bool,
    /// Derived: a message authorised against the state before it but not
    /// against the current state when it arrived, or a state event void
    /// under the room's seal.
    pub soft_failed: bool,
}

impl Deref for Pdu {
    type Target = PduWire;

    fn deref(&self) -> &PduWire {
        &self.wire
    }
}

impl PduWire {
    /// The canonical JSON object of this wire event.
    pub fn canonical(&self) -> Result<CanonicalJsonObject, PduError> {
        let value = serde_json::to_value(self)?;
        let serde_json::Value::Object(map) = value else {
            unreachable!("struct serializes as map")
        };
        Ok(ruma::canonical_json::try_from_json_map(map)?)
    }

    /// The v12 reference hash, with MSC4242's `prev_state_events` kept.
    fn reference_hash(&self) -> Result<String, PduError> {
        let object = self.canonical()?;
        let json = CanonicalJsonValue::Object(object.clone()).to_string();
        if json.len() > MAX_PDU_BYTES {
            return Err(PduError::TooLarge);
        }
        // MSC4242: the state links are part of the event's identity, so
        // they are put back after redaction removes them.
        let links = object.get("prev_state_events").cloned();
        let mut redacted = redact(object, &RULES.redaction, None)?;
        if let Some(links) = links {
            redacted.insert("prev_state_events".to_owned(), links);
        }
        redacted.remove("signatures");
        let digest = Sha256::digest(CanonicalJsonValue::Object(redacted).to_string());
        Ok(Base64::<UrlSafe, _>::new(digest).encode())
    }

    /// Derive the event id (`$<reference hash>`).
    pub fn event_id(&self) -> Result<OwnedEventId, PduError> {
        Ok(OwnedEventId::try_from(format!("${}", self.reference_hash()?))
            .expect("a base64url sha256 is a valid event id localpart"))
    }

    fn is_create(&self) -> bool {
        self.event_type == "m.room.create"
    }

    fn content_hash(&self) -> Result<String, PduError> {
        let mut object = self.canonical()?;
        object.remove("hashes");
        object.remove("signatures");
        let digest = Sha256::digest(CanonicalJsonValue::Object(object).to_string());
        Ok(Base64::<ruma::serde::base64::Standard, _>::new(digest).encode())
    }

    /// Finish an event we wrote: add its content hash and, if `signer` is
    /// given, the sender's signature over its id.
    pub fn sealed(self, signer: Option<&super::identity::Signer>) -> Result<Pdu, PduError> {
        self.sealed_carrying(signer, false)
    }

    /// [`Self::sealed`], with the signer's delegation carried in the event
    /// if `carry`. Used when the sender's member event delegates a
    /// different key from the one they sign with now.
    // Shortcut: the delegation is stored as a string beside the signature,
    // so that no store or wire struct needs a new field. Nothing hashes it,
    // and nothing needs to: it is only accepted if the key it delegates
    // signed the event.
    pub fn sealed_carrying(
        mut self,
        signer: Option<&super::identity::Signer>,
        carry: bool,
    ) -> Result<Pdu, PduError> {
        self.hashes = Some(Hashes { sha256: self.content_hash()? });
        if let Some(signer) = signer {
            let signature = signer.sign(self.event_id()?.as_str());
            let mut by_key = BTreeMap::from([(SIGNING_KEY_ID.to_owned(), signature)]);
            if carry {
                by_key.insert(CARRIED_ID.to_owned(), serde_json::to_string(signer.delegation())?);
            }
            self.signatures = Some([(self.sender.to_string(), by_key)].into());
        }
        Pdu::from_wire(self)
    }
}

impl Pdu {
    /// Parse and verify the shape of a wire event, deriving its id.
    pub fn from_wire(mut wire: PduWire) -> Result<Self, PduError> {
        match (wire.is_create(), wire.room_id.is_some(), wire.prev_events.is_empty()) {
            (true, true, _) => return Err(PduError::RoomId("must be absent on m.room.create")),
            (true, _, false) => return Err(PduError::PrevEvents("must be empty on m.room.create")),
            (false, false, _) => return Err(PduError::RoomId("is required")),
            (false, _, true) => return Err(PduError::PrevEvents("are required")),
            _ => {}
        }
        // The content does not match the hash the id commits to, so only
        // the redacted event can be vouched for (as in federation). A copy
        // that was redacted in a peer's store arrives like this.
        // Shortcut: whoever relays an event first can strip its content
        // this way; keep the hash-matching copy if one arrives later.
        if let Some(hashes) = &wire.hashes
            && hashes.sha256 != wire.content_hash()?
        {
            // A member event is refused instead. Redacted, it would lose
            // the leaf it names or delegates, and whoever relayed it could
            // thereby switch off the checks made against that leaf.
            if wire.event_type == "m.room.member" {
                return Err(PduError::Stripped);
            }
            let content = redact(wire.canonical()?, &RULES.redaction, None)?.remove("content");
            wire.content = serde_json::value::to_raw_value(&content)?;
        }
        let event_id = wire.event_id()?;
        Ok(Self { event_id, wire, auth_events: Vec::new(), rejected: false, soft_failed: false })
    }

    /// Parse wire JSON.
    pub fn from_json(json: &RawJsonValue) -> Result<Self, PduError> {
        Self::from_wire(serde_json::from_str(json.get())?)
    }

    /// The room this event belongs to. For a create event this is derived
    /// from its own hash (v12).
    pub fn room_id(&self) -> OwnedRoomId {
        match &self.wire.room_id {
            Some(room_id) => room_id.clone(),
            None => room_id_for_create(&self.event_id),
        }
    }

    /// Whether this is the room's `m.room.create`.
    pub fn is_create(&self) -> bool {
        self.wire.is_create()
    }

    /// The sender's signature over the event id, if it carries one.
    pub fn signature(&self) -> Option<&str> {
        Some(self.wire.signatures.as_ref()?.get(self.wire.sender.as_str())?.get(SIGNING_KEY_ID)?)
    }

    /// The delegation the event carries beside its signature, if any,
    /// wrapped as member content would hold it (`{"signing": ...}`).
    pub fn carried(&self) -> Option<String> {
        let carried =
            self.wire.signatures.as_ref()?.get(self.wire.sender.as_str())?.get(CARRIED_ID)?;
        let delegation: serde_json::Value = serde_json::from_str(carried).ok()?;
        Some(serde_json::json!({ super::identity::SIGNING: delegation }).to_string())
    }

    /// Whether this is a state event.
    pub fn is_state(&self) -> bool {
        self.wire.state_key.is_some()
    }

    /// Render as a sync timeline/state event for injection into the SDK.
    pub fn to_sync_event(&self) -> Raw<AnySyncTimelineEvent> {
        self.to_sync_event_with(None, None, None)
    }

    /// Like [`Self::to_sync_event`], with optional `unsigned` fields:
    /// `transaction_id`, so that an event we sent replaces its local echo;
    /// `fermion_epoch`, the MLS epoch (hex) the event was decrypted under,
    /// for a UI to show; and `prev_content` for a state event (see
    /// [`RoomDag::prev_content`](super::dag::RoomDag::prev_content)).
    pub fn to_sync_event_with(
        &self,
        txn_id: Option<&TransactionId>,
        epoch: Option<&str>,
        prev_content: Option<&RawJsonValue>,
    ) -> Raw<AnySyncTimelineEvent> {
        let mut value = serde_json::to_value(&self.wire).expect("wire serializes");
        let object = value.as_object_mut().expect("struct serializes as map");
        object.remove("room_id");
        object.remove("prev_events");
        object.remove("prev_state_events");
        object.insert("event_id".to_owned(), self.event_id.as_str().into());
        let mut unsigned = serde_json::Map::new();
        if let Some(txn_id) = txn_id {
            unsigned.insert("transaction_id".to_owned(), txn_id.as_str().into());
        }
        if let Some(epoch) = epoch {
            unsigned.insert("fermion_epoch".to_owned(), epoch.into());
        }
        if let Some(prev) = prev_content.and_then(|p| serde_json::from_str(p.get()).ok()) {
            unsigned.insert("prev_content".to_owned(), prev);
        }
        object.insert("unsigned".to_owned(), unsigned.into());
        Raw::from_json(serde_json::value::to_raw_value(&value).expect("value serializes"))
    }
}

/// The v12 room id of a room whose create event has the given id.
pub fn room_id_for_create(create_event_id: &EventId) -> OwnedRoomId {
    OwnedRoomId::try_from(format!("!{}", create_event_id.localpart()))
        .expect("a base64url sha256 is a valid room id")
}

#[cfg(test)]
pub(crate) mod tests {
    use ruma::{UInt, event_id, owned_event_id, owned_user_id};
    use serde_json::json;

    use super::*;

    pub(crate) fn wire(
        event_type: &str,
        state_key: Option<&str>,
        content: serde_json::Value,
        room_id: Option<OwnedRoomId>,
        prev_events: Vec<OwnedEventId>,
        prev_state_events: Vec<OwnedEventId>,
    ) -> PduWire {
        PduWire {
            event_type: event_type.into(),
            content: serde_json::value::to_raw_value(&content).unwrap(),
            state_key: state_key.map(ToOwned::to_owned),
            sender: owned_user_id!("@alice:example.org"),
            origin_server_ts: MilliSecondsSinceUnixEpoch(UInt::new(1_700_000_000_000).unwrap()),
            room_id,
            prev_events,
            prev_state_events,
            hashes: None,
            signatures: None,
        }
    }

    pub(crate) fn create() -> Pdu {
        Pdu::from_wire(wire(
            "m.room.create",
            Some(""),
            json!({"room_version": "12"}),
            None,
            vec![],
            vec![],
        ))
        .unwrap()
    }

    #[test]
    fn create_derives_room_id_from_its_hash() {
        let create = create();
        assert_eq!(create.room_id().as_str(), format!("!{}", create.event_id.localpart()));
        assert!(!create.event_id.localpart().contains('='), "base64url without padding");
        // Golden vector: the SHA-256 of the sorted-key compact JSON,
        // computed independently.
        assert_eq!(
            create.event_id,
            owned_event_id!("$-Psd1WecLkMrOVvhjM6LBwR_ZOp8YcayPNE6MTW-vU4")
        );
    }

    #[test]
    fn id_commits_to_state_links_and_timestamp() {
        let create = create();
        let base = wire(
            "m.room.message",
            None,
            json!({"body": "hi", "msgtype": "m.text"}),
            Some(create.room_id()),
            vec![create.event_id.clone()],
            vec![create.event_id],
        );
        let a = Pdu::from_wire(base.clone()).unwrap();

        let mut other_links = base.clone();
        other_links.prev_state_events = vec![owned_event_id!("$other")];
        let b = Pdu::from_wire(other_links).unwrap();
        assert_ne!(a.event_id, b.event_id, "prev_state_events must be part of the id");

        let mut other_ts = base;
        other_ts.origin_server_ts = MilliSecondsSinceUnixEpoch(UInt::new(1).unwrap());
        let c = Pdu::from_wire(other_ts).unwrap();
        assert_ne!(a.event_id, c.event_id);
    }

    #[test]
    fn id_commits_to_content_but_not_signatures() {
        let create = create();
        let message = |body: &str| {
            wire(
                "m.room.message",
                None,
                json!({"body": body, "msgtype": "m.text"}),
                Some(create.room_id()),
                vec![create.event_id.clone()],
                vec![create.event_id.clone()],
            )
        };
        let a = message("hi").sealed(None).unwrap();
        assert_ne!(a.event_id, message("ho").sealed(None).unwrap().event_id);

        let mut signed = a.wire.clone();
        signed.signatures = Some([("@x:y".to_owned(), BTreeMap::new())].into());
        assert_eq!(Pdu::from_wire(signed).unwrap().event_id, a.event_id);

        // Swapped content keeps the id, and is cut back to what the id
        // vouches for.
        let mut swapped = a.wire.clone();
        swapped.content = message("ho").content;
        let swapped = Pdu::from_wire(swapped).unwrap();
        assert_eq!(swapped.event_id, a.event_id);
        assert_eq!(swapped.wire.content.get(), "{}");
    }

    #[test]
    fn shape_rules() {
        let create = create();
        let bad_create =
            wire("m.room.create", Some(""), json!({}), Some(create.room_id()), vec![], vec![]);
        assert!(matches!(Pdu::from_wire(bad_create), Err(PduError::RoomId(_))));

        let no_room =
            wire("m.room.message", None, json!({}), None, vec![create.event_id.clone()], vec![]);
        assert!(matches!(Pdu::from_wire(no_room), Err(PduError::RoomId(_))));

        let no_prev =
            wire("m.room.message", None, json!({}), Some(create.room_id()), vec![], vec![]);
        assert!(matches!(Pdu::from_wire(no_prev), Err(PduError::PrevEvents(_))));
    }

    #[test]
    fn wire_roundtrip_and_sync_event() {
        let create = create();
        let json = serde_json::to_string(&create.wire).unwrap();
        assert!(!json.contains("event_id") && !json.contains("auth_events"));
        let again =
            Pdu::from_json(&serde_json::value::RawValue::from_string(json).unwrap()).unwrap();
        assert_eq!(again.event_id, create.event_id);

        let sync = create.to_sync_event().deserialize().unwrap();
        assert_eq!(sync.event_id(), event_id!("$-Psd1WecLkMrOVvhjM6LBwR_ZOp8YcayPNE6MTW-vU4"));
    }
}
