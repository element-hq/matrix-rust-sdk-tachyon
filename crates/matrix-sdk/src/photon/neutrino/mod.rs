// Provenance and licence of this module (`photon/neutrino/`).
//
// `auth_rules.rs`, `auth_events.rs` and `state_res.rs` are vendored from the
// `neutrino-room` crate of neutrino (https://github.com/element-hq/neutrino),
// and this file is assembled from neutrino-room's `lib.rs`, `provider.rs` and
// `validate.rs` and from neutrino-event's `validate.rs`. neutrino is licensed
// under the GNU Affero General Public License v3.0 only (AGPL-3.0-only), and
// the four files of this module remain under that licence, not the Apache
// licence of the rest of this repository; see LICENSE-AGPL-3.0 at the root
// of this repository.
//
// Changes from the originals:
// - module paths, and `Event` being the photon `Pdu` (which derefs to its wire
//   fields, and whose room id is a method, `room_id()`);
// - neutrino's unit tests are left out (they need its `EventBuilder`);
// - the code is formatted with this repository's rustfmt settings;
// - `StateProvider::supersedes`, and its use at the end of
//   `state_res::mainline_sort`, are additions that neutrino does not have.

#![allow(
    missing_docs,
    elided_lifetimes_in_paths,
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    clippy::str_to_string
)]

//! neutrino-room's v12 authorization rules, auth-event selection and state
//! resolution (v2.1 with MSC4242), run over the photon [`Pdu`](Event).
//!
//! `auth_rules.rs`, `auth_events.rs` and `state_res.rs` are copies of the
//! neutrino files. This file holds what they imported from neutrino's
//! `lib.rs`, `provider.rs` and `validate.rs`, plus the state-independent
//! checks from `neutrino-event::validate::validate_pdu` that the auth rules
//! assume have already run.
//!
//! The copied files keep neutrino's comments, which name neutrino's own
//! items. Here those correspond to:
//!
//! - `validate::parse_event`: [`Pdu::from_wire`](Event::from_wire);
//! - `validate::validate_pdu`, `validate::check_create`, `check_member` and
//!   `check_power_levels`: [`validate_pdu`] and its helpers in this file;
//! - `validate::validate_references`, `apply_pdu`, `RoomCore::apply` and
//!   `maintain_room_state`: `RoomDag::accept` in `photon/dag.rs`;
//! - the "temporal state-group index": the photon state rows of the event cache
//!   store, served through [`StateProvider::state_after`].
//!
//! As in neutrino, the signatures that the v12 rules ask for (rule 5.2 on
//! `join_authorised_via_users_server`, and a third-party invite's `signed`
//! block) are not verified.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use ruma::{EventId, OwnedEventId, OwnedRoomId, OwnedUserId};
use serde_json::{Map, Value};
use thiserror::Error;

pub use super::event::Pdu as Event;

pub mod auth_events;
pub mod auth_rules;
pub mod state_res;

/// Resolved room state: one entry per `(event_type, state_key)` pair.
pub type StateMap<V> = HashMap<(String, String), V>;

/// Lookup interface the state machine uses to read events.
pub trait StateProvider {
    /// Look up an event by ID. `Ok(None)` means the id is unknown.
    fn get_event(&self, id: &EventId) -> Result<Option<Arc<Event>>, StateResError>;

    /// Transitive backwards closure of `seeds` via `Event.auth_events`,
    /// seeds included. Errors with `MissingEvent` if any id is unknown.
    fn auth_chain(
        &self,
        seeds: &HashSet<OwnedEventId>,
    ) -> Result<HashSet<OwnedEventId>, StateResError>;

    /// Resolved state-after `event_id` if the implementation has it cached;
    /// `Ok(None)` makes the resolver walk `prev_state_events` instead.
    fn state_after(
        &self,
        _event_id: &EventId,
    ) -> Result<Option<StateMap<OwnedEventId>>, StateResError> {
        Ok(None)
    }

    /// Whether `later` must win over `earlier` (two conflicting events for
    /// one state key): for events whose content itself establishes which
    /// came later. Must be a strict partial order.
    /// Not part of neutrino.
    fn supersedes(&self, _later: &Event, _earlier: &Event) -> bool {
        false
    }
}

/// Errors raised by state resolution and the state-DAG walks.
#[derive(Debug, Error)]
pub enum StateResError {
    /// An event referenced by state-res or DAG walks is not known.
    #[error("state-res references unknown event: {0}")]
    MissingEvent(OwnedEventId),
    /// A provider lookup failed for a reason other than a missing event.
    #[error("state-res internal error: {0}")]
    Internal(String),
}

/// Derive the v12 create event id from a room id by swapping the sigil.
pub(crate) fn derive_create_event_id(room_id: &OwnedRoomId) -> Option<OwnedEventId> {
    let rest = room_id.as_str().strip_prefix('!')?;
    format!("${rest}").parse().ok()
}

/// State-independent checks the auth rules rely on (v12 rules 1.1, 5.1, 9,
/// 10.1-10.3 and the MSC4242 create shape). Size limits and the
/// `room_id`/`prev_events` presence rules are enforced when a
/// [`Pdu`](Event) is built.
pub fn validate_pdu(event: &Event) -> Result<(), FormatError> {
    if event.event_type == "m.room.create" {
        if !event.prev_state_events.is_empty() {
            return Err(FormatError::CreateHasPrevStateEvents);
        }
        if event.state_key.as_deref() != Some("") {
            return Err(FormatError::CreateBadStateKey);
        }
    }
    // Rule 9, skipping the types whose rules are terminal before it.
    if !matches!(
        event.event_type.as_str(),
        "m.room.member" | "m.room.create" | "m.room.third_party_invite"
    ) && let Some(sk) = &event.state_key
        && sk.starts_with('@')
        && sk != event.sender.as_str()
    {
        return Err(FormatError::StateKeyAtSignSenderMismatch);
    }
    match event.event_type.as_str() {
        "m.room.create" => check_create(&content_as_object(event)?)?,
        "m.room.member" => check_member(&content_as_object(event)?, event.state_key.as_deref())?,
        "m.room.power_levels" => check_power_levels(&content_as_object(event)?)?,
        _ => {}
    }
    Ok(())
}

/// Why an event fails [`validate_pdu`].
#[derive(Debug, Error)]
pub enum FormatError {
    #[error("content is not a JSON object")]
    ContentNotObject,
    #[error("m.room.create has prev_state_events")]
    CreateHasPrevStateEvents,
    #[error("m.room.create state_key is not empty")]
    CreateBadStateKey,
    #[error("rule 1.3: unrecognised room_version {0}")]
    UnrecognisedRoomVersion(String),
    #[error("rule 1.4: additional_creators is not an array of user ids")]
    InvalidAdditionalCreators,
    #[error("rule 5.1: m.room.member has no state_key")]
    MemberMissingStateKey,
    #[error("rule 5.1: m.room.member has no content.membership string")]
    MemberMissingMembership,
    #[error("rule 9: state_key starts with @ but is not the sender")]
    StateKeyAtSignSenderMismatch,
    #[error("rule 10.1: power_levels.{0} is not an integer")]
    PowerLevelsBadIntField(&'static str),
    #[error("rule 10.2: power_levels.{0} is not an object of integers")]
    PowerLevelsBadObjectField(&'static str),
    #[error("rule 10.3: power_levels.users is not an object of user id to integer")]
    PowerLevelsBadUsers,
}

fn content_as_object(event: &Event) -> Result<Map<String, Value>, FormatError> {
    match serde_json::from_str(event.content.get()) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(FormatError::ContentNotObject),
    }
}

fn check_create(content: &Map<String, Value>) -> Result<(), FormatError> {
    if let Some(v) = content.get("room_version")
        && v.as_str() != Some(super::event::ROOM_VERSION.as_str())
    {
        return Err(FormatError::UnrecognisedRoomVersion(v.to_string()));
    }
    if let Some(ac) = content.get("additional_creators") {
        let arr = ac.as_array().ok_or(FormatError::InvalidAdditionalCreators)?;
        for entry in arr {
            let s = entry.as_str().ok_or(FormatError::InvalidAdditionalCreators)?;
            s.parse::<OwnedUserId>().map_err(|_| FormatError::InvalidAdditionalCreators)?;
        }
    }
    Ok(())
}

fn check_member(content: &Map<String, Value>, state_key: Option<&str>) -> Result<(), FormatError> {
    if state_key.is_none() {
        return Err(FormatError::MemberMissingStateKey);
    }
    if content.get("membership").and_then(Value::as_str).is_none() {
        return Err(FormatError::MemberMissingMembership);
    }
    Ok(())
}

fn check_power_levels(content: &Map<String, Value>) -> Result<(), FormatError> {
    const INT_FIELDS: &[&str] =
        &["users_default", "events_default", "state_default", "ban", "redact", "kick", "invite"];
    for field in INT_FIELDS {
        if let Some(v) = content.get(*field)
            && !v.is_i64()
        {
            return Err(FormatError::PowerLevelsBadIntField(field));
        }
    }
    for field in ["events", "notifications"] {
        if let Some(v) = content.get(field) {
            let obj = v.as_object().ok_or(FormatError::PowerLevelsBadObjectField(field))?;
            if obj.values().any(|vv| !vv.is_i64()) {
                return Err(FormatError::PowerLevelsBadObjectField(field));
            }
        }
    }
    if let Some(v) = content.get("users") {
        let obj = v.as_object().ok_or(FormatError::PowerLevelsBadUsers)?;
        for (k, vv) in obj {
            k.parse::<OwnedUserId>().map_err(|_| FormatError::PowerLevelsBadUsers)?;
            if !vv.is_i64() {
                return Err(FormatError::PowerLevelsBadUsers);
            }
        }
    }
    Ok(())
}

#[allow(non_camel_case_types)] // variant names track v12 spec rule numbers
#[derive(Debug, Error)]
pub enum AuthError {
    /// The room's `m.room.create` event could not be resolved while building
    /// the auth context — neither present in the supplied state nor fetchable
    /// from the provider (a corrupt store, or a `room_id` with no create). An
    /// event whose room create is unresolvable cannot be authorized. v12
    /// excludes create from `auth_events`, so `AuthContext::new` derives it
    /// from the `room_id`; this is the failure of that derivation.
    #[error("m.room.create for the room could not be resolved")]
    CreateUnavailable,

    /// A state event's content violates a shape that `validate_pdu`
    /// guarantees for every accepted event (integer power levels, string
    /// `additional_creators`, …). Unreachable through the live pipeline —
    /// rejected events never enter a state map — so this indicates DB
    /// corruption or a validation regression. Surfaced as an error rather
    /// than a panic so one bad row can't crash the room actor.
    #[error("state event `{event_type}` content is malformed: {detail}")]
    MalformedStateContent { event_type: &'static str, detail: &'static str },

    /// `m.room.member` state_key did not parse as a Matrix user id (rule 9
    /// exempts `m.room.member` from the `@`-state_key format check, so rule 5
    /// is the first place this is detected). Raised by 5.4 / 5.5 / 5.6.
    #[error("m.room.member state_key `{state_key}` is not a valid user id")]
    InvalidMemberStateKey { state_key: String },

    /// Rule 4: federation cross-domain mismatch with `m.federate: false`.
    #[error(
        "rule 4: m.federate=false but sender domain `{sender_domain}` ≠ create domain `{create_domain}`"
    )]
    Rule4FederationDisallowed { sender_domain: String, create_domain: String },

    /// Rule 5.3.2: join with `sender` ≠ `state_key`.
    #[error("rule 5.3.2: join sender does not match state_key")]
    Rule5_3_2_JoinSenderMismatch,
    /// Rule 5.3.3: join while banned.
    #[error("rule 5.3.3: join attempted while sender is banned")]
    Rule5_3_3_JoinWhileBanned,
    /// Rule 5.3.4: invite/knock join_rule but sender not invited or already in
    /// a state that permits join.
    #[error("rule 5.3.4: invite/knock join_rule disallows join from current membership")]
    Rule5_3_4_JoinNotInvited,
    /// Rule 5.3.5: restricted/knock_restricted join_rule and authoriser is
    /// invalid (not a joined member or lacks invite power).
    #[error("rule 5.3.5: restricted-join authoriser is invalid")]
    Rule5_3_5_RestrictedAuthoriserInvalid,
    /// Rule 5.3.7: catch-all for `join` rejection.
    #[error("rule 5.3.7: join not allowed by current join_rule")]
    Rule5_3_7_JoinNotAllowed,

    /// Rule 5.4.1.*: third-party invite path failed validation.
    #[error("rule 5.4.1: third-party invite invalid: {0}")]
    Rule5_4_1_ThirdPartyInviteInvalid(&'static str),
    /// Rule 5.4.2: invite sender not joined.
    #[error("rule 5.4.2: invite sender is not joined")]
    Rule5_4_2_InviteSenderNotJoined,
    /// Rule 5.4.3: invite target already joined or banned.
    #[error("rule 5.4.3: invite target is already joined or banned")]
    Rule5_4_3_InviteTargetJoinedOrBanned,
    /// Rule 5.4.5: invite sender power below the invite level.
    #[error("rule 5.4.5: invite sender power {sender} below invite level {needed}")]
    Rule5_4_5_InvitePowerInsufficient { sender: i64, needed: i64 },

    /// Rule 5.5.1: self-leave from a membership that isn't invite/join/knock.
    #[error("rule 5.5.1: self-leave from invalid current membership")]
    Rule5_5_1_SelfLeaveInvalid,
    /// Rule 5.5.2: leave (kick) sender not joined.
    #[error("rule 5.5.2: leave sender is not joined")]
    Rule5_5_2_LeaveSenderNotJoined,
    /// Rule 5.5.3: unban attempted but sender's power below ban level.
    #[error("rule 5.5.3: unban requires power {needed}, sender has {sender}")]
    Rule5_5_3_UnbanInsufficient { sender: i64, needed: i64 },
    /// Rule 5.5.5: kick not permitted — sender lacks kick power or target
    /// outranks sender. Payload distinguishes the two conjuncts.
    #[error(
        "rule 5.5.5: kick not permitted (sender power {sender}, target power {target}, kick level {kick_level})"
    )]
    Rule5_5_5_KickNotAllowed { sender: i64, target: i64, kick_level: i64 },

    /// Rule 5.6.1: ban sender not joined.
    #[error("rule 5.6.1: ban sender is not joined")]
    Rule5_6_1_BanSenderNotJoined,
    /// Rule 5.6.3: ban not permitted — sender lacks ban power or target
    /// outranks sender. Payload distinguishes the two conjuncts.
    #[error(
        "rule 5.6.3: ban not permitted (sender power {sender}, target power {target}, ban level {ban_level})"
    )]
    Rule5_6_3_BanNotAllowed { sender: i64, target: i64, ban_level: i64 },

    /// Rule 5.7.1: knock attempted on a non-knockable room.
    #[error("rule 5.7.1: knock attempted on a non-knockable room")]
    Rule5_7_1_KnockNotKnockable,
    /// Rule 5.7.2: knock sender ≠ state_key.
    #[error("rule 5.7.2: knock sender does not match state_key")]
    Rule5_7_2_KnockSenderMismatch,
    /// Rule 5.7.4: knock from an invalid current membership (ban / invite /
    /// join).
    #[error("rule 5.7.4: knock from invalid current membership")]
    Rule5_7_4_KnockFromInvalidMembership,

    /// Rule 5.8: membership is not one of the recognised values.
    #[error("rule 5.8: unknown membership `{0}`")]
    Rule5_8_UnknownMembership(String),

    /// Rule 6: non-member event from a non-joined sender.
    #[error("rule 6: sender is not joined")]
    Rule6_SenderNotJoined,

    /// Rule 7: third-party invite below invite level.
    #[error("rule 7: third_party_invite below invite level (sender {sender}, needed {needed})")]
    Rule7_ThirdPartyInviteInsufficient { sender: i64, needed: i64 },

    /// Rule 8: sender lacks required power for this event type.
    #[error("rule 8: event `{event_type}` requires power {required}, sender has {sender}")]
    Rule8_RequiredPowerInsufficient { event_type: String, required: i64, sender: i64 },

    /// Rule 10.4: power_levels lists a creator in `users`.
    #[error("rule 10.4: power_levels.users names a creator (`{0}`)")]
    Rule10_4_CreatorInUsers(OwnedUserId),
    /// Rule 10.6.1: default-level current value above sender.
    #[error("rule 10.6.1: default `{property}` current value {value} above sender power {sender}")]
    Rule10_6_1_CurrentDefaultAboveSender { property: String, value: i64, sender: i64 },
    /// Rule 10.6.2: default-level new value above sender.
    #[error("rule 10.6.2: default `{property}` new value {value} above sender power {sender}")]
    Rule10_6_2_NewDefaultAboveSender { property: String, value: i64, sender: i64 },
    /// Rule 10.7: events/notifications entry change/removal above sender.
    #[error("rule 10.7: `{property}.{key}` current value {value} above sender power {sender}")]
    Rule10_7_CurrentEventEntryAboveSender { property: String, key: String, value: i64, sender: i64 },
    /// Rule 10.8: events/notifications entry addition/change above sender.
    #[error("rule 10.8: `{property}.{key}` new value {value} above sender power {sender}")]
    Rule10_8_NewEventEntryAboveSender { property: String, key: String, value: i64, sender: i64 },
    /// Rule 10.9: users entry change/removal at or above sender (non-self).
    #[error("rule 10.9: `users.{user}` current value {value} ≥ sender power {sender}")]
    Rule10_9_CurrentUsersEntryAtOrAboveSender { user: OwnedUserId, value: i64, sender: i64 },
    /// Rule 10.10: users entry addition/change above sender.
    #[error("rule 10.10: `users.{user}` new value {value} above sender power {sender}")]
    Rule10_10_NewUsersEntryAboveSender { user: OwnedUserId, value: i64, sender: i64 },
}
