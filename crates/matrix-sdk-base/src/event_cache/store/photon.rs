// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Photon's room DAG, kept next to the event cache.
//!
//! A photon room exists only on its members' clients, so the client holds the
//! room DAG itself. Event contents live in the event cache like any other
//! timeline event; these tables hold what the DAG adds:
//!
//! - one [`PhotonEvent`] per event: its links, verdicts and its *time*, a
//!   string that sorts in the room's canonical (topological) order. Times are
//!   minted between neighbours as events arrive, so placing an event never
//!   changes the time of another.
//! - [`PhotonStateRow`]s: the temporal state table. Each row says which event
//!   held a `(type, state_key)` slot from `start` until `end` (exclusive,
//!   `None` while it still does), over the times of the room's accepted state
//!   events. The rows live at time `t` are the state after the state event at
//!   `t`, its own fork's view, so a point-in-time query answers the state after
//!   any state event.
//! - an opaque per-room value (extremities and the like).
//!
//! Times are unique within a room and compare as byte strings, ascending.

use ruma::{MilliSecondsSinceUnixEpoch, OwnedEventId};
use serde::{Deserialize, Serialize};

use crate::event_cache::Event;

/// A photon event's place in its room's DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhotonEvent {
    /// The event id.
    pub event_id: OwnedEventId,
    /// Where it sorts in the room's canonical order.
    pub time: String,
    /// The sender's timestamp, the canonical order's tie-break.
    pub origin_server_ts: MilliSecondsSinceUnixEpoch,
    /// Whether it's a state event.
    pub state: bool,
    /// Whether it failed the auth rules.
    pub rejected: bool,
    /// Whether it was soft-failed: kept in the DAG, but not shown and not
    /// part of the room's state.
    pub soft_failed: bool,
    /// Room-DAG parents.
    pub prev_events: Vec<OwnedEventId>,
    /// State-DAG parents.
    pub prev_state_events: Vec<OwnedEventId>,
    /// The events that authorised it.
    pub auth_events: Vec<OwnedEventId>,
}

impl PhotonEvent {
    /// Whether it's a state event that's part of the room's state history:
    /// the events the temporal state table's times come from.
    pub fn is_accepted_state(&self) -> bool {
        self.state && !self.rejected
    }
}

/// One interval of the temporal state table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhotonStateRow {
    /// The slot's event type.
    pub event_type: String,
    /// The slot's state key.
    pub state_key: String,
    /// The event holding the slot.
    pub event_id: OwnedEventId,
    /// From when (inclusive).
    pub start: String,
    /// Until when (exclusive); `None` while it still holds it.
    pub end: Option<String>,
}

impl PhotonStateRow {
    /// Whether the row is live at `time`.
    pub fn covers(&self, time: &str) -> bool {
        self.start.as_str() <= time && self.end.as_deref().is_none_or(|end| time < end)
    }
}

/// Which of a room's events to list, in time order.
#[derive(Clone, Debug, Default)]
pub struct PhotonEventRange {
    /// Only events after this time.
    pub after: Option<String>,
    /// Only events before this time.
    pub before: Option<String>,
    /// Latest first.
    pub descending: bool,
    /// Only [accepted state events](PhotonEvent::is_accepted_state).
    pub accepted_state_only: bool,
    /// At most this many.
    pub limit: usize,
}

impl PhotonEventRange {
    /// Whether `event` falls in the range, ignoring the limit.
    pub fn matches(&self, event: &PhotonEvent) -> bool {
        self.after.as_deref().is_none_or(|after| event.time.as_str() > after)
            && self.before.as_deref().is_none_or(|before| event.time.as_str() < before)
            && (!self.accepted_state_only || event.is_accepted_state())
    }
}

/// Changes to one room's photon tables, applied atomically.
#[derive(Clone, Debug, Default)]
pub struct PhotonChanges {
    /// Events to insert or replace, by id.
    pub events: Vec<PhotonEvent>,
    /// State rows to insert or replace, by `(event_type, state_key, start)`.
    pub state_rows: Vec<PhotonStateRow>,
    /// A new per-room value.
    pub room: Option<Vec<u8>>,
    /// Event contents to save in the same transaction, as
    /// [`save_event`](super::EventCacheStore::save_event) would.
    pub contents: Vec<Event>,
}

impl PhotonChanges {
    /// Whether there's nothing to apply.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
            && self.state_rows.is_empty()
            && self.room.is_none()
            && self.contents.is_empty()
    }
}
