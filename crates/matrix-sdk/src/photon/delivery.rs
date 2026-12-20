//! Where an event of ours has got to: for each user it is for, whether a
//! device of theirs took it from us directly (a `portable::route`), our
//! server took a copy for them, another member gave it to them, or nobody
//! has yet. "Sent" alone cannot say
//! this where a send does not wait for the server (`docs/hadron/TRANSPORTS.md`
//! §3), so an application shows it instead.
//!
//! Only what this device sent is known, from when it was sent: a restart
//! keeps it, another device of ours does not learn it.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    future::Future,
    sync::atomic::Ordering,
};

use ruma::{EventId, OwnedEventId, OwnedUserId, RoomId, UserId};
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::{Photon, event::PduWire};

/// Where the deliveries are kept across restarts.
const SAVED: &[u8] = b"hadron.delivery";

/// How many events' deliveries are kept.
const CAP: usize = 512;

/// Who an event of ours has reached, by user. Each user it is for is in
/// exactly one of the four.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// A device of theirs took it from us directly, and no copy by the
    /// server was needed.
    // ponytail: a user some of whose devices took it directly while the
    // rest wait on the server is pending, not here; have `Route::send` say
    // who it reached if that should show.
    pub direct: BTreeSet<OwnedUserId>,
    /// Our server took a copy for them.
    pub server: BTreeSet<OwnedUserId>,
    /// They hold it, and not from us: another member gave it to them.
    #[serde(default)]
    pub relayed: BTreeSet<OwnedUserId>,
    /// Nothing has taken it for them yet. They are given it when they next
    /// ask for what they miss (`Photon::resync` announces what we hold).
    pub pending: BTreeSet<OwnedUserId>,
}

#[cfg(not(target_family = "wasm"))]
tokio::task_local! {
    /// The users named in our to-device requests while a send is watched,
    /// and those a request still named when the route was done with it.
    static CARRIED: std::sync::Mutex<(BTreeSet<OwnedUserId>, BTreeSet<OwnedUserId>)>;
}

/// Run a send, and say which users the route carried all of it to (none
/// without a route).
// Shortcut: none on wasm either, which has no task-locals: everything
// there shows as left to the server.
pub(crate) async fn watch<T>(send: impl Future<Output = T>) -> (T, BTreeSet<OwnedUserId>) {
    #[cfg(not(target_family = "wasm"))]
    {
        CARRIED
            .scope(Default::default(), async {
                let out = send.await;
                let direct = CARRIED.with(|carried| {
                    let (named, left) = &*carried.lock().expect("not poisoned");
                    named.difference(left).cloned().collect()
                });
                (out, direct)
            })
            .await
    }
    #[cfg(target_family = "wasm")]
    (send.await, BTreeSet::new())
}

/// A route was handed a to-device request of ours that named `named`, and
/// left `left` in it for the server.
#[cfg(feature = "experimental-portable")]
pub(crate) fn carried(named: Vec<OwnedUserId>, left: impl Iterator<Item = OwnedUserId>) {
    #[cfg(not(target_family = "wasm"))]
    let _ = CARRIED.try_with(|carried| {
        let mut carried = carried.lock().expect("not poisoned");
        carried.0.extend(named);
        carried.1.extend(left);
    });
    #[cfg(target_family = "wasm")]
    let _ = (named, left.count());
}

impl Photon {
    /// Where an event this device sent has got to. `None` for an event it
    /// did not send, or sent too long ago.
    pub fn delivery(&self, event_id: &EventId) -> Option<Delivery> {
        self.state().delivery.lock().expect("not poisoned").get(event_id).cloned()
    }

    /// A number that changes whenever any [`Self::delivery`] does, for an
    /// application to watch.
    pub fn delivery_version(&self) -> u64 {
        self.state().delivery_version.load(Ordering::Relaxed)
    }

    /// Read what was saved, once.
    pub(crate) async fn load_deliveries(&self) {
        if self.state().delivery_loaded.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Ok(Some(saved)) = self.client.state_store().get_custom_value(SAVED).await {
            let saved: HashMap<OwnedEventId, Delivery> =
                serde_json::from_slice(&saved).unwrap_or_default();
            let mut held = self.state().delivery.lock().expect("not poisoned");
            for (event_id, delivery) in saved {
                held.entry(event_id).or_insert(delivery);
            }
        }
        self.state().delivery_version.fetch_add(1, Ordering::Relaxed);
    }

    // ponytail: the whole map (up to CAP events) is written at each change;
    // keep it with the stored event if the writes show up.
    async fn save_deliveries(&self) {
        self.state().delivery_version.fetch_add(1, Ordering::Relaxed);
        let saved = serde_json::to_vec(&*self.state().delivery.lock().expect("not poisoned"))
            .expect("deliveries serialize");
        if let Err(error) = self.client.state_store().set_custom_value(SAVED, saved).await {
            warn!(?error, "photon: could not save where our events have got to");
        }
    }

    /// An event of ours for `users` was sent: the route carried it to
    /// `direct`, and the server took (`server_took`) or did not take a copy
    /// for the rest.
    pub(crate) async fn note_sent(
        &self,
        event_id: &EventId,
        users: &[OwnedUserId],
        direct: BTreeSet<OwnedUserId>,
        server_took: bool,
    ) {
        let me = self.client.user_id();
        let mut delivery = Delivery::default();
        for user in users.iter().filter(|user| Some(&***user) != me) {
            let set = match (direct.contains(user), server_took) {
                (true, _) => &mut delivery.direct,
                (false, true) => &mut delivery.server,
                (false, false) => &mut delivery.pending,
            };
            set.insert(user.clone());
        }
        if delivery == Delivery::default() {
            return;
        }
        self.load_deliveries().await;
        {
            let mut held = self.state().delivery.lock().expect("not poisoned");
            if held.len() >= CAP {
                // What is still on its way is what an application must not
                // lose sight of.
                held.retain(|_, delivery| !delivery.pending.is_empty());
                if held.len() >= CAP {
                    held.clear();
                }
            }
            held.insert(event_id.to_owned(), delivery);
        }
        self.save_deliveries().await;
    }

    /// `user` says the room's heads they hold are `theirs`: an event of
    /// ours that is one of those or an ancestor of one is no longer pending
    /// for them, whoever gave it to them.
    pub(crate) async fn note_held(&self, room_id: &RoomId, user: &UserId, theirs: &[OwnedEventId]) {
        let waiting: Vec<OwnedEventId> = {
            let held = self.state().delivery.lock().expect("not poisoned");
            held.iter()
                .filter(|(_, delivery)| delivery.pending.contains(user))
                .map(|(id, _)| id.clone())
                .collect()
        };
        if waiting.is_empty() {
            return;
        }
        let mut have = HashSet::new();
        for head in theirs {
            match self.ancestors_among(room_id, head, &waiting).await {
                Ok(found) => have.extend(found),
                Err(error) => warn!(?error, "photon: could not tell what a member holds"),
            }
        }
        if have.is_empty() {
            return;
        }
        {
            let mut held = self.state().delivery.lock().expect("not poisoned");
            for id in &have {
                if let Some(delivery) = held.get_mut(id)
                    && delivery.pending.remove(user)
                {
                    delivery.relayed.insert(user.to_owned());
                }
            }
        }
        self.save_deliveries().await;
    }

    /// `user` was given `events` in answer to what they asked for, directly
    /// or (if not `direct`) by a copy the server took: those of ours that
    /// were pending for them no longer are.
    pub(crate) async fn note_given(&self, user: &UserId, events: &[PduWire], direct: bool) {
        let waiting = |held: &HashMap<OwnedEventId, Delivery>| {
            held.values().any(|delivery| delivery.pending.contains(user))
        };
        if !waiting(&self.state().delivery.lock().expect("not poisoned")) {
            return;
        }
        let ids: Vec<_> = events.iter().filter_map(|event| event.event_id().ok()).collect();
        let mut changed = false;
        {
            let mut held = self.state().delivery.lock().expect("not poisoned");
            for id in &ids {
                if let Some(delivery) = held.get_mut(id)
                    && delivery.pending.remove(user)
                {
                    let set = if direct { &mut delivery.direct } else { &mut delivery.server };
                    set.insert(user.to_owned());
                    changed = true;
                }
            }
        }
        if changed {
            self.save_deliveries().await;
        }
    }
}
