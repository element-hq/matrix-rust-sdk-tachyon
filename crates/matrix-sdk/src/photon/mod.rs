//! Photon: client-side Matrix rooms over to-device messages.
//!
//! Rooms exist only on the participating clients. Each client keeps the room
//! DAG, authorises and resolves state itself (neutrino's v12 rules plus the
//! MSC4242 state-DAG links), fans events out as encrypted to-device messages
//! to the cross-signed devices of the room's users, and injects what it
//! receives into the normal sync pipeline so the room list and timeline work
//! unchanged.
//!
//! Events are Megolm-encrypted, and control messages (invites, repair)
//! Olm-encrypted.
//!
//! See `docs/photon/DESIGN.md` for the design.

pub mod dag;
pub mod event;
pub mod identity;
pub mod inject;
pub mod lifecycle;
pub mod neutrino;
mod store;
mod time;

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedRoomId, OwnedUserId, RoomId, TransactionId,
    events::AnySyncStateEvent, serde::Raw,
};
use tokio::sync::Mutex;
use tracing::info;

use self::{
    dag::{DagError, RoomDag, StateMap, Verdict},
    event::{Pdu, PduError, PduWire},
    inject::RoomUpdate,
};
use crate::Client;

/// Per-client photon state, hung off `ClientInner`.
#[derive(Default)]
pub(crate) struct PhotonState {
    /// Loaded room DAG working sets.
    dags: Mutex<HashMap<OwnedRoomId, RoomDag>>,
    /// The resolved state we last injected for each room, so injections carry
    /// only what resolution changed.
    shown: Mutex<HashMap<OwnedRoomId, Arc<StateMap>>>,
    /// Only talk to devices cross-signed by their owner (and require our own
    /// cross-signing). Off in tests.
    require_cross_signed: AtomicBool,
}

impl PhotonState {
    pub(crate) fn new() -> Self {
        Self { require_cross_signed: AtomicBool::new(true), ..Default::default() }
    }
}

/// Errors from the photon layer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The event failed the auth rules on our own copy of the room.
    #[error("not authorised: {0}")]
    NotAuthorized(String),
    /// We don't have this room.
    #[error("unknown photon room {0}")]
    UnknownRoom(OwnedRoomId),
    /// The DAG refused the event.
    #[error(transparent)]
    Dag(#[from] DagError),
    /// Malformed event.
    #[error(transparent)]
    Pdu(#[from] PduError),
    /// A store or network error.
    #[error(transparent)]
    Sdk(#[from] crate::Error),
    /// A store error.
    #[error(transparent)]
    Store(#[from] matrix_sdk_base::StoreError),
    /// JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Loading a room's DAG made no progress.
    #[error("loading the DAG made no progress")]
    Stuck,
}

type Result<T, E = Error> = std::result::Result<T, E>;

impl From<Error> for crate::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Sdk(error) => error,
            Error::Store(error) => error.into(),
            other => crate::Error::UnknownError(Box::new(other)),
        }
    }
}

/// The photon handle of a [`Client`].
#[derive(Clone, Debug)]
pub struct Photon {
    client: Client,
}

impl Client {
    /// Photon: client-side rooms over to-device messages.
    pub fn photon(&self) -> Photon {
        Photon { client: self.clone() }
    }
}

impl Photon {
    fn state(&self) -> &PhotonState {
        &self.client.inner.photon
    }

    /// Whether to only use devices cross-signed by their owner (default:
    /// yes).
    pub fn set_require_cross_signed_devices(&self, require: bool) {
        self.state().require_cross_signed.store(require, Ordering::Relaxed);
    }

    fn require_cross_signed(&self) -> bool {
        self.state().require_cross_signed.load(Ordering::Relaxed)
    }

    /// Test access to a room's DAG.
    #[cfg(any(test, feature = "testing"))]
    pub async fn with_dag_for_testing<R>(
        &self,
        room_id: &RoomId,
        mut f: impl FnMut(&mut RoomDag) -> R,
    ) -> R {
        self.with_dag(room_id, |dag| Ok(f(dag))).await.unwrap().expect("room exists")
    }

    /// Hand an update to the base store with member ids aliased to
    /// addresses (see [`identity`]). Every injection of events or state
    /// goes through here.
    async fn inject_update(&self, room_id: &RoomId, mut update: RoomUpdate) -> Result<()> {
        let aliases =
            self.with_dag(room_id, |dag| identity::aliases(dag)).await?.unwrap_or_default();
        if !aliases.is_empty() {
            fn alias<T>(raw: &mut Raw<T>, aliases: &BTreeMap<String, String>) {
                let mut value: serde_json::Value =
                    raw.deserialize_as_unchecked().expect("built here");
                identity::alias_event(&mut value, aliases);
                *raw = Raw::from_json(
                    serde_json::value::to_raw_value(&value).expect("value serializes"),
                );
            }
            update.state.iter_mut().for_each(|e| alias(e, &aliases));
            update.timeline.iter_mut().for_each(|e| alias(e, &aliases));
        }
        self.client.photon_inject(room_id, update).await?;
        Ok(())
    }

    /// Show accepted events: state events update the room state, every event
    /// goes to the timeline.
    pub(crate) async fn inject(&self, room_id: &RoomId, pdus: &[&Pdu]) -> Result<()> {
        self.inject_with_txn(room_id, pdus, None).await
    }

    async fn inject_with_txn(
        &self,
        room_id: &RoomId,
        pdus: &[&Pdu],
        txn_id: Option<&TransactionId>,
    ) -> Result<()> {
        if pdus.is_empty() {
            return Ok(());
        }
        let allowed = self
            .with_dag(room_id, |dag| {
                let mut allowed = Vec::with_capacity(pdus.len());
                for p in pdus {
                    if !dag.unauthorised_redaction(p)? {
                        allowed.push((*p, dag.prev_content(p).map(ToOwned::to_owned)));
                    }
                }
                Ok(allowed)
            })
            .await?
            .unwrap_or_else(|| pdus.iter().map(|p| (*p, None)).collect());
        let (pdus, prevs): (Vec<&Pdu>, Vec<_>) = allowed.into_iter().unzip();
        let pdus = &pdus[..];
        let update = RoomUpdate {
            state: self.state_delta(room_id).await?,
            timeline: pdus
                .iter()
                .zip(&prevs)
                .map(|(p, prev)| p.to_sync_event_with(txn_id, prev.as_deref()))
                .collect(),
            bump_stamp: pdus.iter().map(|p| p.wire.origin_server_ts.0).max(),
        };
        self.inject_update(room_id, update).await?;
        Ok(())
    }

    /// The resolved state entries that changed since the last injection.
    /// Injecting accepted events' state directly is wrong: a re-delivered
    /// old event, or one that lost resolution, would override current state.
    async fn state_delta(&self, room_id: &RoomId) -> Result<Vec<Raw<AnySyncStateEvent>>> {
        let mut shown = self.state().shown.lock().await;
        let old = shown.get(room_id).cloned().unwrap_or_default();
        let delta = self
            .with_dag(room_id, |dag| {
                let current = dag.current_state()?;
                for (key, id) in current.iter().filter(|(key, id)| old.get(*key) != Some(*id)) {
                    info!(%room_id, slot = ?key, from = ?old.get(key), to = %id, "photon trace: state changed");
                }
                for key in old.keys().filter(|key| !current.contains_key(*key)) {
                    info!(%room_id, slot = ?key, from = ?old.get(key), "photon trace: state slot dropped");
                }
                let mut ids: Vec<_> = current
                    .iter()
                    .filter(|(key, id)| old.get(*key) != Some(*id))
                    .map(|(_, id)| id.clone())
                    .collect();
                // The base store holds power levels with member ids aliased
                // as far as they could be when shown. A member whose event
                // arrived after the levels naming it would stay there under
                // its raw member id, so the levels are shown again whenever
                // such a member event changes.
                let levels = current.get(&("m.room.power_levels".to_owned(), String::new()));
                if let Some(levels) = levels.filter(|id| !ids.contains(id))
                    && let Some(pdu) = dag.get(levels)?
                {
                    let moved = current
                        .iter()
                        .filter(|((kind, _), id)| kind == "m.room.member" && ids.contains(id))
                        .map(|((_, member), _)| member.as_str());
                    if identity::levels_name(pdu.wire.content.get(), moved) {
                        ids.push(levels.clone());
                    }
                }
                let changed = dag
                    .get_all(ids.iter())?
                    .into_iter()
                    .map(|p| p.to_sync_event().cast_unchecked())
                    .collect();
                Ok((current, changed))
            })
            .await?;
        let Some((current, changed)) = delta else { return Ok(Vec::new()) };
        shown.insert(room_id.to_owned(), current);
        Ok(changed)
    }
}

/// Build an event by `sender` on the DAG's extremities and accept it.
pub(crate) fn author_into(
    dag: &mut RoomDag,
    sender: OwnedUserId,
    event_type: &str,
    state_key: Option<&str>,
    content: Box<serde_json::value::RawValue>,
    signer: Option<&identity::Signer>,
) -> Result<Pdu> {
    let now = MilliSecondsSinceUnixEpoch::now();
    let pdu = build(dag, sender, event_type, state_key, content, now, signer)?;
    submit(dag, pdu)
}

/// An event by `sender` on the DAG's extremities.
fn build(
    dag: &mut RoomDag,
    sender: OwnedUserId,
    event_type: &str,
    state_key: Option<&str>,
    mut content: Box<serde_json::value::RawValue>,
    origin_server_ts: MilliSecondsSinceUnixEpoch,
    signer: Option<&identity::Signer>,
) -> Result<Pdu> {
    // Our own member event carries the delegation to our signing key. Any
    // other event carries it itself for as long as our member event in the
    // room names a different key.
    let own = event_type == "m.room.member" && state_key == Some(sender.as_str());
    let mut carry = false;
    if let Some(signer) = signer {
        if own {
            content = signer.delegate(&content)?;
        } else {
            carry = dag.delegated(&sender)?.as_deref() != Some(&signer.delegation().key);
        }
    }
    Ok(PduWire {
        event_type: event_type.into(),
        content,
        state_key: state_key.map(ToOwned::to_owned),
        sender,
        origin_server_ts,
        room_id: Some(dag.room_id().to_owned()),
        prev_events: dag.event_extremities(),
        prev_state_events: dag.state_extremities(),
        hashes: None,
        signatures: None,
    }
    .sealed_carrying(signer, carry)?)
}

/// Accept an event we authored, refusing what our own copy would reject.
fn submit(dag: &mut RoomDag, pdu: Pdu) -> Result<Pdu> {
    match dag.accept(pdu.clone())? {
        Verdict::Accepted => Ok(pdu),
        Verdict::Rejected(reason) | Verdict::SoftFailed(reason) => {
            Err(Error::NotAuthorized(reason))
        }
        Verdict::Duplicate => unreachable!("fresh timestamp"),
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use matrix_sdk_test::async_test;
    use serde_json::json;

    use super::*;
    use crate::{photon::event::tests::create, test_utils::logged_in_client};

    const ALICE: &str = "@alice:example.org";

    fn pdu(
        dag: &RoomDag,
        sender: &str,
        event_type: &str,
        state_key: Option<&str>,
        content: serde_json::Value,
    ) -> Pdu {
        Pdu::from_wire(PduWire {
            event_type: event_type.into(),
            content: serde_json::value::to_raw_value(&content).unwrap(),
            state_key: state_key.map(ToOwned::to_owned),
            sender: OwnedUserId::try_from(sender).unwrap(),
            origin_server_ts: MilliSecondsSinceUnixEpoch::now(),
            room_id: Some(dag.room_id().to_owned()),
            prev_events: dag.event_extremities(),
            prev_state_events: dag.state_extremities(),
            hashes: None,
            signatures: None,
        })
        .unwrap()
    }

    /// A room created by alice in which `me` (the test client) is joined.
    async fn room_with(client: &Client) -> (RoomDag, OwnedRoomId) {
        let me = client.user_id().unwrap().to_owned();
        let mut dag = RoomDag::new(create()).unwrap();
        for (t, k, c) in [
            ("m.room.member", ALICE, json!({"membership": "join"})),
            ("m.room.join_rules", "", json!({"join_rule": "invite"})),
            ("m.room.member", me.as_str(), json!({"membership": "invite"})),
        ] {
            assert_eq!(dag.accept(pdu(&dag, ALICE, t, Some(k), c)).unwrap(), Verdict::Accepted);
        }
        let join = pdu(
            &dag,
            me.as_str(),
            "m.room.member",
            Some(me.as_str()),
            json!({"membership": "join"}),
        );
        assert_eq!(dag.accept(join).unwrap(), Verdict::Accepted);
        let room_id = dag.room_id().to_owned();
        let all = dag.linearize().unwrap().into_iter().cloned().collect::<Vec<_>>();
        // A room of mxids, as a client without cross-signing makes.
        client.photon().set_require_cross_signed_devices(false);
        client.photon().insert_dag(dag.clone()).await.unwrap();
        client.photon().inject(&room_id, &all.iter().collect::<Vec<_>>()).await.unwrap();
        (dag, room_id)
    }

    /// Random forks (three replicas authoring concurrently, syncing now and
    /// then) fed to a store-backed DAG in shuffled batches from a cold cache
    /// must resolve as an in-memory DAG does, and the temporal state table
    /// must give every state event its own state after.
    #[async_test]
    async fn test_store_backed_dag_matches_in_memory_under_forks() {
        for seed in 1..=15 {
            check_forks(seed).await;
        }
    }

    async fn check_forks(seed: u64) {
        let mut rng = seed;
        let mut next = move |n: usize| {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((rng >> 33) as usize) % n
        };
        let users = [ALICE, "@bob:example.org", "@carol:example.org", "@dave:example.org"];
        let at = |pdu: Pdu, ts: u64| {
            let mut wire = pdu.wire;
            wire.origin_server_ts =
                MilliSecondsSinceUnixEpoch((1_700_000_000_000 + ts).try_into().unwrap());
            Pdu::from_wire(wire).unwrap()
        };

        let client = logged_in_client(None).await;
        let photon = client.photon();
        let mut base = RoomDag::new(create()).unwrap();
        let mut setup = vec![
            (ALICE, "m.room.member", ALICE, json!({"membership": "join"})),
            (ALICE, "m.room.join_rules", "", json!({"join_rule": "invite"})),
        ];
        for user in &users[1..] {
            setup.push((ALICE, "m.room.member", user, json!({"membership": "invite"})));
            setup.push((user, "m.room.member", user, json!({"membership": "join"})));
        }
        // Ranked moderators, so kicks, re-invites and rejoins mostly pass and
        // contend across forks.
        setup.push((
            ALICE,
            "m.room.power_levels",
            "",
            json!({"users": {users[1]: 75, users[2]: 60}}),
        ));
        for (i, (sender, t, k, c)) in setup.into_iter().enumerate() {
            let event = at(pdu(&base, sender, t, Some(k), c), i as u64);
            assert_eq!(base.accept(event).unwrap(), Verdict::Accepted);
        }
        let room_id = base.room_id().to_owned();
        photon.set_require_cross_signed_devices(false);
        photon.insert_dag(base.clone()).await.unwrap();

        let mut replicas = [base.clone(), base.clone(), base.clone()];
        let mut made: Vec<Pdu> = Vec::new();
        for step in 0..150u64 {
            let r = next(3);
            if next(6) == 0 {
                let from = replicas[next(3)].all_events().unwrap().into_iter().cloned().collect();
                replicas[r].accept_all(from).unwrap();
                continue;
            }
            let sender = users[next(4)];
            let target = users[1 + next(3)];
            let (t, k, c) = match next(6) {
                0 => ("m.room.message", None, json!({"body": step})),
                1 => ("m.room.name", Some(""), json!({"name": format!("n{step}")})),
                2 => ("m.room.member", Some(target), json!({"membership": "leave"})),
                3 => ("m.room.member", Some(target), json!({"membership": "invite"})),
                4 => ("m.room.member", Some(sender), json!({"membership": "join"})),
                _ => ("m.room.power_levels", Some(""), json!({"users": {target: 50}})),
            };
            // Overlapping timestamps, so concurrent events interleave in the
            // canonical order and late state events get spliced in.
            let event = at(pdu(&replicas[r], sender, t, k, c), 100 + step * 10 + next(60) as u64);
            replicas[r].accept(event.clone()).unwrap();
            made.push(event);
        }

        let mut shuffle = |mut v: Vec<Pdu>| {
            for i in (1..v.len()).rev() {
                v.swap(i, next(i + 1));
            }
            v
        };
        let mut reference = base.clone();
        assert!(reference.accept_all(shuffle(made.clone())).unwrap().is_empty());

        let mut pending = shuffle(made.clone());
        let mut stalled = 0;
        while !pending.is_empty() {
            let take = (1 + next(8)).min(pending.len());
            let batch: Vec<Pdu> = pending.drain(..take).collect();
            // Now and then from a cold start; otherwise the working set
            // carries on, trimmed whenever it outgrows the (test-sized) cap.
            if next(4) == 0 {
                photon.state().dags.lock().await.clear();
            }
            let left = photon
                .with_dag(&room_id, |d| Ok(d.accept_all(batch.clone())?))
                .await
                .unwrap()
                .unwrap();
            stalled = if left.len() == batch.len() { stalled + 1 } else { 0 };
            assert!(stalled <= pending.len() + 1, "seed {seed}: stuck with {} left", pending.len());
            pending.extend(left);
        }

        photon.state().dags.lock().await.clear();
        let stored = photon.with_dag(&room_id, |d| Ok(d.current_state()?)).await.unwrap().unwrap();
        assert_eq!(*stored, *reference.current_state().unwrap(), "seed {seed}: current state");

        let store = photon.store().await.unwrap();
        for event in reference.all_events().unwrap() {
            let stored_rejected = photon
                .with_dag(&room_id, |d| Ok(d.get(&event.event_id)?.map(|p| p.rejected)))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                stored_rejected,
                Some(event.rejected),
                "seed {seed}: verdict of {}",
                event.event_id
            );
            if !event.is_state() || event.rejected {
                continue;
            }
            let time = photon
                .with_dag(&room_id, |d| Ok(d.time_of(&event.event_id)?.unwrap().to_owned()))
                .await
                .unwrap()
                .unwrap();
            let rows = store.photon_state_at(&room_id, &time).await.unwrap();
            let stored: StateMap =
                rows.into_iter().map(|r| ((r.event_type, r.state_key), r.event_id)).collect();
            assert_eq!(
                stored,
                *reference.state_after_of(&event.event_id).unwrap(),
                "seed {seed}: state after {}",
                event.event_id
            );
        }
    }

    /// A redaction takes effect only for the target's sender or a user
    /// with the `redact` power level.
    #[async_test]
    async fn test_a_redaction_needs_the_target_sender_or_power() {
        let client = logged_in_client(None).await;
        let (mut dag, _) = room_with(&client).await;
        let me = client.user_id().unwrap().to_owned();
        let text = json!({"msgtype": "m.text", "body": "hi"});
        let hers = pdu(&dag, ALICE, "m.room.message", None, text.clone());
        let mine = pdu(&dag, me.as_str(), "m.room.message", None, text);
        for p in [&hers, &mine] {
            assert_eq!(dag.accept(p.clone()).unwrap(), Verdict::Accepted);
        }
        let redaction = |dag: &RoomDag, by: &str, of: &Pdu| {
            pdu(dag, by, "m.room.redaction", None, json!({"redacts": of.event_id}))
        };
        let cases =
            [(me.as_str(), &hers, true), (me.as_str(), &mine, false), (ALICE, &mine, false)];
        for (by, of, refused) in cases {
            let r = redaction(&dag, by, of);
            assert_eq!(dag.unauthorised_redaction(&r).unwrap(), refused, "{by}");
        }
    }
}
