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

//! Bounded model checking of the room DAG and its seal
//! (`docs/boson/DESIGN.md` §3.6), run against the implementation: every
//! replica below is a real [`RoomDag`].
//!
//! A scenario gives each member a short script of state events and commits.
//! The checker explores every interleaving of members acting, events
//! arriving (in any order, to any subset of members, which is every
//! partition) and members adopting any commit's heads as the seal (which is
//! every fork and every order of rulings), and checks in each state reached:
//!
//! - *convergence*: two members who hold the same events under the same seal
//!   agree on every verdict and on the room state, however they got there;
//! - *no faults*: no accept or seal move fails, and a rebuild leaves nothing
//!   over;
//! - the scenario's own property (an honest partition voids nothing).
//!
//! The scenarios without commits have no seal, and so check state
//! resolution (`photon/neutrino`) alone.
//!
//! Not modelled: the MLS group (commits are only the heads they cite),
//! signatures, re-issuing of voided events, sealing commits made because of
//! unsealed state, stores and partial loading.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    hash::{Hash, Hasher},
};

use matrix_sdk::photon::{
    dag::{RoomDag, Verdict},
    event::{Pdu, PduWire},
};
use ruma::{MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedUserId, UInt};
use serde_json::{Value, json};
use stateright::{Checker, Model, Property};

const ALICE: &str = "@alice:example.org";
const BOB: &str = "@bob:example.org";
const CHARLIE: &str = "@charlie:example.org";
const DAVE: &str = "@dave:example.org";
const USERS: [&str; 4] = [ALICE, BOB, CHARLIE, DAVE];

/// A step of a member's script.
#[derive(Clone, Debug)]
enum Op {
    /// Send a state event built on what the member holds.
    State { event_type: &'static str, state_key: &'static str, content: Value, ts: u64 },
    /// Commit: offer the member's state heads as a seal.
    Commit,
}

fn state(event_type: &'static str, content: Value, ts: u64) -> Op {
    Op::State { event_type, state_key: "", content, ts }
}

fn member(of: &'static str, membership: &str, ts: u64) -> Op {
    Op::State {
        event_type: "m.room.member",
        state_key: of,
        content: json!({"membership": membership}),
        ts,
    }
}

/// A scenario for state resolution alone: no seal, and nobody loses a
/// right.
fn resolves<const N: usize>(scripts: [Vec<Op>; N]) {
    let room = Room { scripts: scripts.into(), sealed: false, ..Room::default() };
    check(room, true);
}

/// How a replica judged an event it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Held {
    Counts,
    SoftFailed,
    Rejected,
    /// Given to the replica, and no longer in its DAG.
    Gone,
}

/// What a replica shows: the part two replicas must agree on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct View {
    held: BTreeMap<OwnedEventId, Held>,
    state: BTreeMap<(String, String), OwnedEventId>,
    heads: Vec<OwnedEventId>,
}

#[derive(Clone)]
struct Replica {
    dag: RoomDag,
    /// Steps of the script taken.
    done: usize,
    /// The seal in force, and every seal adopted so far.
    seal: Vec<OwnedEventId>,
    adopted: BTreeSet<Vec<OwnedEventId>>,
    view: View,
    fault: Option<String>,
    /// Whether a seal ever rebuilt the room (no part of the state's identity).
    rebuilt: bool,
}

impl Replica {
    fn key(
        &self,
    ) -> (usize, &Vec<OwnedEventId>, &BTreeSet<Vec<OwnedEventId>>, &View, &Option<String>) {
        (self.done, &self.seal, &self.adopted, &self.view, &self.fault)
    }

    fn look(&mut self) {
        for (id, held) in &mut self.view.held {
            *held = match self.dag.get(id) {
                Ok(Some(pdu)) if pdu.rejected => Held::Rejected,
                Ok(Some(pdu)) if pdu.soft_failed => Held::SoftFailed,
                Ok(Some(_)) => Held::Counts,
                _ => Held::Gone,
            };
        }
        match self.dag.current_state() {
            Ok(state) => {
                self.view.state = state.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
            Err(e) => self.fault = Some(format!("current_state: {e}")),
        }
        self.view.heads = self.dag.state_extremities();
        self.view.heads.sort();
    }

    /// `Photon::seal_at`, without the store.
    fn adopt(&mut self, seal: &[OwnedEventId]) {
        match self.dag.move_seal(seal.to_vec()) {
            Ok(None) => {}
            Ok(Some(reseal)) => {
                let wires = match self.dag.all_events() {
                    Ok(pdus) => pdus.into_iter().map(|p| p.wire.clone()).collect(),
                    Err(e) => return self.fault = Some(format!("all_events: {e}")),
                };
                match RoomDag::rebuild_sealed(wires, seal.to_vec(), reseal) {
                    Ok((dag, leftovers)) => {
                        self.dag = dag;
                        self.rebuilt = true;
                        if !leftovers.is_empty() {
                            self.fault =
                                Some(format!("{} left over by the rebuild", leftovers.len()));
                        }
                    }
                    Err(e) => self.fault = Some(format!("rebuild_sealed: {e}")),
                }
            }
            Err(e) => self.fault = Some(format!("move_seal: {e}")),
        }
        self.seal = seal.to_vec();
        self.adopted.insert(seal.to_vec());
    }
}

#[derive(Clone)]
struct World {
    replicas: Vec<Replica>,
    /// Every event sent, and every commit made (as the heads it cites).
    sent: BTreeMap<OwnedEventId, Pdu>,
    commits: BTreeSet<Vec<OwnedEventId>>,
}

impl World {
    fn key(&self) -> impl Hash + PartialEq + '_ {
        (
            self.replicas.iter().map(Replica::key).collect::<Vec<_>>(),
            self.sent.keys().collect::<Vec<_>>(),
            &self.commits,
        )
    }
}

impl Hash for World {
    fn hash<H: Hasher>(&self, hasher: &mut H) {
        self.key().hash(hasher)
    }
}

impl PartialEq for World {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl fmt::Debug for World {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for pdu in self.sent.values() {
            writeln!(
                f,
                "  {} = {} by {} at {:?} on {:?}",
                pdu.event_id,
                pdu.event_type,
                pdu.sender,
                pdu.origin_server_ts,
                pdu.prev_state_events
            )?;
        }
        for (user, r) in USERS.iter().zip(&self.replicas) {
            writeln!(f, "  {user}: seal {:?} fault {:?}", r.seal, r.fault)?;
            writeln!(f, "    held {:?}", r.view.held)?;
            writeln!(f, "    heads {:?}", r.view.heads)?;
            for (slot, id) in &r.view.state {
                let scripted =
                    |p: &Pdu| p.event_type == slot.0 && p.state_key.as_deref() == Some(&slot.1);
                if self.sent.values().any(scripted) {
                    let from = if self.sent.contains_key(id) { "" } else { " (from before)" };
                    writeln!(f, "    {slot:?} = {id}{from}")?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Action {
    /// The member takes the next step of its script.
    Act(usize),
    /// An event sent reaches a member.
    Deliver(usize, OwnedEventId),
    /// A member takes a commit's heads as its seal.
    Adopt(usize, Vec<OwnedEventId>),
}

/// A scenario: one script per member, what must hold besides convergence,
/// whether some seal voids something in it, and whether the room has a seal
/// at all.
struct Room {
    scripts: Vec<Vec<Op>>,
    holds: fn(&World) -> bool,
    voids: bool,
    sealed: bool,
    /// Members who send what their own DAG refuses.
    rogues: &'static [usize],
    /// The level needed to invite, if not the default (anyone joined).
    invite: Option<u8>,
}

impl Default for Room {
    fn default() -> Self {
        Room {
            scripts: Vec::new(),
            holds: |_| true,
            voids: false,
            sealed: true,
            rogues: &[],
            invite: None,
        }
    }
}

fn ts(n: u64) -> MilliSecondsSinceUnixEpoch {
    MilliSecondsSinceUnixEpoch(UInt::new(1_700_000_000_000 + n).unwrap())
}

fn build(
    dag: &RoomDag,
    sender: &str,
    event_type: &str,
    state_key: &str,
    content: Value,
    n: u64,
) -> Pdu {
    Pdu::from_wire(PduWire {
        event_type: event_type.into(),
        content: serde_json::value::to_raw_value(&content).unwrap(),
        state_key: Some(state_key.to_owned()),
        sender: OwnedUserId::try_from(sender).unwrap(),
        origin_server_ts: ts(n),
        room_id: Some(dag.room_id().to_owned()),
        prev_events: dag.event_extremities(),
        prev_state_events: dag.state_extremities(),
        hashes: None,
        signatures: None,
    })
    .unwrap()
}

/// Alice's room with bob (an admin) and charlie (a moderator) joined, sealed
/// at the power levels that say so. Dave, if he has a script, is not a
/// member, and holds the room all the same.
fn genesis(sealed: bool, invite: Option<u8>) -> (RoomDag, Vec<OwnedEventId>) {
    let create = Pdu::from_wire(PduWire {
        event_type: "m.room.create".into(),
        content: serde_json::value::to_raw_value(&json!({"room_version": "12"})).unwrap(),
        state_key: Some(String::new()),
        sender: OwnedUserId::try_from(ALICE).unwrap(),
        origin_server_ts: ts(0),
        room_id: None,
        prev_events: vec![],
        prev_state_events: vec![],
        hashes: None,
        signatures: None,
    })
    .unwrap();
    let mut dag = RoomDag::new(create).unwrap();
    let mut n = 0;
    let mut send = |dag: &mut RoomDag, sender, event_type, state_key, content| {
        n += 1;
        let pdu = build(dag, sender, event_type, state_key, content, n);
        assert_eq!(dag.accept(pdu.clone()).unwrap(), Verdict::Accepted);
        pdu.event_id
    };
    send(&mut dag, ALICE, "m.room.member", ALICE, json!({"membership": "join"}));
    send(&mut dag, ALICE, "m.room.power_levels", "", json!({"invite": 50}));
    send(&mut dag, ALICE, "m.room.join_rules", "", json!({"join_rule": "invite"}));
    send(&mut dag, ALICE, "m.room.name", "", json!({"name": "photon"}));
    for user in [BOB, CHARLIE] {
        send(&mut dag, ALICE, "m.room.member", user, json!({"membership": "invite"}));
        send(&mut dag, user, "m.room.member", user, json!({"membership": "join"}));
    }
    let mut levels = json!({"users": {BOB: 100, CHARLIE: 50}});
    if let Some(invite) = invite {
        levels["invite"] = invite.into();
    }
    let seal = vec![send(&mut dag, ALICE, "m.room.power_levels", "", levels)];
    if !sealed {
        return (dag, Vec::new());
    }
    assert!(dag.move_seal(seal.clone()).unwrap().is_none());
    (dag, seal)
}

impl Model for Room {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        let (dag, seal) = genesis(self.sealed, self.invite);
        let replica = Replica {
            dag,
            done: 0,
            adopted: [seal.clone()].into(),
            seal,
            view: View::default(),
            fault: None,
            rebuilt: false,
        };
        let mut world = World {
            replicas: vec![replica; self.scripts.len()],
            sent: BTreeMap::new(),
            commits: BTreeSet::new(),
        };
        world.replicas.iter_mut().for_each(Replica::look);
        vec![world]
    }

    fn actions(&self, world: &World, actions: &mut Vec<Action>) {
        for (i, r) in world.replicas.iter().enumerate() {
            if r.fault.is_some() {
                continue;
            }
            if r.done < self.scripts[i].len() {
                actions.push(Action::Act(i));
            }
            for (id, pdu) in &world.sent {
                let ready = pdu
                    .prev_events
                    .iter()
                    .chain(&pdu.prev_state_events)
                    .all(|p| !world.sent.contains_key(p) || r.view.held.contains_key(p));
                if ready && !r.view.held.contains_key(id) {
                    actions.push(Action::Deliver(i, id.clone()));
                }
            }
            for seal in &world.commits {
                let ready =
                    seal.iter().all(|p| !world.sent.contains_key(p) || r.view.held.contains_key(p));
                if ready && !r.adopted.contains(seal) {
                    actions.push(Action::Adopt(i, seal.clone()));
                }
            }
        }
    }

    fn next_state(&self, last: &World, action: Action) -> Option<World> {
        let mut world = last.clone();
        match action {
            Action::Act(i) => {
                let r = &mut world.replicas[i];
                let op = &self.scripts[i][r.done];
                r.done += 1;
                match op {
                    Op::State { event_type, state_key, content, ts } => {
                        let pdu =
                            build(&r.dag, USERS[i], event_type, state_key, content.clone(), *ts);
                        // A member sends only what its own DAG accepts,
                        // unless it is a rogue.
                        let mut dag = r.dag.clone();
                        let verdict = dag.accept(pdu.clone());
                        if matches!(verdict, Ok(Verdict::Accepted))
                            || (self.rogues.contains(&i) && verdict.is_ok())
                        {
                            r.dag = dag;
                            r.view.held.insert(pdu.event_id.clone(), Held::Counts);
                            world.sent.insert(pdu.event_id.clone(), pdu);
                        }
                    }
                    Op::Commit => {
                        let mut heads = r.dag.state_extremities();
                        heads.sort();
                        world.commits.insert(heads);
                    }
                }
            }
            Action::Deliver(i, id) => {
                let r = &mut world.replicas[i];
                match r.dag.accept(world.sent[&id].clone()) {
                    Ok(_) => drop(r.view.held.insert(id, Held::Counts)),
                    Err(e) => r.fault = Some(format!("accept: {e}")),
                }
            }
            Action::Adopt(i, seal) => world.replicas[i].adopt(&seal),
        }
        world.replicas.iter_mut().for_each(Replica::look);
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("convergence", |_, world: &World| {
                world.replicas.iter().enumerate().all(|(i, a)| {
                    world.replicas[i + 1..].iter().all(|b| {
                        a.seal != b.seal
                            || !a.view.held.keys().eq(b.view.held.keys())
                            || a.view == b.view
                    })
                })
            }),
            Property::always("no faults", |_, world: &World| {
                world.replicas.iter().all(|r| r.fault.is_none())
            }),
            Property::always("scenario", |room: &Room, world: &World| (room.holds)(world)),
            // That the scenario is not vacuous.
            Property::sometimes("everything is sent", |room: &Room, world: &World| {
                let events =
                    room.scripts.iter().flatten().filter(|op| matches!(op, Op::State { .. }));
                world.sent.len() == events.count()
            }),
            Property::sometimes(
                "a seal voids and rebuilds, if any does",
                |room: &Room, world: &World| {
                    !room.voids
                        || world.replicas.iter().any(|r| {
                            r.rebuilt && r.view.held.values().any(|h| *h == Held::SoftFailed)
                        })
                },
            ),
        ]
    }
}

/// Explore the scenario breadth first (so a failure's trace is the
/// shortest), or, if `deep`, depth first: the frontier of a breadth-first
/// search of the larger scenarios takes gigabytes. To the end either way
/// (a target state count stops a search short, on states generated and
/// not states seen).
fn check(room: Room, deep: bool) {
    let checker = room.checker().threads(num_cpus());
    match deep {
        true => report(checker.spawn_dfs().join()),
        false => report(checker.spawn_bfs().join()),
    }
}

fn report(checker: impl Checker<Room>) {
    println!("{} states", checker.unique_state_count());
    for name in ["convergence", "no faults", "scenario"] {
        if let Some(path) = checker.discovery(name) {
            println!("\n{name} fails after:");
            let last = path.last_state().clone();
            for action in path.into_actions() {
                println!("  {action:?}");
            }
            println!("{last:?}");
        }
    }
    checker.assert_properties();
}

fn num_cpus() -> usize {
    std::thread::available_parallelism().map_or(1, Into::into)
}

/// A partition in which nobody loses any right: bob changes the power
/// levels, alice the name, charlie the topic, and alice and bob both commit.
/// No seal voids anything.
#[test]
fn an_honest_partition_voids_nothing() {
    check(
        Room {
            scripts: vec![
                vec![state("m.room.name", json!({"name": "a"}), 20), Op::Commit],
                vec![
                    state(
                        "m.room.power_levels",
                        json!({"users": {BOB: 100, CHARLIE: 50}, "invite": 0}),
                        21,
                    ),
                    Op::Commit,
                ],
                vec![state("m.room.topic", json!({"topic": "c"}), 22)],
            ],
            holds: |world| {
                world.replicas.iter().all(|r| r.view.held.values().all(|h| *h == Held::Counts))
            },
            ..Room::default()
        },
        false,
    );
}

/// State resolution alone. A member leaves, is invited back and joins
/// again, while the others change the name and the join rules.
#[test]
fn a_leave_and_a_rejoin_resolve() {
    resolves([
        vec![
            member(CHARLIE, "invite", 30),
            state("m.room.join_rules", json!({"join_rule": "invite"}), 35),
        ],
        vec![
            state("m.room.name", json!({"name": "b"}), 25),
            state("m.room.topic", json!({"topic": "b"}), 45),
        ],
        vec![member(CHARLIE, "leave", 20), member(CHARLIE, "join", 40)],
    ]);
}

/// Dave, who was never invited by anyone with the right to, is in no
/// replica's state, and nothing he sent counts anywhere.
fn dave_stays_out(world: &World) -> bool {
    let slot = ("m.room.member".to_owned(), DAVE.to_owned());
    world.replicas.iter().all(|r| {
        !r.view.state.contains_key(&slot)
            && world
                .sent
                .values()
                .all(|p| p.sender != DAVE || r.view.held.get(&p.event_id) != Some(&Held::Counts))
    })
}

/// A stranger adds nobody: dave, no member, sends himself a join and an
/// invite whatever his own copy of the room says of them, while the admins
/// change the power levels and the name.
#[test]
fn a_stranger_adds_nobody() {
    let levels = |invite: u8| json!({"users": {BOB: 100, CHARLIE: 50}, "invite": invite});
    let scripts = vec![
        vec![state("m.room.power_levels", levels(10), 20)],
        vec![state("m.room.name", json!({"name": "b"}), 21)],
        vec![],
        vec![member(DAVE, "join", 10), member(DAVE, "invite", 11)],
    ];
    check(
        Room { scripts, holds: dave_stays_out, sealed: false, rogues: &[3], ..Room::default() },
        true,
    );
}

/// A member without the right to invite adds nobody: charlie (a
/// moderator, where inviting takes an admin) invites dave, who joins, both
/// whatever their own copies say, while the admins act and commit.
#[test]
fn a_member_without_the_right_invites_nobody() {
    for sealed in [false, true] {
        let scripts = vec![
            vec![Op::Commit],
            vec![state("m.room.name", json!({"name": "b"}), 21), Op::Commit],
            vec![member(DAVE, "invite", 10)],
            vec![member(DAVE, "join", 30)],
        ];
        let room = Room {
            scripts,
            holds: dave_stays_out,
            sealed,
            rogues: &[2, 3],
            invite: Some(100),
            ..Room::default()
        };
        check(room, true);
    }
}
