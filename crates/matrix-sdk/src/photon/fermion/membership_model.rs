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

//! Bounded model checking of the group's membership against the room's
//! (`docs/hadron/INVARIANTS.md` G2, G3, M1), where the two merges meet: the
//! room DAG with its state resolution and seal, and the epoch DAG with its
//! fork resolution. Every replica below holds a real [`RoomDag`] and a real
//! [`Epochs`].
//!
//! A scenario gives each member a short script: state events, commits (a
//! reconcile: the leaves become what the member's room state wants, and
//! the commit cites its state heads) and external commits (a device adds
//! itself on a ticket). The checker explores every interleaving of members
//! acting and events arriving (in any order their parents allow, to any
//! subset of members, which is every partition). Commits are events of the
//! room; a member applies and judges one as it arrives (or, `batched`, when
//! it next looks) and seals the room at the heads its winning epoch's
//! commit cites. Checked in every state reached, at every replica that
//! holds the group and is joined by its own account of the room (what a
//! user holds who knows they are out is nobody's group):
//!
//! - *no ghost under the seal*: every user with a leaf in the epoch the replica
//!   takes for the winner is joined or invited in the state at the heads that
//!   epoch's commit cites;
//! - *no ghost in the current state*: the same against the replica's current
//!   state. Recorded and not asserted: a leaf outlasts its user's removal until
//!   the commit that removes it lands (M1);
//! - *removal sticks*: a user who has left or is banned in the state at the
//!   heads the winning epoch's commit cites has no leaf in it;
//! - *agreement*: two such replicas with the same events (commits among them,
//!   each with the commit of its base) under the same seal take the same epoch
//!   for the winner, unless one holds a commit it cannot follow (built on an
//!   epoch it does not hold, having added itself by a ticket since) that
//!   nothing it followed resolves, or a commit it refused that nothing has
//!   resolved yet. (A commit is judged on the room as its reader holds it
//!   then, so one member may refuse what another followed before a kick
//!   reached it. Until the next commit, which every reconcile that has
//!   something to remove makes, the one is an epoch behind the other, and
//!   reads it: the leaf that outlasts its user's removal is M1's.)
//! - *judged alike*: agreement with no exception for a refusal. Recorded
//!   and not asserted (`docs/hadron/KNOWN_ISSUES.md`);
//! - *the group follows the room*: when every script is done and everything has
//!   arrived, and members have reconciled until none has anything to commit,
//!   every replica that is joined holds the group and its winner's leaves are
//!   every joined user and nobody who is neither joined nor invited. (Hadron
//!   keeps an invitee's leaf and adds one only when it mends a fork,
//!   `arbiter.rs: reconcile_as`; otherwise a user adds their own.) And no
//!   leaf there is behind the key the replica's state names for its user
//!   (G8).
//!
//! Real code driven: [`RoomDag`] (`accept`, `state_at`, `move_seal`,
//! `rebuild_sealed`, `has_unsealed_by`), [`Epochs`] (`advance`, `winner`,
//! `sealed_by`, `resolved_from`, `welcomed_over`, the refused and applied
//! sets), [`judge`], [`difference`], `photon::members` and
//! `identity::member_users_in`.
//!
//! The model's own, written after the code named beside each:
//!
//! - the groups: an epoch is its id, its base and the users with a leaf (one
//!   leaf per user, at the index of the user); ids are numbers given in the
//!   order commits are made, above the others or below (`low`);
//! - leaf keys: a user's leaf key is a number that only grows (a later key
//!   succeeds an earlier one, `succeeds`), the user's own member event names
//!   it (`identity::leaf_in`), and a KeyPackage claimed for a user is under
//!   the key they hold;
//! - `Replica::apply_commit`, after `member.rs: apply_commit`: how
//!   [`CommitFacts`] is filled (each field names its lines) and what follows
//!   the verdict;
//! - `Replica::catch_up` and `reseal`, after `member.rs: catch_up` and
//!   `reseal`; `Replica::adopt`, after `store.rs: seal_at`;
//! - `Replica::plan` and `World::commit`, after `arbiter.rs: reconcile_as` and
//!   `commit`, without their delays and elections: a scripted commit is made
//!   whether or not there is a difference (as a commit for the member's own
//!   leaf is), and commits we refused are resolved at once;
//! - `World::external`, after `hadron.rs: ticket` and `external_commit_with`,
//!   the ticket read from the giver as the joiner acts;
//! - `Replica::welcome`, after `member.rs: join_group` and
//!   `Mls::track_sibling`, the Welcome arriving with its commit;
//! - `Replica::leave_branch`, after `Mls::leave_branch`;
//! - `Room::follows`: the last rounds of reconciling (members in order, then
//!   whoever is joined without the group adds itself).
//!
//! Not modelled: a commit that cites heads its base's seal is not behind
//! (no script makes one, so `unseals` is computed and never true by an
//! honest member's doing), lines of keys that part (a recovery, a witness),
//! `unadmitted` and `uninspected` (never set; every leaf is its user's), a
//! user with no KeyPackage to claim, device
//! lists (every user's devices are known), the arbiter and its rulings (a
//! fork goes to the lowest epoch id; `epochs_model.rs` has the rulings),
//! sequenced rooms, re-issuing of voided events, stale tickets, retirement
//! of old epochs, time.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    hash::{Hash, Hasher},
};

use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedDeviceId, OwnedEventId, OwnedUserId, UInt,
    events::room::member::MembershipState,
};
use serde_json::{Value, json};
use stateright::{Checker, Expectation, Model, Property};

use super::{
    DmlsEpoch, Epochs,
    arbiter::{COMMIT_TYPE, Standing, difference},
    member::{AddFacts, CommitFacts, LeafDevice, LeafFacts, Taint, judge},
};
use crate::photon::{
    dag::{RoomDag, Verdict},
    event::{Pdu, PduWire},
    identity, members,
};

const USERS: [&str; 4] =
    ["@alice:example.org", "@bob:example.org", "@charlie:example.org", "@dave:example.org"];
const ALICE: usize = 0;
const BOB: usize = 1;
const CHARLIE: usize = 2;
const DAVE: usize = 3;

/// Whom a group wants: the joined and the invited.
const WANTED: &[MembershipState] = &[MembershipState::Join, MembershipState::Invite];

/// The properties that are recorded and not asserted.
const RECORDED: &str = "no ghost in the current state";
const JUDGED_ALIKE: &str = "judged alike";

fn user(at: usize) -> OwnedUserId {
    OwnedUserId::try_from(USERS[at]).unwrap()
}

fn device(at: usize) -> LeafDevice {
    (user(at), OwnedDeviceId::from("LEAF"))
}

fn ep(id: u8) -> DmlsEpoch {
    DmlsEpoch(vec![id])
}

/// An epoch's name to the arbiter.
fn name(epoch: u8) -> String {
    format!("c{epoch}")
}

/// A step of a member's script.
#[derive(Clone, Debug)]
enum Op {
    /// Send a state event built on what the member holds.
    State { event_type: &'static str, state_key: &'static str, content: Value, ts: u64 },
    /// Reconcile and commit, citing the member's state heads.
    Commit,
    /// Add ourselves to the group by an external commit, on a ticket this
    /// member gives.
    External(usize),
    /// Move our leaf to a new key: our member event names it (at this
    /// clock), and our next commit puts it in the tree.
    Move(u64),
}

fn member(of: usize, membership: &str, ts: u64) -> Op {
    Op::State {
        event_type: "m.room.member",
        state_key: USERS[of],
        content: json!({"membership": membership}),
        ts,
    }
}

/// A commit sent: the epoch it opened, its base, what it resolves, adds
/// and removes (users, which are leaf indices), and the group it leaves.
#[derive(Clone, Debug)]
struct Commit {
    epoch: u8,
    base: u8,
    resolves: Vec<u8>,
    author: usize,
    external: bool,
    adds: Vec<usize>,
    removes: Vec<usize>,
    leaves: BTreeSet<usize>,
    /// The key of each leaf that is not under its user's first.
    keys: BTreeMap<usize, u8>,
}

/// Every commit sent, by its event.
type Commits = BTreeMap<OwnedEventId, Commit>;

/// The users with a leaf in `epoch`: alice, bob and charlie at genesis.
fn leaves(commits: &Commits, epoch: u8) -> BTreeSet<usize> {
    let opened = commits.values().find(|c| c.epoch == epoch);
    opened.map_or_else(|| (ALICE..=CHARLIE).collect(), |c| c.leaves.clone())
}

/// The keys of the leaves of `epoch` that are not under their user's first.
fn keys(commits: &Commits, epoch: u8) -> BTreeMap<usize, u8> {
    commits.values().find(|c| c.epoch == epoch).map(|c| c.keys.clone()).unwrap_or_default()
}

fn key(keys: &BTreeMap<usize, u8>, at: usize) -> u8 {
    keys.get(&at).copied().unwrap_or(0)
}

/// The leaf key each user's own member event names (`identity::
/// named_leaves_in`), in the room's current state or in the state at
/// `heads`.
fn named(dag: &mut RoomDag, heads: Option<&[OwnedEventId]>) -> BTreeMap<usize, u8> {
    let slot = |at: usize| ("m.room.member".to_owned(), USERS[at].to_owned());
    let ids: Vec<Option<OwnedEventId>> = match heads {
        None => {
            let state = dag.current_state().expect("the current state");
            (0..USERS.len()).map(|at| state.get(&slot(at)).cloned()).collect()
        }
        Some(heads) => {
            let state = dag.state_at(heads).expect("the state at heads we hold");
            (0..USERS.len()).map(|at| state.get(&slot(at)).cloned()).collect()
        }
    };
    let leaf = |dag: &mut RoomDag, at: usize, id: &OwnedEventId| {
        let pdu = dag.get(id).ok()??;
        let content: Value = serde_json::from_str(pdu.content.get()).ok()?;
        (pdu.sender == USERS[at]).then(|| content.get("leaf")?.as_u64())?.map(|k| k as u8)
    };
    ids.iter().enumerate().filter_map(|(at, id)| Some((at, leaf(dag, at, id.as_ref()?)?))).collect()
}

/// The users with one of `memberships` in the room's current state
/// (`photon::members`), or in the state at `heads`.
fn users(
    dag: &mut RoomDag,
    heads: Option<&[OwnedEventId]>,
    memberships: &[MembershipState],
) -> BTreeSet<usize> {
    let found = match heads {
        None => members(dag, memberships),
        Some(heads) => {
            let state = dag.state_at(heads).expect("the state at heads we hold");
            identity::member_users_in(dag, &state, memberships)
        }
    };
    let found = found.expect("the members");
    (0..USERS.len()).filter(|at| found.iter().any(|u| u.as_str() == USERS[*at])).collect()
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

/// What a replica shows: what the properties read, and what tells two
/// replicas apart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct View {
    held: BTreeMap<OwnedEventId, Held>,
    state: BTreeMap<(String, String), OwnedEventId>,
    /// The joined and invited, and the joined, in the current state.
    wanted: BTreeSet<usize>,
    joined: BTreeSet<usize>,
    /// The leaf keys the current state names.
    named: BTreeMap<usize, u8>,
    /// Whether the replica has state of its own to seal.
    unsealed: bool,
    /// Whether we hold the commit of the base of every commit we hold (a
    /// ticket tells a joiner of an epoch whose commit may not have reached
    /// it, nor those it reaches next).
    rooted: bool,
    /// Whether we hold a commit we cannot follow: built on an epoch we do
    /// not hold (we came in by a ticket since), and opening one that no
    /// commit we followed resolves. A branch out of our sight.
    cut_off: bool,
    /// The epochs held, without the times.
    epochs: Option<String>,
    /// The winner, and at the heads its commit cites: the joined and
    /// invited, and those who left or are banned.
    winner: Option<(u8, BTreeSet<usize>, BTreeSet<usize>)>,
}

#[derive(Clone)]
struct Replica {
    me: usize,
    dag: RoomDag,
    /// The group, if we hold it.
    held: Option<Epochs>,
    /// Steps of the script taken.
    done: usize,
    /// The leaf key our device holds (as the script has moved it).
    key: u8,
    /// The seal in force.
    seal: Vec<OwnedEventId>,
    /// Batched: a commit has arrived since we last looked.
    behind: bool,
    view: View,
    fault: Option<String>,
}

impl Replica {
    fn key(&self) -> (usize, &Vec<OwnedEventId>, bool, &View, &Option<String>) {
        (self.done, &self.seal, self.behind, &self.view, &self.fault)
    }

    fn look(
        &mut self,
        commits: &Commits,
        sent: &BTreeMap<OwnedEventId, Pdu>,
        genesis: &[OwnedEventId],
    ) {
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
        self.view.wanted = users(&mut self.dag, None, WANTED);
        self.view.joined = users(&mut self.dag, None, &[MembershipState::Join]);
        self.view.named = named(&mut self.dag, None);
        self.view.unsealed = self.dag.has_unsealed_by(&user(self.me));
        let holds = |epoch: u8| {
            epoch == 100
                || commits.iter().any(|(id, c)| c.epoch == epoch && self.view.held.contains_key(id))
        };
        let held = commits.iter().filter(|(id, _)| self.view.held.contains_key(*id));
        self.view.rooted = held.clone().all(|(_, c)| holds(c.base));
        self.view.cut_off = self.held.as_ref().is_some_and(|h| {
            let held = commits.iter().filter(|(id, _)| self.view.held.contains_key(*id));
            let resolved: BTreeSet<u8> = held
                .clone()
                .filter(|(id, _)| h.was_applied(id))
                .flat_map(|(_, c)| c.resolves.clone())
                .collect();
            held.clone().any(|(id, c)| {
                !h.was_applied(id)
                    && !h.holds(&ep(c.base))
                    && !h.knows(&ep(c.epoch))
                    && !resolved.contains(&c.epoch)
            })
        });
        self.view.epochs = self.held.as_ref().map(|h| {
            let past: Vec<_> = h.past.iter().map(|(e, _)| e).collect();
            let tainted: Vec<_> = h.tainted.iter().map(|(e, _)| e).collect();
            let refused: Vec<_> = h.refused.iter().map(|r| (&r.event_id, &r.epoch)).collect();
            let extremities = (&h.current, &h.siblings, past, tainted, refused);
            format!(
                "{:?}",
                (extremities, &h.applied, &h.parents, &h.opened, &h.external, &h.resolved)
            )
        });
        let winner = self.held.as_ref().map(|h| h.winner().0[0]);
        self.view.winner = winner.map(|winner| {
            let cited = commits.iter().find(|(_, c)| c.epoch == winner);
            let heads = cited.map_or(genesis, |(id, _)| &sent[id].prev_state_events);
            let out = [MembershipState::Leave, MembershipState::Ban];
            (
                winner,
                users(&mut self.dag, Some(heads), WANTED),
                users(&mut self.dag, Some(heads), &out),
            )
        });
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
    }

    /// `Photon::reseal` (`member.rs`): the seal is the state heads of the
    /// commit that seals the winner.
    fn reseal(&mut self) {
        let Some(held) = &self.held else { return };
        let Some(commit) = held.sealed_by(held.winner()).cloned() else { return };
        let Ok(Some(heads)) = self.dag.get(&commit).map(|p| p.map(|p| p.prev_state_events.clone()))
        else {
            return;
        };
        self.adopt(&heads);
    }

    /// `Photon::catch_up` (`member.rs`): apply the commits of the DAG whose
    /// base we held when we looked and which we had not applied, in
    /// canonical order, soft-failed ones too, then move the seal. Whether
    /// any was applied.
    fn catch_up(&mut self, commits: &Commits) -> bool {
        let Some(held) = self.held.clone() else { return false };
        let pdus: Vec<Pdu> = match self.dag.all_events() {
            Ok(pdus) => pdus.into_iter().cloned().collect(),
            Err(e) => {
                self.fault = Some(format!("all_events: {e}"));
                return false;
            }
        };
        let mut applied = false;
        for pdu in pdus.iter().filter(|p| p.event_type == COMMIT_TYPE && !p.rejected) {
            let commit = &commits[&pdu.event_id];
            if held.holds(&ep(commit.base)) && !held.was_applied(&pdu.event_id) {
                applied |= self.apply_commit(pdu, commit, commits);
            }
        }
        self.reseal();
        applied
    }

    /// `Photon::apply_commit` (`member.rs`), without the group: judge the
    /// commit on the room as we hold it now and as its committer cited it,
    /// and move our epochs. Whether it is applied now.
    fn apply_commit(&mut self, pdu: &Pdu, commit: &Commit, commits: &Commits) -> bool {
        let me = self.me;
        // member.rs:396 (`wanted_devices`, arbiter.rs:699): our current state.
        let wanted = users(&mut self.dag, None, WANTED);
        // member.rs:471-487: the state at the commit's heads.
        let seen = users(&mut self.dag, Some(&pdu.prev_state_events), WANTED);
        // member.rs:471-487: and the leaf keys named there.
        let named = named(&mut self.dag, Some(&pdu.prev_state_events));
        // member.rs (`behind_heads`): what the commit's heads stand on, and
        // (`sealed(group)`) the heads its base was sealed at.
        let behind = self.dag.state_ancestors(&pdu.prev_state_events).expect("heads we hold");
        let base_seal = self
            .held
            .as_ref()
            .and_then(|held| held.sealed_by(&ep(commit.base)).cloned())
            .and_then(|id| Some(self.dag.get(&id).ok()??.prev_state_events.clone()));
        let Some(held) = &mut self.held else { return false };
        let (base, new, author) = (ep(commit.base), ep(commit.epoch), user(commit.author));
        // `Mls::apply`, mod.rs:1122.
        if !held.holds(&base) || held.was_applied(&pdu.event_id) {
            return false;
        }
        let group = leaves(commits, commit.base);
        let was = keys(commits, commit.base);
        let follows = |at: usize, key: u8| key >= named.get(&at).copied().unwrap_or(0);
        // member.rs (`base_taint`).
        let base_taint = held.taint_of(&base);
        let facts = CommitFacts {
            // member.rs:513.
            tainted_base: held.is_tainted(&base),
            unmendable_base: base_taint.fixed,
            lost: base_taint
                .lost
                .iter()
                .filter(|lost| wanted.iter().any(|at| device(*at) == **lost))
                .cloned()
                .collect(),
            // member.rs (`unseals`): the seal a member's commit sets stands
            // on the one its base had.
            unseals: !commit.external
                && base_seal.is_some_and(|seal| !seal.iter().all(|head| behind.contains(head))),
            // member.rs:544.
            external: commit.external,
            // member.rs:549-554 (a member's leaf at the base), 576-587 (an
            // external commit's own), 637 (and its event is not soft-failed).
            bound: wanted.contains(&commit.author)
                && (commit.external || group.contains(&commit.author))
                && !pdu.soft_failed,
            // member.rs:543.
            signer: Some(device(commit.author)),
            // member.rs:646-657.
            leaves: group
                .iter()
                .map(|at| LeafFacts {
                    index: *at as u32,
                    device: Some(device(*at)),
                    kept: wanted.contains(at) && seen.contains(at),
                    wanted: wanted.contains(at),
                    behind: !follows(*at, key(&was, *at)),
                })
                .collect(),
            // member.rs:658-669.
            adds: commit
                .adds
                .iter()
                .map(|at| AddFacts {
                    device: Some(device(*at)),
                    wanted: wanted.contains(at) && follows(*at, key(&commit.keys, *at)),
                })
                .collect(),
            // member.rs:670-673.
            removes: commit.removes.iter().map(|at| *at as u32).collect(),
            // member.rs:598: the leaf it leaves its signer with is one the
            // leaf it had gives way to.
            usurps: group.contains(&commit.author)
                && key(&commit.keys, commit.author) < key(&was, commit.author),
            // member.rs:640: a leaf new to the group follows the one named.
            strays: !group.contains(&commit.author)
                && !follows(commit.author, key(&commit.keys, commit.author)),
            // member.rs:613 (`unadmitted`), 628 (`uninspected`): not
            // modelled.
            ..CommitFacts::default()
        };
        let refusal = judge(&facts);
        let refused = refusal.is_some();
        // A commit that removes us gives us no secret of its epoch: it
        // opens none here (`starts` is `None`, and `Mls::at` sees the
        // epoch unmoved).
        if !commit.leaves.contains(&me) {
            if refused {
                // member.rs:723-737: remembered, and tried again.
                held.note_refused(&pdu.event_id, &name(commit.epoch), &author, None);
                return false;
            }
            // member.rs:721, 751-779.
            held.note_applied(&pdu.event_id);
            match wanted.contains(&me) {
                // member.rs:776: that branch and those the commit resolved.
                true => {
                    for epoch in std::iter::once(base).chain(commit.resolves.iter().map(|e| ep(*e)))
                    {
                        self.leave_branch(&epoch);
                    }
                }
                false => self.held = None,
            }
            return true;
        }
        // Merged either way, tainted if refused: member.rs:698-700,
        // `Mls::at` mod.rs:1193.
        let resolves: Vec<_> = commit.resolves.iter().map(|e| ep(*e)).collect();
        let id = &pdu.event_id;
        held.advance(
            &base,
            &resolves,
            new.clone(),
            &author,
            &name(commit.epoch),
            Some(id),
            refused,
        );
        // member.rs (`note_taint`).
        if let Some(reason) = refusal {
            held.note_taint(new.clone(), Taint::after(&base_taint, &facts, reason));
        }
        // member.rs:708.
        if commit.external {
            held.note_external(new.clone());
        }
        // member.rs:721, 725.
        held.note_applied(id);
        // member.rs:736.
        if refused {
            held.note_refused(id, &name(commit.epoch), &author, Some(new));
        }
        true
    }

    /// `Mls::leave_branch`: a commit on `base` removed us, and the room
    /// wants us still.
    fn leave_branch(&mut self, base: &DmlsEpoch) {
        let Some(held) = &mut self.held else { return };
        if held.current == *base {
            match held.siblings.pop() {
                Some(next) => {
                    let old = std::mem::replace(&mut held.current, next);
                    held.past.push((old, 0));
                }
                None => self.held = None,
            }
        } else if let Some(at) = held.siblings.iter().position(|s| s == base) {
            let gone = held.siblings.remove(at);
            held.past.push((gone, 0));
        }
    }

    /// `Photon::join_group` (`member.rs`:160-253), for the Welcome of a
    /// commit that adds us: taken if the room as we hold it wants every
    /// leaf of its group and its committer.
    fn welcome(&mut self, id: &OwnedEventId, commit: &Commit) {
        let wanted = users(&mut self.dag, None, WANTED);
        let named = named(&mut self.dag, None);
        // member.rs:202, 208; `Wanted::accepts_in_tree`: and no leaf behind
        // the key our state names for it.
        if !commit.leaves.is_subset(&wanted)
            || !wanted.contains(&commit.author)
            || named.iter().any(|(at, k)| commit.leaves.contains(at) && key(&commit.keys, *at) < *k)
        {
            return;
        }
        let (base, new, author) = (ep(commit.base), ep(commit.epoch), user(commit.author));
        let resolves: Vec<_> = commit.resolves.iter().map(|e| ep(*e)).collect();
        match &mut self.held {
            // member.rs:229-245, `Mls::track_sibling`.
            Some(held) if !held.holds(&new) => {
                let resolves = held.welcomed_over(&resolves, &user(self.me));
                held.advance(&base, &resolves, new, &author, &name(commit.epoch), Some(id), false);
            }
            Some(_) => {}
            // member.rs:247-248, `Mls::track`.
            None => self.held = Some(Epochs::new(new, &author, &name(commit.epoch), Some(id))),
        }
    }

    /// What a reconcile would commit, as `Photon::reconcile_as` decides
    /// (`arbiter.rs`:791-930) without its delays: the base, whom to add and
    /// to remove, and whether there is a reason to commit at all.
    fn plan(
        &mut self,
        commits: &Commits,
        disputed: bool,
    ) -> Option<(DmlsEpoch, Vec<usize>, Vec<usize>, bool)> {
        let me = self.me;
        // arbiter.rs:791.
        let wanted = users(&mut self.dag, None, WANTED);
        let held = self.held.as_ref()?;
        // arbiter.rs:793.
        let base = held.winner().clone();
        // arbiter.rs:841-868.
        let standing: Vec<(u32, Standing)> = leaves(commits, base.0[0])
            .into_iter()
            .filter(|at| *at != me)
            .map(|at| match wanted.contains(&at) {
                true => (at as u32, Standing::Bound(device(at))),
                false => (at as u32, Standing::Unwanted),
            })
            .collect();
        let devices: Vec<LeafDevice> = wanted.iter().map(|at| device(*at)).collect();
        // arbiter.rs:882.
        let changes = difference(&standing, devices.iter(), &device(me));
        let forked = !held.siblings.is_empty() || disputed;
        // arbiter.rs:871, 898: for a fork, a leaf behind the key our state
        // names for its user is put back under it (G8), by a KeyPackage of
        // theirs.
        let (group, was) = (leaves(commits, base.0[0]), keys(commits, base.0[0]));
        let named = named(&mut self.dag, None);
        let stale = |at: &usize| {
            forked
                && *at != me
                && group.contains(at)
                && wanted.contains(at)
                && named.get(at).is_some_and(|k| key(&was, *at) < *k)
        };
        // arbiter.rs:895: a device adds itself, so nobody adds anybody but
        // for a fork.
        let adds: Vec<usize> = wanted
            .iter()
            .copied()
            .filter(|at| forked && changes.missing.contains(&device(*at)) || stale(at))
            .collect();
        let mut removes: Vec<usize> = changes.removals.iter().map(|at| *at as usize).collect();
        removes.extend(group.iter().copied().filter(|at| stale(at)));
        // arbiter.rs:822: our own leaf is under a key ours has moved on from.
        let behind = group.contains(&me) && key(&was, me) != self.key;
        // arbiter.rs:909, 930.
        let reason = !adds.is_empty()
            || !removes.is_empty()
            || forked
            || behind
            || self.dag.has_unsealed_by(&user(me));
        Some((base, adds, removes, reason))
    }
}

#[derive(Clone)]
struct World {
    replicas: Vec<Replica>,
    /// Every event sent, commits among them.
    sent: BTreeMap<OwnedEventId, Pdu>,
    commits: Commits,
    /// The heads the room was sealed at when it was made.
    genesis: Vec<OwnedEventId>,
}

impl World {
    fn key(&self) -> impl Hash + PartialEq + '_ {
        (
            self.replicas.iter().map(Replica::key).collect::<Vec<_>>(),
            self.sent.keys().collect::<Vec<_>>(),
        )
    }

    fn leaves(&self, epoch: u8) -> BTreeSet<usize> {
        leaves(&self.commits, epoch)
    }

    fn look(&mut self, at: usize) {
        self.replicas[at].look(&self.commits, &self.sent, &self.genesis);
    }

    /// Send an event built on what `me` holds, if its own DAG accepts it.
    fn send(
        &mut self,
        me: usize,
        event_type: &str,
        state_key: Option<&str>,
        content: Value,
        ts: u64,
    ) -> Option<OwnedEventId> {
        let r = &mut self.replicas[me];
        let pdu = build(&r.dag, USERS[me], event_type, state_key, content, ts);
        let mut dag = r.dag.clone();
        if !matches!(dag.accept(pdu.clone()), Ok(Verdict::Accepted)) {
            return None;
        }
        r.dag = dag;
        r.view.held.insert(pdu.event_id.clone(), Held::Counts);
        let id = pdu.event_id.clone();
        self.sent.insert(id.clone(), pdu);
        Some(id)
    }

    /// Author a commit's event into `me`'s DAG.
    fn author(&mut self, me: usize, commit: Commit) -> Option<OwnedEventId> {
        let content = json!({
            "epoch": commit.epoch,
            "base": commit.base,
            "resolves": commit.resolves,
            "leaves": commit.leaves,
            "keys": commit.keys,
            "external": commit.external,
        });
        let id = self.send(me, COMMIT_TYPE, None, content, 60)?;
        self.commits.insert(id.clone(), commit);
        Some(id)
    }

    /// The id of the next epoch: below every other, or above.
    fn fresh(&self, low: bool) -> u8 {
        let ids = self.commits.values().map(|c| c.epoch);
        match low {
            true => ids.min().unwrap_or(100).min(100) - 1,
            false => ids.max().unwrap_or(100).max(100) + 1,
        }
    }

    /// `Photon::reconcile_as` and `commit` (`arbiter.rs`): make the
    /// winner's leaves what our room state wants, resolving every other
    /// extremity and every commit we refused. `always`: even with no
    /// reason to.
    fn commit(
        &mut self,
        me: usize,
        low: bool,
        always: bool,
        mends_refusals: bool,
        no_packages: bool,
    ) -> Option<OwnedEventId> {
        let r = &mut self.replicas[me];
        // arbiter.rs:787.
        r.catch_up(&self.commits);
        // hadron.rs: `maybe_mend_refusal`: a member the room wants is on an
        // epoch we refused (a heads exchange tells us so): a fork, to us.
        let disputed = mends_refusals && {
            let wanted = users(&mut r.dag, None, WANTED);
            let mine = r.held.clone();
            self.replicas.iter().any(|o| {
                let theirs =
                    o.held.iter().flat_map(|h| std::iter::once(&h.current).chain(&h.siblings));
                o.me != me
                    && wanted.contains(&o.me)
                    && mine.as_ref().is_some_and(|h| {
                        theirs
                            .clone()
                            .any(|e| h.refused.iter().any(|r| r.epoch.as_ref() == Some(e)))
                    })
            })
        };
        let r = &mut self.replicas[me];
        let (base, mut adds, removes, reason) = r.plan(&self.commits, disputed)?;
        // arbiter.rs:1016: whoever has no package is not added (a leaf
        // behind the state goes all the same).
        if no_packages {
            adds.clear();
        }
        if !(always || reason) {
            return None;
        }
        // arbiter.rs:1336, every refusal old enough.
        let (resolves, _) = r.held.as_ref()?.resolved_from(&base, u64::MAX);
        let mut group = self.leaves(base.0[0]);
        group.retain(|at| !removes.contains(at));
        group.extend(&adds);
        // A leaf added is under the key its user holds (their KeyPackage),
        // and ours under the key we hold (arbiter.rs:1380).
        let mut keys = keys(&self.commits, base.0[0]);
        for at in adds.iter().chain(group.contains(&me).then_some(&me)) {
            keys.insert(*at, self.replicas[*at].key);
        }
        keys.retain(|at, k| group.contains(at) && *k > 0);
        let epoch = self.fresh(low);
        let commit = Commit {
            epoch,
            base: base.0[0],
            resolves: resolves.iter().map(|e| e.0[0]).collect(),
            author: me,
            external: false,
            adds,
            removes,
            leaves: group,
            keys,
        };
        let id = self.author(me, commit)?;
        let r = &mut self.replicas[me];
        let held = r.held.as_mut()?;
        // arbiter.rs:1517, 1536-1548, 1575.
        held.note_applied(&id);
        held.advance(&base, &resolves, ep(epoch), &user(me), &name(epoch), Some(&id), false);
        r.reseal();
        Some(id)
    }

    /// `Photon::ticket` and `external_commit_with` (`hadron.rs`): `me`
    /// adds itself on the epoch `giver` takes for the winner, replacing
    /// its own leaf if it has one there, and gives up any group it held.
    fn external(&mut self, me: usize, giver: usize, low: bool) -> Option<OwnedEventId> {
        // hadron.rs:246-265.
        let from = self.replicas[giver].held.as_ref()?;
        let base = from.winner().clone();
        let (ticket, sealed_by) = (from.name_of(&base)?.to_owned(), from.sealed_by(&base).cloned());
        let mut group = self.leaves(base.0[0]);
        let removes: Vec<usize> = group.iter().copied().filter(|at| *at == me).collect();
        group.insert(me);
        let mut keys = keys(&self.commits, base.0[0]);
        keys.insert(me, self.replicas[me].key);
        keys.retain(|_, k| *k > 0);
        // hadron.rs:488: no leaf the room as we hold it does not want, nor
        // behind the key it names (`Wanted::accepts_in_tree`).
        let named = named(&mut self.replicas[me].dag, None);
        if !group.is_subset(&users(&mut self.replicas[me].dag, None, WANTED))
            || named.iter().any(|(at, k)| group.contains(at) && key(&keys, *at) < *k)
        {
            return None;
        }
        let epoch = self.fresh(low);
        let commit = Commit {
            epoch,
            base: base.0[0],
            resolves: Vec::new(),
            author: me,
            external: true,
            adds: Vec::new(),
            removes,
            leaves: group,
            keys,
        };
        let id = self.author(me, commit)?;
        let new = ep(epoch);
        // hadron.rs:500-512.
        let mut held = Epochs::new(new.clone(), &user(me), &name(epoch), None);
        held.note_external(new.clone());
        held.parents.push((new.clone(), base.clone()));
        held.started.push((base.clone(), user(me), ticket));
        if let Some(sealed_by) = sealed_by {
            held.opened.push((base, sealed_by));
        }
        // hadron.rs:557-571.
        held.note_applied(&id);
        held.opened.push((new, id.clone()));
        let r = &mut self.replicas[me];
        r.held = Some(held);
        r.reseal();
        Some(id)
    }

    /// An event reaches a member. A commit that adds the member comes with
    /// its Welcome; any commit is followed at once (`on_accepted`), or,
    /// `batched`, when the member next looks.
    fn deliver(&mut self, at: usize, id: &OwnedEventId, batched: bool) {
        let r = &mut self.replicas[at];
        if let Err(e) = r.dag.accept(self.sent[id].clone()) {
            return r.fault = Some(format!("accept: {e}"));
        }
        r.view.held.insert(id.clone(), Held::Counts);
        let Some(commit) = self.commits.get(id) else { return };
        if commit.adds.contains(&at) {
            r.welcome(id, commit);
        }
        match batched {
            true => r.behind = true,
            // Until nothing more applies: `catch_up` looks once, and what
            // schedules it again (`retry_future_later`, the next
            // reconcile) is not modelled.
            false => while r.catch_up(&self.commits) {},
        }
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
            let (id, by) = (&pdu.event_id, &pdu.sender);
            match self.commits.get(id) {
                Some(commit) => writeln!(f, "  {id} = {commit:?} on {:?}", pdu.prev_state_events)?,
                None => writeln!(
                    f,
                    "  {id} = {} {:?} {} by {by} on {:?}",
                    pdu.event_type,
                    pdu.state_key,
                    pdu.content.get(),
                    pdu.prev_state_events
                )?,
            }
        }
        for r in &self.replicas {
            writeln!(f, "  {}: seal {:?} fault {:?}", USERS[r.me], r.seal, r.fault)?;
            writeln!(f, "    wanted {:?} joined {:?}", r.view.wanted, r.view.joined)?;
            if let (Some(h), Some((winner, seen, out))) = (&r.held, &r.view.winner) {
                let tainted: Vec<_> = h.tainted.iter().map(|(e, _)| e.0[0]).collect();
                writeln!(
                    f,
                    "    current {} siblings {:?} tainted {tainted:?}",
                    h.current.0[0],
                    h.siblings.iter().map(|e| e.0[0]).collect::<Vec<_>>(),
                )?;
                writeln!(
                    f,
                    "    winner {winner} leaves {:?} keys {:?} named {:?}, whose commit saw in {seen:?} out {out:?}",
                    self.leaves(*winner),
                    keys(&self.commits, *winner),
                    r.view.named,
                )?;
            }
            let held = r.view.held.iter().filter(|(_, held)| **held != Held::Counts);
            writeln!(
                f,
                "    holds {} events, but for {:?}",
                r.view.held.len(),
                held.collect::<Vec<_>>()
            )?;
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
    /// Batched: the member follows the commits that have arrived.
    CatchUp(usize),
}

/// A scenario: one script per member, which side of the others a new
/// epoch's id falls (so which branch of a fork wins), whether members
/// follow commits as they arrive or in batches, and what must hold, and
/// be seen somewhere, besides the model's own properties. `only`: the one
/// property to check, when looking for the first state it fails in.
#[derive(Clone)]
struct Room {
    scripts: Vec<Vec<Op>>,
    low: bool,
    batched: bool,
    /// A member whose device is gone once its script is done: it still
    /// receives, and commits no more.
    away: Option<usize>,
    /// A member who sees a member the room wants on an epoch it refused
    /// mends as for a fork (`hadron.rs: maybe_mend_refusal`), and a
    /// device asks for a ticket again when the room builds on the epoch
    /// its ticket was for (`stranded`, `Epochs::joined_from`). Off: the
    /// code as it was.
    mends_refusals: bool,
    /// Nobody has a KeyPackage to be added by.
    no_packages: bool,
    holds: fn(&World) -> bool,
    sees: fn(&World) -> bool,
    only: Option<&'static str>,
}

fn room<const N: usize>(scripts: [Vec<Op>; N]) -> Room {
    Room {
        scripts: scripts.into(),
        low: false,
        batched: false,
        away: None,
        mends_refusals: true,
        no_packages: false,
        holds: |_| true,
        sees: |_| true,
        only: None,
    }
}

impl Room {
    /// Every script is done and everything sent has reached everyone.
    fn terminal(&self, world: &World) -> bool {
        world.replicas.iter().zip(&self.scripts).all(|(r, script)| {
            r.done == script.len() && !r.behind && r.view.held.len() == world.sent.len()
        })
    }

    /// The last rounds: members reconcile in order until none has
    /// anything to commit, whoever is joined without the group adds
    /// itself on a member's ticket, and everything reaches everyone. Then
    /// every joined replica's winner has the leaves its room wants.
    fn follows(&self, world: &World) -> Result<(), String> {
        let mut world = world.clone();
        let all = 0..world.replicas.len();
        for _ in 0..8 {
            for at in all.clone() {
                while world.replicas[at].catch_up(&world.commits) {}
            }
            let joined = |world: &mut World, at: usize| {
                users(&mut world.replicas[at].dag, None, &[MembershipState::Join]).contains(&at)
            };
            let here = all.clone().filter(|at| Some(*at) != self.away);
            let mends = self.mends_refusals;
            let sent = here
                .clone()
                .find_map(|at| world.commit(at, self.low, false, mends, self.no_packages))
                .or_else(|| {
                    let giver = all.clone().find(|at| world.replicas[*at].held.is_some())?;
                    // hadron.rs: `maybe_ask_group`: joined with no group, or
                    // with a group the giver's is out of reach of (`stranded`,
                    // without the epoch numbers): we hold none of its
                    // extremities, and each was opened by a commit we hold,
                    // built on an epoch we never knew.
                    let theirs = world.replicas[giver].held.clone()?;
                    let stranded = |world: &World, at: usize| {
                        let r = &world.replicas[at];
                        r.held.as_ref().is_none_or(|h| {
                            std::iter::once(&theirs.current).chain(&theirs.siblings).all(|e| {
                                let opened = world.commits.iter().find(|(_, c)| ep(c.epoch) == *e);
                                !h.holds(e)
                                    && opened.is_some_and(|(id, c)| {
                                        let base = ep(c.base);
                                        // Or the epoch our ticket was for,
                                        // which we never held.
                                        let ticket = mends
                                            && h.external.iter().any(|x| {
                                                h.author_of(x).as_ref() == Some(&user(at))
                                                    && h.parents
                                                        .contains(&(x.clone(), base.clone()))
                                            });
                                        r.view.held.contains_key(id) && (!h.knows(&base) || ticket)
                                    })
                            })
                        })
                    };
                    here.clone().find_map(|at| {
                        let out = stranded(&world, at) && joined(&mut world, at);
                        out.then(|| world.external(at, giver, self.low)).flatten()
                    })
                });
            let Some(id) = sent else {
                for at in all.clone() {
                    world.look(at);
                }
                // Whoever is away may have lost its leaf, and is not there
                // to add itself again.
                let away = |at: &usize| Some(*at) == self.away;
                let there = world.replicas.iter().filter(|r| !away(&r.me) || r.held.is_some());
                for r in there.filter(|r| r.view.joined.contains(&r.me)) {
                    let who = USERS[r.me];
                    let Some((winner, ..)) = &r.view.winner else {
                        return Err(format!("{who} is joined and holds no group\n{world:?}"));
                    };
                    let leaves = world.leaves(*winner);
                    let lacks = r.view.joined.iter().any(|at| !leaves.contains(at) && !away(at));
                    if lacks || !leaves.is_subset(&r.view.wanted) {
                        return Err(format!(
                            "{who} has leaves {leaves:?} where the room has {:?} joined\n{world:?}",
                            r.view.joined
                        ));
                    }
                    let (keys, named) = (keys(&world.commits, *winner), &r.view.named);
                    let behind =
                        |(at, k): &(&usize, &u8)| leaves.contains(at) && key(&keys, **at) < **k;
                    if let Some((at, k)) = named.iter().find(behind) {
                        return Err(format!(
                            "{who} has {}'s leaf behind key {k}, which the room names\n{world:?}",
                            USERS[*at]
                        ));
                    }
                }
                return Ok(());
            };
            let author = world.sent[&id].sender.clone();
            for at in all.clone().filter(|at| USERS[*at] != author.as_str()) {
                world.deliver(at, &id, false);
            }
        }
        Err(format!("members still commit after eight rounds\n{world:?}"))
    }
}

fn ts(n: u64) -> MilliSecondsSinceUnixEpoch {
    MilliSecondsSinceUnixEpoch(UInt::new(1_700_000_000_000 + n).unwrap())
}

fn build(
    dag: &RoomDag,
    sender: &str,
    event_type: &str,
    state_key: Option<&str>,
    content: Value,
    n: u64,
) -> Pdu {
    Pdu::from_wire(PduWire {
        event_type: event_type.into(),
        content: serde_json::value::to_raw_value(&content).unwrap(),
        state_key: state_key.map(str::to_owned),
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
/// at the power levels that say so (as `tests/photon_model.rs` makes it).
/// Dave, if he has a script, is not a member, and holds the room all the
/// same.
fn genesis() -> (RoomDag, Vec<OwnedEventId>) {
    let (alice, bob, charlie) = (USERS[ALICE], USERS[BOB], USERS[CHARLIE]);
    let create = Pdu::from_wire(PduWire {
        event_type: "m.room.create".into(),
        content: serde_json::value::to_raw_value(&json!({"room_version": "12"})).unwrap(),
        state_key: Some(String::new()),
        sender: user(ALICE),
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
        let pdu = build(dag, sender, event_type, Some(state_key), content, n);
        assert_eq!(dag.accept(pdu.clone()).unwrap(), Verdict::Accepted);
        pdu.event_id
    };
    send(&mut dag, alice, "m.room.member", alice, json!({"membership": "join"}));
    send(&mut dag, alice, "m.room.power_levels", "", json!({"invite": 50}));
    send(&mut dag, alice, "m.room.join_rules", "", json!({"join_rule": "invite"}));
    for user in [bob, charlie] {
        send(&mut dag, alice, "m.room.member", user, json!({"membership": "invite"}));
        send(&mut dag, user, "m.room.member", user, json!({"membership": "join"}));
    }
    let levels = json!({"users": {bob: 100, charlie: 50}});
    let seal = vec![send(&mut dag, alice, "m.room.power_levels", "", levels)];
    assert!(dag.move_seal(seal.clone()).unwrap().is_none());
    (dag, seal)
}

impl Model for Room {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        let (dag, seal) = genesis();
        // Epoch 100 is genesis, so that ids fall either side of it.
        let replicas = (0..self.scripts.len()).map(|me| Replica {
            me,
            dag: dag.clone(),
            held: (me != DAVE).then(|| Epochs::new(ep(100), &user(ALICE), "g", None)),
            done: 0,
            key: 0,
            seal: seal.clone(),
            behind: false,
            view: View::default(),
            fault: None,
        });
        let mut world = World {
            replicas: replicas.collect(),
            sent: BTreeMap::new(),
            commits: Commits::new(),
            genesis: seal,
        };
        (0..world.replicas.len()).for_each(|at| world.look(at));
        vec![world]
    }

    fn actions(&self, world: &World, actions: &mut Vec<Action>) {
        for (at, r) in world.replicas.iter().enumerate() {
            if r.fault.is_some() {
                continue;
            }
            if r.done < self.scripts[at].len() {
                actions.push(Action::Act(at));
            }
            for (id, pdu) in &world.sent {
                let ready = pdu
                    .prev_events
                    .iter()
                    .chain(&pdu.prev_state_events)
                    .all(|p| !world.sent.contains_key(p) || r.view.held.contains_key(p));
                if ready && !r.view.held.contains_key(id) {
                    actions.push(Action::Deliver(at, id.clone()));
                }
            }
            if r.behind {
                actions.push(Action::CatchUp(at));
            }
        }
    }

    fn next_state(&self, last: &World, action: Action) -> Option<World> {
        let mut world = last.clone();
        let at = match action {
            Action::Act(at) => {
                let op = &self.scripts[at][world.replicas[at].done];
                world.replicas[at].done += 1;
                match op {
                    Op::State { event_type, state_key, content, ts } => {
                        world.send(at, event_type, Some(state_key), content.clone(), *ts)
                    }
                    Op::Commit => {
                        world.commit(at, self.low, true, self.mends_refusals, self.no_packages)
                    }
                    Op::External(giver) => world.external(at, *giver, self.low),
                    Op::Move(ts) => {
                        world.replicas[at].key += 1;
                        let content = json!({"membership": "join", "leaf": world.replicas[at].key});
                        world.send(at, "m.room.member", Some(USERS[at]), content, *ts)
                    }
                };
                at
            }
            Action::Deliver(at, id) => {
                world.deliver(at, &id, self.batched);
                at
            }
            Action::CatchUp(at) => {
                let r = &mut world.replicas[at];
                // Once more if anything was applied: a commit built on it
                // may be waiting.
                r.behind = r.catch_up(&world.commits);
                at
            }
        };
        world.look(at);
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        /// Whether `holds` of every replica that is joined by its own
        /// account and holds the group: of its winner's leaves, and of
        /// the view.
        fn winners(world: &World, holds: fn(&BTreeSet<usize>, &View) -> bool) -> bool {
            world.replicas.iter().filter(|r| r.view.joined.contains(&r.me)).all(|r| {
                let winner = r.view.winner.as_ref();
                winner.is_none_or(|(epoch, ..)| holds(&world.leaves(*epoch), &r.view))
            })
        }
        /// Whether two replicas with the same events under the same seal
        /// take the same winner. Unless `strict`, a replica that holds a
        /// refusal nothing has resolved yet is excepted.
        fn agree(world: &World, strict: bool) -> bool {
            let refusing =
                |r: &Replica| !strict && r.held.as_ref().is_some_and(|h| !h.refused.is_empty());
            world.replicas.iter().enumerate().all(|(at, a)| {
                world.replicas[at + 1..].iter().all(|b| {
                    let (Some((a_winner, ..)), Some((b_winner, ..))) =
                        (&a.view.winner, &b.view.winner)
                    else {
                        return true;
                    };
                    !a.view.joined.contains(&a.me)
                        || !b.view.joined.contains(&b.me)
                        || !a.view.rooted
                        || a.view.cut_off
                        || b.view.cut_off
                        || refusing(a)
                        || refusing(b)
                        || a.behind
                        || b.behind
                        || a.seal != b.seal
                        || !a.view.held.keys().eq(b.view.held.keys())
                        || a_winner == b_winner
                })
            })
        }
        let properties = vec![
            Property::always("no ghost under the seal", |_, world: &World| {
                winners(world, |leaves, view| {
                    view.winner.as_ref().is_some_and(|(_, seen, _)| leaves.is_subset(seen))
                })
            }),
            Property::always(RECORDED, |_, world: &World| {
                winners(world, |leaves, view| leaves.is_subset(&view.wanted))
            }),
            Property::always("removal sticks", |_, world: &World| {
                winners(world, |leaves, view| {
                    view.winner.as_ref().is_some_and(|(_, _, out)| leaves.is_disjoint(out))
                })
            }),
            Property::always("agreement", |_, world: &World| agree(world, false)),
            Property::always(JUDGED_ALIKE, |_, world: &World| agree(world, true)),
            Property::always("no faults", |_, world: &World| {
                world.replicas.iter().all(|r| r.fault.is_none())
            }),
            Property::always("the group follows the room", |room: &Room, world: &World| {
                !room.terminal(world) || room.follows(world).is_ok()
            }),
            Property::always("scenario", |room: &Room, world: &World| (room.holds)(world)),
            // That the scenario is not vacuous.
            Property::sometimes("every step takes effect", |room: &Room, world: &World| {
                world.sent.len() == room.scripts.iter().flatten().count()
            }),
            Property::sometimes(
                "the group follows the room, once",
                |room: &Room, world: &World| room.terminal(world) && room.follows(world).is_ok(),
            ),
            Property::sometimes("the scenario's own", |room: &Room, world: &World| {
                (room.sees)(world)
            }),
        ];
        properties.into_iter().filter(|p| self.only.is_none_or(|only| p.name == only)).collect()
    }
}

/// Explore the scenario breadth first, or, if `deep`, depth first; to the
/// end either way.
fn check(room: Room, deep: bool) {
    let threads = std::thread::available_parallelism().map_or(1, Into::into);
    let checker = room.checker().threads(threads);
    match deep {
        true => report(checker.spawn_dfs().join()),
        false => report(checker.spawn_bfs().join()),
    }
}

fn report(checker: impl Checker<Room>) {
    println!("{} states", checker.unique_state_count());
    let room = checker.model().clone();
    let found: Vec<_> = room
        .properties()
        .into_iter()
        .map(|property| (property.name, property.expectation, checker.discovery(property.name)))
        .map(|(name, expectation, path)| (name, expectation, path.is_some()))
        .collect();
    // Before the searches below: it holds every state it reached.
    drop(checker);
    let mut failed = Vec::new();
    for (name, expectation, found) in found {
        match (expectation, found) {
            (Expectation::Always, false) => println!("{name}: holds"),
            (Expectation::Always, true) if name == RECORDED || name == JUDGED_ALIKE => {
                println!("{name}: not always (recorded)")
            }
            (Expectation::Always, true) => {
                failed.push(name);
                // The checker keeps the last state a property failed in.
                // Checking that property alone, on one thread, it stops at
                // the first, which is the nearest.
                let alone = Room { only: Some(name), ..room.clone() };
                let path = alone.checker().spawn_bfs().join().discovery(name).expect("fails");
                println!("\n{name} fails after:");
                let last = path.last_state().clone();
                for action in path.into_actions() {
                    println!("  {action:?}");
                }
                println!("{last:?}");
                if room.terminal(&last)
                    && let Err(why) = room.follows(&last)
                {
                    println!("after the last rounds: {why}");
                }
            }
            (_, true) => {}
            (_, false) => {
                failed.push(name);
                println!("{name}: never");
            }
        }
    }
    assert!(failed.is_empty(), "fails: {failed:?}");
}

/// A kick and a re-invite cross: bob kicks charlie and commits, alice
/// invites him back and commits, and charlie joins again and adds himself
/// on alice's ticket.
///
/// Bob kicks charlie and commits, alice invites him back and commits on
/// top. Charlie, who has seen neither, joins and adds himself on alice's
/// ticket. Bob receives that join and the external commit before alice's
/// invite: the room as he holds it has charlie out, so the commit's event
/// is soft-failed, and stays so when the invite arrives. Bob refuses the commit
/// and holds its epoch tainted; alice and charlie are on it, and nobody
/// has a difference or a fork to commit for.
///
/// Bob, seeing alice on the epoch he refused, mends as for a fork, and
/// charlie, whose ticket's epoch bob built on, asks for a ticket again
/// (`hadron::test_a_kick_and_a_re_invite_that_cross_are_mended` on real
/// clients). Without that (`mends_refusals` off) bob stays where he is,
/// and *the group follows the room* fails.
#[test]
fn a_kick_and_a_re_invite_cross() {
    for mends_refusals in [true, false] {
        let mut room = room([
            vec![member(CHARLIE, "invite", 30), Op::Commit],
            vec![member(CHARLIE, "leave", 20), Op::Commit],
            vec![member(CHARLIE, "join", 40), Op::External(ALICE)],
        ]);
        // Charlie is out of the group somewhere, and back in it elsewhere.
        room.sees = |world| world.replicas[CHARLIE].held.is_none();
        room.mends_refusals = mends_refusals;
        match mends_refusals {
            true => check(room, false),
            false => {
                let failed = std::panic::catch_unwind(|| check(room, false));
                assert!(failed.is_err(), "bob is left behind without the remedy");
            }
        }
    }
}

/// A commit replayed late: alice invites dave, who joins and adds himself;
/// bob then kicks him and commits. Members follow commits in batches, so
/// one may apply dave's commit only after it holds his kick.
///
/// Alice follows dave's commit and then receives his kick; bob, who sent
/// the kick before dave's commit reached him, refuses it (its event is
/// soft-failed, and the room as he holds it now does not want dave) and
/// holds its epoch tainted. With the same events under the same seal
/// alice's winner has dave's leaf and bob's is the epoch before, until
/// alice's next commit removes it (*judged alike*, recorded; *agreement*
/// excepts a refusal not yet resolved). They come together again: the group follows the room in
/// every terminal state.
#[test]
fn a_commit_replayed_late_settles() {
    let mut room = room([
        vec![member(DAVE, "invite", 10)],
        vec![member(DAVE, "leave", 30), Op::Commit],
        vec![],
        vec![member(DAVE, "join", 20), Op::External(ALICE)],
    ]);
    room.batched = true;
    // Somebody refuses dave's commit.
    room.sees = |world| {
        world.replicas.iter().any(|r| r.held.as_ref().is_some_and(|h| !h.refused.is_empty()))
    };
    check(room, false);
}

/// A fork, one branch of which has seen a removal: bob kicks charlie and
/// commits, alice commits whether or not she has seen it, and bob commits
/// again. Either branch wins.
#[test]
fn a_fork_has_seen_a_removal_on_one_branch() {
    for low in [false, true] {
        let mut room = room([
            vec![Op::Commit],
            vec![member(CHARLIE, "leave", 20), Op::Commit, Op::Commit],
            vec![],
        ]);
        room.low = low;
        // Somebody who holds the kick takes the branch with charlie's leaf
        // for the winner.
        room.sees = |world| {
            world.replicas.iter().any(|r| {
                !r.view.wanted.contains(&CHARLIE)
                    && r.view
                        .winner
                        .as_ref()
                        .is_some_and(|(w, ..)| world.leaves(*w).contains(&CHARLIE))
                    && r.held.as_ref().is_some_and(|h| !h.siblings.is_empty())
            })
        };
        check(room, false);
    }
}

/// A user is kicked as he adds himself: alice invites dave, bob kicks him
/// and commits, and dave joins and adds himself without having seen it.
///
/// As the test above, without batches: alice follows dave's commit before
/// his kick reaches her, bob refuses it after. In every terminal state
/// dave has no leaf.
#[test]
fn a_joiner_kicked_as_he_adds_himself_settles() {
    let mut room = room([
        vec![member(DAVE, "invite", 10)],
        vec![member(DAVE, "leave", 20), Op::Commit],
        vec![],
        vec![member(DAVE, "join", 30), Op::External(ALICE)],
    ]);
    // Somebody refuses dave's commit, and somebody else follows it.
    room.sees = |world| {
        let refused = |r: &Replica| r.held.as_ref().is_some_and(|h| !h.refused.is_empty());
        world.replicas[..DAVE].iter().any(refused)
            && world.replicas[..DAVE].iter().any(|r| {
                r.view.winner.as_ref().is_some_and(|(w, ..)| world.leaves(*w).contains(&DAVE))
            })
    };
    check(room, false);
}

/// A fork takes a leaf back to a key its user left (G8): charlie moves his
/// leaf to a new key and commits, while bob's device adds itself again on
/// a ticket from before; alice commits whenever. Either branch wins.
/// Whoever mends the fork puts charlie's leaf back under the key the
/// room's state names, and everybody takes that commit: also where
/// charlie's device is gone by then, and cannot move the leaf itself.
/// Where he has no KeyPackage the leaf is removed all the same, and his
/// device, if it is there, adds itself again.
#[test]
fn a_fork_takes_a_leaf_back_to_a_key_its_user_left() {
    let cases = [false, true].into_iter().flat_map(|low| {
        [None, Some(CHARLIE)]
            .into_iter()
            .flat_map(move |away| [false, true].map(|no_packages| (low, away, no_packages)))
    });
    for (low, away, no_packages) in cases {
        println!("low {low}, away {away:?}, no packages {no_packages}");
        let mut room =
            room([vec![Op::Commit], vec![Op::External(ALICE)], vec![Op::Move(20), Op::Commit]]);
        (room.low, room.away, room.no_packages) = (low, away, no_packages);
        // Somebody whose state names charlie's new key takes a branch with
        // his leaf under the old one for the winner.
        room.sees = |world| {
            world.replicas.iter().any(|r| {
                r.view.named.contains_key(&CHARLIE)
                    && r.view.winner.as_ref().is_some_and(|(w, ..)| {
                        world.leaves(*w).contains(&CHARLIE)
                            && key(&keys(&world.commits, *w), CHARLIE) == 0
                    })
                    && r.held.as_ref().is_some_and(|h| !h.siblings.is_empty())
            })
        };
        check(room, false);
    }
}
