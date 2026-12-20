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

//! Bounded model checking of fork resolution (`docs/boson/DESIGN.md` §2.3,
//! §3) against the implementation: every member below holds a real
//! [`Epochs`].
//!
//! Members commit on the extremity they take for the winner, resolving the
//! others they hold; an honest arbiter rules the commits in whatever order
//! it hears of them; commits reach members in any order their events allow
//! (a commit after those its author had applied), and rulings in the
//! arbiter's order. Epoch ids fall either side of each other. Checked in every state
//! reached:
//!
//! - *agreement*: two members who applied the same commits and hold the
//!   same rulings have the same extremities and the same winner;
//! - *resolution*: a member who has applied every commit, the last of which
//!   was made by a member who had applied all the others, holds one
//!   extremity;
//! - *the ruled branch stands*: with every commit and ruling in hand, the
//!   winner is on the branch of the commit ruled first at each fork.
//!
//! With `replay`, a member also forgets the epochs that left its
//! extremities (as `Mls::retire` does in time), and a Welcome for a commit
//! it applied reaches it again (as `Mls::track_sibling` takes one; the
//! network can deliver a Welcome twice, and a fallback KeyPackage or a
//! sibling device's copy of a one-time one still opens it). Checked then:
//!
//! - *no going back*: no extremity of a member, and so no winner, is an
//!   epoch that a commit the member applied was built on or resolved.
//!
//! (The three above are not checked then: a member that has retired a
//! commit's base cannot apply it, so members who have seen the same
//! commits differ. Such a member comes back by a ticket.)
//!
//! This holds, by `Epochs::left` and the MLS epoch number (here an
//! epoch's depth) together; neither is enough alone. With `unguarded`
//! (the code as it was) it fails: see
//! `a_replayed_welcome_brings_back_an_epoch_left_behind`.
//!
//! With `joins`, a member also starts over by an external commit on a
//! ticket another member made (`Photon::ticket`,
//! `external_commit_with`): it gives up what it held and knows of the
//! epoch it built on only what the ticket says. Checked always:
//!
//! - *one seal*: two members who take the same epoch for the winner take
//!   the same commit for the room's seal (`Epochs::sealed_by`).
//!
//! Here the seal is [`Epochs::sealed_by`], the models' stand-in for what
//! the group's context holds (`sealed`): a member's commit sets it, an
//! external commit cannot, and a joiner takes it with the GroupInfo it
//! joins on (which is signed over it, so a ticket cannot name another).
//! (A ticket's unsigned fields are not in the model: a base epoch other
//! than the GroupInfo's makes a commit no member's group takes, and the
//! name is the joiner's word to the arbiter.)
//!
//! With `stale`, a ticket may be an old one, of an epoch its maker has
//! built on since: see
//! `a_join_on_an_old_ticket_wins_only_where_nothing_rules`.
//!
//! Not modelled: the MLS groups (a commit is its base, what it resolves and
//! the epoch it opens), refused and tainted commits, a dishonest arbiter,
//! witnessed leaf moves; whether the Welcome's tree
//! passes `Wanted::accepts` when it is replayed.

use std::{
    collections::BTreeSet,
    fmt,
    hash::{Hash, Hasher},
};

use super::DmlsEpoch;
use ruma::{OwnedEventId, OwnedUserId};
use stateright::{Checker, Model, Property};

use super::{Epochs, Ruled};

/// A commit sent: the epoch it opened, the one it was built on, those it
/// resolves, and the commits its author had applied.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Commit {
    epoch: u8,
    base: u8,
    resolves: Vec<u8>,
    author: usize,
    after: BTreeSet<usize>,
    /// An external commit: a join by a ticket.
    external: bool,
}

#[derive(Clone)]
struct Member {
    held: Epochs,
    applied: BTreeSet<usize>,
    /// How many of the arbiter's rulings are held, from the first.
    ruled: usize,
}

impl Member {
    fn extremities(&self) -> BTreeSet<&DmlsEpoch> {
        std::iter::once(&self.held.current).chain(&self.held.siblings).collect()
    }

    /// Everything the model's steps read or write, order included: all an
    /// [`Epochs`] holds but the times, which no step reads.
    fn key(&self) -> String {
        let h = &self.held;
        format!(
            "{:?}",
            (
                (&self.applied, self.ruled, &h.current, &h.siblings),
                h.past.iter().map(|(e, _)| e).collect::<Vec<_>>(),
                (&h.applied, &h.started, &h.parents, &h.opened),
                (&h.rulings, h.equivocated, h.waited, h.log_parked)
            )
        )
    }

    /// The extremities that a commit this member applied was built on or
    /// resolved: epochs it had left behind. (A commit whose base it did
    /// not hold when it came moved nothing, and is not counted.)
    fn left_behind(&self, commits: &[Commit]) -> Vec<&DmlsEpoch> {
        let left = |e: &DmlsEpoch| {
            self.applied.iter().any(|at| {
                let c = &commits[*at];
                self.held.started.iter().any(|(opened, _, _)| *opened == ep(c.epoch))
                    && (c.base == e.0[0] || c.resolves.contains(&e.0[0]))
            })
        };
        self.extremities().into_iter().filter(|e| left(e)).collect()
    }
}

#[derive(Clone)]
struct World {
    members: Vec<Member>,
    commits: Vec<Commit>,
    /// The arbiter's log: commits in the order it heard of them.
    log: Vec<usize>,
}

impl World {
    /// An epoch's MLS epoch number: how many commits from genesis.
    fn depth(&self, epoch: u8) -> usize {
        match self.commits.iter().find(|c| c.epoch == epoch) {
            Some(c) => 1 + self.depth(c.base),
            None => 0,
        }
    }

    fn key(&self) -> (Vec<String>, &Vec<Commit>, &Vec<usize>) {
        (self.members.iter().map(Member::key).collect(), &self.commits, &self.log)
    }

    /// The winner by the rule as the design states it, from everything
    /// there is to know: from genesis, at each fork take the child whose
    /// branch holds the commit ruled first (an unruled branch loses to a
    /// ruled one), then the lowest epoch id among the branches' tips.
    fn ruled_winner(&self) -> u8 {
        let children = |of: u8| self.commits.iter().filter(move |c| c.base == of);
        let resolved: BTreeSet<u8> = self.commits.iter().flat_map(|c| c.resolves.clone()).collect();
        // The tips under `of` that are extremities, and the first ruling on
        // the way to each.
        fn tips(
            world: &World,
            of: u8,
            first: usize,
            resolved: &BTreeSet<u8>,
            out: &mut Vec<(usize, u8)>,
        ) {
            let mut leaf = true;
            for (at, c) in world.commits.iter().enumerate().filter(|(_, c)| c.base == of) {
                leaf = false;
                let ruled = world.log.iter().position(|l| *l == at).unwrap_or(usize::MAX);
                tips(world, c.epoch, first.min(ruled), resolved, out);
            }
            if leaf && !resolved.contains(&of) {
                out.push((first, of));
            }
        }
        let mut at = 100;
        loop {
            let mut branches: Vec<(usize, u8)> = Vec::new();
            for child in children(at) {
                let index = self.commits.iter().position(|c| c == child).unwrap();
                let ruled = self.log.iter().position(|l| *l == index).unwrap_or(usize::MAX);
                let mut under = Vec::new();
                tips(self, child.epoch, ruled, &resolved, &mut under);
                if let Some(best) = under.into_iter().min() {
                    branches.push((best.0, child.epoch));
                }
            }
            // Among the branches from here, the one ruled first; between
            // unruled ones the implementation compares tips, as below.
            match branches.iter().min() {
                Some((first, child)) if *first != usize::MAX || branches.len() == 1 => at = *child,
                Some(_) => {
                    let mut under = Vec::new();
                    tips(self, at, usize::MAX, &resolved, &mut under);
                    return under.into_iter().map(|(_, tip)| tip).min().unwrap();
                }
                None => return at,
            }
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
        for (at, c) in self.commits.iter().enumerate() {
            writeln!(f, "  commit {at}: {c:?}")?;
        }
        writeln!(f, "  arbiter's log: {:?}, the ruled winner: {}", self.log, self.ruled_winner())?;
        for (at, m) in self.members.iter().enumerate() {
            writeln!(
                f,
                "  member {at}: applied {:?} ruled {:?} current {:?} siblings {:?} winner {:?}",
                m.applied,
                m.ruled,
                m.held.current,
                m.held.siblings,
                m.held.winner()
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Action {
    /// A member commits, opening an epoch whose id is below or above every
    /// other.
    Commit { member: usize, low: bool },
    /// The arbiter hears of a commit.
    Rule(usize),
    /// A commit reaches a member.
    Apply { member: usize, commit: usize },
    /// The arbiter's next ruling reaches a member.
    Learn(usize),
    /// A member forgets the epochs that left its extremities.
    Retire(usize),
    /// The Welcome of a commit a member applied reaches it again.
    Welcome { member: usize, commit: usize },
    /// A member starts over by an external commit on a ticket that
    /// another made (`Photon::ticket`, `external_commit_with`).
    Join { member: usize, from: usize, low: bool, old: Option<usize> },
}

/// How many members and commits, whether an arbiter rules them, and which
/// side of the others a new epoch's id may fall (`None`: either).
struct Room {
    members: usize,
    commits: usize,
    arbiter: bool,
    low: Option<bool>,
    /// Whether members retire epochs and Welcomes are delivered again.
    replay: bool,
    /// Whether a Welcome for an epoch a member has left is taken all the
    /// same: the code as it was.
    unguarded: bool,
    /// Whether members join again by a ticket.
    joins: bool,
    /// Whether a ticket may be an old one: of an epoch its maker has since
    /// built on.
    stale: bool,
}

fn ep(id: u8) -> DmlsEpoch {
    DmlsEpoch(vec![id])
}

fn user(at: usize) -> OwnedUserId {
    OwnedUserId::try_from(format!("@m{at}:example.org")).unwrap()
}

fn event(at: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$c{at}:example.org")).unwrap()
}

/// `Mls::apply`, without the group.
fn apply(member: &mut Member, at: usize, commit: &Commit) {
    let held = &mut member.held;
    let id = event(at);
    if held.holds(&ep(commit.base)) && !held.was_applied(&id) {
        let resolves: Vec<_> = commit.resolves.iter().map(|e| ep(*e)).collect();
        let (base, new) = (ep(commit.base), ep(commit.epoch));
        held.advance(
            &base,
            &resolves,
            new,
            &user(commit.author),
            &format!("c{at}"),
            Some(&id),
            false,
        );
        // As `apply_commit` records one.
        if commit.external {
            held.note_external(ep(commit.epoch));
        }
    }
    held.note_applied(&id);
    member.applied.insert(at);
}

impl Model for Room {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        // Epoch 100 is genesis, so that ids fall either side of it.
        let member = Member {
            held: Epochs::new(ep(100), &user(0), "g", None),
            applied: BTreeSet::new(),
            ruled: 0,
        };
        vec![World { members: vec![member; self.members], commits: Vec::new(), log: Vec::new() }]
    }

    fn actions(&self, world: &World, actions: &mut Vec<Action>) {
        for (member, m) in world.members.iter().enumerate() {
            if world.commits.len() < self.commits {
                for low in [true, false] {
                    if self.low.is_none_or(|only| only == low) {
                        actions.push(Action::Commit { member, low });
                    }
                }
            }
            for (commit, c) in world.commits.iter().enumerate() {
                if !m.applied.contains(&commit) && c.after.is_subset(&m.applied) {
                    actions.push(Action::Apply { member, commit });
                }
            }
            if m.ruled < world.log.len() {
                actions.push(Action::Learn(member));
            }
            if self.joins && world.commits.len() < self.commits {
                for from in (0..world.members.len()).filter(|from| *from != member) {
                    for low in [true, false] {
                        if self.low.is_some_and(|only| only != low) {
                            continue;
                        }
                        actions.push(Action::Join { member, from, low, old: None });
                        let past = world.members[from].held.past.len();
                        for old in (0..past).filter(|_| self.stale) {
                            let old = Some(old);
                            actions.push(Action::Join { member, from, low, old });
                        }
                    }
                }
            }
            if self.replay {
                if !m.held.past.is_empty() {
                    actions.push(Action::Retire(member));
                }
                for commit in &m.applied {
                    let epoch = ep(world.commits[*commit].epoch);
                    // As `Mls::track_sibling` refuses one: by what the
                    // member knows, or by the MLS epoch number.
                    let behind = world.depth(m.held.current.0[0]) > world.depth(epoch.0[0]);
                    let refused = !self.unguarded && (m.held.left(&epoch) || behind);
                    if !m.held.holds(&epoch) && !refused {
                        actions.push(Action::Welcome { member, commit: *commit });
                    }
                }
            }
        }
        if self.arbiter {
            for commit in 0..world.commits.len() {
                if !world.log.contains(&commit) {
                    actions.push(Action::Rule(commit));
                }
            }
        }
    }

    fn next_state(&self, last: &World, action: Action) -> Option<World> {
        let mut world = last.clone();
        match action {
            Action::Commit { member, low } => {
                let ids = world.commits.iter().map(|c| c.epoch);
                let epoch = match low {
                    true => ids.min().unwrap_or(100).min(100) - 1,
                    false => ids.max().unwrap_or(100).max(100) + 1,
                };
                let m = &mut world.members[member];
                // As `Photon::commit` chooses them.
                let base = m.held.winner().clone();
                let resolves = m.extremities().into_iter().filter(|e| **e != base);
                let commit = Commit {
                    epoch,
                    base: base.0[0],
                    resolves: resolves.map(|e| e.0[0]).collect(),
                    author: member,
                    after: m.applied.clone(),
                    external: false,
                };
                apply(m, world.commits.len(), &commit);
                world.commits.push(commit);
            }
            Action::Rule(commit) => world.log.push(commit),
            Action::Apply { member, commit } => {
                apply(&mut world.members[member], commit, &world.commits[commit])
            }
            Action::Learn(member) => {
                let m = &mut world.members[member];
                let ruling = m.ruled;
                m.ruled += 1;
                m.held.rulings.push(Ruled {
                    index: ruling as u64,
                    name: format!("r{ruling}"),
                    canonical: format!("c{}", world.log[ruling]),
                    prev: ruling.checked_sub(1).map(|prev| format!("r{prev}")),
                });
            }
            Action::Retire(member) => world.members[member].held.past.clear(),
            Action::Join { member, from, low, old } => {
                // `Photon::ticket`, now or when `old` was the winner.
                let maker = &world.members[from];
                let base = match old {
                    None => maker.held.winner().clone(),
                    Some(old) => maker.held.past[old].0.clone(),
                };
                let name = maker.held.name_of(&base)?.to_owned();
                // The seal comes with the group's context.
                let sealed_by = maker.held.sealed_by(&base).cloned();
                let mut applied = maker.applied.clone();
                let ids = world.commits.iter().map(|c| c.epoch);
                let epoch = match low {
                    true => ids.min().unwrap_or(100).min(100) - 1,
                    false => ids.max().unwrap_or(100).max(100) + 1,
                };
                let at = world.commits.len();
                // `external_commit_with` and `external_commit_send`: the
                // group held is given up, and what is known of the base
                // is what the ticket says.
                let mut held = Epochs::new(ep(epoch), &user(member), &format!("c{at}"), None);
                held.note_external(ep(epoch));
                held.parents.push((ep(epoch), base.clone()));
                held.started.push((base.clone(), user(member), name));
                if let Some(sealed_by) = sealed_by {
                    held.opened.push((base.clone(), sealed_by));
                }
                held.opened.push((ep(epoch), event(at)));
                held.note_applied(&event(at));
                world.commits.push(Commit {
                    epoch,
                    base: base.0[0],
                    resolves: Vec::new(),
                    author: member,
                    after: applied.clone(),
                    external: true,
                });
                // The commits its maker had applied are ones it has no use
                // for; the rulings reach it again.
                applied.insert(at);
                world.members[member] = Member { held, applied, ruled: 0 };
            }
            // `Mls::track_sibling`, without the group.
            Action::Welcome { member, commit } => {
                let c = &world.commits[commit];
                let held = &mut world.members[member].held;
                let resolves: Vec<_> = c.resolves.iter().map(|e| ep(*e)).collect();
                let resolves = held.welcomed_over(&resolves, &user(member));
                held.advance(
                    &ep(c.base),
                    &resolves,
                    ep(c.epoch),
                    &user(c.author),
                    &format!("c{commit}"),
                    Some(&event(commit)),
                    false,
                );
            }
        }
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("agreement", |room: &Room, world: &World| {
                room.replay
                    || room.joins
                    || world.members.iter().enumerate().all(|(at, a)| {
                        world.members[at + 1..].iter().all(|b| {
                            a.applied != b.applied
                                || a.ruled != b.ruled
                                || (a.extremities() == b.extremities()
                                    && a.held.winner() == b.held.winner())
                        })
                    })
            }),
            Property::always("resolution", |room: &Room, world: &World| {
                let Some(last) = world.commits.last() else { return true };
                room.replay
                    || room.joins
                    || last.after.len() + 1 != world.commits.len()
                    || world.members.iter().all(|m| {
                        m.applied.len() != world.commits.len() || m.extremities().len() == 1
                    })
            }),
            Property::always("the ruled branch stands", |room: &Room, world: &World| {
                let winner = ep(world.ruled_winner());
                room.replay
                    || room.joins
                    || world.members.iter().all(|m| {
                        m.applied.len() != world.commits.len()
                            || m.ruled != world.log.len()
                            || *m.held.winner() == winner
                    })
            }),
            Property::always("no going back", |_, world: &World| {
                world.members.iter().all(|m| m.left_behind(&world.commits).is_empty())
            }),
            Property::always("one seal", |_, world: &World| {
                world.members.iter().enumerate().all(|(at, a)| {
                    world.members[at + 1..].iter().all(|b| {
                        let winner = a.held.winner();
                        winner != b.held.winner()
                            || a.held.sealed_by(winner) == b.held.sealed_by(winner)
                    })
                })
            }),
            // That the model is not vacuous.
            Property::sometimes("a member builds on a join", |room: &Room, world: &World| {
                !room.joins
                    || world.commits.iter().any(|c| {
                        !c.external && world.commits.iter().any(|j| j.external && j.epoch == c.base)
                    })
            }),
            Property::sometimes("a fork of three", |room: &Room, world: &World| {
                room.replay
                    || room.joins
                    || world.members.iter().any(|m| m.extremities().len() >= 3)
            }),
            Property::sometimes("a fork is resolved", |_, world: &World| {
                world.commits.iter().any(|c| !c.resolves.is_empty())
            }),
        ]
    }
}

fn check(room: Room) {
    let threads = std::thread::available_parallelism().map_or(1, Into::into);
    // Depth first: the frontier of a breadth-first search of this model
    // does not fit in memory. No target state count: with one the search
    // stops well short of it and of the end, on a count that varies from
    // run to run.
    let checker = room.checker().threads(threads).spawn_dfs().join();
    println!("{} states", checker.unique_state_count());
    for name in ["agreement", "resolution", "the ruled branch stands", "no going back", "one seal"]
    {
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

#[test]
fn forks_resolve_alike_with_an_arbiter() {
    for low in [true, false] {
        check(Room {
            members: 3,
            commits: 3,
            arbiter: true,
            low: Some(low),
            replay: false,
            unguarded: false,
            joins: false,
            stale: false,
        });
    }
}

#[test]
fn forks_resolve_alike_without_an_arbiter() {
    check(Room {
        members: 3,
        commits: 3,
        arbiter: false,
        low: None,
        replay: false,
        unguarded: false,
        joins: false,
        stale: false,
    });
}

/// A Welcome delivered again once its epoch has been retired is not
/// taken, so no member goes back.
#[test]
fn a_replayed_welcome_is_not_taken() {
    for arbiter in [false, true] {
        check(Room {
            members: 2,
            commits: 3,
            arbiter,
            low: None,
            replay: true,
            unguarded: false,
            joins: false,
            stale: false,
        });
    }
}

/// The finding that `Epochs::left` answers, kept as a test: taken, a
/// Welcome delivered again once its epoch has been retired makes that
/// epoch an extremity again, and the winner if its id is the lower. The
/// member's next commit is then built on an epoch the room left behind.
#[test]
fn a_replayed_welcome_brings_back_an_epoch_left_behind() {
    for arbiter in [false, true] {
        let room = Room {
            members: 2,
            commits: 2,
            arbiter,
            low: None,
            replay: true,
            unguarded: true,
            joins: false,
            stale: false,
        };
        let checker = room.checker().spawn_bfs().join();
        let path = checker.discovery("no going back").expect("the finding");
        let last = path.last_state().clone();
        println!("arbiter: {arbiter}");
        for action in path.into_actions() {
            println!("  {action:?}");
        }
        println!("{last:?}");
        let back = last.members.iter().find(|m| !m.left_behind(&last.commits).is_empty()).unwrap();
        println!("  left behind, an extremity again: {:?}", back.left_behind(&last.commits));
    }
}

/// And it can be the winner: what the member would commit on next.
#[test]
fn a_replayed_welcomes_epoch_can_win_the_fork() {
    let room = Room {
        members: 2,
        commits: 2,
        arbiter: false,
        low: None,
        replay: true,
        unguarded: true,
        joins: false,
        stale: false,
    };
    assert!(room_reaches(&room, |world| {
        world.members.iter().any(|m| m.left_behind(&world.commits).contains(&m.held.winner()))
    }));
}

/// A member who joins by a ticket seals the room where the members do:
/// whoever takes one epoch for the winner takes one commit for its seal.
/// (With an arbiter and three members it holds too: 358,529,257 states,
/// 26 minutes, so two are checked here.)
#[test]
fn a_ticket_joiner_seals_where_the_members_do() {
    for arbiter in [false, true] {
        check(Room {
            members: if arbiter { 2 } else { 3 },
            commits: 3,
            arbiter,
            low: None,
            replay: false,
            unguarded: false,
            joins: true,
            stale: false,
        });
    }
}

/// A join on an old ticket (one of an epoch its maker has since built
/// on) is a branch from that epoch, and the fork rule weighs it like any
/// other. With no arbiter it wins if its id is the lower: a member who
/// had built on the epoch takes the join for the winner, and would
/// commit on it next. With an arbiter it does not, once the member holds
/// the rulings, if the arbiter heard of the commit on that epoch before
/// the join (a committer asks it before sending; one whom it did not
/// answer sends an unruled commit, which loses to any ruled one).
#[test]
fn a_join_on_an_old_ticket_wins_only_where_nothing_rules() {
    // A member who built on an epoch takes for the winner a join made on
    // that epoch by a ticket from after.
    let wins = |world: &World, ruled: bool| {
        world.members.iter().enumerate().any(|(at, m)| {
            (!ruled || (m.ruled == world.log.len() && world.log.len() == world.commits.len()))
                && world.commits.iter().enumerate().any(|(j, join)| {
                    let heard = |c: &usize| world.log.iter().position(|l| l == c);
                    join.external
                        && join.author != at
                        && *m.held.winner() == ep(join.epoch)
                        && join.after.iter().any(|c| {
                            let commit = &world.commits[*c];
                            !commit.external
                                && (!ruled || heard(c) < heard(&j))
                                && commit.base == join.base
                                && m.held.started.iter().any(|(e, _, _)| *e == ep(commit.epoch))
                        })
                })
        })
    };
    let room = |arbiter| Room {
        members: 2,
        commits: 3,
        arbiter,
        low: None,
        replay: false,
        unguarded: false,
        joins: true,
        stale: true,
    };
    assert!(room_reaches(&room(false), |world| wins(world, false)));
    assert!(!room_reaches(&room(true), |world| wins(world, true)));
}

/// Whether some reachable state of `room` satisfies `wanted`.
fn room_reaches(room: &Room, wanted: impl Fn(&World) -> bool) -> bool {
    let mut seen = std::collections::HashSet::new();
    let mut todo = room.init_states();
    while let Some(world) = todo.pop() {
        if wanted(&world) {
            return true;
        }
        if !seen.insert(format!("{:?}", world.key())) {
            continue;
        }
        let mut actions = Vec::new();
        room.actions(&world, &mut actions);
        todo.extend(actions.into_iter().filter_map(|a| room.next_state(&world, a)));
    }
    false
}
