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

//! What [`judge`] guarantees of a commit it does not refuse, checked over
//! every commit there is on a group of up to three leaves among four
//! devices (`docs/boson/DESIGN.md` §2.4).
//!
//! Then a model of the protocol around it ([`Room`]), checked with
//! Stateright: members who learn of an invite and a kick at different
//! times reconcile the group to the room as they see it, judge each
//! other's commits on what they know when those arrive, and resolve what
//! they refused. Each member holds a real [`Epochs`]; what a reconcile
//! changes is [`difference`], what a commit resolves is
//! [`Epochs::resolved_from`], and whether one is refused is [`judge`].
//! Checked: once everyone knows everything and nobody has a reason to
//! commit, the members the room wants are on one epoch whose group is the
//! devices the room wants.
//!
//! The model's own: the groups (a list of devices per epoch), who learns
//! what when, that a member commits whenever it has a difference or a
//! fork (the implementation staggers this by rank and delay), and that a
//! member removed by a commit it accepts stops. Not modelled: the arbiter
//! (forks go to the lowest epoch id), a member taken on trust, one that
//! is re-invited, external commits, time (a refusal is resolved by the
//! refuser's next commit, however soon).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    hash::{Hash, Hasher},
};

use ruma::{OwnedDeviceId, OwnedEventId, OwnedUserId};
use stateright::{Checker, Model, Property};

use super::{
    DmlsEpoch, Epochs,
    arbiter::{Standing, difference},
    member::{AddFacts, CommitFacts, LeafDevice, LeafFacts, Taint, judge},
};

fn device(at: usize) -> LeafDevice {
    (
        OwnedUserId::try_from(format!("@u{at}:example.org")).unwrap(),
        OwnedDeviceId::from(format!("D{at}")),
    )
}

/// Every subset of `0..n`.
fn subsets(n: usize) -> impl Iterator<Item = Vec<usize>> {
    (0..1usize << n).map(move |bits| (0..n).filter(|i| bits >> i & 1 == 1).collect())
}

/// Every commit on every group of up to three distinct devices among
/// four: which leaves the judging member wants kept, who signs, whether
/// the signer adds itself, what is added (wanted or not) and what removed.
fn commits() -> impl Iterator<Item = CommitFacts> {
    const DEVICES: usize = 4;
    subsets(DEVICES).filter(|group| (1..=3).contains(&group.len())).flat_map(|group| {
        let size = group.len();
        subsets(size).flat_map(move |kept| {
            let leaves: Vec<LeafFacts> = group
                .iter()
                .enumerate()
                .map(|(index, at)| LeafFacts {
                    index: index as u32,
                    device: Some(device(*at)),
                    kept: kept.contains(&index),
                    wanted: kept.contains(&index),
                    behind: false,
                })
                .collect();
            (0..DEVICES).flat_map(move |signer| {
                let leaves = leaves.clone();
                [false, true].into_iter().flat_map(move |external| {
                    let leaves = leaves.clone();
                    subsets(DEVICES).flat_map(move |added| {
                        let leaves = leaves.clone();
                        subsets(added.len()).flat_map(move |wanted| {
                            let leaves = leaves.clone();
                            let adds: Vec<AddFacts> = added
                                .iter()
                                .enumerate()
                                .map(|(i, at)| AddFacts {
                                    device: Some(device(*at)),
                                    wanted: wanted.contains(&i),
                                })
                                .collect();
                            subsets(size).map(move |removed| CommitFacts {
                                external,
                                bound: true,
                                signer: Some(device(signer)),
                                leaves: leaves.clone(),
                                adds: adds.clone(),
                                removes: removed.iter().map(|i| *i as u32).collect(),
                                ..CommitFacts::default()
                            })
                        })
                    })
                })
            })
        })
    })
}

/// The devices of the group the commit leaves.
fn after(facts: &CommitFacts) -> Vec<LeafDevice> {
    let stay = facts.leaves.iter().filter(|leaf| !facts.removes.contains(&leaf.index));
    stay.filter_map(|leaf| leaf.device.clone())
        .chain(facts.adds.iter().filter_map(|add| add.device.clone()))
        .chain(facts.external.then(|| facts.signer.clone()).flatten())
        .collect()
}

#[test]
fn a_commit_not_refused_keeps_the_group_as_the_room_wants_it() {
    let (mut all, mut passed) = (0, 0);
    for facts in commits() {
        all += 1;
        if judge(&facts).is_some() {
            continue;
        }
        passed += 1;
        // No device has two leaves.
        let group = after(&facts);
        let mut distinct = group.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), group.len(), "a device twice in the group: {facts:?}");
        // Nothing unwanted came in.
        assert!(facts.adds.iter().all(|add| add.wanted), "{facts:?}");
        // No leaf the room wants went, but the old leaf of a device that
        // added itself again.
        for leaf in facts.leaves.iter().filter(|leaf| facts.removes.contains(&leaf.index)) {
            assert!(!leaf.kept || (facts.external && leaf.device == facts.signer), "{facts:?}");
        }
    }
    // Neither everything nor nothing is refused.
    assert!(passed > 1000 && all - passed > 1000, "{passed} of {all} not refused");
    println!("{passed} of {all} commits not refused");
}

/// A commit on a branch we refused is refused unless it leaves only
/// leaves the room wants, and is then judged as any other.
#[test]
fn a_commit_on_a_refused_branch_stands_only_if_it_mends_it() {
    let (mut mended, mut not) = (0, 0);
    for facts in commits() {
        let tainted = CommitFacts { tainted_base: true, ..facts.clone() };
        let stay = || facts.leaves.iter().filter(|leaf| !facts.removes.contains(&leaf.index));
        if stay().all(|leaf| leaf.wanted) {
            mended += 1;
            assert_eq!(judge(&tainted), judge(&facts), "{facts:?}");
        } else {
            not += 1;
            assert_eq!(judge(&tainted), Some("continues a branch we refused"), "{facts:?}");
        }
    }
    assert!(mended > 1000 && not > 1000);
}

/// A branch refused for what no commit undoes is never mended, and one
/// that removed a wanted device's leaf is mended only by a commit that
/// leaves the device a leaf: else a device nobody admitted, or the
/// removal of another member, would stand by a second commit on the
/// first.
#[test]
fn a_refused_branch_is_not_mended_with_what_it_was_refused_for_in_it() {
    let leaf = |at: usize| LeafFacts {
        index: at as u32,
        device: Some(device(at)),
        kept: true,
        wanted: true,
        behind: false,
    };
    let facts = CommitFacts {
        tainted_base: true,
        bound: true,
        signer: Some(device(0)),
        leaves: vec![leaf(0)],
        ..Default::default()
    };
    assert_eq!(judge(&facts), None);
    let refused = Some("continues a branch we refused");
    assert_eq!(judge(&CommitFacts { unmendable_base: true, ..facts.clone() }), refused);
    let lost = CommitFacts { lost: vec![device(1)], ..facts.clone() };
    assert_eq!(judge(&lost), refused);
    let adds = vec![AddFacts { device: Some(device(1)), wanted: true }];
    assert_eq!(judge(&CommitFacts { adds, ..lost.clone() }), None);
    assert_eq!(judge(&CommitFacts { leaves: vec![leaf(0), leaf(1)], ..lost }), None);
}

/// The attack the mending rule is there for, over every pair of commits
/// on every group of up to two devices among three, for every set of
/// devices the room wants: a commit that is refused, then any commit on
/// the epoch it opened, judged with the taint the first left
/// ([`Taint::after`]). If the second stands, then the first was refused
/// for something members may have judged differently, the group it leaves
/// holds only devices the room wants, each once, and every wanted device
/// that had a leaf before the two still has one. So no two commits do
/// what one may not.
#[test]
fn two_commits_do_nothing_one_may_not() {
    const DEVICES: usize = 3;
    let (mut refused, mut mended) = (0u64, 0u64);
    let all = || subsets(DEVICES);
    let facts_on =
        |group: &[usize], wanted: &[usize], signer, external, adds: &[usize], removes: &[usize]| {
            CommitFacts {
                external,
                bound: wanted.contains(&signer) && (external || group.contains(&signer)),
                signer: Some(device(signer)),
                leaves: group
                    .iter()
                    .enumerate()
                    .map(|(index, at)| LeafFacts {
                        index: index as u32,
                        device: Some(device(*at)),
                        kept: wanted.contains(at),
                        wanted: wanted.contains(at),
                        behind: false,
                    })
                    .collect(),
                adds: adds
                    .iter()
                    .map(|at| AddFacts { device: Some(device(*at)), wanted: wanted.contains(at) })
                    .collect(),
                removes: removes.iter().map(|i| *i as u32).collect(),
                ..CommitFacts::default()
            }
        };
    // The group a commit leaves, as devices by number (twice if twice).
    let leaves = |group: &[usize], signer, external: bool, adds: &[usize], removes: &[usize]| {
        let stay =
            group.iter().enumerate().filter(|(i, _)| !removes.contains(i)).map(|(_, at)| *at);
        stay.chain(adds.iter().copied()).chain(external.then_some(signer)).collect::<Vec<_>>()
    };
    for wanted in all() {
        for group in all().filter(|group| (1..=2).contains(&group.len())) {
            let commits = |group: Vec<usize>| {
                (0..DEVICES).flat_map(move |signer| {
                    let group = group.clone();
                    [false, true].into_iter().flat_map(move |external| {
                        let group = group.clone();
                        subsets(DEVICES).filter(|adds| adds.len() <= 2).flat_map(move |adds| {
                            let size = group.len();
                            subsets(size)
                                .map(move |removes| (signer, external, adds.clone(), removes))
                        })
                    })
                })
            };
            for (signer, external, adds, removes) in commits(group.clone()) {
                let first = facts_on(&group, &wanted, signer, external, &adds, &removes);
                let Some(reason) = judge(&first) else { continue };
                refused += 1;
                let taint = Taint::after(&Taint::default(), &first, reason);
                let between = leaves(&group, signer, external, &adds, &removes);
                for (signer, external, adds, removes) in commits(between.clone()) {
                    let second = CommitFacts {
                        tainted_base: true,
                        unmendable_base: taint.fixed,
                        lost: taint.lost.clone(),
                        ..facts_on(&between, &wanted, signer, external, &adds, &removes)
                    };
                    if judge(&second).is_some() {
                        continue;
                    }
                    mended += 1;
                    let case = || format!("{first:?}\nthen {second:?}");
                    assert!(!taint.fixed, "{}", case());
                    let after = leaves(&between, signer, external, &adds, &removes);
                    assert!(after.iter().all(|at| wanted.contains(at)), "{}", case());
                    let mut once = after.clone();
                    once.sort();
                    once.dedup();
                    assert_eq!(once.len(), after.len(), "{}", case());
                    for at in group.iter().filter(|at| wanted.contains(at)) {
                        assert!(after.contains(at), "{}", case());
                    }
                }
            }
        }
    }
    assert!(refused > 1000 && mended > 100, "{mended} mended of {refused} refused");
    println!("{mended} second commits stand on {refused} refused");
}

/// Each of these alone refuses a commit, whatever else it does.
#[test]
fn some_facts_refuse_a_commit_whatever_else_it_does() {
    let spoil: [fn(&mut CommitFacts); 5] = [
        |facts| facts.unseals = true,
        |facts| facts.bound = false,
        |facts| facts.unadmitted = true,
        |facts| facts.usurps = true,
        |facts| facts.uninspected = true,
    ];
    for facts in commits() {
        for spoil in spoil {
            let mut facts = facts.clone();
            spoil(&mut facts);
            assert!(judge(&facts).is_some(), "{facts:?}");
        }
    }
}

/// G8: a commit may remove a wanted user's leaf only if the leaf is behind
/// the key the room's state has for it, whether or not it puts it back.
#[test]
fn a_wanted_leaf_is_removed_only_if_it_is_behind() {
    let leaf = |at: usize, behind| LeafFacts {
        index: at as u32,
        device: Some(device(at)),
        kept: true,
        wanted: true,
        behind,
    };
    let replace = |behind, again| CommitFacts {
        bound: true,
        signer: Some(device(0)),
        leaves: vec![leaf(0, false), leaf(1, behind)],
        adds: if again { vec![AddFacts { device: Some(device(1)), wanted: true }] } else { vec![] },
        removes: vec![1],
        ..Default::default()
    };
    assert_eq!(judge(&replace(true, true)), None);
    assert_eq!(judge(&replace(false, true)), Some("removes a device the room wants"));
    assert_eq!(judge(&replace(true, false)), None);
    assert_eq!(judge(&replace(false, false)), Some("removes a device the room wants"));
    // And not beside the leaf it would replace.
    let mut beside = replace(true, true);
    beside.removes.clear();
    assert_eq!(judge(&beside), Some("adds a device already in the group"));
}

/// Alice, bob and charlie are in the group; dave is invited and charlie
/// kicked, and each member learns of each at its own time.
const INVITED: usize = 3;
const KICKED: usize = 2;
const INVITE: u8 = 1;
const KICK: u8 = 2;

/// The devices the room wants, to a member who knows of `known`.
fn wanted(known: u8) -> BTreeSet<usize> {
    let mut wanted = BTreeSet::from([0, 1, 2]);
    if known & INVITE != 0 {
        wanted.insert(INVITED);
    }
    if known & KICK != 0 {
        wanted.remove(&KICKED);
    }
    wanted
}

/// A commit sent: the epoch it opened, its base, what it resolves, adds
/// and removes, the members its author saw, and the commits its author
/// had applied.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Sent {
    epoch: u8,
    base: u8,
    resolves: Vec<u8>,
    author: usize,
    adds: Vec<usize>,
    removes: Vec<u32>,
    seen: BTreeSet<usize>,
    after: BTreeSet<usize>,
}

#[derive(Clone)]
struct Member {
    held: Epochs,
    applied: BTreeSet<usize>,
    known: u8,
    /// A commit it accepted removed it.
    out: bool,
}

impl Member {
    fn key(&self) -> String {
        let h = &self.held;
        let tainted: Vec<_> = h.tainted.iter().map(|(e, _)| e).collect();
        let refused: Vec<_> = h.refused.iter().map(|r| (&r.event_id, &r.epoch)).collect();
        format!(
            "{:?}",
            (
                &self.applied,
                self.known,
                self.out,
                &h.current,
                &h.siblings,
                &h.parents,
                tainted,
                refused
            )
        )
    }

    /// What a reconcile would commit: the winner, and the difference
    /// between its group and the room as this member sees it, if there is
    /// one or the group is forked. As `Photon::reconcile_as` decides,
    /// without its delays.
    fn plan(&self, at: usize, world: &World) -> Option<(DmlsEpoch, Vec<usize>, Vec<u32>)> {
        let base = self.held.winner().clone();
        let group = &world.groups[&base.0[0]];
        let own = group.iter().position(|leaf| *leaf == Some(at))?;
        let wanted = wanted(self.known);
        let leaves: Vec<(u32, Standing)> = group
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != own)
            .filter_map(|(index, leaf)| {
                let standing = match wanted.contains(&(*leaf)?) {
                    true => Standing::Bound(device((*leaf)?)),
                    false => Standing::Unwanted,
                };
                Some((index as u32, standing))
            })
            .collect();
        let devices: Vec<LeafDevice> = wanted.iter().map(|at| device(*at)).collect();
        let changes = difference(&leaves, devices.iter(), &device(at));
        let adds: Vec<usize> =
            wanted.iter().copied().filter(|at| changes.missing.contains(&device(*at))).collect();
        let forked = !self.held.siblings.is_empty();
        (forked || !adds.is_empty() || !changes.removals.is_empty()).then_some((
            base,
            adds,
            changes.removals,
        ))
    }
}

#[derive(Clone)]
struct World {
    members: Vec<Member>,
    commits: Vec<Sent>,
    /// The leaves of each epoch's group, by index.
    groups: BTreeMap<u8, Vec<Option<usize>>>,
}

impl World {
    fn key(&self) -> (Vec<String>, &Vec<Sent>) {
        (self.members.iter().map(Member::key).collect(), &self.commits)
    }

    /// Everyone has applied every commit and knows everything, and nobody
    /// still in has a reason to commit.
    fn quiet(&self) -> bool {
        self.members.iter().enumerate().all(|(at, m)| {
            m.applied.len() == self.commits.len()
                && m.known == INVITE | KICK
                && (m.out || m.plan(at, self).is_none())
        })
    }

    /// The members the room wants are on one epoch, with no other
    /// extremity, whose group is the devices the room wants. (Dave is
    /// wanted and has no member in the model: he is in the group or not.)
    fn settled(&self) -> bool {
        let wanted = wanted(INVITE | KICK);
        let mut on = self
            .members
            .iter()
            .enumerate()
            .filter(|(at, _)| wanted.contains(at))
            .map(|(_, m)| (!m.out && m.held.siblings.is_empty()).then_some(&m.held.current));
        let Some(Some(first)) = on.next() else { return false };
        let group: BTreeSet<usize> = self.groups[&first.0[0]].iter().flatten().copied().collect();
        on.all(|other| other == Some(first)) && group == wanted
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
            writeln!(f, "  commit {at}: {c:?} -> group {:?}", self.groups[&c.epoch])?;
        }
        for (at, m) in self.members.iter().enumerate() {
            let tainted: Vec<_> = m.held.tainted.iter().map(|(e, _)| e.0[0]).collect();
            writeln!(
                f,
                "  member {at}: out {} knows {} applied {:?} current {} siblings {:?} tainted {:?} would commit {:?}",
                m.out,
                m.known,
                m.applied,
                m.held.current.0[0],
                m.held.siblings.iter().map(|e| e.0[0]).collect::<Vec<_>>(),
                tainted,
                (!m.out).then(|| m.plan(at, self)).flatten(),
            )?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Action {
    /// A member learns of the invite or the kick.
    Learn(usize, u8),
    /// A member reconciles: commits its difference, resolving its fork and
    /// what it refused.
    Commit(usize),
    /// A commit reaches a member, who judges it.
    Apply(usize, usize),
}

/// How many commits may be made, and whether new epochs' ids fall below
/// the others or above.
struct Room {
    commits: usize,
    low: bool,
}

fn ep(id: u8) -> DmlsEpoch {
    DmlsEpoch(vec![id])
}

fn event(at: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$c{at}:example.org")).unwrap()
}

/// `Photon::apply_commit`, without the group: judge the commit on what
/// the member knows, and move its epochs.
fn apply(world: &mut World, member: usize, at: usize) {
    let sent = world.commits[at].clone();
    let m = &mut world.members[member];
    let (id, name, base) = (event(at), format!("c{at}"), ep(sent.base));
    m.applied.insert(at);
    if !m.held.holds(&base) || m.held.was_applied(&id) {
        return;
    }
    let wanted = wanted(m.known);
    // member.rs: why the base's branch was refused, if it was.
    let base_taint = m.held.taint_of(&base);
    let facts = CommitFacts {
        tainted_base: m.held.is_tainted(&base),
        unmendable_base: base_taint.fixed,
        lost: base_taint
            .lost
            .iter()
            .filter(|lost| wanted.iter().any(|at| device(*at) == **lost))
            .cloned()
            .collect(),
        bound: wanted.contains(&sent.author),
        signer: Some(device(sent.author)),
        leaves: world.groups[&sent.base]
            .iter()
            .enumerate()
            .filter_map(|(index, leaf)| {
                let leaf = (*leaf)?;
                Some(LeafFacts {
                    index: index as u32,
                    device: Some(device(leaf)),
                    kept: wanted.contains(&leaf) && sent.seen.contains(&leaf),
                    wanted: wanted.contains(&leaf),
                    behind: false,
                })
            })
            .collect(),
        adds: sent
            .adds
            .iter()
            .map(|add| AddFacts { device: Some(device(*add)), wanted: wanted.contains(add) })
            .collect(),
        removes: sent.removes.clone(),
        ..CommitFacts::default()
    };
    let refusal = judge(&facts);
    let refused = refusal.is_some();
    let resolves: Vec<_> = sent.resolves.iter().map(|e| ep(*e)).collect();
    let author = device(sent.author).0;
    m.held.advance(&base, &resolves, ep(sent.epoch), &author, &name, Some(&id), refused);
    if let Some(reason) = refusal {
        m.held.note_taint(ep(sent.epoch), Taint::after(&base_taint, &facts, reason));
    }
    m.held.note_applied(&id);
    if refused {
        m.held.note_refused(&id, &name, &author, Some(ep(sent.epoch)));
    } else if !world.groups[&sent.epoch].contains(&Some(member)) {
        m.out = true;
    }
}

impl Model for Room {
    type State = World;
    type Action = Action;

    fn init_states(&self) -> Vec<World> {
        let member = Member {
            held: Epochs::new(ep(100), &device(0).0, "g", None),
            applied: BTreeSet::new(),
            known: 0,
            out: false,
        };
        vec![World {
            members: vec![member; 3],
            commits: Vec::new(),
            groups: BTreeMap::from([(100, vec![Some(0), Some(1), Some(2)])]),
        }]
    }

    fn actions(&self, world: &World, actions: &mut Vec<Action>) {
        for (at, m) in world.members.iter().enumerate() {
            for fact in [INVITE, KICK] {
                if m.known & fact == 0 {
                    actions.push(Action::Learn(at, fact));
                }
            }
            if m.out {
                continue;
            }
            if world.commits.len() < self.commits && m.plan(at, world).is_some() {
                actions.push(Action::Commit(at));
            }
            for (commit, sent) in world.commits.iter().enumerate() {
                if !m.applied.contains(&commit) && sent.after.is_subset(&m.applied) {
                    actions.push(Action::Apply(at, commit));
                }
            }
        }
    }

    fn next_state(&self, last: &World, action: Action) -> Option<World> {
        let mut world = last.clone();
        match action {
            Action::Learn(member, fact) => world.members[member].known |= fact,
            Action::Commit(member) => {
                let m = &world.members[member];
                let (base, adds, removes) = m.plan(member, &world)?;
                let at = world.commits.len() as u8;
                let epoch = if self.low { 99 - at } else { 101 + at };
                // Every refusal is old enough to resolve.
                let (resolves, _) = m.held.resolved_from(&base, u64::MAX);
                // Removed leaves go blank; an added one takes the first
                // blank, as in MLS.
                let mut group = world.groups[&base.0[0]].clone();
                for index in &removes {
                    group[*index as usize] = None;
                }
                for add in &adds {
                    match group.iter().position(Option::is_none) {
                        Some(blank) => group[blank] = Some(*add),
                        None => group.push(Some(*add)),
                    }
                }
                world.groups.insert(epoch, group);
                world.commits.push(Sent {
                    epoch,
                    base: base.0[0],
                    resolves: resolves.iter().map(|e| e.0[0]).collect(),
                    author: member,
                    adds,
                    removes,
                    seen: wanted(m.known),
                    after: m.applied.clone(),
                });
                apply(&mut world, member, at as usize);
            }
            Action::Apply(member, commit) => apply(&mut world, member, commit),
        }
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("quiet means settled", |_, world: &World| {
                !world.quiet() || world.settled()
            }),
            // That the model is not vacuous.
            Property::sometimes("settles", |_, world: &World| {
                world.quiet() && world.settled() && !world.commits.is_empty()
            }),
            Property::sometimes("a commit is refused", |_, world: &World| {
                world.members.iter().any(|m| !m.held.refused.is_empty())
            }),
        ]
    }
}

fn check(room: Room) {
    let threads = std::thread::available_parallelism().map_or(1, Into::into);
    let checker = room.checker().threads(threads).spawn_dfs().join();
    println!("{} states", checker.unique_state_count());
    if let Some(path) = checker.discovery("quiet means settled") {
        println!("\nquiet, and not settled, after:");
        let last = path.last_state().clone();
        for action in path.into_actions() {
            println!("  {action:?}");
        }
        println!("{last:?}");
    }
    checker.assert_properties();
}

/// Before a commit that mends a refused branch stood, this failed: alice
/// refused bob's add of dave (she had not seen the invite) and built on a
/// commit by charlie that bob refused (he had seen charlie kicked). Each
/// then held the other's branch as refused, refused whatever was built on
/// it, and had no difference or fork to commit for.
#[test]
fn members_who_judged_differently_settle() {
    for low in [true, false] {
        check(Room { commits: 4, low });
    }
}
