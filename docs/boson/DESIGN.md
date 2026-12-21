# Boson: photon rooms encrypted with MLS

Boson (`experimental-fermion`) encrypts a photon room
(`docs/photon/DESIGN.md`) with one MLS group (RFC 9420) instead of Megolm.
It has two parts, reviewed as two sets of pull requests:

- **Fermion**, the MLS plumbing: the OpenMLS provider and its store,
  KeyPackages published as one-time keys, the leaf credential, room traffic
  as MLS application messages, Welcomes.
- **Boson** proper, how the group changes with no Delivery Service: any
  member commits, concurrent commits fork and are merged (decentralised
  MLS), a homeserver (the *arbiter*) signs the order it heard of commits
  in, and room state is bound to that order. Also a mode in which the
  arbiter sequences a group that never forks (§3.8).

It does not hide who talks to whom from homeservers (the recipient set is
on every message), it does not let a device join without a member online
to add it (`docs/hadron/DESIGN.md` does), and it keeps photon's rooms,
repair and injection unchanged.

The wire format and the rules as a proto-MSC are in [`MSC.md`](MSC.md);
what is open or accepted is in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md).
Identifiers on the wire are provisional and carry fermion's name.

## 1. The problem

A Matrix room today is a DAG of events that every participating
homeserver stores, authorises and resolves. Encryption (Olm and Megolm)
hides event content from those servers, but not the room: membership,
power levels, who spoke when and every device in it are server-side
state. Megolm also gives weak post-compromise security (a stolen session
key reads the rest of that session) and makes key distribution O(devices)
per rotation.

Photon moves the room to its members' devices. Boson asks whether that
room can also have MLS's security properties (forward secrecy and
post-compromise security with logarithmic key agreement) while keeping
Matrix's room model and federation.

The obstacle is that MLS needs a Delivery Service: a party that puts
every commit in one total order, so that all members apply the same
sequence and hold the same group state. A photon room has no such party,
and its members are on different servers, offline much of the time, and
sometimes partitioned from each other. Boson's answer is in two parts:
make the group tolerate forks, so that no single party has to be right,
and give it a minimal ordering service that judges nothing, cannot read,
cannot change membership, and whose misbehaviour is detectable.

## 2. The construction

### 2.1 Rooms on clients

The room is photon's: each member's device keeps the event DAG,
authorises events and resolves state with the room version 12 rules and
MSC4242 state links, and membership is decided by `m.room.member` events.
The homeserver's role is login, device lists and cross-signing, one-time
keys, and the to-device transport.

### 2.2 One MLS group per room (fermion)

The room's traffic is carried by one MLS group whose group id is the room
id. Its roster follows the room: the eligible devices are every
cross-signed device of every user whose membership is `join` or `invite`,
and the group's leaves are reconciled to that set by the members
themselves (§2.4). Invited users are in the group, as photon fans events
out to them.

**Traffic.** Every event, and every ephemeral payload (typing, receipts),
is an MLS application message of the group, sent as the same plain
to-device message to each leaf's device (`fermion/transport.rs`). The
envelope carries the ciphertext and the epoch id it was encrypted in
(§2.3). The MLS header's group id and epoch number are cut from the
message and put back by the receiver, who knows both from the epoch id;
they stay authenticated, since the ciphertext is bound to them. The
sender of a decrypted message is the user its leaf's credential names. A
message for an epoch the receiver does not hold waits for the commit
(1,024 such messages are kept across all rooms, oldest dropped first).

**Leaves are bound to devices.** A leaf's credential is
`{user_id, device_id, key, signatures}`: the device's Ed25519 device key
signs the leaf's MLS signature key. A leaf is accepted only if the device
is one the room wants (a cross-signed device of a joined or invited user)
and the signature verifies. The check runs on every Add, on every leaf of
a Welcome's tree, on the Welcome's signer, on the signer of every commit,
and on every KeyPackage claimed. A second leaf for a device already in
the tree is refused. A homeserver that swaps a KeyPackage or inserts a
device fails it, as it would fail cross-signing in Megolm.

One exception keeps a partition from stalling the group. A receiver that
cannot fetch a joined member's device list (that member's server is
unreachable) has nothing to bind the member's leaves against. It accepts
them from a commit or Welcome whose own signer is bound, and checks them
when the device list arrives: the next reconcile removes any that do not
bind. This applies only to members who have joined, never to invitees (an
invite is any member's to send) and never to a signer or a sender.

**KeyPackages** are uploaded as one-time keys under their own algorithm,
shaped like `signed_curve25519` keys and signed by the device key, with a
last-resort package as the fallback key (`fermion/keys.rs`). A device
keeps ten on the server. A one-time package lives twelve weeks and the
fallback a year; the private half of a one-time package is deleted when
its lifetime ends, and of a fallback 24 hours after the next fallback is
uploaded.

**Welcomes.** A Welcome is sent Olm-encrypted to the added device, so the
server never holds a Welcome it could later open, and the Welcome's
signer leaf must be the Olm sender's device. It carries the ratchet tree,
the commit event that added the device (that commit went out under the
epoch before, which the device never held) and the history the device's
user may read (§5). A Welcome that arrives before its room's invite
bundle waits for it.

**Big payloads** (`fermion/blob.rs`). A Welcome grows with the room. It
is deflated, and past 24 KiB it is uploaded as an encrypted file whose
key and hash travel in the Olm message. A payload inflates to at most
64 MiB.

**Storage** (`fermion/mod.rs`). The OpenMLS provider's store is
partitioned by epoch and written back to the SDK's state store, one row
per MLS store row, after every use. The device's MLS signing key and the
partitions are therefore protected at rest as room state is, not as Olm
keys are.

### 2.3 Forks, and the epoch DAG

Members commit concurrently: two devices may each build a commit on the
same epoch before either sees the other's. Vanilla MLS has no answer
except to make the Delivery Service drop one. Boson's group is
*decentralised MLS* (DMLS): it keeps one storage partition per epoch it
holds, names epochs by an exporter secret of the epoch's key schedule (so
two members have the same epoch id iff they have the same group state),
and lets a commit name the epoch it is built on (`base`) and the epochs
it supersedes (`resolves`). A receiver applies a commit to its base's
partition whatever its own current epoch is, so a concurrent commit
creates a sibling epoch rather than an error, and traffic from either
branch stays readable. A fork is closed by a *resolution*: a commit on
one branch that `resolves` the others. The epochs a device has witnessed
and their base and resolves edges form its epoch DAG; what members agree
on is not the DAG but the *extremity set*, the epochs not yet superseded.

Commits are room events (`org.matrix.experimental.fermion.v1.commit`), so
they are delivered, parked and repaired like any other.

Three rules keep this convergent:

1. A receiver never picks a winner among its extremities on its own.
   Convergence happens only through commits, so a branch others still
   send on is never dropped locally with nothing to bring them across.
2. A commit is applied only after every event it cites has been accepted
   into the DAG, so the membership event a commit reacts to is in the
   receiver's state when the commit is checked. A sender makes this safe
   by encrypting each event under the epoch it was built in, never
   starting a new epoch between building an event and encrypting it.
3. A `resolves` entry naming an epoch the receiver does not hold is
   ignored, so a peer cannot make a receiver forget a branch by naming
   it.

### 2.4 Every member validates every commit

With any member able to commit, authority has to come from the room
state, not from the committer. At the merge point, on every path by which
a commit enters local state, a receiver checks that:

- the commit is signed by a leaf whose credential names the event's
  sender;
- every Add is a wanted device of a joined or invited user;
- every Remove is of a device that is not;
- it carries no proposal other than Add and Remove (and the ExternalInit
  of an external commit, which only `docs/hadron/DESIGN.md` §5 uses, and
  the proposal by which a member's commit sets the seal, `docs/hadron/INVARIANTS.md` G11).

Room state here is the receiver's own resolution of the membership events
it holds. A commit that fails is *refused*: it is merged all the same,
but into a *tainted* partition the receiver can read and process
successors of, and never sends from, builds on or counts as an extremity.
The refusal is remembered (16 per room) and resolved away by the
refuser's next commit (§3.3).

Reconciliation is continuous (`fermion/arbiter.rs`): whenever the room or
a device list changes, every member diffs the group's leaves against the
eligible devices. Members never send MLS proposals. The member holding
the lowest leaf with a diff commits at once; the others wait a delay
times their rank (10 s per rank), so the common case is one commit per
change and a dead committer costs one delay. Every commit rotates the
committer's leaf.

## 3. The arbiter

### 3.1 What it is

The arbiter is the room creator's homeserver, named in a state event the
creator sends at genesis (inside the encrypted DAG, so the server never
sees the designation). It is always on, which a creator's device is not.
It keeps, per room, one thing: a signed, hash-chained log of the commits
it has been told of, in the order it heard of them. It never joins the
group, never sees a commit, holds no room state, cannot tell a member
from a stranger whose server relays for it, and judges nothing. It is
trusted for ordering and for nothing else. This is the trust model of ERA
(Dougal, *ERA: Epoch-Resolved Arbitration for Duelling Admins in Group
Management CRDTs*, PaPoC '26, arXiv:2601.22963): one orderer whose fraud
is detectable and whose trust extends to no member.

The arbiter is not shown the room id: it knows a room by a hash of it,
which every member derives. Epochs are named to the arbiter by the
SHA-256 of the MLS commit message that started them (the room's hashed
name for genesis). Every member learns this name on receiving a commit,
whether or not it merges it; the epoch id proper is derived from secrets
only a merging member has.

A client can also create rooms that name no arbiter
(`set_arbiter_rooms(false)`); those resolve forks as in §3.5.

### 3.2 Receipts

Before building a commit, a member asks the arbiter what it heard of
last. A ruling newer than the latest the member holds that names a commit
it does not hold means a commit is on its way; the member waits one
commit delay for it rather than fork it. The wait is once per commit that
arrives (it is cleared when any commit is applied), not once per name: an
arbiter inventing a name per ask would otherwise freeze every committer.
The answer is advisory and unverified: a lying arbiter can cost a delay
and nothing else. Without this wait, every pair of commits built within
one fan-out time of each other would fork.

Before fanning a commit out, a member reports it to its own homeserver,
which answers if it is the arbiter and otherwise relays over federation
(so the arbiter learns which server stands behind each report, and a
browser never talks to a foreign server). The report carries the names of
the commit's base, the epoch it starts and the epochs it resolves. The
arbiter appends the commit to the room's log and returns its *ruling*:
signed JSON, `{room_id, index, canonical, base, prev, ts}` under the
arbiter's federation signing key, where `index` counts the room's
rulings from zero, `canonical` names the commit, `base` the epoch it was
reported as built on, and `prev` is the hash of the previous ruling. A
commit reported twice gets the ruling it has, while that is among the
room's last 64.

The commit is sent with its ruling embedded in its event, so the ruling
reaches every member that receives the commit, whoever sent it. A member
that cannot reach the arbiter commits without a ruling; whoever receives
such a commit reports it, and since the arbiter receipts a commit once
however many ask, they all end up with the one ruling. So a commit made
cut off from the arbiter is ruled late rather than never, and an arbiter
refusing a commit refuses it to every member that holds it. Every member
verifies every ruling it sees against the arbiter's keys, fetched through
its own homeserver's federation key query and trusted only where the
arbiter signed them itself; the member that carried the ruling is a
courier, not an authority.

Concurrent commits fork (§2.3). A fork is resolved on its *winner*: the
extremity on the branch the arbiter heard of first, by the lowest ruling
index of any commit on the branch since the fork point. Weighing the
branch rather than the extremity means a late commit on an old epoch (a
member long offline, or malicious) cannot unseat a branch ruled long
before it. A branch without a ruling loses to any with one; between
unruled ones, the lowest epoch id wins. The author of the fork's lowest
extremity builds the resolution, at once; any other member on the fork
does so after its rank's delay if that author stays silent. A member that
keeps ending up resolving forks in a room doubles that delay each time
(up to 64 times, and from at least 20 ms), until the room has kept one
extremity for a while: two resolutions that crossed arrive one after the
other, and the room has one extremity in between. Every member
weighs a fork the same way over what it holds, so a resolution built by a
member that held less is itself weighed in the next round, and the room
converges by commits, as §2.3 requires.

A resolution changes no membership. Whatever a losing branch did (an add,
a kick) is redone on the winning branch by the next reconcile, including
sending a fresh Welcome to a member who joined on the losing branch.

### 3.3 When the arbiter receipts a commit the members refuse

Because the arbiter cannot judge a commit, it will receipt commits the
members refuse (one adding a device the room does not want, say, or one
from a kicked device). A refused commit is held tainted (§2.4), never an
extremity, so its ruling counts for nothing in any fork. The refuser's
next commit `resolves` the epochs of the commits it refused at least a
commit delay ago, so whoever holds one as an extremity (its author, or a
member whose state accepted it) moves to the resolver. A commit
continuing a refused branch is processed on the tainted partition and
refused in turn, so a branch of any depth is resolved by one commit,
unless it *mends* the branch: every leaf it leaves is bound to a device
the room wants, each to its own. Such a commit stands as any other and
its epoch is an extremity, so the branch joins a fork and is resolved as
one. A branch is mended only if it was refused on what the
room's state said when it was judged (a signer or an added leaf the room
did not want, a removed leaf it did), which members may have read
differently. One refused for what every member refuses alike (a device
let into a device group by nobody, a leaf moved to a key it may not give
way to, a proposal that is not inspected, a seal moved off its base's) is
never mended, and one that removed a wanted device's leaf is mended only
by a commit after which that device has a leaf again, under the key the
room's state has for it: else a second commit on a refused one would
stand with what was refused still in it. The
delay is what keeps an honest early refusal from being resolved away.

Mending is what brings back together members who judged a commit on
different state. A refusal is made on what the refuser knows when the
commit arrives, and two members can each refuse what the other followed
(one has un-invited a user the commit adds; the other has kicked the
author of a commit the first went on to build on). Each then sits on a
branch the other holds tainted, with the same devices in both groups and
so nothing to commit. Whichever branch a wanted member next commits on
leaves only wanted leaves (a reconcile removes the rest), and the other
side takes it up. For the same reason a commit whose event the DAG
soft-fails (its author was kicked before it arrived) is merged, refused,
and not dropped: a member who had not heard of the kick may have
followed it and built the removal on it.

The arbiter needs no proof of membership, because a ruling grants
nothing. A stranger, a kicked device or a member lying about a commit it
never sent can all obtain receipts. A real commit from the first two is
refused by every member; a commit that was reported and never sent is
held by nobody; neither is anyone's base or extremity, and a commit
nobody holds plays no part in anyone's fork. Nothing the arbiter says,
honestly or otherwise, can wedge the room.

### 3.4 Detecting a dishonest arbiter

An honest arbiter produces one chain of rulings per room. A member
holding verified rulings treats as *equivocation*: a second ruling with
an index it holds naming another commit, or a ruling whose `prev` is not
the hash of the ruling it holds at the index before (or which the ruling
it holds at the index after does not name). On equivocation the member
stops taking rulings into account for that room and resolves forks by the
rule for a room without an arbiter (§3.5). The two signed rulings are the
proof.

Rulings ride in the commits they name, so an arbiter maintaining two
histories for two sets of members (which also needs those members'
homeservers to keep them apart, §4) must keep two chains apart for good;
the first ruling to cross is caught, whatever it names. What an arbiter
can do without detection is order: receipt the commit of its choice first
among concurrent ones. That decides forks the way a misbehaving member's
churn would, and is a matter of record in the chain.

### 3.5 Without an arbiter

Cut off from the arbiter, or having disowned it, members fork and resolve
deterministically: the author of the lexicographically lowest extremity
builds the resolution on it, and any other member on that branch does so
after its rank's delay if the author stays silent. Members from before
the fork hold every branch, so whichever extremity the resolver chose,
they can apply the resolution. (For as long as they hold the epoch the
fork started from: a split in which both sides commit, and which lasts
longer than partitions are kept, cannot be closed; `KNOWN_ISSUES.md`.) When the arbiter is back, the next commit
is receipted like any other, and a branch made while cut off loses any
fork to a ruled one.

### 3.6 Room state is sealed to the commit order

Rulings order commits; room state is state events in the DAG, resolved by
every client. Who is in the group, and who may change it, is room state,
so every member of an epoch must read the same state for it.

The *seal* gives them that. The seal is the state heads of the commit event
that opened the winning epoch, which the commit also sets in the group's
context (extension `0xf5ea`) and members read from there, and the
*sealed state* is the room state at those heads. A state event counts if that committer saw it (it is an
ancestor of the seal), if it was built on the sealed state (a head of its
own descends from the seal), or if the sealed state authorises it (its
sender may still send it there, by the ordinary auth rules). Any other is
*void*: kept for the events that cite it, soft-failed, no part of the
state. A member's own join or leave is never void.

The third case is what a healed partition needs. The commit that wins was
made on one side, and its author saw none of the other side's state. Most
of that state is from members whose standing the winning side did not
touch; it counts, and state resolution merges it like any concurrent
event. Void is only what its sender lost the right to send at the seal.

Whether a state event counts is decided on arrival against the seal then
in force, and when the winner moves the seal moves and the question is
recomputed for every state event from the DAG, with a rebuild of the room
if any answer changed. Whether an event counts is a function of what is
held, never of arrival order, so members converge. For the same reason
an event that fails the auth rules and stands on a void event (a join
whose invite is void) is soft-failed, not rejected: a rejection would
take its descendants with it on the members it reached after the seal
moved, and not on the others.

Two rules bring in what is left. A member whose current power-levels or
arbiter event the seal's committer had not seen commits at once to seal
it (membership is sealed by the commit that changes the roster; other
state is left to state resolution). A member whose state event a seal
voided re-issues it on the sealed state, unless the slot has moved on:
this covers an event that relied on a grant the seal's committer had not
seen (a promotion and the promoted member's first act, both unseen).
`MSC.md` §7 has the rule in full.

### 3.7 Replacing the arbiter, and several at once (proposed)

**Proposed**, not built. `MSC.md` §5.7. The arbiter event names a list of
servers and sits at the creator's power level; changing it is ordinary
sealed state (§3.6), so an admin's new list is in force from the commit
that seals it. Rulings are counted per server, and a ruling counts for a
branch only if its signer is in the *electorate* of the branch's opening
commit, the list in the state that commit seals; the winner is the branch
that wins, by §3.2's rule, under the most servers, ties to the epoch id.
The old arbiter therefore never scores the commit that replaces it, and a
room with three servers tolerates one that censors or is down. With one
server throughout the rule reduces to §3.2.

### 3.8 Sequenced rooms: the arbiter as an encrypted log

A room can opt out of forks (`vanilla_mls` on the arbiter event,
`create_room_with`; `MSC.md` §5.8). Vanilla MLS needs every member to
apply the same commits in the same order, and a commit that two members
judge differently is a permanent split. So the arbiter's job changes from
receipting names to keeping a *log*, and the members' job from weighing
forks to reading the log in order and reaching the same verdict on every
entry.

The log is encrypted. A committer builds its commit event, encrypts it as
it would for fan-out (an MLS application message of the epoch the commit
is built on) and reports that ciphertext, named by its hash, to the
arbiter before sending it. The arbiter checks the name, keeps the blob
for a retention window, signs the ruling, and the ruling rides beside the
ciphertext in the to-device envelope (and in the Welcome of anyone the
commit adds). The arbiter can read nothing: it sees the hashed room name,
the epoch number the blob was built on, its size and who submitted it.
Only a device holding the base epoch's secrets, exactly the set that
could apply the commit, can open an entry.

The arbiter admits a report whose base is any entry it still holds, not
only the tip. It cannot tell a commit from garbage, so it cannot know
which entry is the real tip, and an exact-tip rule would let a member
wedge the room by naming a commit it never made. What it refuses is a
dangling base and a base older than its retention.

Three rules on the client make the log safe to follow, each a pure
function of the log so that every member reaches it alike:

1. **Order.** Entries are applied in log order. One that arrives by
   fan-out with an index past the next expected waits until the log has
   been read up to it. An entry that does not decrypt under the reader's
   epoch, or decrypts to something that is not a commit for it, is
   skipped for good. An entry built on an epoch the reader has left is
   skipped without being opened.
2. **The committer reads before and after.** It reads the log before
   building, so it builds on the tip it can see; and if its ruling's
   index is not the next one it expected, it reads the entries between
   before merging: if one moved its epoch, its commit is stale for
   everyone and is discarded; if none did, its commit applies for
   everyone and it goes on. A member that holds a logged commit it cannot
   apply yet (it lacks an event the commit is built on) commits nothing
   until it can.
3. **Refused commits are followed.** A commit that applies but fails the
   checks of §2.4 is merged anyway, because whether a leaf is wanted
   depends on a device list that members may not see alike at once, and a
   split verdict is a split group. The leaf is remembered as unaccepted,
   its messages are dropped, and the next reconcile removes it. The cost
   is that the planted leaf reads one epoch of traffic.

What a member in bad faith can do is bounded accordingly. Garbage entries
are skipped alike by everyone. A commit on a stale base is logged,
skipped by everyone else as not applying to their epoch, and strands its
author on a branch of its own. A fictitious entry is impossible: the
arbiter holds what it ruled. What is not bounded by the design is a ruled
commit that removes every other leaf (`KNOWN_ISSUES.md`), and storage:
the arbiter cannot refuse spam it cannot read.

What is bought is a single epoch chain and a client that holds one epoch,
as a vanilla MLS client would. What is paid is the Delivery Service's
liveness dependency: cut off from the arbiter, nobody commits. A
partition keeps chatting in its epoch but membership is frozen: a kick or
invite is refused while the arbiter does not answer, rather than shown as
done while the kicked leaf still reads the room, and a member that holds
a kick but not yet its commit sends nothing in between. A member further
behind than the arbiter's retention cannot catch up; it reads on past
what the log no longer holds, and asking to be removed and re-added is
not built.

The alternative, a Delivery Service proper (the arbiter holding the
group's public state and applying every commit to it, so that it can
refuse what does not apply), was not taken: it has to see every commit in
the clear, so one server would hold the room's roster, every leaf's keys
and who changed what. The encrypted log leaves the arbiter knowing what
it knows of a DMLS room.

The SDK runs the DMLS library in both modes; a sequenced room is one in
which the client holds the current epoch only. Nothing changes on the
wire for DMLS rooms: the report, the envelope and the Welcome payload
gain optional fields the DMLS path never sets.

## 4. Threat model

Trust assumptions, from strongest to weakest:

- **Members' devices** are trusted for the content they can read, as in
  any end-to-end encrypted system. A compromised device speaks only as
  its own user and only as far as that user's power level allows: every
  event is signed by a key its sender's member event delegates
  (`docs/photon/DESIGN.md` §4), and every recipient re-runs authorisation
  from the create event.
- **Cross-signing** is the root of device identity. A device not signed
  by its user's self-signing key is never a leaf and never a recipient.
  Users verify each other out of band exactly as in Megolm rooms.
- **A member's own homeserver** is trusted for liveness, for its user's
  own device list, and to relay the arbiter's signing keys (they are not
  pinned in room state, `KNOWN_ISSUES.md`). It is not trusted for other
  users' device lists beyond what cross-signing enforces, nor for
  ordering, nor with any content, Welcome or history.
- **The arbiter** is trusted for ordering, with fraud detectable (§3.4)
  and recoverable (§3.5). It cannot add or remove anyone, since every
  member validates every commit; it cannot read anything; nothing it says
  can wedge a DMLS room, since members build only on commits they hold
  and did not refuse.
- **Other homeservers and outsiders** are trusted for nothing. An
  outsider can get a receipt from the arbiter, which grants nothing; it
  cannot get a leaf accepted, and cannot read traffic.

What each party can do, and what it costs:

| Actor | Can | Cannot | Result |
| --- | --- | --- | --- |
| Any homeserver | Drop or delay to-device traffic for its users | Forge, reorder undetectably, read | Liveness; repair (§5) fills gaps when traffic resumes |
| A member's own homeserver | Withhold the winning commit from its user, feeding it an unruled or losing branch | Forge a ruling or a commit, add a device without cross-signing | The member reads and writes on a branch with whoever else is on it, indistinguishable from a netsplit; merges on heal; nothing leaks to the server |
| The arbiter alone | Order concurrent commits as it likes; decline to rule a commit | Produce two rulings members will both follow; make anyone build on a commit they refused or lack | Decides forks the way a misbehaving member's churn would; recorded in the chain |
| The arbiter with a member's homeserver | Keep that member on a separate ruled history while the isolation lasts | Keep it secret past the isolation; change membership | Split view, bounded by the isolation; the first crossing ruling proves it, and both halves merge by §3.5 |
| A removed device, or a stranger | Report commits, real or made up, and get receipts | Have any member build on them | Nothing: a real commit is refused and resolved away; a made-up one is nobody's extremity |
| A current member | Fork, refuse honest commits, churn; commit on any epoch members still hold | Add an unwanted device, remove a wanted one, speak as another user | A resolution per fork; the kick is the remedy |
| A current member, sequenced room (§3.8) | Log garbage, commit on a stale base, plant an unbound leaf, remove other leaves by a ruled commit | Split the group, speak as another user (the planted leaf's messages are dropped) | Garbage and stale entries are skipped alike; the planted leaf reads one epoch and the next reconcile removes it |

**What servers learn.** No server is shown a room id: an envelope carries
only its epoch id (an exporter secret, new with every commit), the MLS
header's group id and epoch number are cut from the message, and the
arbiter knows a room by a hash of its id. What remains is the recipient
set on every envelope: homeservers see which devices talk to which, so
the membership graph, and can follow a room across epochs by it. The
arbiter additionally learns who commits, when, and the shape of the
commit DAG (epoch names and their bases), but not membership, content, or
which commit did what. In a sequenced room it also stores each commit's
ciphertext for a while, and learns the MLS epoch number it was built on.
Room state, power levels and message timing within an epoch are hidden
where they are not in a conventional encrypted room.

**Forward secrecy and post-compromise security.** Retaining past epochs
is in tension with MLS's rule to delete old secrets at once. Boson bounds
it along two axes. Across epochs, the `init_secret` chain runs through a
puncturable PRF, so a retained parent partition cannot re-derive a
child's secrets. Within an epoch, each sender's ratchet is compacted on
entry (the secret tree is dropped), and message keys, used or skipped,
are kept an hour so that traffic replayed after a federation outage still
decrypts. A partition is deleted an hour after its epoch leaves the
extremity set, by the local device's clock; an epoch that stays an
extremity (an offline member's, or a branch nobody has resolved) is kept.
So a device compromise exposes the last hour of received traffic in every
held epoch, and future traffic on any branch that can be forked from an
epoch held in the last hour. Post-compromise security is MLS's: every
commit rotates the committer's leaf. The deltas from RFC 9420 are
therefore: per-message forward secrecy after an hour rather than
immediately, PPRF-bounded across branches, full after retirement.

Between a kick event and the commit that removes the kicked leaf, traffic
is still encrypted under an epoch the kicked device holds; only the
recipient set keeps it from that device.

## 5. History and repair

Repair is photon's (`docs/photon/DESIGN.md` §9): devices announce their
DAG heads, ask the sender of an event they cannot place for its missing
ancestors, and accept only what is hash-reachable from what they asked
for. Commits are room events, so repair carries them. A heads
announcement also names the announcer's epoch extremities, so that a
device which holds the DAG but not an epoch can tell. Messages of an
epoch a device does not hold are never fetched as ciphertext; the events
come by repair as plaintext over Olm.

A Welcome carries the added device's share of history: the commit's
ancestors, latest first, up to 40 KiB, so a joiner starts with the
commit's ancestry rather than a round trip, and asks the committer for
the remainder.

History is gated per user: an answerer sends a device every state event
(needed for authorisation) but only the messages in whose state that
device's user was joined or invited. A joiner reads nothing from before
its invite; an ex-member reads nothing from after its removal. This is
what decides whether forward secrecy holds against members rather than
the network, and it is the same per-user policy as key backup: a user's
new device reads what its user could, not only what its own leaves held.

## 6. What this is not

- **Not a hub with a view.** ERA orders a group through one trusted peer
  that holds the hash DAG and periodically signs an epoch event naming
  the heads it has seen. Boson is ERA's shape for commits: the orderer is
  a server that is always on, it sees commit names and their edges and
  nothing else, and its signed receipts are ERA's epoch events, one per
  commit rather than batched, so a committer can learn the order before
  it sends. Exposing the auth DAG to the server would let it judge
  commits and remove the fork machinery, at the price of membership and
  power levels on one server.
- **Not vanilla MLS with a Delivery Service.** A DS has to be right; the
  arbiter is never asked to be, because the group underneath is
  fork-tolerant and the arbiter only orders. Concurrent commits do fork
  and cost a resolution; the arbiter's order makes the resolution
  deterministic and the fork short-lived. The sequenced mode (§3.8) also
  has no DS: the arbiter keeps an encrypted log it cannot judge, and
  members skip what does not apply, alike.
- **Not pure decentralised MLS.** Without an orderer, concurrent commits
  fork every time, and a netsplit in which each side kicks the other
  produces two rosters that never merge. Boson cannot form that state:
  membership is room state resolved by every client over the whole DAG,
  and the arbiter names one head among the commits
  (`test_two_camps_kicking_each_other_merge_after_the_split`).
- **Not Megolm.** Key agreement is logarithmic rather than per device,
  and post-compromise security is per commit rather than per session.

## 7. Implementation

Code, under `crates/matrix-sdk/src/photon/fermion/`:

| File | Layer | Holds |
|---|---|---|
| `mod.rs` | fermion, boson | The provider and store, the device's signer and credential, group configuration; `Epochs` (extremities, past and tainted partitions, rulings, the fork winner), retirement |
| `keys.rs` | fermion | KeyPackages as one-time keys: publish, claim, verify |
| `transport.rs` | fermion | Room traffic as MLS application messages; the envelope |
| `blob.rs` | fermion | Deflating and offloading big payloads |
| `member.rs` | fermion, boson | Welcomes; applying commits in DAG order; validation at the merge point |
| `arbiter.rs` | boson | Reconcile and commit; reports, rulings and their verification; the sequenced log |

The seal is in `photon/dag.rs` (`docs/photon/DESIGN.md` §6). It is model
checked against the implementation (`tests/photon_model.rs`): real DAGs
are driven through every interleaving of small scenarios, and convergence
and the seal's guarantee are checked in each state reached. It covers
a handful of scenarios with three or four members, not the rule in
general, and not the MLS group, signatures or the store. Fork resolution
is checked the same way (`photon/fermion/epochs_model.rs`): three
members' real epoch sets through every order of three commits and an
honest arbiter's rulings, for agreement between members who know the
same, one extremity after a resolution, and the winner being on the
branch ruled first. Refused commits and a dishonest arbiter are not in
that model. Whether a commit is refused is decided by one pure
function of what was read from the group, the commit and the room's
state (`member.rs`, `judge`), and what it guarantees of a commit it lets
through (no device twice in the group, nothing unwanted added, nothing
wanted removed) is checked over every commit on a group of up to three
leaves (`photon/fermion/commit_model.rs`). An external commit that carries an add is refused
there as well as by the MLS library. What a
reconcile changes and what a commit resolves are pure functions too
(`difference`, `Epochs::resolved_from`), and the same file model checks
the three with real epoch sets: members who learn of an invite and a
kick at different times, commit and judge on what they know. Once
everyone knows everything and nobody has a reason to commit, the wanted
members are on one epoch whose group is the wanted devices (1.5 million
states, bounded at four commits). This model found the split that
mending (§3.3) closes; the model has no soft-failure, and the two
integration tests named `..._split_the_group` cover that with real
clients.

**The MLS library** is a fork of OpenMLS, `element-hq/openmls-dmls`. What
it adds to RFC 9420 as OpenMLS implements it: one storage partition per
epoch, epoch ids from the exporter, a puncturable PRF on the `init_secret`
chain, a sender ratchet whose kept keys age out, compaction of an epoch's
secret tree, and the id of the epoch a staged commit would start before
it is merged. It changes key-schedule labels, so it is not wire
compatible with standard MLS. The library never deletes old partitions or
keys itself: retirement and the sweep of HPKE key pairs are the SDK's
(`fermion/mod.rs`).

**The arbiter server** is a homeserver module (implemented for Synapse,
outside this repository) with one client endpoint to report a commit and
ask for the latest rulings, and its federation relay; `MSC.md` §5.1 and
*Unstable prefixes* have the paths.

**Knobs** (`Photon`): `set_commit_delay_ms` (10 s), `set_retire_ms`
(1 h), `set_key_package_grace_ms` (24 h), `set_arbiter_rooms`,
`create_room_with(name, vanilla_mls)`.

**Tests**: `fermion.rs` and `fermion_fork.rs` in
`crates/matrix-sdk/tests/integration/` cover the fork rules and the arbiter (netsplits, forks of forks, a kick and an add
on a losing branch, refused branches, a forged ruling, an equivocating
arbiter, a ruling off the chain, a late commit on an old epoch, a kicked
device's commit, an arbiter key rotation, the sequenced log) against a
mock arbiter.
