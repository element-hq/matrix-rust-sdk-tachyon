# Hadron: known issues

What is open or deliberately accepted in hadron (`DESIGN.md`): external
commits, saved rooms, member keys and the shared leaf. Each entry says
what the issue is, what it costs and why it stands. The layers below have
their own lists (`docs/boson/KNOWN_ISSUES.md`, `docs/photon/DESIGN.md`
§12), and what a homeserver learns is axion's
(`docs/axion/KNOWN_ISSUES.md`). The entries come from reading the code;
none has been exercised with a proof of concept unless it says so.

Ids such as S13 or R8 are rows of `INVARIANTS.md`.

## 1. Accepted

**A portable transport gives no witness, so a removed device is not shut
out of the leaf (S15).** Nothing logs a device out of a folder or a PDS
space, so nothing can say which of two moves of a leaf from the same key
came from a device still logged in. A device the user removed that kept
the old key can contest the leaf until the user recovers with the
succession key. Inherent to having no server that knows sessions
(`TRANSPORTS.md` §4).

**The direct route shows a room's members each other's IP addresses.**
That is what a direct connection is. It is off unless an application
turns it on, and should stay off in a room meant to hide who is in it.

**A discoverable device trusts its local network as it does its
homeserver.** Being discoverable (off by default) advertises the user id
on the local network and takes key queries, claims and messages from any
device there, so that strangers can meet with no server. Anyone on that
network can advertise any user id and answer for it; the checks that
stand against a lying homeserver stand against them (`TRANSPORTS.md`
§3.2, §4). Without it, first contact goes by the server.

**An external commit's init secret is not puncturable.** It comes from an
HPKE output opened with a key derived from the base epoch, so anyone
holding the base epoch's partition can derive the epoch the joiner
started. That partition is kept until an hour after the epoch leaves the
extremity set, indefinitely for an offline member. Inherent to MLS
external joins. In hadron they are only the fallback: a recovery with
nobody to ask, and a member left without a leaf. From the joined epoch the holder follows
every later commit whose path it can open as the member it was, which
is every commit but that member's own: only a member's own path update
ends it for a later dump of that member's device. One follow-up commit
by some other member therefore closes it for that member alone, and
closing it for all takes a commit from each.

**Saved rooms can be rolled back (R8).** A server can serve an old copy,
and a new device then starts from old membership until it hears from a
peer. The server is already trusted not to drop traffic, and an old copy
amounts to that.

**A device not yet removed can pin the leaf to a succession key of its
own (S13).** After that the user's recovery key replaces nothing. This is
the price of a lost recovery key not being the end of recovery. The only
remedy that holds is a new identity (a cross-signing reset), room by
room; kick and re-invite is weak and untested (`THREAT_MODEL.md` §3.6).

**First contact (G6, E7).** An inviter who shares no room with the user
names no leaf, and the room then takes any pinned line the user's master
key chains to. A stolen master key, with the server's help, can accept
such an invite as the user. A member with the power to invite can also
choose to name nothing.

**The user's homeserver is trusted to witness leaf moves only for
sessions it has not logged out (S15).** One that witnesses for a removed
device gives it the leaf.

**The recovery key is the user (`THREAT_MODEL.md` §3.7).** Changing it
with the old one carries the succession key over, so a thief's copy still
works; only a reset without it retires the old succession key.

**No deniability**: events are signed. **Member events cannot be
redacted**: they carry the delegation and the locators. **A relay can
strip an event's content** to its redacted form, and the first copy held
wins (a stripped member event is refused).

**A removed device's messages from before its removal (E5).** A message on
an epoch a receiver still holds, signed under the old delegation and
positioned before the rotation, is taken as the user's. Refusing it would
be refusing a partitioned member's honest traffic (`INVARIANTS.md` §1).
It is bounded by how long receivers hold the old epoch, which the removed
device could read and write while it was a member. Retiring the epochs
from before a sibling's removal sooner would narrow it; not built.

**S4 asks nothing of a sender we share no room with.** Sealed traffic
from a key its sender's leaf has moved on from is dropped by looking
at the sender's leaf in the room's group as we hold it
(`inbox.rs: receive_sealed_content`, `stale`). A device with no group
for the room (every first message of a room: an invite, a Welcome, the
room or the ticket a new device asked for) looks instead at the leaf
it knows the sender by in the rooms it does hold (`shared.rs:
known_leaf`, as an inviter does for an invitee): a leaf moves in every
room when a device is removed (S3), so what a removed device sends is
dropped (`hadron_shared::test_an_invite_from_a_key_its_sender_left_is_dropped`;
taken before the check, twice over, room and all). What is left: a
receiver that holds no room with the sender has nothing to look at,
and takes the message if the key chains to the sender's master key.
What such a sender can put in it is bounded by what else is checked:
events must be signed and pass auth (E5's limit: a removed device can
still write its user's events from before its removal), a ticket's and
a Welcome's tree must follow the leaves our state names (G6), which
for a room we first hear of is state the sender chose.
Accepted, as first contact is (above): a receiver who has never held a
room with the sender has no leaf to know them by, and remembering one
outside any room's history is what first contact declines to do.

## 2. Closed: rooms of a leaf per device

Hadron has none since 2026-12-15: a user's devices always share one leaf
(`Photon::shared_leaf` is the hadron feature; the run-time switch and
`experimental-hadron-shared` are gone). What was open here went with
them: a dumped device coming back by external commit as itself, the
self-signing seed signing a user's events and opening their saved rooms,
room traffic by Olm to the devices a served identity signed, and leaves
taken on trust.

What is left of a leaf per device: a user's device group (entered only
on another device's say-so, S7), and a build without hadron (fermion
alone), which is as it was. A device's leaf there is taken only with
its self-signing key's certificate under the key the room names its
user by, where cross-signing is required (G1); a member with no
cross-signing identity gets no leaf (MSC4153; read from the code,
`arbiter.rs: wanted_devices`, no test).

## 3. Open

**A split longer than an hour, with one commit on each side, stays open
until the next commit** (found 2026-12-21). Each side deletes the epoch
they shared an hour after committing on it
(`docs/boson/KNOWN_ISSUES.md`), so neither can apply the other's commit.
A device asks for a ticket only when a peer's commit is built on an
epoch it never knew (`hadron.rs: stranded`), and here each knew the
base: it is taken for a commit the device refused, or a peer that is
behind. So nobody asks. State and commits cross by repair, a heads
round late; messages do not cross at all (they are re-sent only under
an epoch both hold, `DESIGN.md` §6.6) and are read once the groups are
one again. The next commit on either side (a
membership change, or the weekly move of a leaf's key) is built on an
epoch the other side never held, and that side then comes back by a
ticket. Where one side made two commits or more, this already happens
when the split ends. Not fixed: `stranded` could count a base the
device has deleted (`Epochs::left`) as out of reach. Test:
`hadron::test_a_split_longer_than_retirement_waits_for_the_next_commit`.

**An invite straight after a join can strand the newcomer** (found
2026-12-20). A joiner's first act is a commit for its own leaf. If the
inviter commits the next invite at the same moment, the room forks at
that epoch; the fork is resolved among those already in, but the user
invited into the race is welcomed to the losing branch and does not
follow: it parks the others' commits ("message from an epoch no room
holds") and reads nothing more, or the others stop reading it. It did
not mend in five minutes. Seen on the folder transport with no server
or bridge involved, four runs in six: bob invites alice, then charlie
as soon as alice's `join()` returns. Leaving a second or two between a
join and the next invite avoids it, which is what the atproto bridge
test does (`settled`). Not fixed.

**Left open by the audit of 2026-12-17.** That audit read everything
since the 10 December stack (commits, forks and the seal; the shared
leaf and recovery; the direct route; what reaches the server). What it
found and was fixed is in the invariants it touches (G11, S10, S11),
`docs/boson/DESIGN.md` §3.3 (mending) and `TRANSPORTS.md` §3. The
mending rule is checked against the attack (the commit model's
`two_commits_do_nothing_one_may_not`: every refused commit, then every
commit on it, on small groups), and both models now judge with the
taint and the seal as the implementation does. The other fixes have
tests of the rule only. Still open:

- *The seal's rule asks a committer to hold what its base sealed.* A
  member that follows a commit it could not check the heads of (a
  sequenced room's refused-but-followed commit) would have its next
  commit refused by the others. Not seen in a test.
- *A photon room has no avatar and no tags.* No request that names a
  photon room is sent to a server (`HttpClient::names_photon_room`), so
  tags, `m.direct`, reports and per-room notification modes fail for
  one rather than leak its id, and `Room::upload_avatar` is refused (the
  avatar event has no place for an encrypted file). Keeping them in the
  room or in sealed account data is not built.
- *The direct route's device id is signed for by the device* (its
  device key, over the address), and a device of ours whose signature
  is missing or wrong is not learnt. Another user's device whose key we
  do not hold is taken unsigned, but moves no device already known: the
  first to name a device id has it until the key is known
  (`route.rs: on_direct`, `matrix-sdk-portable-iroh: place`).
- *An announcement has no freshness.* A homeserver that replays an old
  one after a restart puts a stale address back until the next real one.
- *A member can slow sends by five seconds* with an endpoint that
  accepts and never answers; users are sent to one after another.
- *The KeyPackage budget of a route is shared* by everyone who asks.
- *A claim by device makes one request per listed device* under the
  reconcile lock, and a served device list sets how many. It asks every
  one and spends a package of each (it used to stop at the first that
  verified): a stale session's packages, of a line the leaf has left,
  were being taken before a live one's, and the invite then opened
  nowhere. The package of the latest recovery is taken, and of those
  the one made last (`claim_from_a_device`): between two lines of one
  recovery that is a guess at which the user reads. Not tested with a
  stale session.
- *Which member is shown under an address goes by membership alone.* A
  user who reset their identity is in a room under two member keys with
  one address; the joined one (else the invited one) is shown under it
  and the other by its member id (`identity::aliases`). A member who
  claims another's address and is joined is therefore shown under it
  while the other is not: the claim is checked against cross-signing
  where devices are found, not where events are shown.
- *A cache clear keeps the state and event cache stores while the
  client holds a photon room* (`Client::clear_caches` in the bindings):
  they are the only copy of it, and Element X clears caches on some labs
  switches. The other rooms' caches are then not cleared either. Photon
  wants a database of its own. Not tested.
- *The saved list of rooms is written over only at a new succession
  key.* A device that finds the list under a key it does not hold saves
  nothing (it may be a new device, or behind), and says so only at debug
  level; a device that pinned a new succession key on a build before
  2026-12-17 stays that way until the recovery key is changed again.
  Not tested.
- *An empty anonymous claim falls back to claims by name* (axion: the
  server can force it).
- *`judge` weighs mending for every commit*, quadratic in the leaves;
  sixteen junk commits push a real refusal out of the refused list
  (G10 heals at the next commit); an unstageable commit is tried again
  at every catch-up.
- *The say-so of a sibling at a recovery is kept in memory*: a join it
  allowed that fails is asked for again after a restart.
- *A group read back from this device's own store is not checked for
  its ciphersuite* (one a build of the other ciphersuite wrote under the
  same store): a group taken from anyone else is (M3).
- *The room list hides any room of the device group's type*, whoever
  made it; the debug exports (`photon_export_room`, `photon_export_mls`)
  are in every build of the bindings (no key material in them).
- *No model has a member that cites heads from before its base's
  seal*: the membership model computes `unseals` as the implementation
  does and no script makes it true, so the seal's rule is checked not to
  break what held before, not to refuse such a commit. No model has lines of
  keys that part, so S21 is checked by the integration tests alone.

**A tree taken whole is judged by the joiner's state now.** A leaf in
a tree a device takes whole (a ticket's, a Welcome's, a sibling's)
must follow the leaf the member events name for its user, as a leaf a
commit adds must (G6, `accepts_in_tree`). A commit is judged by the
state where it sits, so every member judges it alike; a tree by the
joiner's state when it takes it, which only the joiner need agree
with. So a ticket made before a user's leaf moved, taken by a joiner
whose state already names the new key, is refused, and the joiner asks
for another. And a joiner whose state names no leaf for a user yet
(their member event has not arrived) asks only that the leaf verify
under their master key, as before.

**A ticket's seal was taken on its maker's word (closed).** A ticket
named, beside the signed GroupInfo, the commit whose state heads seal
the room at its epoch, and a joiner could not check it. Checking it
against the commit that opened the epoch (commits travel in the clear
and carry the confirmation tag the GroupInfo has) covered only a
joiner who held that commit, and probing that showed honest tickets
had the same gap: an invite and a saved room carry the room's accepted
state and no commits, and a joiner is sent none from before it joined,
so an invitee, or a device taking up a saved room, sealed nowhere
until a member's next commit, whatever its ticket named. The seal is a
fact of the group that a joiner was being told from outside it. It is
now held in the group's context (G11): a ticket names no seal, and the
check at the join is gone. What is left: a ticket's epoch id (a wrong
one makes a commit no member's group takes, and the joiner is alone
until its next ticket) and name (only what the joiner tells the
arbiter). A GroupInfo a member signs over a context other than the
epoch's makes a commit members refuse (its signature is over the
context its maker held): checked in the MLS library
(`external_init::a_join_on_a_group_info_over_another_context_is_refused`).
The joiner is then alone, as for a wrong epoch id.

The change is to what a commit carries and what a leaf declares: a
group made before it has leaves that do not say they support the
extension, and its members' commits fail. Rooms from before are not
carried over.

**A fork can undo a leaf's move, until it is mended.**
The room's state says who is in the room and which key their leaf has;
a group's tree is a copy of that, and each branch of a fork has its
own. The fork rule only picks a branch: two branches may each have
moved a leaf (a recovery moves one too), so no rule that picks one
keeps both. What the other branch did is done again on the winner by
whoever mends the fork: a member it lacks is added, and a leaf under a
key the state has seen its user leave is removed, and added again from
a KeyPackage of theirs if they have one (G8); if not, their device adds
itself when it is next there, as one does that is joined and holds no
group. Seen with real clients by a join on an
old ticket (a recovery nobody answers, from a saved room older than
the room, R8) in a room with no arbiter and no witness, where the
lower epoch id wins and a committer can choose its id.

What is left: the mending member judges by the state it holds, so a
move it has not heard of is not put back until someone who has commits
on a fork. A tree behind the state with no fork to mend (the commit
that moved a leaf lost in some other way) is the user's device's to
put right. And the price of removing a leaf nobody can put back: every
member takes a commit that removes a leaf behind the key the state
names where the commit sits, so between a user's member event naming a
new key and their commit moving the leaf, a member acting in bad faith
can put them out of the group until their device adds itself again
(they miss what is said meanwhile). An honest member does it only when
mending a fork.

**A recovery whose join loses the fork waits a commit delay to get
in.** Where the room's branch wins, the recovering device is alone on
the epoch its join opened. The others still read what it says there
(they hold that epoch until it retires); it reads nothing of theirs.
At a heads exchange it hears that the room is on epochs out of its
reach and, a commit delay on, asks for a ticket and joins again
(`maybe_ask_group`, as built). What the room said in between it never
reads: it was in none of those epochs.

**A late Welcome onto a live fork is dropped too.** A device that
holds a room's group drops a Welcome for an epoch it knows the room
left, or whose MLS epoch number is below its own group's (G7). The
second half is by number alone, so a Welcome onto an honest fork that
started before the device's branch moved on is dropped as well. If
that fork wins, the device comes back by a ticket, as one that never
got the Welcome does. A device that holds no group for the room takes
any Welcome it can open: that is an ordinary join into an old epoch,
and the fork rule orders it.

**A KeyPackage from before a user changed their succession key, added
by a member who does not know their leaf.** A member checks a claimed
KeyPackage against the leaf it knows the user by (G6). A device that
took the room up from a copy saved before that user joined knows none,
and takes what the server serves: a package of a line pinned to a
succession key the user has since replaced puts a leaf in its tree that
the user's current leaf does not follow, and it then drops what the
user seals to it (S4). Seen only in a test that changed the succession
key twice; the room's other members, who know the leaf, are not
affected. **open**: check a claimed package against the leaf the user's
member event names once its state holds one, and remove a leaf the
member events do not name.

**Locators are self-asserted.** A member who lists another user's mxid
among its own locators writes events "for" them, makes them count as
joined (which turns off the invite check of G6 for them), and gets a leaf
for them wanted with no member event of theirs. Where two members claim
an address, only the key the homeserver serves tells them apart.

**Rotation after a removal starts from one device, on the server's
word.** Only the remaining device of the lowest id starts the change of
leaf key; if it is idle nothing rotates until it returns. (A second
device starting one too would make two lines at one generation, which
only a witness orders.) A device counts as removed when the server's
device list says so: a server that keeps listing it prevents the removal.
The weekly change of key (S19) has the same single starter.

**Handshakes between a user's devices.**
- `Returned` is not gated on having asked; it is taken only on a line the
  receiver's succession key vouched for. A device in no device group yet
  makes its leaves with no pin, so it takes one only from a line vouched
  for by the succession key it was given with the recovery key (and none
  otherwise): the master key alone leads it nowhere.
- `Enter` carries no date or nonce: a device that once came in by the
  recovery key and was removed can ask again until the pin changes
  (S14). (`Return` proves nothing and needs none: the asker is let in
  only if the user verified it, S11.)
- An old copy of secret storage names an old device group, which a device
  since removed, and still listed by the server, can answer for (S14).
- The `device` field of a sealed message chooses which sibling a sealed
  `Return` or `Enter` is handled as coming from; replies go to the real
  sibling.
- The refusals added for these two handshakes have no tests of their own.

**Sealed traffic.**
- A sealed message is inflated (to at most 64 MiB) and parsed before its
  signature is checked.
- The check that a sender's key is not one its leaf moved on from passes
  where the receiver holds no group for the room and shares no other
  room with the sender (see §1, "S4 asks nothing of a sender we share
  no room with").
- The last 1,024 signatures are remembered, in memory only, to drop
  duplicates; a replay after a restart costs a re-send.
- Two members cut off from each other for more than 30 days, whose leaves
  both moved, cannot repair between them alone (T7).

**KeyPackages of a shared leaf.**
- A sibling device told of a package keeps its private half for the
  package's whole lifetime (a year for the last-resort one). A later
  compromise of any sibling, with a captured invite bundle or Welcome,
  opens it; anyone who claims all the one-time packages forces the use of
  the last-resort one.
- After a device leaves, the remaining devices replace the packages, but
  the server can go on serving old ones. A committer that shares a room
  with the user refuses them (G6); one that does not takes what it is
  served, and the Welcome is then one only the removed device can open
  once the day's grace is up. The invitee then adds itself (`DESIGN.md`
  §5).
- A device left on an old key but still signed in still has packages on
  the server; an inviter handed one claims again, up to eleven times.

**Recovery.**
- The succession key stays in memory if a reset fails after it was
  unlocked, and nothing is zeroised.
- The wait for a sibling's answer (10 s) is wall clock against a
  monotonic timer.
- The recovery number is the recovering device's clock: one made far in
  the future blocks the next.
- A first link's succession key counts as the pin without the master
  key's signature over it being checked there.
- A device that stops between pinning and re-sending its member event
  leaves a recovery under the new key refused in the rooms it did not
  reach, until a device of the user's speaks there.
- Snapshots under a key that was left behind are not erased.

**Smaller.**
- A Welcome to a member who already holds the group is checked for
  wanted leaves, but not against the user's leaf as held.
- In a sequenced room a refused path leaf is followed without being
  marked unaccepted (not traced with shared leaves).
- `|`-joined signed strings are not escaped (no exploit found).
- 16 slots per user, never freed; a sibling that misses the message
  carrying a commit's leaf key waits on that commit.
- Two first devices starting at once make two device groups (the lowest
  room id is used); the device group shows in the room list; a device
  left on a losing branch of it has to join again.
- Past epochs are stored whole, about 5KB per member per epoch per
  device.
- A commit carries a ciphertext per member who has never committed
  (`DESIGN.md` §9).

## 4. Not tested against a real homeserver

Checked against the mock server only: a second device let in by
verification rather than the recovery key, a change of recovery key, a
recovery-key login with no device online, the `Recovery` flows end to end
(the mock server has no key backup; the calls those flows make are
tested), what a removed device can still do (`THREAT_MODEL.md` §3.6), and
kick and re-invite as a remedy for a captured leaf.

## 5. Boson tests not ported

With `experimental-hadron` enabled, 25 of the 57 tests in
`tests/integration/fermion.rs` and `fermion_fork.rs` are ignored. They were
written for joins by Welcome and assert its traffic; under hadron devices
join by external commit, and the tests have not been ported or checked one
by one. They run and pass with `experimental-fermion` alone.
