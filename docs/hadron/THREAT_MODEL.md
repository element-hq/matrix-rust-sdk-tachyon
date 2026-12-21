# Hadron threat model

Who hadron defends against, what each of them can and cannot do, and
what is knowingly left undefended. It covers the whole stack that a
hadron room runs on: photon (the room on the client), fermion and boson
(the MLS group, forks, the arbiter), member keys, hadron (external-commit
joins, saved rooms) and the shared leaf. It does not cover what axion
adds (`docs/axion/THREAT_MODEL.md`).

`DESIGN.md` says what the model is. `INVARIANTS.md` states each guarantee
and the test that checks it; the ids below (T1, S7 and so on) are its.
`KNOWN_ISSUES.md` lists what is open. `docs/boson/DESIGN.md` §4 has the
arbiter's threat model in more detail. Where this file and
`INVARIANTS.md` disagree about whether something holds, `INVARIANTS.md`
is the one to trust.

Status words: **holds** (enforced, see the invariant), **accepted**
(known, decided not to defend), **open** (wanted, not built; do not
rely on it), **reasoned** (follows from the design, no test shows it).

## 1. What is protected

| Asset | Meaning |
|---|---|
| Content | Messages, state events, membership, room names, ephemeral traffic. |
| Authorship | An event is its sender's and nobody else's; a user's actions are bounded by their power level. |
| Membership | Who can read: exactly the devices of users the room's state says are joined or invited. |
| A user's identity in a room | Who may act as the user there: their leaf, and what may replace it. |
| History | Past traffic, after a key is lost or a member leaves. |
| Metadata | Which room, who is in it, who talks when. |
| Availability | The room keeps working, across netsplits of days. |

## 2. What is trusted, and for what

| Party | Trusted for | Not trusted for |
|---|---|---|
| A member's device | The content it can read; speaking as its own user. | Anything of another user. |
| The user's cross-signing master key | Being the user: it is the member id, and the root every leaf and signing key chains to. | n/a (it is the root) |
| The recovery key (secret storage) | Being the user after everything else is lost: it holds the succession key and the cross-signing keys. | n/a |
| The user's own homeserver | Liveness: login, to-device delivery, device lists, account data, one-time keys. That a session it logged out stays logged out: it witnesses a leaf's move only for one that is logged in (S15). | Content, ordering, membership, other users' devices, which saved copy is newest (R8). |
| A portable transport in the homeserver's place (`TRANSPORTS.md`) | Liveness, as a homeserver. | The same, and it logs nobody out: there is no witness, so S15 does not hold there. |
| The arbiter (optional) | The order of concurrent commits, with fraud detectable. | Content, membership, validity of anything. |
| Other homeservers, the network | Nothing. | |
| The MLS library, the SDK, the device's OS and storage | Correctness. | Out of scope (§6). |

Users verify each other out of band, as in any Matrix E2EE room. An
unverified user is whoever their homeserver says they are, at first
contact (G6, E7 below).

## 3. Adversaries

### 3.1 The network, a stranger, another homeserver

| Can | Cannot | Status |
|---|---|---|
| See ciphertext sizes and timing where it sits on the path. | Read, forge or get a leaf taken (no wanted device, G2). | holds |
| Ask the arbiter for a receipt for a commit, real or made up. | Have any member build on it. | holds |
| Send malformed or oversized input to a member it can address. | Crash or wedge a room by one malformed event. | holds for the cases known (a malformed member event is skipped); **open**: some queues are bounded only indirectly, file downloads are uncapped, and the MLS library panics on some local storage errors (`KNOWN_ISSUES.md`) |

### 3.2 A homeserver against its own users

It carries all of a user's traffic, and holds their device list, account
data and published keys.

| Can | Cannot | Result | Status |
|---|---|---|---|
| Drop, delay or replay to-device traffic. | Forge it, or reorder a room's events (their order is the DAG's, signed). | Indistinguishable from a netsplit; repair fills the gap when traffic resumes. Nothing is refused for its age (T5). A delay of over an hour while members on both sides commit leaves the group in two parts until a further commit (T3, `KNOWN_ISSUES.md` §3); state events cross by repair meanwhile, so a removal still reaches both, but a leaf key replaced on one side is not replaced on the other, and what is said on one side is not read on the other until the groups are one again (a message is re-sent only under an epoch both hold, S19). | holds, but for the two parts |
| Feed a user one branch of a fork and hide the other. | Make them build on a commit they refused or lack. | A split view while the isolation lasts; merges when it ends. | holds |
| Add a device to the user's device list. | Get it a leaf: not cross-signed, it is no device (G1); cross-signed by a stolen self-signing key, it is still let into nothing (S7, S10). | Nothing. | holds |
| Witness a leaf move for a device it should have logged out (with that device's help: it holds no leaf key to make a line with). | Make a line itself. | The removed device takes the leaf back (S15). | **accepted**: it is the party that does the removing |
| Serve an old copy of the saved rooms, or of the saved device group, or none. | Open them (R5, R6). | A new device starts from an old state: as if traffic since had been dropped. A device group it is pointed at is joined only on the word of a device this one verified (S10); a recovery with nobody to ask starts a new one (S11). An old copy of secret storage names an old device group to a login with the recovery key: with a device since removed that the server still lists, that login lands in the group as it was, with that device and no current key (S14). | **accepted** (R8) |
| Serve stale, repeated or no KeyPackages. | Make one it built be taken (signed by the device, leaf bound to the user). | A user with no usable package cannot be invited to a room of shared leaves (the bundle is sealed to one): denial only. A Welcome held back, or sent again, is dropped by a device that holds the room's group if the room has left its epoch (G7), and if its sender's leaf has moved since (S4). | holds |
| Withhold or swap another user's cross-signing keys before the users have verified. | Do so afterwards. | First contact is the server's word, as everywhere in Matrix. | **accepted** |
| Serve another master key for a user who is in a room. | Unseat a leaf of theirs or seat one of its own (a leaf is checked against the member id in the room's state, G1), so read a message. | Nothing. Where two members claim the address, the key it serves picks between them (§1a of `INVARIANTS.md`). | holds |
| Read, drop, replay or make up an answer that says a user's inbox key moved (it goes unsealed, G13). | Have one taken that the user's leaf did not sign, or for a key the room's state does not name for them, or under a leaf theirs does not give way to (S1). Move anything in the room by it: it only says where to seal. | It learns that a user's leaf moved from one inbox key to another, and the leaf's public keys and their chain; no room id and no device. Dropped, it is a netsplit; replayed, it names a key the room no longer names, or the key already in use. | holds |
| Hold back a user's saved rooms so that a recovery starts from before a member joined. | Keep that device from the room for good: the member's heads bring it up to date (G13). | As a netsplit. | holds |
| Send, in sync, a room with the id of one of the user's rooms (an id it has learnt: §4 says where one leaks). | Have anything it says of that room shown or taken as state: a server's sync is stripped of rooms the client holds as its own, and a room a server told the client of is never taken up as one of them, nor as the user's device group. | Nothing. | holds since the audit of 2026-12-17; no test |
| Store the media a room's events point to. | Read it: media is encrypted in such a room as in any encrypted one (it was not, before the audit of 2026-12-17: a room has no `m.room.encryption` event to say so). A room's avatar is still uploaded as it is (`KNOWN_ISSUES.md` §3). | Sizes and times of uploads and fetches. | holds for media; **open** for avatars |
| See which of its users' devices exchange envelopes, and when. | See a room id, state, or content. | §4. | **open** |
| Be asked about a room by a client that forgot what kind of room it was (a tag, `m.direct`, a report, a push rule named by the room, an avatar uploaded in the clear). | Be asked: no request that names a photon room in its path, query or body leaves the client, whoever made it, and an avatar is not uploaded. | `HttpClient::names_photon_room`, `Room::upload_avatar`; `hadron_shared::test_no_request_to_the_server_names_a_photon_room`. A file over the wire is not searched (it is not text), and an id an app hashes or splits before sending is the app's. | holds |

### 3.3 The arbiter

| Can | Cannot | Status |
|---|---|---|
| Order concurrent commits as it likes, so pick which fork wins. | Add or remove anyone (every member validates every commit); read anything; issue two rulings members will both follow without it showing. | holds |
| With a member's homeserver: keep that member on a separate ruled history. | Keep it up past the isolation, or change membership. | holds |
| Sequenced (`vanilla_mls`) rooms: stall membership changes by being unreachable; store commit ciphertext. | Read it, or split the group. | holds (the stall is by design) |
| Be impersonated by the homeserver that relays its key. | n/a | **open** (the arbiter's key is not pinned in room state) |

Replacing a misbehaving arbiter is **open**.

### 3.4 A current member, acting in bad faith

| Can | Cannot | Status |
|---|---|---|
| Fetch any commit event of the room, from before they joined too (G13): who committed, when, on which epoch, and the MLS commit, which names the leaves it adds and removes. | Open what a commit carries for the epoch it was made on, or fetch a message from before they joined. | **accepted**: the room's state, which every member is sent whole, says as much |
| Read everything while a member. Fork, refuse honest commits, churn (staying on an epoch others refused costs each of them one commit, G10). Put a user out of the group between their member event naming a new leaf key and their commit moving the leaf (G8: a leaf behind the state may be removed), until their device adds itself again. | Add a device the room's state does not want, remove one it wants (G2, G4); roll another's leaf back to an older key. | holds; the remedy is the kick |
| Make a commit that names, for the room's seal, state heads other than its event's: members refuse it, and it moves no seal for whoever does not hold the heads named. | Have a joiner seal the room's state elsewhere than the members on its epoch: the seal is in the group's context, which a ticket's GroupInfo is signed over (G11). | holds |
| Commit at any time, with a seal built on the one its base had. | Seal the room at state from before a ban, a kick or a demotion, so that what came after is void until someone seals it again: a commit whose heads are not built on every head its base sealed is refused (G11). | holds since the audit of 2026-12-17; no test of the attack |
| Have a commit refused, and commit again on it. | Have the second stand with what the first was refused for still in it: a device nobody admitted to a device group, a leaf under a key it may not take, another member's leaf removed and not put back (`docs/boson/DESIGN.md` §3.3). | holds since the audit of 2026-12-17; the rule is in the commit model, the attack in no test |
| Write any event their power level allows. | Write as another user, whoever relays the event (E1). | holds |
| Relay another's event with its content cut to the redacted form. | Alter it otherwise. | **accepted** (the first copy held wins) |
| Prove to a third party what another member wrote (events are signed). | n/a | **accepted**: no deniability |
| Keep everything they read. | Read what is sent after their removal is merged. | holds; between the removal and its merge on each fork: **accepted** |

An invited user is a member for repair: they are sent state, and
messages from the point of the invite. **accepted**

### 3.5 A removed member

| Can | Cannot | Status |
|---|---|---|
| Keep what they read. | Rejoin by external commit: their leaf is not wanted (G3). | holds |
| Send on an epoch from before their removal (a fork from there). | Change the room's state: it follows the seal of the winning epoch. | holds |
| Report commits to the arbiter. | Have them built on. | holds |
| Send heads to a member, and so learn the ids of that member's latest events from the request for what the heads name (an id is a hash; G13). | Learn their content, or be told anything else: only a member's heads are answered with heads or a way into the group. | **accepted** |

### 3.6 A user's own device, compromised


**While it is still one of the user's devices** it is the user: it holds
the leaf key, the self-signing seed and the master key.

| Can | Status |
|---|---|
| Read every room and speak as the user in all of them. | inherent |
| Let further devices into the device group (S7: it is a sibling there). | inherent |
| Pin the user's leaves to a succession key of its own, after which the user's recovery key replaces nothing (S13). | **accepted**; for the remedy and its limits see "Once a device has taken the leaf" below |
| It cannot read the succession key (secret storage only, R3), so until it re-pins, the recovery key takes the leaf back. | holds |

**Once the user removes it** (the remaining devices rotate the leaf key):

| Can | Cannot | Status |
|---|---|---|
| Read what it already held, and past epochs not yet retired. | Take the leaf back with the key it kept or a line it extends (S2). | holds |
| Write events positioned before the rotation. | Sign anything positioned after it (E3); have its sealed traffic answered (S4); take the user's member slot back with a member event under the old key (E8). | holds |
| Invite as the user, with the key it kept, somebody who holds no room with them (who has no leaf to know the user by). | Invite, or send any other first message of a room to, somebody who holds a room with the user: they hold the sender to the leaf they know (S4, `hadron_shared::test_an_invite_from_a_key_its_sender_left_is_dropped`). | **accepted** for the stranger, as first contact is (`KNOWN_ISSUES.md` §1) |
| Sign a new device with the self-signing key. | Get that device into the device group, so the leaf key (S7). | holds |
| Make a line of its own with the self-signing key and pin it to the user's succession key (which is public). | With whoever writes account data (the homeserver): have a device that logs in with the recovery key open a snapshot key of its choosing. The wrap's leaf must be of the line secret storage names (R6). | holds (`formal/saved_rooms.spthy`) |
| Make a leaf for the user that verifies under the master key (a line extended from a key the leaf left, or one the self-signing key starts), and have a joining device take it in a tree it is handed, only where that device's state names no leaf for the user yet. | Have a member add such a leaf by a commit, or a joiner whose state names the user's leaf take it in a tree (a ticket's, a Welcome's, a sibling's): each must follow the named leaf (G6; `formal/group_entry.spthy`). | holds |
| Sign events as the user where their slot names no leaf: before their first member event, and after a kick or a ban (which carry none), with the self-signing key (E7; `formal/event_authorship.spthy`). | Sign anything where the slot names a key of the leaf, by their member event or a true invite (E1, E3). | **accepted** (first contact) |
| Make a succession key with the master key. Against a user who never set recovery up on a hadron device, whose leaf has no pin (the first hadron device given the recovery key pins it, where recovery was set up elsewhere): replace the leaf with it, have their devices take up a device group of its own, and so read their rooms (the shortcut of S6; `formal/composed.spthy`, the master key's witnesses). | Replace a leaf that is pinned with it, which every leaf is once recovery is set up (S5, S6). Accept an invite as the user, if the inviter shares a room with them: the invite names their leaf (G6). Where the inviter does not, it can, with the server's help: **accepted** (§5). | holds / accepted |
| Open an invite bundle or a Welcome made with a KeyPackage from before, for as long as the server serves one and a committer claims it (it keeps the private halves; the day's grace only makes the user's own devices forget theirs). | Where the committer shares a room with the user: a package under a key the leaf has left adds nobody (G6). At first contact the committer takes what it is served. | holds / accepted at first contact |
| Read rooms saved under the keys it held. | Read anything saved after the rotation (R5). | holds |
| Ask to be let back in after a recovery (it must be in the user's device list to be heard, so it needs a login or the homeserver's help), and be let in if the user then verifies it from the device that recovered. | Be let back in on the strength of a leaf key it held, whichever keys the recovery replaced and however the server rolled the saved rooms back: the device that recovered admits only a device the user verified from it (S11). | **fixed**: `shared.rs: on_return`; `hadron_shared::test_a_device_nobody_answers...`; `formal/device_group.spthy` and `formal/composed.spthy`, `only_the_users_devices_are_in_the_group` (with `-DLET_BACK_BY_KEY`, the code as it was, `witness_with_a_removed_device_and_a_recovery_of_an_old_key_a_thief_is_in_the_group` finds the trace) |
| Read a room after a fork takes its user's leaf back to a key it holds (a branch from an older epoch, winning by an epoch id its committer chose, in a room with no arbiter and no witness in the leaf's line), until a member who has heard of the move mends the fork. | Stay in the tree once the fork is mended, whether or not the user has a KeyPackage to be added back by (G8), or write as the user. | **closed** (`KNOWN_ISSUES.md`). |
| Read the device group as saved (who the user's devices are). | Any room from it (R6). | holds |

In rooms that have not heard of the rotation (the far side of a
netsplit) the old key still stands until they do: validity is by
position (T2). **accepted**

**Once a device has taken the leaf** (by re-pinning before it is
removed, S13, or by a move of the leaf from before its removal that wins
under one of the limits of S15), the user's own devices and recovery key
do not get it back.
What is left:

- *Kick and re-invite, by each room.* A member with power removes the
  user; the leaf goes with the next commit; the invite names the leaf
  the inviter knows the user by (G6) and the join has to follow from
  it. **Weak, and untested for shared leaves**: the inviter's client
  takes the latest line it has seen in any room it shares with the
  user, which is the thief's wherever the thief got there; if it names
  none, the thief (who holds the cross-signing keys) accepts the invite
  as validly as the user; nobody is asked which line is the real one;
  a user who is a room's only admin has nobody to kick them.
- *A new identity.* The user resets cross-signing, which is a new
  member id; each room invites the new id and removes the old. The
  thief's keys chain to the old master key and get nothing from the
  new invite. This works, at the price of the user being a new member
  in every room, room by room.

### 3.7 The recovery key, or secret storage, stolen

Whoever holds it is the user: they read the succession key and the
cross-signing keys, replace the leaf in every room and open the saved
rooms. Nothing in hadron limits this but one thing: a leaf that
replaces another is given no messages from before it (S21), so a thief
who finds no device of the user's online reads what is said from then
on and not what was said before. Saved rooms hold state, not messages.
While a device of the user's is online the thief need not even replace
the leaf: that device lets theirs into the device group on the
succession key's signature (S14), and no room sees a change. The
user's devices see a new device in their device group, and the account
a new device; rooms see nothing but a new slot when it first sends.
That device is on the user's own line and is given the history like any
other of theirs: S21 does not cover it. Closing that means a device
asking its user before it lets one in on the succession key's word,
which is the app's to do and is not done.
Changing the recovery key *with* the old one carries the succession key
over, so the thief's copy still works; only a reset *without* it makes
a new succession key and retires the old (R9). **accepted**, and worth
telling users.

The reverse: a user who loses the recovery key and every device has
lost the account in every room. With a device left, they reset recovery
and nothing is lost (R9). A user who loses every device and keeps the
recovery key keeps the account and their rooms, and loses what was said
before they recovered (S21): nobody can tell them from the thief.

### 3.8 Rooms of a leaf per device

There are none: with hadron a user's devices always share one leaf
(2026-12-15). What a dumped device could do there (come back at any
time by external commit as itself; forge the user's events and read the
saved rooms with the self-signing seed) no longer has a room to be done
in. A user's device group still holds a leaf per device: a device gets
into it only on another's say-so (S7, S10) and it hands out nothing but
by the checks of §3.6.

### 3.9 Rooms a transport carries

A room made over a transport that carries rooms (Pigeonhole with
`Config::rooms`, `TRANSPORTS.md` §2.4) has no MLS group. Sections 3.3 to
3.8 are about a group it does not have. What stands in for it:

- **Confidentiality is the transport's group.** Whoever is in the
  katzenqt1 group reads the room; events are not encrypted again. A
  device's stolen state reads the room until the group is replaced:
  there is no post-compromise security.
- **A removed member keeps reading.** **open**: removal (a new group the
  rest move to) is not built. Their events are refused by the auth rules
  as in any room.
- **Authorship is unchanged**: events are signed under a key the
  self-signing key delegates, so a member cannot write as another. A
  dumped device that holds the self-signing seed can, as in 3.6.
- **Getting in**: a device is let into the group by the inviter's
  device, if it sees the device's user invited or joined in room state.
  A member acting in bad faith can let anyone in (as a member of an MLS
  group can hand out what it reads); a stranger cannot ask, since a
  voucher is taken only from a contact, in the group of the two of us,
  and a contact sees no invite or voucher but their own.

## 4. What is not hidden

- **The membership graph**: every envelope names its sender and its
  recipients, and invites, key claims and key queries are made logged
  in. Axion (`docs/axion/THREAT_MODEL.md`) is the layer that hides it.
- **The arbiter** sees who commits, when, and the shape of the commit
  DAG, for a room it knows by a hash of its id.
- **Timing and size** of traffic.
- **Which ciphersuite an account uses**: its KeyPackages say so, and
  so do the names its saved state and secrets are kept under
  (`DESIGN.md` §1).
- **With a direct route on** (`TRANSPORTS.md` §3): a room's members
  learn each other's IP addresses, and the local network learns that an
  endpoint of hadron's is on it (not whose). What goes directly is
  hidden from every server: messages, and the key queries and KeyPackage
  claims for users we already share a room with. A device made
  discoverable (off by default) also tells the local network its user
  id, and gives whoever is on that network the homeserver's power to
  serve keys and inject or swallow to-device messages
  (`TRANSPORTS.md` §3.2).
- Hidden, where a conventional encrypted room shows them: the room id,
  state, membership events, power levels, and (with a shared leaf)
  which of a user's devices is which in a room.

## 5. Limits of the cryptographic properties

| Property | What holds | What does not |
|---|---|---|
| Confidentiality | MLS; only wanted leaves hold an epoch. | n/a |
| Forward secrecy | Across epochs by a puncturable init secret; within one, message keys kept an hour (`docs/boson/KNOWN_ISSUES.md` §1); an epoch's secrets go when it retires. | Epochs are retired by leaving the extremity set, not by time, so a long netsplit keeps them (T3, by requirement). An external commit's init secret is not puncturable. **accepted** |
| Post-compromise security | Shared leaf: removal of the device rotates the leaf key and everything derived from it (§3.6). Every commit rotates the committer's path. | A device not removed is never healed. |
| Authenticity | Every event signed by a key chained to the sender's master key, judged where it sits (E1, E3). | Rooms made by an mxid with no cross-signing are unsigned (E4); a client that requires cross-signing refuses them. |
| First contact | An invite names the leaf the inviter knows the user by from a room they share, and the room takes no other leaf or member event for them (G6, E7). | An inviter who shares no room with the user names nothing: a stolen master key, with the server's help, can then accept the invite as the user. The alternative, members remembering a user's leaf outside the room's history, would have members judge the same join differently (T1). A malicious inviter can name nothing, which is the same case. **accepted** |
| Deniability | None. | **accepted** |
| Availability | No single party can stop a room: forks heal, repair is between members. | A member can churn; the arbiter can stall a sequenced room; resource limits are partial (§3.1). |

## 6. Out of scope

- A compromised device that the user has not removed (it is the user).
- Malware on the device, its OS, its storage at rest.
- Bugs in the MLS library beyond those listed in `KNOWN_ISSUES.md`, and
  side channels.
- Traffic analysis by a global observer.
- Coercion of a user; a verified user who lies.
- The homeserver's own authentication (who may log in as the user).
  A login is not a device of the user's until it is cross-signed and
  let into the device group.

## 7. Open, in the order it matters

0. Three limits that make a row above weaker than it reads
   (`INVARIANTS.md` §1a): a removed device's messages from before its
   removal, on epochs still held (§3.6: its move of the leaf and its
   member event lose, S15, E8); self-asserted locators (§3.4); rotation
   that depends on one device and on the server's device list (§3.2,
   §3.6).
1. (Closed: hadron has no rooms of a leaf per device, §3.8.)
2. The arbiter's key is not pinned; the arbiter cannot be replaced.
3. A device not yet removed can re-pin the leaf (S13): accepted, but
   the only remedy that holds is a new identity, room by room; kick and
   re-invite is weak and untested (§3.6).
4. Denial of service: queue bounds, download size, panics in the MLS
   library.
5. The membership graph is visible to homeservers.
6. Not tested against a real homeserver: a second device let in by
   verification (not the recovery key), a change of recovery key, a
   recovery-key login with no device online, and what a removed device
   can still do. The rows of §3.6 are checked against the mock server
   only.
