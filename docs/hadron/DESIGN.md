# Hadron: the model

Hadron (`experimental-hadron`) is boson (`docs/boson/DESIGN.md`) with no
need for a member to be online when a device joins: a device adds itself
to a room's MLS group by an external commit, and a user's rooms are saved,
sealed, in their account data. A user's devices share one MLS leaf per
room (there is no hadron of a leaf per device), control traffic is sealed
to a key in the room's state in place of Olm, and a key kept in secret
storage (the *succession key*) is what recovers a user's place in a room. Hadron
does not hide the membership graph from homeservers (`docs/axion/` does),
and its recovery is only as strong as the user's recovery key.

This file describes the whole model, including a summary of the layers
below (§2 to §4), so that it can be read by itself.

- [`INVARIANTS.md`](INVARIANTS.md) says what the model guarantees and
  which code and test hold each guarantee. Its ids (T1, S7, ...) are
  cited here and in code comments.
- [`THREAT_MODEL.md`](THREAT_MODEL.md) says who it defends against and
  what is left undefended.
- [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) lists what is open or accepted.
- [`VIRTUAL_CLIENTS.md`](VIRTUAL_CLIENTS.md) gives the reasoning behind
  one leaf per user and how it relates to the IETF draft.
- [`TRANSPORTS.md`](TRANSPORTS.md) says what hadron needs of a
  homeserver, what can stand in for one (a folder, atproto, XMPP, ActivityPub) and how
  devices talk directly (iroh): messages, key queries and KeyPackage
  claims.
- [`QOS.md`](QOS.md) is a proposal for delivery priority; none of it is
  built.

Status words: **built** (in code, tested), **shortcut** (built, with a
known ceiling, marked `Shortcut:` in code), **accepted** (a known limit,
decided not to defend), **open** (not built).

## 1. What it is

A Matrix room that no server holds. The room's events, state and keys
live only on its members' devices. The homeserver is used for login,
device lists, cross-signing keys, secret storage, account data, one-time
keys and to-device delivery, and (optionally) one server orders commits.
Encryption is MLS (RFC 9420), made tolerant of forks.

Layers, each a cargo feature that implies the one before:

| Layer | Feature | What it adds | Code |
|---|---|---|---|
| Photon | `experimental-photon` | The room DAG on the client: events, auth rules, state resolution, repair. Olm/Megolm transport. | `photon/{mod,dag,event,repair,store,lifecycle}.rs`, `photon/neutrino/` |
| Fermion | `experimental-fermion` | One MLS group per room; traffic as MLS messages; every member validates every commit. | `photon/fermion/{mod,member,keys,transport}.rs` |
| Boson | (fermion) | Fork-tolerant MLS (DMLS), the arbiter, the seal. | `photon/fermion/arbiter.rs`, the MLS library |
| Member keys | (photon) | A member is a key, not an address; events are signed. | `photon/identity.rs` |
| Hadron | `experimental-hadron` | Devices add themselves by external commit; rooms saved to account data. One leaf per user (virtual clients), device group, succession key, sealed inbox. | `photon/fermion/{hadron,shared,inbox}.rs` |
| PQ | `experimental-hadron-pq` | X-Wing ciphersuite. | the MLS library |

A build speaks one ciphersuite, and a group, a leaf and a KeyPackage of
one are of no use to a build of the other. So everything an account
keeps or publishes on its server by name is named for the ciphersuite
(`fermion/mod.rs: suite_name!`): the one-time key algorithm KeyPackages
are published under, the account data of saved rooms, the saved device
group, the wrapped snapshot key and admissions (§7), and the secrets
naming the succession key, the device group and the leaf's line (§6).
The first ciphersuite (X25519) has the bare names; X-Wing's carry
`.xwing` (`…fermion.v1.key_package.xwing`, `…hadron.xwing.rooms`). An
account used from builds of both is two users of hadron who share a
Matrix identity: each has its own leaf, device group, succession key and
rooms, and a claim for a KeyPackage is never answered with one the
claimer cannot use. A user on one cannot invite a user who is only on
the other.

So that a client can say so, rather than show no rooms, the account
lists the ciphersuites its devices hold rooms in, by their MLS numbers,
in the account data `org.matrix.experimental.hadron.suites`
(`{"suites": [1, 77]}`; `fermion/keys.rs: account_suites`). A device
adds its own once its leaf is pinned, and none is taken out. A client
whose ciphersuite is not listed, where the list is not empty, warns its
user before they set anything up. And a key of another ciphersuite's
length is an error wherever it turns up (`fermion/guard.rs`), as is a
group of another ciphersuite left in a device's store.

The MLS library is a fork of OpenMLS (`element-hq/openmls-dmls`): one
storage partition per epoch,
epochs named by an exporter secret, puncturable `init_secret`, external
commits that replace a leaf, a leaf ratchet split into slots, a commit
path derived from the leaf key.

## 2. The room (photon)

- **Events** are Matrix PDUs (room version 12 rules, state-DAG links as
  MSC4242) minus what a server adds. Each names the events and the state
  events it was built on, carries content hashes, and is signed (§4).
  **built**
- **Authorisation and state resolution** run on every client over its
  own copy of the DAG, exactly as a server would. Membership, power
  levels and the rest are ordinary state events. **built**
- **Validity is positional**: an event is judged by its signature,
  hashes and place in the DAG, never by the receiver's clock or current
  state. A netsplit of days is normal operation (`INVARIANTS.md` §1).
  **built**
- **Repair** is pull-based between members: heads are announced
  periodically, a device asks for the ancestors of what it cannot place
  and accepts only what is hash-reachable from what it asked for.
  History is gated per user: state always, messages only where that
  user was joined or invited, and (one leaf per user) only where their
  member event named a leaf of the line theirs is on now, so a leaf a
  recovery put in place of another is given nothing from before it
  (§7, `INVARIANTS.md` S21). **built**
- **Size**: an event is at most 65,535 bytes. A commit bigger than
  24KiB (a fork resolution re-adding many devices, or one in a large
  room whose members never committed, §6.5) travels as an encrypted
  file, deflated, its key and hash in the commit event, so the event's
  id covers it; a receiver that cannot fetch the file leaves the commit
  for its next look. **built**

## 3. The group (fermion and boson)

(One kind of room has no group at all: a room its transport carries,
whose members are whoever the transport let in. `TRANSPORTS.md` §2.4.
Everything from here to section 7 is about the others.)

- **One MLS group per room.** Every event and ephemeral payload is an MLS
  application message of it, sent to-device. An envelope names only its
  DMLS epoch id (an exporter secret, new with every commit); the MLS
  header's group id and epoch number are stripped and put back by the
  receiver. No server is shown a room id. **built**
- **The roster follows room state.** The leaves wanted are those of the
  users whose membership is join or invite. Members reconcile the group
  to that set themselves: the lowest leaf with a difference commits at
  once, the rest after a delay by rank. **built**
- **Every member validates every commit** against its own resolution of
  the room state, at the commit's base epoch: signer bound to the
  event's sender, every Add wanted, every Remove unwanted, only Add,
  Remove and ExternalInit proposals and, in a member's commit, the one
  that sets the seal (G11). A commit that fails is merged into
  a *tainted* partition (readable, never built on) and resolved away by
  the refuser's next commit, unless a later commit on it leaves only
  wanted leaves (`docs/boson/DESIGN.md` §3.3). **built**
- **Forks.** Commits name the epoch they build on (`base`) and those
  they close (`resolves`). A concurrent commit makes a sibling epoch,
  not an error; both stay readable. A fork is closed only by a commit (a
  *resolution*), never by a local choice. **built**
- **A resolution holds in either order.** A commit names the branches it
  resolves. A member that follows it before one of those branches has
  reached it remembers the name, and holds that branch as past when its
  commit arrives (`Epochs::advance`, G9). Otherwise two members with
  the same commits would hold different extremities, and the one that
  saw the branch late would mend a fork nobody else has.
- **A refusal is a fork to whoever refused.** A commit is judged on
  the room as its reader holds it then, so one member may refuse what
  the others followed, for a reason that later state removes (a kick
  and a re-invite that cross a join). Nothing judges it again. A member
  that hears a member of the room is on an epoch it refused mends as
  for a fork, and a device whose ticket's epoch the room built on asks
  for a ticket again (G10). A member whose leaf was taken out
  meanwhile is given one again by a member (G12). **built**
- **The seal is in the group's context.** The seal is a fact of the
  group, so the group holds it: each commit a member makes sets a
  group context extension to the state heads of its event (receivers
  refuse one that names anything else), an external commit cannot
  change the context, and a GroupInfo is signed over it. So everyone
  on an epoch reads one seal from their own group, a device that adds
  itself included: a ticket names no seal, and a joiner needs no
  commit from before it joined (it is sent none), only the state
  events named (G11). Every leaf says it supports the extension.
  **built**
- **The tree is a copy of the room's state.** The state (which no fork
  of the group can change) says who is in the room and, where a user's
  devices share a leaf, which key the leaf has. Each branch of a fork
  has its own tree, and the rule that picks the winner promises nothing
  about it: what the losing branch did is done again by the resolution,
  which adds the members the winner lacks, removes those the state does
  not want, and removes a leaf under a key the state has seen its user
  leave (putting it back by a KeyPackage of theirs, or leaving their
  device to add itself). A member put out by a resolution leaves every
  branch it resolved, and joins again. A member signs by the key the
  state has for them, whatever the tree has. So a new way to make a
  branch (a late Welcome, a join on an old ticket) needs no rule of its
  own in the fork rule. **built** (`INVARIANTS.md` G8, S20)
- **Past epochs** are kept while they may be needed and retired by
  leaving the extremity set, not by count. **built**; **shortcut**: kept
  whole (about 5KB per member per epoch per device), delta storage is
  open.
- **The arbiter** (optional, and not named unless the creator asks:
  `Photon::set_arbiter_rooms`; a sequenced room always names one) is one
  homeserver named in room state. It
  keeps a signed, hash-chained log of commit names in the order it heard
  them and judges nothing. Its order picks a fork's winner (the branch
  ruled first); without it, the lowest epoch id wins. A member that
  is not the one elected to resolve a fork waits a commit delay first,
  doubled for each fork in a row it ended up resolving (its resolutions
  were crossing the others'), until the room is whole again. Equivocation is
  detectable and makes members ignore it. It knows a room only by a hash
  of its id. **built**; replacing it or having several is **open**.
- **The seal.** The state heads of the last commit a member made on
  the winning epoch's branch (a device adding itself moves no seal),
  held in the group's context (G11). A state event counts only if that committer saw it, it was
  built on the sealed state, or the sealed state authorises it; what a
  partition's other side wrote is not voided. **built**
- **Sequenced mode** (`vanilla_mls` on the arbiter event): no forks. The
  arbiter keeps an encrypted log of commits and members apply it in
  order. Membership freezes while the arbiter is unreachable. A member
  that cannot apply a logged commit yet (it lacks an event the commit
  is built on) commits nothing until it can. Kept
  working beside hadron rooms as a requirement (`INVARIANTS.md` M1).
  **built**

Detail and threat model: `docs/boson/DESIGN.md`.

## 4. Who a member is (member keys)

- A member id is the user's cross-signing master key:
  `@<master key>:key.invalid`. Addresses (mxids) are *locators* in the
  member event, used only to route traffic and to show names. **built**
- A leaf that claims an address is checked against the master key of
  the member whose locator that address is, as the room's state has it.
  The homeserver's copy of the user's keys is used only where the room
  cannot say: nobody under a key claims the address (a member with no
  identity, or a room we do not hold yet), or several members do, of
  whom the one it serves is taken (locators are self-asserted,
  `KNOWN_ISSUES.md`). **built**
- A device's own leaf (in its user's device group, and in rooms
  without hadron) carries its
  self-signing key's certificate for it, as a shared leaf carries its
  chain. Where cross-signing is required, the leaf is taken only if the
  certificate chains to a master key the room names its user by: not on
  the identity a homeserver serves for them, and not on trust where
  their devices cannot be seen (G1). A member with no cross-signing
  identity gets no leaf, and a device of our own that is not
  cross-signed is neither asked for anything nor let into the device
  group (MSC4153). **built**
- Every event is signed by a *signing key* the sender's own member event
  delegates (the creator's is in the create event too). A relayed event
  is its sender's only by that signature. **built**
- Rooms made by an mxid with no cross-signing are unsigned, and refused
  by a client that requires cross-signing. **built**

Which key signs depends on the room:

| Room | Signing key derived from | Vouched for by |
|---|---|---|
| The device group | the self-signing seed | the self-signing key |
| Shared leaf | the room's leaf key (so it moves when the leaf's key moves) | the leaf key, whose identity chains to the master key |

Where the member event has not caught up with the key, an event carries
its delegation itself. A delegation is taken only if it is one the
member's leaf, as the state before that event has it, may give way to
(§6.3). **built**

## 5. Joining without anyone online (hadron)

A user's leaf is added by whoever invites them (§6.5), and where the
room's state wants a leaf the tree still lacks a little later (a kick
that crossed the invite or the join took it out, or the inviter went
away), by a member, from a KeyPackage (`arbiter.rs: reconcile_as`, after
two commit delays more than its rank, so the inviter comes first; G12).
Where nobody can, a device adds itself by an MLS
external commit on a GroupInfo it was handed (a *ticket*):

- an invitee, on the ticket in its invite;
- a user's new device, on the ticket saved in account data (§7);
- a device the group moved on without, on a fresh ticket it asks a
  member for, replacing its own old leaf and nothing else. (It asks
  when a member is on an epoch whose commit is built on one it never
  knew. **open**: not when that base is one it held and has deleted,
  as after a split of over an hour with a commit on each side; the
  next commit by either mends that, `KNOWN_ISSUES.md` §3.)

The joiner holds no epoch the members hold, so its commit goes to them
directly, not as an MLS message. Members check the leaf it adds as they
check any Add. A removed user cannot rejoin this way: their leaf is not
wanted. **built**

Devices that join at once land on sibling epochs none of them can read;
the member holding the base brings them together with Welcomes.
**built**, costly under join storms.

An external commit's init secret is not puncturable: whoever holds the
epoch it was built on can derive the epoch it starts (`KNOWN_ISSUES.md`).
**accepted**

## 6. One leaf per user (shared leaf)

A room's group holds one leaf per
user, named `(user, "*")`. The room sees users, not devices: a device
coming or going costs the room nothing unless the leaf's key has to
change.

### 6.1 Keys

```
 recovery key (typed by the user) ── opens ──> secret storage (4S, on the server, encrypted)
                                                 ├─ master / self-signing / user-signing seeds
                                                 └─ succession secret            (on no device)

 master key (MSK) ── signs ──> self-signing key (SSK) ── signs ──> devices
      │                              │  └─ vouches for a device's first leaf line (recovery 0)
      │                              └─ derives: device-group event signer, pointer key
      └─ signs ──> succession key ── vouches for a leaf line that replaces another (recovery > 0)
                         │           and for a device joining the device group with nobody to ask
                         └─ seal key (HPKE): the snapshot key is wrapped to it

 leaf key (random, per line; shared by the user's devices in the device group)
      ├─ signs the leaf, commits, sealed traffic
      ├─ signs for the next key of its line (a device left)
      ├─ derives: inbox key (HPKE; in the member event)
      ├─ derives: event signing key (delegated in the member event)
      └─ derives: snapshot key (rooms saved in account data)
```

| Key | Lives | Changes when |
|---|---|---|
| Master, self-signing | secret storage; cached on every verified device by the SDK | never |
| Succession | secret storage only; in memory while unlocked | never (a later one is ignored by anyone who knew the first) |
| Leaf key | every device in the device group | a device leaves the account; a recovery |
| Inbox, event signing, snapshot keys | derived from the leaf key | with it |
| Pointer key | derived from the self-signing seed | never |
| KeyPackage private halves | every device in the device group | spent, expired, or a day after a device leaves |

What each is worth to a thief once the device is out: `INVARIANTS.md` §5.

### 6.2 The device group

Each user has a room of their own with nobody else in it, typed
`io.element.hadron.devices`, whose group holds one leaf per device. Its
messages (never events) carry between the user's devices:

- a leaf's state for a room (`Get`, `State`): a device with no group for
  a room takes it up from a sibling and the room sees nothing;
- a leaf's new private key after a commit (`Key`), with which siblings
  follow the commit;
- KeyPackage private halves and the current leaf key (`Packages`), so
  any device can open a Welcome, and a device that arrives later is
  given what the others hold.

An invite is accepted once for the user, not once per device: the join
is sent to the user's other devices like any event of the room, and a
device that holds the invite and sees its own user's join in the room's
state shows the room as joined (it holds the group already, by the
Welcome, and takes a slot when it first sends).

**Admission.** A device joins the device group by an external commit
that carries a say-so: the signature of a device that has a leaf in the
epoch the commit is built on. Holding the cross-signing keys is not
enough (every device caches them), nor is the succession key (§7). The
sibling signs when the app calls `admit_device` and leaves the signature
in account data. The signature names the device group, and the new
device takes it only from a device it has itself verified (or one that
showed it the leaf in answer to its recovery, which counts for this
alone and is not local trust), so it joins
that sibling's group whatever account data points at. A device admits,
at its next resync, every device of the user's it holds as locally
verified (the user verified it from here). **built**; **shortcut**:
local trust set for any other reason admits too; not tried against a
real interactive verification; the new device picks the signature up on
its next `restore_rooms`.

**shortcut**: two first devices starting at once make two device groups
(the lowest room id is used); the room is left out of the room list service's
lists but shows to a client that lists `Client::rooms` itself; a device
left on a losing branch of it has to join again.

### 6.3 The leaf's line

A shared leaf's identity holds a *line* of keys: a first key vouched for
with a *recovery number*, then each later key signed by the one before.
A line is *pinned* to a succession key: the one that vouched for its
first key, or the last one a link of the line names (the leaf's own
devices set recovery up, or changed the recovery key without the old
one). A user's leaf gives way to a new key only if:

1. it is the same key; or
2. the old key is on the new key's line (the user's devices moved it);
   or
3. the new line has a higher recovery number and was vouched for by the
   succession key the old line is pinned to; or
4. the two lines part at a key both come from, and the user's
   homeserver *witnessed* the new one later than the old (or the old not
   at all) after that (§6.7).

Recovery numbers are times, compared only with each other. The
self-signing key vouches only for recovery number 0, which outranks
nothing. So a device that left cannot take the leaf back, and a stolen
master key cannot replace a leaf.

Every leaf is pinned: a user's leaf goes into no room, and no KeyPackage
is published for it, until its line names a succession key, and members
take no leaf without one. So a user sets recovery up (secret storage has
to exist) before they are in any room. **built**

Where a room holds no leaf of a user yet there is nothing for a new one
to follow from, so the invite supplies it: it names the user's leaf as
the inviter knows it (the latest the user's own member events give in
the rooms the inviter holds). The invited user's first leaf, the
KeyPackage the inviter adds them by, and their first member event must
each be one that leaf may give way to, by the rule above. It is in the
room's state, so every member judges alike: a leaf new to the group is
held to the leaf the member events name for its user in the state the
commit was made on (the invite's leaf, or the leaf their own event delegates by,
once they have joined), not to the receiver's state when it arrives. A
member event whose content is not what its id commits to is refused
(taken as redacted, it would name nothing), and an invite does not
replace a member event that names a leaf with one that names an earlier
leaf or none. **built**; **accepted**: an
inviter who shares no room with the user has nothing to name, and the
room then takes any pinned line the user's master key chains to (the
master key is what a user is, on first contact). **shortcut**: an
inviter whose knowledge is behind a change of succession key followed by
a recovery names a leaf the user can no longer follow from; the invite
has to be sent again once the inviter has caught up.

**accepted**: a device that still holds the leaf's current key (one
not yet removed) and the master key can pin the line to a succession key
of its own, after which the user's recovery key replaces nothing
(`INVARIANTS.md` S13). That is the price of a lost recovery key not
being the end of recovery; the remedy is the one for any compromised
member, removal by the room (the leaf is then added afresh).

The same rule decides whose sealed traffic is answered (§6.6) and whose
events are signed (§4).

### 6.4 Slots and commits

- The leaf's identity lists a *slot* per device; the leaf's ratchet is
  split by slot, so two devices never share a sending key. A device with
  no slot only listens, and takes one by a commit when it first sends.
  **built**; **shortcut**: 16 slots per user, never freed.
- A commit by the leaf derives its path from the new leaf key, so the
  author sends siblings that one key. **shortcut**: a sibling that
  misses it waits on that commit.
- A user's devices share one place in the commit elections and take
  turns by slot.

### 6.5 Invites

The inviter claims a KeyPackage of the invitee's shared leaf before it
says anything in the room. The invite bundle (the room's state and a
ticket) is sealed by HPKE to the package's init key, signed by the
inviter's leaf key like any control traffic (§6.6), and sent to
to-device's `*`. The same package adds the invitee's leaf by a commit,
and the Welcome with its history goes sealed to the same key; joining is
then no commit. A device that finds its leaf still as the package made
it commits once, changing nothing (staggered by leaf): that fills the
nodes above the leaf, and until it does every commit in the room carries
a ciphertext for that leaf alone (§9). No Olm session is made and nobody's device list picks
who can read it: whichever of the invitee's devices holds the package's
private half does (they share them, §6.2). **built**

- With nothing to claim there is no invite: it is refused before the
  invite event is written. A user must have set up recovery (S6) and
  published packages to be invited.
- A one-time package's private half goes when a device has opened the
  Welcome made with it (or when it expires), so a later compromise of
  that device reads neither. The last-resort package, served when the
  one-time ones run out, opens every bundle sealed to it until it is
  replaced. **shortcut**
- An invitee's leaf is in the tree before they answer, so every
  Welcome, ticket and commit after it carries it. A member who can
  fetch none of that invitee's devices (their server is across a
  partition) checks the leaf against the master key the room names
  them by, which needs no lookup, and does not refuse the tree for it.
  **built**
- A device of the invitee's not yet given the half cannot read the
  bundle and is not told again; it has the room from its siblings once
  one of them joins. **shortcut**

### 6.6 Addressing

- Room messages go to to-device's `*` for each member; nobody's device
  list is consulted. **built**
- Control traffic (heads, repair requests and answers, a joiner's
  commit, tickets) is sealed once per user to their *inbox key*, named
  in their member event, and signed by the sender's leaf key with the
  identity that chains it to their master key. **built**
- A sealed message signed with a key the sender's leaf has moved on from
  is dropped; the sender's own devices still answer it, as a device, if
  it is still in their device group. No message is refused for its age.
  **built**
- Forward secrecy of sealed traffic. An answer (events, a room's state,
  a way into its group) is sealed not to the inbox key but to a *reply
  key* the asker gave in its request: made fresh every hour, kept a
  day, in memory only. An answer that comes after that, or after a
  restart, cannot be opened and is asked for again. Messages (events
  that are neither state nor commits) are not sealed at all: they are
  re-sent only as an MLS message of an epoch the asker said it holds
  (its request lists its extremities) and the answerer can send in, as
  they first went. With no such epoch they are not re-sent, and the
  asker asks again once it shares one: state and commits, which are how
  it comes to share one, still go to the reply key. So no message is
  ever under a key weaker than the group's. **built**; **shortcut**: a
  member cut off for longer than epochs are kept reads nothing said
  meanwhile until the groups are one again (§5). What is sealed to
  the inbox key itself is heads, requests and a joiner's commit: ids
  and control, no message content. The leaf's key, which the inbox key
  comes from, is changed once it has signed for a week (by the device
  of the lowest id, as when a device leaves, §6.7), and a key the leaf
  signs with in no room is dropped 30 days after it was left. All of
  it by the device's own clock, which decides what it does and never
  what it accepts. Every room message carries its sending device's
  reply key (inside the MLS ciphertext), so whoever lacks what the
  message builds on asks that device at once, sealed to it, whatever
  the room's state says of its user by then: a joiner's first messages
  may beat its join, and with it the inbox key. **built**; **shortcut**: two members cut off from
  each other for more than 30 days, whose leaves both moved, cannot
  repair between them (`INVARIANTS.md` T7).
- A key that moved without the sender hearing. A device that is sent
  something sealed to an inbox key its user's member event once named,
  where their leaf is now under another key, answers the sender with
  the new one (`io.element.hadron.moved`): the two keys and the leaf's
  identity (without its slots), signed by the leaf's key, unsealed, as
  the sender may itself be reachable only by a key this device never
  heard of. The sender checks it as it would a sealed message from that
  leaf (the identity chains to the user's master key, and the leaf it
  knows them by gives way to it, §6.3), seals to the new key for as long
  as the room's state names the old one, and says its heads. It is an
  address and nothing else: the room's state is still what names a
  member's key. This is what lets two users who both recovered with
  nobody to ask (§7) reach each other: each announced its new key
  sealed to the other's old one. **built** (`INVARIANTS.md` G13);
  **shortcut**: kept in memory only, so asked for again after a restart;
  not sent where the sender is not named (a mailbox, `docs/axion`).
- Heads from someone the room does not name. A saved room is as old as
  its last save (§7), so a device that takes one up with nobody of its
  own to ask may not know a member who joined since. It asks them for
  the events their heads name, which are judged like any events, and
  tells them nothing more (no heads of its own beyond the request's, no
  way into the group) until the room's state says they are a member.
  **built**
- What a user's own devices say to each other outside any leaf (asking
  to be let into their device group or back into it and the answer,
  their device group's repair, a room handed to a device that has none)
  is sealed to a key they all hold and no server does: derived from the
  self-signing key's seed, which every device the user has recovered or
  verified has. It is signed by the sending device's own ed25519 key
  and taken from a device the account lists (cross-signed, where that
  is required). Sent to the user's own devices in the clear. **built**;
  An answer to a device goes to the reply key it gave, as between
  users. **shortcut**: for the rest one key for good, so any holder
  of the self-signing seed can read what it is handed. A device that
  does not hold the key yet says nothing to the others until it does.
- A client whose user's devices share a leaf sends nothing of photon's
  by Olm and hears nothing by it: what arrives by Olm is dropped
  before it is read, no payload carries a hash of the sender's device
  list, and a member whose master key cannot be found has no leaf
  taken on trust. A member with no inbox key in the room (an invitee)
  is told nothing until their join gives one; they have their Welcome.
  **built** (`Photon::olm_off`)
- Still Olm: secrets gossiped on verification (the SDK's own). (A
  build without hadron, fermion alone, has a leaf per device and sends
  everything by Olm.)
- Nobody needs another user's device list. A leaf is checked against
  the master key the room names its user by; a KeyPackage of theirs is
  claimed from whichever of their devices has one (device `*` in
  `/keys/claim`, answered under `*`: a Synapse change; on a server
  without it, from their cross-signed devices by name, one at a time)
  and is taken for
  the leaf it carries, not for the device that published it. So a
  server may tell a user's devices to that user alone, and their
  cross-signing keys to anyone. **built** on the client and for the
  claim; **open**: a server that withholds the lists. A user's own
  devices still know each other by the device keys the account
  publishes (verification reads them).
  **shortcut**: a device left on a key the leaf has moved from, but
  still signed in, still has KeyPackages on the server; an inviter
  handed one claims again (up to eleven times), and its fallback
  package, never spent, can keep another device's from being served.

### 6.7 A device leaves

The remaining device of the lowest id makes the next key of the line and
commits in every room, moving the leaf to it; the new keys go to the
others in the device group, which the one that left cannot read. The
member event is re-sent with the new inbox and signing keys. **built**;
**shortcut**: all rooms at once. A room it did not get to (it stopped
half way, or the commit was lost) is moved by whichever of the user's
devices holding the new key next reconciles that room, a delay after.
**built**

The device that left can also write the user's member event under the
key it holds. Of a member's own member events that conflict, the one
under the key the leaf moved to is applied last and stands. Nothing is
rejected.
**built**

**The homeserver's witness.** The device that left holds the old key
too, and can make the same move from the same place in a room's
history, to a key of its own: by position the two are equally good,
and nothing either side holds tells them apart (they held the same
keys). What differs is that one of them is still logged in. So the
device that moves the leaf asks its homeserver to sign the link
(`POST …/org.matrix.experimental.hadron.v1/witness`): the server's
federation key over the user, the link (`hadron.leaf_link|user|recovery
number|generation|key`) and a count it keeps per user. The witness
rides in the link (outside the old key's signature). Then:

- rule 4 of §6.3: the later-witnessed line takes the leaf from the other
  on any path, and does not give it back;
- a fork goes to the branch on which a user's leaf move was witnessed
  later, before epoch ids are compared (and after rulings, where there
  is an arbiter: it heard of the removal's move first). So the room
  stays with the remaining devices while they are offline.

Both are functions of what the two lines say, so they hold by position
and heal after a netsplit. The count is why a witness the device got
*before* it was logged out does not help it: the remaining devices'
is later. **built**; **shortcut**: asked for three times and then done
without (an unwitnessed move outranks nothing, and gives way to a
witnessed one from the same key, rule 4); a server's keys are fetched once a session; only the
committer's own leaf is looked at when a fork is weighed. **Trust**: the
user's homeserver can give the leaf to a device it should have logged
out, by witnessing for it (`THREAT_MODEL.md` §3.2); alone, holding no
leaf key, it can make no line to witness.

The KeyPackages published before the change were shared with the device
that left. Each remaining device, on taking the new key, keeps their
private halves one more day (a Welcome on its way still opens) and not
their twelve weeks or year; takes its own unclaimed ones off the server
(by claiming them, the only way) and publishes new ones under the new
key, whose fallback replaces the old. **built**; **shortcut**: a package
the claiming misses (or the server goes on serving) is refused by a
committer who knows the leaf has moved: from the user's member event, or
from the tree of a room they share, whichever is later. One who does
not know takes it, and the Welcome is one nobody but the device that
left opens once the day is up; the invitee then adds itself (§5).

The same is done when the leaf is pinned to a new succession key
(recovery set up or its key reset), before that returns. And a device
checks each time it tops its packages up: if the server holds more of
its one-time packages than it holds private halves of (its store was
lost, or a replacement never finished), it takes them all off and
publishes afresh. Without that an invite sealed to one of them is opened
by nobody, and nothing tells the inviter. **built**; **shortcut**:
counted, not compared (the server lists no package ids), so halves a
sibling device shared can hide a device's own stale packages.

## 7. Saved rooms and recovery

Each device writes its rooms to the user's account data, sealed: a list
of rooms, and per room the state DAG and a ticket. Account data types
are HMACs of the room id. **built**

| What | Sealed under | Who can open it |
|---|---|---|
| The device group | the pointer key (self-signing seed) | any device with the cross-signing keys |
| The room list and each room (shared leaf) | the snapshot key (leaf key) | a device a sibling gave the leaf key; or the succession key, to whose seal key the snapshot key is wrapped |

A device does not write over saved rooms it cannot open. The snapshot key is
wrapped for the succession key and nothing else, so the cross-signing
keys open no room. The wrap is signed by the leaf key of the device
that made it, and a recovering device opens it only if that leaf
verifies, is pinned to its succession key and is of the line secret
storage names (account data is the server's to write, the seal key is
public, and the self-signing key can make a line pinned to any
succession key). The saved device group is whoever's
wrote it last (the pointer key is on every device), so nothing trusts
it: a device joins only a group a device it trusts named, and a
recovery starts its own.

**A new device, a sibling reachable**: it signs in, is verified and
admitted (§6.2), joins the device group, is given the leaf key and
KeyPackage halves, opens the saved rooms, and takes each room's group
from a sibling. No room sees anything until it first sends (one commit
for its slot).

**A new device, given the recovery key**: the recovery key opens secret
storage, which holds the succession key and the room id of the user's
device group (written there when recovery is set up). The device first
asks the user's other devices to let it in (`Enter`, sealed to the
key they share, §6.6): the
succession key's signature over its device id and device key. A device
in the device group checks that against the succession key its own leaf
is pinned to, admits the asker (§6.2, its own signature, as for a
verified device) and answers with the group (`Entered`). The asker
takes that only for the device group secret storage named, and only
from a leaf on the line secret storage named (by its first key: the
self-signing key can make another line, not one that starts there), and from
then on is a new device with a sibling reachable (above): the leaf's
key and line are not replaced. (As for any new device, opening a saved
room is an external commit under the same leaf key, after which the
first device takes the room's group back from the new one: one commit
per room, no change of key.) It asks again at each resync for 10
seconds. **built**; **shortcut**: an old copy of secret storage names an
old device group (`INVARIANTS.md` S14).

**Nobody answers** (or secret storage names no device group, or the
recovery key is being changed): the device unlocks the succession key,
unwraps the snapshot key and enters each room by an external
commit that replaces the leaf with a new line the succession key vouches
for. No group secret is ever in secret storage. Members give the new
line no messages from before it (S21): the recovery key keeps the
account and its rooms, not what was said in them.

Nobody can tell that device which device group is the user's, so it
joins none: it **starts a new device group**, saves it, and names it in
secret storage for the next login. A device that
comes back later finds its leaf replaced by a device it shares no device
group with, and asks to be let back in (`Return`). The recovering device
lets it in only once **the user has verified it from the recovering
device**, and then answers (`Returned`) with its device group and a
signature by the leaf's new key. The returning device checks that key is
on a line its own gives way to (§6.3, so the user's succession key
vouched for it), trusts that device from then on, joins its device group
and takes the leaf from it. Until the user verifies it, the returning
device holds no leaf and can neither read nor send. Holding a key the
recovery replaced lets nobody in: a device removed before the recovery
may hold one (rooms move to a new leaf key one by one, and a server can
roll a saved room back, `INVARIANTS.md` S11, R8). **built**. The
request is sent again at each resync until the leaf is held.

Rooms are saved when one is joined or made as well as at each resync,
so a device that comes in with the recovery key soon after finds them.

**In the SDK's own flows** (no call from the app): `Recovery::enable`
and `reset_key` make a succession key, move the leaf to a new key of its
line that names it (§6.3) and put the secret in secret storage;
`Recovery::recover` reads it, takes the rooms up and forgets it;
`recover_and_reset` carries the same one from the old storage to the
new. So setting recovery up is what pins a user's leaves, and a recovery
key reset without the old one (the old succession key is then out of
reach) pins them to a new one. Where recovery was set up by a client
that knows nothing of hadron (or holds another ciphersuite, whose
secrets have other names), secret storage holds no succession key:
`Recovery::recover` then makes one on the device given the recovery key,
as `enable` would have, so an account that had recovery before it had
hadron needs nothing reset. **built**; tested at the calls those
flows make, not through them (the mock server has no key backup).
What signs a member's events goes by their member event (§4), and a
recovery is judged against it where it sits, so pinning sends the member
event again in every room and saves the rooms before it hands the secret
over. **shortcut**: a device that stops between the two leaves a
recovery under the new key refused in the rooms it did not reach, until
a device of the user's speaks there.

## 8. What a server sees

Ciphertext, the sender, the recipient set of each envelope, an opaque
epoch id, and encrypted account data under opaque names (which say
which ciphersuite the account uses, §1, as its KeyPackages do). Not the room
id, state, membership events, or (with a shared leaf) which device of a
user is which in a room. The client sends a server no request that names
a photon room, whatever part of the SDK or the app makes it (so such a
room has no tags, reports, per-room push rules or avatar). The arbiter also sees who commits, when, and
the shape of the commit DAG. The recipient set gives the membership
graph away, as do invites, key claims and key queries: hiding those is
axion's business (`docs/axion/DESIGN.md`). A message that every recipient
device takes over a direct route is not shown to a server at all, nor is
a key query or KeyPackage claim that a device of the user answers
(`TRANSPORTS.md` §3).

## 9. Open and accepted

[`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) has the list. The items that bear on
the model above:

1. A device not yet removed can pin the leaf to a succession key of its
   own (§6.3, `INVARIANTS.md` S13). **accepted**
2. First contact: a user invited by someone who shares no room with them
   is taken on their master key's word (G6, E7). **accepted**
3. A server can serve an old copy of the saved rooms (R8). **accepted**:
   it is trusted not to drop traffic anyway, and that is all an old copy
   amounts to.
4. A commit carries a ciphertext for each member whose path in the tree
   is empty because they have never committed (about 110 bytes each;
   3.9KB on X-Wing). An invitee commits once when it first comes online
   (§6.5), so only members who are away count, and a commit too big for
   an event travels as a file (§2). **built**; **open**: the fallback
   external commit is sealed once per user, not once to a key of the
   epoch.
5. Past epochs are stored whole. **shortcut**
6. Arbiter replacement and arbiter rate limits
   (`docs/boson/KNOWN_ISSUES.md`). **open**
7. Delivery priority (`QOS.md`), and a seam for transports other than
   to-device (a mixnet). **open**
