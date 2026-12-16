# Hadron: one leaf per user (virtual clients)

Why hadron puts one MLS leaf per user in a room's group, shared by that
user's devices (always, since 2026-12-15: hadron has no rooms of a
leaf per device), and how that relates to
the IETF virtual-clients draft. It adds reasoning to the model in
`DESIGN.md` §6 and §7, which is the description of what is built; it
does not restate the guarantees (`INVARIANTS.md`) or the open issues
(`KNOWN_ISSUES.md`).

## 1. Why

Hadron without this puts every device in every room's MLS tree and lets a
device in by external commit. That costs:

- every device join is a room commit fanned out to the whole room, one
  epoch each, and a new login in 500 rooms is 500 of them;
- external commits get no puncturing, need old epochs kept so that they
  can be forked from, land joiners on sibling epochs, and are authorised
  by a static key (`KNOWN_ISSUES.md` §1).

With one leaf per **user**, the user's devices share that leaf and
coordinate in a small private MLS group of their own. A device joining or
leaving the account is the account's business and not a room event,
unless the leaf's key has to change. External commits survive only as the
fallback for a login with the recovery key while none of the user's
devices answers.

One constraint shapes the recovery design: no group secret is kept in
secret storage. Secret storage holds signing keys (the cross-signing keys
and the succession key), nothing that decrypts a room.

## 2. Prior art

`draft-ietf-mls-virtual-clients-02` (Alwen, Kohbrok, McMillion,
Mularczyk, Robert). In its terms: the devices are *emulator clients*,
their private group is the *emulation group*, the shared leaf is the
*virtual client*, a room is a *higher-level group*.

Taken from it:

- one emulation group per user, one leaf per room (its §5);
- a new device is handed each room's member state by a device that has it
  ("variant A", its §6.1), which the room does not see;
- removal is not atomic: remove from the emulation group, then rotate the
  leaf in every room (its §6.3, §7.5).

Where hadron differs:

- **Nobody online (its §6.2).** The draft's answer is an external join to
  the emulation group and then to every room, and it concedes (its §7.5)
  that a removed device still holding the signing key can rejoin that
  way. §4 below is hadron's answer.
- **It assumes a delivery service that orders.** Conflicting actions and
  duplicate message generations are left to the DS (its §5.5, §5.6.3).
  Hadron has none, so §3.3 and §3.4 differ.
- **Derived key material.** The draft derives every key the shared leaf
  uses from a secret tree over the emulation group (its §5.2), so devices
  agree without talking. Hadron's devices tell each other (§3.3). The
  draft's scheme would remove those messages.
- **Admission.** The draft adds a device to the emulation group by Add
  and Welcome. Hadron's devices join their device group by an external
  commit that carries a sibling's signature (§3.2).

## 3. Design

### 3.1 The device group

Each user has one **device group**: a hadron room of the user's own
making with nobody else in it, typed `io.element.hadron.devices`, whose
MLS group holds one leaf per device. Because it is a room like any other,
its forks, repair, retention and commit handling are the code every room
uses. It takes only devices the user's self-signing key signed, whatever
the setting for other rooms.

It carries, as encrypted application messages (never events, so they are
never part of any history):

- the shared leaf's state for a room, when a device asks for it (§3.2);
- the leaf's new private key after a commit (§3.3);
- the private halves of the user's published KeyPackages, and the key the
  leaf signs with (§3.5).

`DESIGN.md` §6.2 has admission and the shortcuts.

### 3.2 A device joins the account (another device reachable)

1. The new device is verified by an existing one. The existing device
   signs an admission for it, and the new device joins the device group
   by an external commit that carries that signature. Holding the
   cross-signing keys is not enough to join (`INVARIANTS.md` S7): every
   verified device caches them, so they cannot be what admits a device.
2. It is given the key the leaf signs with and the unspent KeyPackage
   halves by the device of the lowest id already there.
3. For each room, when the new device first needs it, it asks the device
   group, and a device that holds the room sends the leaf's state (the
   epoch's storage rows). The room sees nothing.
4. It only listens until it first sends. Its first send costs the room
   one commit, which gives it a slot (§3.4).

A login that reads 5 of 500 rooms costs no commit; one that writes in 5
costs 5. Measured sizes of the handed-over state: 14KB in a two-member
room, 940KB at 1,000 members.

A device that takes a room up this way cannot read what the giver sent
from its own slot before the handover; it gets those events by repair.
Not tested: a handover during a fork (the taker gets the winning epoch
only), and the handover of a large room.

### 3.3 Commits by the shared leaf

A commit's author does not encrypt its new path secret to itself, so the
author's sibling devices cannot learn it from the commit as other members
do. The MLS library derives a commit's path from the new leaf key, so the
author sends its siblings that one key, as a message of the device group
beside the commit, and they follow the commit like any member. A commit
whose key has not arrived waits; a sibling that misses the message waits
on that commit indefinitely (**shortcut**).

Two siblings may commit at once. That is a fork like any other. A user's
devices share one place in the commit elections and take turns by slot,
each a commit delay after the last; with no delay at all they would
commit together every time.

### 3.4 Messages from the shared leaf

All of a user's devices would otherwise draw from one sender ratchet and
collide. Each device has a **slot**, listed in the leaf's identity (a
map signed with the rest of the leaf node), and the MLS library splits
the leaf's ratchet by slot, so two devices never share a sending key
(`INVARIANTS.md` S8). A leaf that is not shared is slot 0, so nothing
changes for it. Siblings decrypt each other's messages as any receiver
would, and a device drops its own when they come back to it.

Which device sent is visible to room members (the slot) and to nobody
else. There are 16 slots per user and they are never freed
(**shortcut**).

### 3.5 Invites and joins

The inviter claims one of the invitee's
KeyPackages and adds the user by an ordinary commit and a Welcome. Any of
the invitee's devices can open it, since the private halves are shared in
their device group; joining is then no commit. KeyPackages are per user,
so far fewer are needed than with a leaf per device. The invitee holds
the group's keys from the invite on, before accepting.

The inviter adds first, because members racing to add the same user is
a commit storm. A member adds a leaf the room's state wants and the
tree still lacks only after waiting (`INVARIANTS.md` G12). With nothing to claim there is no invite (`DESIGN.md`
§6.5).

A room that a device joins while a sibling is already in it (an invite
accepted on one device, seen on two) is taken up by the second at the
next heads exchange, not at once.

### 3.6 A device leaves the account

1. The remaining devices see that it is gone from the account's device
   list.
2. The remaining device of the lowest id makes the next key of the leaf's
   line and commits in every room, moving the leaf to it. Until a room is
   moved the removed device can still read it.

The new keys go to the others in the device group, which the device that
left can no longer read. This is the same number of room commits that
removing a device costs with a leaf per device (one Remove per room).
Each move adds about 150 bytes to the line of keys in the leaf's
identity, until the next recovery starts a new line. `DESIGN.md` §6.7 has
the rest, including the homeserver's witness, which is what stops the
removed device making the same move from the same place.

### 3.7 Addressing

Senders address a user, not devices: to-device takes `*` as the device
id, and members do not track each other's device lists at all. Olm,
which is per device, cannot survive this, so control traffic is sealed
instead (`fermion/inbox.rs`, `DESIGN.md` §6.6):

- A member's join event carries an *inbox key*: an HPKE public key
  derived from the key their leaf signs with, so whichever of their
  devices holds the leaf can open what is sealed to it.
- The room's state names the key, so it is found whatever epoch either
  side is on. Sealing to a key of the MLS group instead would fail
  exactly when repair is wanted: when the groups have diverged.
- The sender signs with its leaf's key and encloses the identity that
  chains that key to its master key, so the receiver needs the master key
  the room names and no device list.
- When the leaf moves to another key the member event is sent again with
  the new inbox key. Until that lands others seal to the old one, and
  what a device sends its own user is sealed to both. Every device of the
  user that sees their member event with an old key re-sends it.

What is given up is Olm's ratchet. `DESIGN.md` §6.6 says how answers
get forward secrecy back (reply keys) and what stays sealed to the inbox
key.

## 4. Nobody reachable: a login with the recovery key

A device with only the recovery key and no sibling answering holds no
group secret, and none is stored for it. It has the room state at once:
the saved rooms hold each room's state DAG and a ticket, and the key they
are sealed under is wrapped to the succession key, which the recovery key
unlocks. It has the timeline only when someone who has it is reachable:
a room lives on its clients, there is no server-held ciphertext for old
keys to open, and history is re-sent by repair, filtered by membership.

**Why an external commit.** A device enters an MLS group either by being
given its secrets or by injecting fresh ones. Nobody is there to give,
and none are stored. So the device enters each room by an external commit
that replaces the user's leaf. A member re-adding the user by an ordinary
commit would avoid the unpuncturable init secret, but needs that member
online and rests on the same proof.

**What authorises it.** The draft lets a holder of the signing key rejoin
(§2). Hadron's leaf holds a *line* of keys with a *recovery number*, and a
leaf gives way to a new line only if that line has a higher recovery
number and was vouched for by the *succession key* the old line is pinned
to (`DESIGN.md` §6.3). The succession key is a signing key whose private
half is in secret storage and on no device. So a device that was removed,
which holds old leaf keys and the cross-signing keys, cannot start a line
that replaces the leaf; and a succession key made later by a holder of
the master key replaces nothing.

**No expiry.** The recovery number is the time the line was made, so
nothing has to be looked up, but it is only ever compared with other
recovery numbers. A credential with an expiry would have members judge it
by their own clocks, and after a netsplit of days some would take the
commit and some not (`INVARIANTS.md` §1). What bounds an unspent line
instead is that the leaf moving on, by any later key or recovery, leaves
it behind in every room that hears of it.

**Asking first.** The device first asks the user's other devices to let
it into their device group, and replaces the leaf only if none answers
(`DESIGN.md` §7, `INVARIANTS.md` S14). When the leaf has been replaced, a
sibling that returns finds its leaf gone, proves it held it, and is let
into the new device group.

A device that has to replace the leaf without the succession key
unlocked fails and keeps its ticket; it goes in when the key is unlocked.

## 5. The static secrets

The post-compromise claim is "dump a device, and once that device is
removed you are out for good". Three static secrets on a device would
each break it:

- **The event signing key.** In a room of shared leaves it is derived
  from the key the member's leaf signs with, and that key vouches for it
  in the member event, so it moves when the leaf's key moves
  (`INVARIANTS.md` E3). A device needs no self-signing key to write in
  such a room.
- **The key of the saved rooms.** Derived from the key the leaf signs
  with, so it changes when a device leaves (R5).
- **The self-signing seed.** Still cached on every verified device, by
  the SDK. What it is worth to a thief once the device is out is in
  `INVARIANTS.md` §5: it signs a device, which is let into nothing (S7),
  and it opens the device group as saved, which holds no room. Taking the
  seed off devices altogether needs devices to be given their first leaf
  key by a sibling instead of having the seed vouch for it, and other
  parts of the SDK to stop choosing devices by its signature. Not built.

The leaf key itself is random, not derived from the seed: a device makes
one, has the self-signing key vouch for it once (recovery number 0, which
outranks nothing), and from then on each key signs for the next.

Rooms of a leaf per device, and the device group itself, are signed for
by the self-signing key.

## 6. What it costs

- **One device is the whole user**, in every room. Already true in
  effect where each device is in every room.
- **Forward secrecy is bounded by the user's slowest device**, which
  holds old epochs while it is offline.
- **Changes to the MLS library**: messages and commits accepted from a
  device's own leaf, a ratchet per slot, export and import of a member's
  state, a commit path derived from the leaf key, an external commit that
  replaces a leaf by who it names.
- **A second group to keep in step.** A room commit by a sibling depends
  on a message of the device group (§3.3).
- **Removal is slow to take full effect** (§3.6), as it is with a leaf
  per device.
- **A user's rooms may be under several of their keys at once**, while a
  change of key works through the rooms. All chain to the master key.

Sequenced rooms: nothing here changes the wire for a member whose leaf
is not shared, and the arbiter orders sibling commits like any others. A
device with no slot cannot take one in a sequenced room.

## 7. Expected effect on scale

Not measured; reasoned from the shape of the traffic. With d devices per
user:

- tree, invite bundle and commit fan-out bytes: divided by d;
- epochs per membership change: one per user rather than one per device,
  and none for device churn, which is most churn in a stable room. Past
  epochs retained fall accordingly;
- to-device sends per message: one per user with `*` rather than one per
  device.

## 8. Not chosen

- **Group state in secret storage** (a recoverable user leaf): works with
  nobody online and needs no external commit, but everything from the
  saved epoch on is readable with the recovery key.
- **External commits gated by a pre-shared key**: the smallest change,
  and it closes the dumped-device route for most joins, but it keeps one
  leaf per device and a commit per device join.
- **A peer re-adds the recovered user** by an ordinary commit: no
  external commit in the room, but it needs a room member online, and
  members racing to add produces commit storms.
- **An expiring recovery credential**: §4.
