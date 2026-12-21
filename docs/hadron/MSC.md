# MSCxxxx: Joining an MLS room with nobody online, and one leaf per user (hadron)

This proposal ("hadron") builds on two others:

- **photon** (`docs/photon/MSC.md`): rooms whose events are held and
  exchanged by the members' devices over to-device messages, not by
  homeservers.
- **boson** (`docs/boson/MSC.md`): encryption of those rooms with MLS
  (RFC 9420), including how a fork of the MLS group is resolved and the
  *arbiter* (a server that orders the group's commits, boson §5).

In boson a device enters a room's MLS group only when a member's device
is online to add it. A room is lost when a user loses their last device.
Every device of every member has its own *leaf* (a member's entry in the
MLS group's tree), so a device coming or going is a commit (an MLS
message that changes the group and starts a new epoch) in every room,
and every member tracks every other member's device list.

Hadron changes three things:

1. **A device can add itself.** A device that holds a *ticket* (the
   group's current GroupInfo, §3) joins by an MLS *external commit* (a
   commit made by a device that is not yet in the group, RFC 9420
   §12.4.3.2). A ticket is in every invite and in every saved room.
2. **Rooms are saved.** Each device writes its rooms to the user's
   account data, encrypted under a key the user's devices share. A new
   device, or a user who lost every device and has only their recovery
   key, gets the rooms back with no other member online.
3. **One leaf per user.** A user's devices share one leaf per room (the
   *shared leaf*) and pass its keys among themselves. A room of n users
   has n leaves, the room sees users and not devices, and no member
   needs another user's device list.

This document specifies the wire formats, what is stored on the
homeserver, and the checks every member applies. Hiding who talks to
whom from a homeserver is a separate proposal (`docs/axion/MSC.md`). The
reasons for the design are in [`DESIGN.md`](DESIGN.md), the guarantees
in [`INVARIANTS.md`](INVARIANTS.md), and the adversaries in
[`THREAT_MODEL.md`](THREAT_MODEL.md). All of it is implemented.

## Proposal

### 1. Ciphersuites and names

A client uses one MLS ciphersuite:

| Ciphersuite | MLS id | Name segment |
|---|---|---|
| `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` | `0x0001` | (none) |
| `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` | `0x004D` | `.xwing` |

A group, a leaf or a KeyPackage (the public keys by which a user can be
added to a group while offline) of one ciphersuite is of no use to a
client of the other. So everything an account keeps on its homeserver
under a name carries the ciphersuite's segment in that name: the
one-time key algorithm KeyPackages are published under (§6), the account
data types of §7 and §8, and the secret storage names of §7. Below,
`<s>` marks where the segment goes. To-device event types, the room type
and field names do not carry it.

An account used with both ciphersuites has two shared leaves, two device
groups, two succession keys and two sets of rooms that know nothing of
each other. A user on one ciphersuite cannot invite a user who is only
on the other, and a room cannot move between them. A client refuses a
KeyPackage, a ticket, a Welcome (the MLS message that lets an added
member into the group) or a copy of the group from another of its
user's devices if it is for a ciphersuite other than its own.

### 2. The shared leaf

A room's group holds one leaf per user. The leaf's MLS credential is a
basic credential whose identity is this JSON:

```
{
  "user_id": "@alice:example.org",
  "device_id": "*",
  "key": "<the leaf's MLS signature key>",
  "cert": {"key", "signature", "self_signing_key"},
  "recovery": 0,
  "succession_key": {"key", "signature", "seal"},
  "generation": 2,
  "chain": [{"key", "signature", "pin"?, "witness"?}, ...],
  "slots": {"DEVICEID": 0, ...}
}
```

- **The key chain.** The leaf's signature key changes over time (§2.3).
  `cert.key` is the first key. Each entry of `chain` is the next key,
  with the signature of the key before it over
  `hadron.leaf_link|<user>|<recovery>|<generation>|<key>` (`generation`
  counts from 1), extended with `|pin|<succession key>|<seal key>` where
  the entry carries `pin`. `key` is the last key of the chain and
  `generation` is the chain's length.
- **The succession key** is an Ed25519 key kept only in secret storage
  (§7). It is the only key that can start a new key chain to replace the
  user's leaf, which is how a user who lost every device recovers. Its
  public form is `{key, signature, seal}`: the key, the user's
  cross-signing master key's signature over
  `hadron.succession_key|<user>|<key>|<seal>`, and an HPKE public key
  derived from the same seed (§8).
- **Recovery number.** `recovery` is 0 for a chain a device started by
  itself. Then `cert.signature` is by the user's self-signing key (given
  with the master key's signature in `cert.self_signing_key`), and
  `succession_key` is absent. Otherwise `recovery` is the time in
  milliseconds at which a recovery started the chain,
  `cert.signature` is by the succession key in `succession_key`, and
  `cert.self_signing_key` is null. In both cases the signature is over
  `hadron.leaf_key|<recovery>|<user>|<key>`. Recovery numbers are
  compared only with each other.
- **The chain's succession key** is the last `pin` in its `chain`, or
  failing that its `succession_key`. A device adds a `pin` entry when
  the user sets up recovery (§7).
- **Slots.** The leaf's MLS sender ratchet is split into 16 slots, so
  two devices of a user never encrypt with the same key. `slots` gives
  each sending device its slot. A device not listed can only decrypt. It
  takes the lowest free slot by a commit that updates the leaf when it
  first sends, and sends that commit as an external joiner does (§3).
- **Witness.** A chain entry may carry the user's homeserver's signed
  statement that a logged-in session made it (§2.2).

A member accepts a shared leaf only if its key chain verifies from the
user's master key and it has a succession key. So a user sets up
recovery before they can be in any room, and no KeyPackage is published
or accepted for a leaf without one.

Every leaf lists the group context extension `0xf5ea` (§5) in its
capabilities.

#### 2.1 When one leaf may replace another

A user's leaf under a new key may replace their leaf under an old key
only if one of these holds:

1. it is the same key;
2. the old key is on the new key's chain;
3. the new chain has a higher recovery number and was started by the
   old chain's succession key;
4. the two chains have the same recovery number and share their first
   key or keys, and after the point where they differ the user's
   homeserver witnessed the new one later than the old, or the old not
   at all.

This one rule decides which leaf a commit may put in a user's place
(§3), whose sealed messages are accepted (§4), which KeyPackage an
inviter uses (§6), and whose events are valid. A member's event signing
key is delegated by their leaf's key in the `signing` field of their
`m.room.member` event: `{key, signature, self_signing_key: null, leaf}`,
where `leaf` is the identity above and `signature` is the leaf's key's
signature over `photon.signing_key|<member>|<key>`. The signing key
therefore changes when the leaf's key does. Where a member wrote two
conflicting member events about themselves, state resolution prefers
the one whose leaf may replace the other's but not the reverse.

Where a room holds no leaf of a user yet, the invite says what the first
leaf must follow from. The invite's `m.room.member` content carries
`io.element.hadron.leaf`: the invitee's leaf identity, as the inviter
knows it from another room they share. The invitee's first leaf in the
group, the KeyPackage they are added by and the leaf in their first
member event must each be that leaf or one that may replace it. An
inviter who shares no room with the user names no leaf, and the room
then accepts any valid leaf of the user's.

#### 2.2 The homeserver's witness

```
POST /_matrix/client/unstable/org.matrix.experimental.hadron.v1/witness
{"statement": "hadron.leaf_link|@alice:example.org|0|3|<key>"}

200 {"witness": {"user_id", "statement", "index", "ts", "signatures"}}
```

The server signs, with its federation signing key, that a session of
`user_id` that is logged in now said `statement`. `index` counts what it
has witnessed for that user, from 0. A device that moves the leaf to a
new key (§2.3) asks for a witness of the plain link statement (without
the `pin` extension) and puts it in the chain entry. If the server does
not offer the endpoint or cannot be reached after three tries, the entry
goes out with no witness. A device that was logged out but kept the old
key can make a rival entry from the same key, but cannot get a later
witness.

The witness also settles forks of the group (boson §5.3). Between
branches that the arbiter's ordering does not separate, the branch on
which a user's leaf moved with a later witness wins, before epoch ids
are compared.

#### 2.3 Changing the leaf's key

When a device leaves the user's device group (§7), the remaining device
with the lowest device id:

1. makes the next key of the chain and asks for a witness;
2. commits in every room to move the leaf to it;
3. replaces the user's KeyPackages on the server (§6);
4. sends the user's member event again in every room, with the signing
   key and inbox key (§4) derived from the new key.

The same device does the same once a key has been in use for a week. A
device keeps a key the leaf has moved from for 30 days (longer while a
room's leaf is still under it), to read sealed messages still addressed
to it.

### 3. Tickets and external commits

A **ticket** is what a device needs to join a group by external commit:

```
{"group_info": "<MLSMessage carrying the epoch's GroupInfo, with the ratchet tree>",
 "epoch": "<DMLS epoch id (boson §1)>",
 "name": "<the epoch's name to the arbiter>"}
```

It is never sent unencrypted, because the ratchet tree lists the group's
members.

A device holding a ticket joins by an external commit built on it. This
is an ordinary boson commit event (boson §2) whose commit carries an
ExternalInit proposal and whose `base` is the ticket's `epoch`. The
commit event's content gains two optional fields:

- `joiner`: the device that added itself. It is a hint. A receiver that
  does not know the device fetches its user's device list again before
  judging the commit.
- `admit`: in a device group only (§7).

Before it uses a ticket, the joiner checks that the GroupInfo is for the
room's group and that every leaf in its tree is one the room's state
allows.

The joiner holds no epoch that the members hold, so it cannot encrypt
the commit event to the group. It sends it to every joined and invited
member in a sealed message (§4) with body `join`, after its own
`m.room.member` join event if this is how it joins the room. The join
event is sent even if the commit could not be made.

Members validate it as any commit (boson §4), with ExternalInit
allowed. In addition:

- the leaf it adds must be one the room's state allows, so a removed
  user cannot rejoin this way;
- where it replaces a leaf of the same user, the new leaf must be
  allowed to replace the old one (§2.1);
- it must not add any other member, and must not leave an older leaf of
  the joiner in place;
- it cannot change the group context, so it does not move the state
  seal (§5).

A device gets a ticket:

- in its invite (§6);
- from a room saved in account data (§8);
- by asking a member with `get_group`, answered with `group`. It does
  this when the group has moved on without it. Its external commit then
  replaces its own old leaf.

Devices that join on the same ticket at the same time create sibling
epochs. The member holding the base merges them by the ordinary fork
rule, with Welcomes.

### 4. Sealed messages

A client whose user's devices share a leaf sends nothing of the room's
over Olm and drops what arrives over it. Room messages (boson's
`org.matrix.experimental.fermion.v1.encrypted`) are sent to-device to
device `*` of each member. Control messages are *sealed*: encrypted
with HPKE (base mode, the ciphersuite's KEM and AEAD) to a public key of
the recipient user, and sent as an unencrypted to-device event to device
`*`.

| Event | Content |
|---|---|
| `io.element.hadron.sealed` | `{to, kem, ciphertext}`: the key it is sealed to, HPKE's encapsulated key, and the ciphertext. HPKE `info` is `io.element.hadron.sealed` |
| `io.element.hadron.moved` | `{from, inbox, identity, signature}`: see §4.2 |

The plaintext is the DEFLATE-compressed JSON envelope
`{identity, signature, signed}`: the sender's leaf identity (§2), and
that leaf's key's signature over the bytes of `signed`, which is

```
{"to": "@bob:example.org", "inbox": "<the key it was sealed to>",
 "device": "DEVICEID", "for_device": "DEVICEID"?,
 "reply_to": "<the sender's reply key>", "ts": 1700000000000,
 "content": {"room_id": "!room", "body": {...}}}
```

`content` is photon's sync message
(`org.matrix.experimental.photon.v1.sync`, photon MSC, *Repair*).
Signing `to` and `inbox` stops a receiver from sealing the message on to
someone else as the sender's. `ts` only makes two messages differ.
Nothing is judged by it, and no message is refused for its age.

A receiver accepts a sealed message only if:

- `to` is its user and `inbox` is the key the message was sealed to;
- the identity verifies from the master key the room names the sender
  by;
- the sender's leaf in the room's group is that leaf, or may be replaced
  by it (§2.1). A receiver that holds no group for the room compares
  with the latest leaf it knows the sender by in its other rooms.

A message can be sealed to one of three keys:

- **The inbox key**: an HPKE key derived from the leaf's signature key,
  published as `io.element.hadron.inbox` in the member's own
  `m.room.member` join content. Announcements of a device's latest
  events, requests and a joiner's commit are sealed to it.
- **A reply key**: a random HPKE key that a device makes afresh every
  hour and keeps for a day, in memory only. A device gives its current
  reply key as `reply_to` in every sealed message and, as
  `io.element.hadron.reply_to`, inside the MLS plaintext of every room
  message. Answers (state and commit events, a room's state, a ticket)
  are sealed to the asker's reply key. An answer that arrives after the
  key is gone cannot be opened, and is asked for again.
- **Messages asked for again** are sealed to neither. `get_missing`
  carries `epochs`, the asker's epoch extremities, and events that are
  neither state nor commits are answered only as an MLS application
  message (type `org.matrix.experimental.photon.v1.sync`, body `events`) of one of those epochs
  that the answerer can send in. With none, they are left out and the
  asker asks again later.
- **The init key of a KeyPackage**: for an invite and a Welcome (§6).

Hadron adds these bodies to photon's sync message:

| `body` | Meaning |
|---|---|
| `room` gains `group` | the ticket, sent with the room's state |
| `join: {events}` | the sender's join event (if any), then its external commit; or a commit by which a device takes a slot (§2) |
| `get_group`, `group: {group}` | ask for, and give, a ticket |
| `invite: {bundle}` | an invite bundle (§6) |
| `welcome: {payload}` | a Welcome and what comes with it (§6) |
| `enter`, `entered`, `return`, `returned` | between a user's own devices (§7) |

#### 4.1 Between a user's own devices

A device not yet in the user's device group holds no leaf key. So what
a user's devices say to each other outside any leaf is sealed, with
`info` `io.element.hadron.sealed.devices`, to an HPKE key derived from
the pointer key (§8), or to a reply key the target device gave in the
last 10 minutes. The envelope is `{signature, signed}`, signed by the
sending device's Ed25519 device key. It is accepted only from a device
the account lists and has cross-signed.

#### 4.2 A key that moved

A device may be sent a message sealed to an inbox key that an earlier
member event of its user named, in a room where their leaf is now under
another key. It answers with `io.element.hadron.moved`: the old key
(`from`), the key to seal to instead (`inbox`), the leaf's identity
without its slots, and the leaf's key's signature over the bytes
`io.element.hadron.moved`, the recipient's user id, a zero byte, `from`
and `inbox`. It is not sealed, because the answerer may not know a key
the sender can open.

The receiver checks the identity as for a sealed message. It then seals
to `inbox` for as long as the room's state still names `from`. The
event only redirects messages; it changes no room state.

### 5. The state seal is in the group context

Boson fixes the room's state to its commits (the *seal*, boson §7).
Hadron carries the seal in the group itself, so that a device that adds
itself can read it. Each commit a member makes sets the group context
extension `0xf5ea` to the JSON array of the state heads
(`prev_state_events`) of its commit event, and requires the extension
of every member. A receiver refuses a commit whose extension names
anything else. A GroupInfo is signed over the group context, so a
device reads the seal from its ticket. It needs no commit from before
it joined, only the state events the seal names.

The implementation does this in every boson room, so boson's MSC should
specify it too.

### 6. KeyPackages and invites

KeyPackages for a user's shared leaf are published as one-time keys of
algorithm `org.matrix.experimental.fermion.v1.key_package<s>`:

```
{"key": "<TLS-serialised KeyPackage>", "signatures": {...}, "fallback": true?}
```

The signature is by the leaf's key, over the canonical JSON of the other
fields, under the key id `ed25519:*`. A last-resort KeyPackage is
published as the fallback key. The implementation tops the server up to
10 one-time KeyPackages (valid for twelve weeks; the fallback for a
year). Any of the
user's devices publishes them and shares the private keys in the device
group (§7), so whichever device a Welcome reaches can open it. When the
leaf's key changes, the devices delete the private keys of the old
KeyPackages a day later.

A claim is for device `*`: `/keys/claim` with
`{"@bob:example.org": {"*": "<algorithm>"}}`, answered under `*`. This
needs the server to support it. On a server that does not, the claimer
claims from each of the user's cross-signed devices by name and uses the
valid KeyPackage with the highest recovery number, and of those the one
made last. A KeyPackage is accepted for the leaf it carries, verified
from the user's master key, not for the device that published it. If
the claimer knows the user's leaf from another room, the KeyPackage's
leaf must be that leaf or one that may replace it (§2.1). Otherwise it
claims again, up to 11 times.

To invite, the inviter claims a KeyPackage first. Without one there is
no invite. Then:

1. the `m.room.member` invite names the invitee's leaf, if the inviter
   knows one (§2.1);
2. the **invite bundle** (the room's state events and a ticket) is
   sealed to the KeyPackage's init key and sent as `invite`;
3. the inviter adds the invitee's leaf with the same KeyPackage by a
   commit, and seals the Welcome to the same init key, sent as
   `welcome`. Its payload is `{welcome, commit, history, history_cut}`:
   the Welcome, the commit event, and up to 40 KiB of the events before
   the commit that the invitee may read.

The inviter sends the Welcome even if it could not deliver the commit to
the other members. Without a Welcome the invitee would join by an
external commit on the epoch before, which is a fork.

Joining then needs no commit. A device that finds its leaf exactly as
the KeyPackage made it commits once, changing nothing else, so that
later commits no longer carry a separate ciphertext for that leaf.

If the room's state allows a leaf that the group lacks (the inviter
went away before step 3, say), any member adds it from a KeyPackage,
after a delay that gives the inviter time to do so.

### 7. The device group and secret storage

Each user has a **device group**: a room of their own with nobody else
in it, of room type `io.element.hadron.devices`, whose MLS group holds
one leaf per device (boson's per-device credential). The devices use it
to share the leaf's keys. Its messages, of type
`io.element.hadron.leaf`, are MLS application messages and never room
events:

| `kind` | Content | Meaning |
|---|---|---|
| `get` | `{room_id}` | send me our leaf's group state for this room |
| `state` | `{room_id, leaf}` | the group state at the answerer's current epoch, and the leaf's signature key |
| `key` | `{room_id, key, signer?}` | I committed: our leaf's new HPKE key pair, and its new signature key and identity if the commit changed them |
| `packages` | `{room_id, packages}` | the private keys of the KeyPackages I published, and the leaf's current signature key. `room_id` is the device group's own |

**Admission.** A device joins the device group by an external commit.
Members accept it only if it carries the signature of a device that has
a leaf in the epoch the commit is built on. That device signs, with its
Ed25519 device key,
`hadron.admit|<user>|<device>|<device ed25519 key>|<device group room id>`
and leaves `{signatures}` in account data of type
`org.matrix.experimental.hadron<s>.admit.<device id>`. The joiner's
commit carries it as `admit`. The joiner uses a signature only from a
device the user has verified from the joiner, or from a device that has
shown it holds the user's leaf (`entered` and `returned` below). Holding
the cross-signing keys admits no device, nor does holding the succession
key by itself.

**Secret storage** holds, under the recovery key:

| Name | Value |
|---|---|
| `org.matrix.experimental.hadron<s>.succession` | `{seed, signature, seal}`: the succession key |
| `org.matrix.experimental.hadron<s>.device_group` | the device group's room id |
| `org.matrix.experimental.hadron<s>.leaf` | the first key of the leaf's key chain |

A device makes the succession key when the user sets up recovery, or
changes the recovery key without giving the old one. It then moves the
leaf to a new key whose chain entry names the succession key as `pin`
(§2). No device stores the succession key. A device holds it in memory
only while it sets up or uses recovery.

**A device given the recovery key** reads all three secrets. It first
asks the user's other devices to let it in. `enter` carries the
succession key's signature over
`hadron.enter|<user>|<device>|<device ed25519 key>`. A device in the
device group checks that signature against its own leaf's succession
key, admits the asker, and answers `entered` with
`{identity, signature, events, group}`: its leaf's identity, the leaf's
key's signature over the admission string above, the device group's
state events and a ticket. The asker accepts the answer only for the
device group that secret storage names, and only from a leaf whose
chain starts at the key secret storage names and whose succession key
is the one it was given.

**If nobody answers** (the implementation waits 10 seconds, and does
not ask at all if secret storage names no device group or no first
key), the device recovers alone:

1. It decrypts the snapshot key with the succession key (§8).
2. It starts a new key chain, whose recovery number is the current
   time, signed by the succession key.
3. It enters each saved room by an external commit that replaces the
   user's leaf with one on the new chain (§2.1, rule 3). If there is no
   saved room, it still starts the new chain and publishes KeyPackages,
   so that the user can be invited.
4. It starts a new device group, records it and the new chain's first
   key in secret storage, and saves the rooms again.

A device of the user's that held the old leaf asks to be let into the
new device group with `return`. It is answered with `returned` (the
same content as `entered`) only once the user has verified it from the
recovering device. It accepts the answer only from a leaf that may
replace its own by rule 3 of §2.1.

**History after a recovery.** A member answering a request for missing
events (photon MSC, *Repair*) gives a user only the messages sent while
that user's member event named a leaf of the same key chain (the same
first key) as it does now. A recovered leaf is therefore given no
messages from before its own member event. The recovery key restores
the account and its rooms, not what was said in them. State events and
commits are given regardless.

### 8. Saved rooms

Each device writes its rooms to the user's account data:

| Type | Content | Encrypted under |
|---|---|---|
| `org.matrix.experimental.hadron<s>.rooms` | `{rooms: [room ids]}` | the snapshot key |
| `org.matrix.experimental.hadron<s>.room.<name>` | `{room_id, events, group}`: the room's state events and a ticket, as of one moment | the snapshot key |
| `org.matrix.experimental.hadron<s>.devices` | the device group, in the same form | the pointer key |
| `org.matrix.experimental.hadron<s>.key` | `{to_succession: [kem, ciphertext], by?, signature}` | (see below) |

- Encrypted content is `{nonce, ciphertext}`: AES-128-GCM over the
  DEFLATE-compressed JSON, with a 12-byte nonce and the account data
  type as associated data.
- The **snapshot key** is 32 bytes derived from the leaf's signature
  key, so every device that holds the leaf's key has it, and it changes
  when the leaf's key does. The first 16 bytes encrypt. The other 16 key
  an HMAC-SHA-256 over the type prefix and the room id, whose URL-safe
  base64 is a room's `<name>`, so the server cannot list a user's rooms.
- The **pointer key** is HMAC-SHA-256, keyed with the self-signing
  key's seed, over `org.matrix.experimental.hadron.snapshot`. Any device
  with the cross-signing keys can therefore read the saved device group.
  It is not trusted for that reason: a device joins a device group only
  by admission (§7).
- The **wrapped snapshot key** (`.key`) is the snapshot key,
  HPKE-encrypted (`info` `org.matrix.experimental.hadron.snapshot_key`)
  to the succession key's `seal` key and to nothing else, so the
  cross-signing keys open no room. It is signed over
  `hadron.wrap|<kem>|<ciphertext>` by the leaf's key, with `by` that
  leaf's identity. A device that has just recovered and has no leaf yet
  signs with the succession key and omits `by`. A recovering device uses
  the wrapped key only if it is signed by the succession key, or by a
  leaf that verifies, has that succession key, and whose chain starts at
  the key secret storage names.
- A device does not write over a saved room list it cannot decrypt. The
  exception is a device that has just made a new succession key: nobody
  the new recovery key lets in could decrypt the old list.
- A device saves a room when it joins or creates it, and afterwards
  whenever it periodically resynchronises and the room's epoch or state
  heads have changed.

A device takes up a saved room only if the saved state shows its user
as joined. Where the user's devices share the room's leaf, it first
asks its own devices for the leaf (`get`, §7), which the room never
sees. With no device to ask, it joins at once by an external commit on
the saved ticket. If it asked and got no answer, it uses the saved
ticket when the user next sends to the room, or asks a member for a
newer one (§3).

## Potential issues

1. **Join storms.** Devices that add themselves on one ticket create
   sibling epochs that a member has to merge with Welcomes.
2. **An invitee's leaf is in the tree before they answer.** Every commit
   carries a ciphertext for it until they commit once (about 110 bytes,
   or 3.9 KB with X-Wing).
3. **A stale KeyPackage.** A device that is still signed in but was not
   given the leaf's new key still has KeyPackages on the server. An
   inviter handed one claims again (§6).
4. **A saved room is as old as its last save.** A device that takes one
   up with no device of its own to ask may not know of a member who
   joined since. It asks members for the events it lacks, and sends
   that member nothing until the room's state says they are a member.
5. **Slots are never freed.** A user's 17th device in a room can only
   decrypt.
6. **Recovery set up before hadron.** A succession key is made only
   when recovery is set up or its key changed, on a device holding the
   leaf. An account whose recovery predates its first use of hadron (or
   of a second ciphersuite) has none until then, and until then its
   leaf is accepted in no room (§2).
7. **Two members cut off from each other for more than 30 days**, whose
   leaves both moved to new keys meanwhile, hold no inbox key the other
   seals to (§2.3). A third member, or a new invite, reconnects them.

## Alternatives

- **A leaf per device, as in boson.** Simpler credentials, but every
  device change is a commit in every room, members need each other's
  device lists, and a room shows each member's device count. Hadron
  keeps it only for the device group.
- **The IETF virtual clients draft.** `VIRTUAL_CLIENTS.md` compares the
  two. Hadron shares the leaf's signature key among devices, where the
  draft derives it per epoch, and splits the ratchet by slot.
- **Keeping group secrets in secret storage.** Recovery would then need
  no external commit, but a stolen recovery key would read rooms. Here
  secret storage holds only a signing key, a room id and a public key.
- **Olm for control messages.** Needs device lists and a session per
  device pair. Sealing to one key per user needs neither.

## Security considerations

`THREAT_MODEL.md` is the full treatment. In brief:

- **Recovery is only as strong as the recovery key.** Whoever holds it
  and the account can replace the user's leaf in every room.
- **A device not yet removed** that holds the leaf's key and the master
  key can add a `pin` for a succession key of its own, after which the
  user's recovery key replaces nothing. The remedy is removal by the
  room.
- **The user's homeserver** can witness for a device it should have
  logged out (§2.2), which gives that device the leaf over the remaining
  ones. Alone, holding no leaf key, it can make no chain entry to
  witness. It can also serve an old copy of the saved rooms, which has
  the same effect as dropping messages.
- **An external commit's init secret is not puncturable.** Whoever
  holds the epoch it was built on can derive the epoch it starts.
- **Messages sealed to the inbox key** are not forward secret until the
  leaf's key is dropped: up to a week in use, then 30 days kept (§2.3).
  They carry event ids and control messages, never message content.
  Answers go to reply keys, which last a day; message events asked for
  again go only by the group's own ratchet.
- **Messages between a user's own devices** (§4.1) are sealed to one
  static key, so they are not forward secret, and a device that was
  logged out could read any that reached it.
- **First contact.** A user invited by someone who shares no room with
  them is identified by their master key alone.
- **What a server sees** is unchanged from boson, except that it no
  longer sees which of a user's devices is which in a room, and that
  the names of §1 say which ciphersuite an account uses. The recipients
  of each to-device message still reveal who is in a room with whom.

## Unstable prefix

| Concept | Identifier |
|---|---|
| sealed message | `io.element.hadron.sealed` |
| moved inbox key | `io.element.hadron.moved` |
| inbox key (member content) | `io.element.hadron.inbox` |
| invited leaf (invite content) | `io.element.hadron.leaf` |
| reply key (in room messages) | `io.element.hadron.reply_to` |
| device group room type | `io.element.hadron.devices` |
| device group message | `io.element.hadron.leaf` |
| KeyPackage one-time key algorithm | `org.matrix.experimental.fermion.v1.key_package<s>` |
| saved rooms, device group, wrapped key | `org.matrix.experimental.hadron<s>.rooms`, `.room.<name>`, `.devices`, `.key` |
| admission | `org.matrix.experimental.hadron<s>.admit.<device id>` |
| secrets | `org.matrix.experimental.hadron<s>.succession`, `.device_group`, `.leaf` |
| witness | `POST /_matrix/client/unstable/org.matrix.experimental.hadron.v1/witness` |
| state seal | group context extension `0xf5ea` |
| ciphersuite segment `<s>` | empty, or `.xwing` |

## Dependencies

- Boson (`docs/boson/MSC.md`) for the MLS group, forks, the arbiter and
  the state seal, and photon (`docs/photon/MSC.md`) for the rooms and
  for fetching missing events.
- RFC 9420 external commits, with these extensions in the MLS library:
  an external commit that replaces a leaf, a leaf ratchet split into
  slots, and a commit path derived from the leaf key.
- MSC4153 (cross-signed devices only), for which of a user's own
  devices are asked for anything.
- X-Wing (draft-connolly-cfrg-xwing-kem) for the second ciphersuite.
- A homeserver that answers `/keys/claim` for device `*`. Without it,
  claims fall back to devices by name (§6). To-device delivery to
  device `*` is the existing API.
