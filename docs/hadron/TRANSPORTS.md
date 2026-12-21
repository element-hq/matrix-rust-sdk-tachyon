# Hadron: transports

Hadron needs little of a homeserver, and nothing that only a homeserver
can do. This file says what it needs, how a *portable transport* supplies
it in a homeserver's place, how a *route* carries messages and keys
directly between devices beside either, and what each changes in the
threat model.

The SDK holds only the seam: two traits in
`crates/matrix-sdk/src/photon/portable/` (`experimental-portable`).
Each transport is a crate of its own that implements one of them, so the
SDK depends on none of their libraries.

| | Crate | Trait | Stands in for the homeserver | Status |
|---|---|---|---|---|
| Matrix | n/a: the default | | | **built** |
| A shared folder | `matrix-sdk-portable-fs` | `Transport` | yes | **built** |
| atproto spaces | `matrix-sdk-portable-atproto` | `Transport` | yes | **built**, against the spaces alpha |
| XMPP | `matrix-sdk-portable-xmpp` | `Transport` | yes | **built**, against Prosody |
| Email | `matrix-sdk-portable-email` | `Transport` | yes | **built**, native only, against Stalwart (clear-text SMTP and IMAP) |
| ActivityPub | `matrix-sdk-portable-activitypub` | `Transport` | yes | **built**, against a patched Mastodon 4.7 |
| Katzenpost Pigeonhole | `matrix-sdk-portable-pigeonhole` | `Transport` | yes | **built**, native only; tested in memory and on Katzenpost mixnets (two users: local and namenlos; a second device: local only) |
| iroh | `matrix-sdk-portable-iroh` | `Route` | no: a second route for messages, key queries and KeyPackage claims | **built**, native only |

## 1. What hadron asks of a homeserver

| Need | Requests | Used for |
|---|---|---|
| Device and cross-signing keys | `/keys/upload`, `/keys/query`, signature and signing-key uploads | Who a user is, and Olm where it is still used |
| One-time keys and KeyPackages | `/keys/upload`, `/keys/claim` (device `*` for a KeyPackage of a user's leaf) | Invites |
| To-device delivery | `/sendToDevice`, `/sync` | Everything else: MLS messages, sealed control messages |
| Account data | global account data, get and set | Secret storage and the saved rooms (`DESIGN.md` §7) |
| Large payloads | the media repository | A payload too big to inline (`fermion/blob.rs`) |
| A witness | `…/hadron.v1/witness` | Which of two moves of a leaf a logged-out device loses (S15) |
| An arbiter (optional) | the arbiter's endpoints | Sequenced rooms |

## 2. A portable transport

A transport (`portable::Transport`, given to `Photon::connect_portable`)
answers the first four itself. `Client::send_inner` hands it each of
those requests before anything is sent (`portable::intercept`), and what
the transport receives is fed in as a sync response carrying to-device
events and device-list changes only (`Photon::portable_receive`).
The room model, the MLS group and matrix-sdk-crypto are untouched: they
cannot tell.

What a transport does not supply:

- **Payloads are always inlined.** There is no media repository.
  **shortcut**: a transport with a size limit per message (an atproto
  record) limits the size of a Welcome or a saved room.
- **No arbiter.** A portable room is never sequenced.
- **No witness.** See §4.
- **No sync.** An application must not wait for one: no sliding sync, no
  room list gated on a first sync.

A user is named as on Matrix (`@local:domain`), so identity, member keys
and locators are unchanged. Rooms spanning transports need something that
relays between them. The atproto crate has the client's half of such a
bridge (`../transports/MSC-atproto.md`), and the bridge written for boson
(`portable-matrix/bridge`, a hub that is the homeserver of the atproto
users' domain to Matrix and an account with an inbox to atproto) carries
hadron unchanged: it only ever passed on device keys, claims and
to-device messages. An atproto user and two users of a Matrix homeserver
share rooms made from either side (the atproto crate's
`test_an_atproto_user_and_two_matrix_users_share_rooms`, which needs
`PORTABLE_MATRIX_HS` and `PORTABLE_ATPROTO_BRIDGE` too), and so do the
three applications: Bluesky's social-app with this SDK in the browser,
maser and Element X on iOS, all built for X-Wing. The bridge has an
ActivityPub side too (an account on a patched Mastodon server), so a
room can span three networks: the atproto crate's
`test_atproto_activitypub_and_matrix_users_share_rooms` (a room made
from each), and Bluesky's app, Mastodon's web client and maser in one
room.

An account with no homeserver has no key backup, which the SDK's own
recovery sets up; its applications use `photon_needs_recovery`,
`photon_create_recovery_key` and `photon_recover` (FFI) instead.

Each transport's wire format is specified in `../transports/`.

### 2.1 A shared folder

A directory every participant can read and write (one disk, a network
share, a synced folder). Under `users/<local>@<domain>/`: a directory item
and a key pool per device, an `inbox/` of to-device letters, and
`account_data/`. Readers watch the folder and poll every 10 s besides. A
one-time key is claimed by renaming its file, which is atomic on one
filesystem only (**shortcut**: two replicas of a synced folder can both
take it).

Nothing authenticates a writer, and anyone who can write the folder can
delete from it.

### 2.2 atproto spaces

The user's PDS, with spaces (permissioned data) as the pipe. `did:plc:abc`
is `@abc:plc.atproto.invalid`. Keys are a public record per device in the
user's repo; a to-device message is a record the sender writes into the
recipient's inbox space, which anyone may write and only its owner reads;
account data is a space of the user's own. The inbox is polled every
second, or long-polled through a notify relay where one is configured.

Nobody can take a key out of someone else's repo, so a claim is
answered with the last-resort KeyPackage where one is published (a
client always publishes one), else with a one-time KeyPackage that is
not consumed and so may be given to several claimers.

### 2.3 XMPP

An XMPP server, reached over its WebSocket. `alice@host` is
`@alice:host` and the device id is the XMPP resource. What a homeserver
would store is in PEP (the user's personal pubsub): a node of device and
cross-signing keys and a node of key pools, one item per device, both
readable by anyone (as OMEMO's are); and a node of account data, one item
per type, readable by its owner only (XEP-0223). A to-device message is
a `<message>` to the user's bare JID naming the device or devices it is
for, kept by the server's archive (MAM), from which a device catches up
when it reconnects.

As on atproto, nobody can take a key out of someone else's node, so a
claim is always answered with the last-resort KeyPackage. **shortcut**:
a claim for any device (`*`) takes the first device item that has one,
and an item left by a device that is gone may hold a package of a leaf
key since replaced: the invite made with it is refused.

The server must offer a WebSocket, SASL PLAIN, PEP nodes that keep many
items and honour publish-options, an archive of every message, and
carbons. Federation is the server's: two users on different XMPP servers
need nothing of hadron.

### 2.4 Katzenpost Pigeonhole

A katzenqt1 group on the Katzenpost mixnet's Pigeonhole storage, reached
through the Katzenpost client daemon: the shared folder of §2.1 with a
mixnet under it. Each device writes a stream of its own and reads every
other; a device joins with a voucher handed out of band to one already
in. Everything is a JSON file posted to the group: a device's `keys` (its
directory item and fallback keys, a last-resort KeyPackage among them),
a `to-device` letter naming its recipient, an `account-data` item. The
format is the crate's module documentation; the rooms of "Rooms the
transport carries" below, which need none of the tunnelling described
here, are specified in `../transports/MSC-pigeonhole.md`.

What the mixnet's latency (minutes a post) changes:

- **Nothing is asked for.** Key queries and claims are answered from the
  `keys` posts read so far, so a device is unknown until its post
  arrives, and nobody can consume a key: every claim gets the fallback
  key or last-resort KeyPackage.
- **Keys go before what depends on them.** A device's keys are posted
  once they have kept still for two seconds, and ahead of any letter it
  sends meanwhile: a stream is read in order.
- **Account data waits for a second device.** It is for the user's
  other devices, so a device with none keeps it to itself; all of it is
  posted (by each device of the user that has any) when a device of the
  user's shows up that was not known. With others around it is posted as
  it is set, except saved rooms, which only go to a newcomer: a saved
  room is its state and history again at every save. So a device that
  joins has its rooms as they were saved when it came.
- **A letter is one post**, naming every user and device it is for (the
  whole group reads every stream), not one per recipient.
- **Posts are deflated JSON**: most of a post is base64, which packs
  back to about the bytes it stands for (a quarter off). Nothing over
  4 MiB is inflated.
- **Nothing is posted for our own user while it has one device**: a
  room's traffic addressed to the sender's other devices, like account
  data, is boxes for nobody. A device that joins later has it from the
  saved rooms.
- **The Welcome goes ahead of the invite** (on every transport; it
  only shows here). A stream is read in order, and the invite is 4
  boxes and the Welcome 7: with the invite first, an invitee accepted
  it in between by an external commit on its ticket, beside the leaf
  the inviter had added, and each side then made a commit to heal the
  two epochs: 14 boxes of 39. A Welcome that is there before its room
  is parked until the invite brings the room, and does not ask for it.
- **A stream is one device.** Nothing resolves a Matrix ID to a stream:
  a device is in the group by a voucher handed to a member out of band
  (the tests pass the code in memory), and says who it is in its `keys`.
  The first post of a stream that names a user and device (`keys`, or
  the `hello` a device sends ahead of account data for a newcomer of its
  user) fixes whose it is; after that the stream posts only that
  device's keys, letters from its user and account data for it, and no
  other stream is taken for that device. What is not checked here:
  whether the device is its user's (cross-signing says), and so who is
  first to claim a user nobody in the group has met. **shortcut**: one
  group is everyone a device can talk to, and all of it sees every
  letter's recipients, type and size; a group a room is the fix.
- **Empty streams are read again at the mixnet's rate.** The group's
  client reads a stream with nothing new again after 2s, doubling to a
  minute, and the mixnet cannot push: a word to someone idle was half a
  minute late on average. `connect` takes the rate clients send at from
  the directory (`LambdaP`) and spends a quarter of it on these reads,
  the streams taking turns (`Config::reads`): 5 a second on the local
  mixnet, one every 4s on namenlos. A read rides in a slot that
  carried a decoy otherwise.
- **Boxes** (1549 bytes each; counted in memory, 2026-12-19, default
  ciphersuite; `RUST_LOG=warn,matrix_sdk_portable_pigeonhole=debug`
  lists each post). Two users from nothing to a message each way: 25
  (keys 7, Welcome 7, invite 4, the join 2, the joiner's commit for a
  slot to send from 3, a message each 2). It was 84: 48 with a post per
  letter and account data held back, 39 deflated. A second device
  taking a room up: 86, from 176. Boson's two users took 27
  (`portable-matrix/PIGEONHOLE.md`). **shortcut**: a device that
  joins has to wait for that before a recovery key opens anything.
- **shortcut**: a login with the recovery key waits ten seconds for a
  device of the user's to admit it and then replaces the leaf. Only
  tests can change that (`set_enter_wait_ms`), so on a mixnet every
  second device takes the leaf by the succession key until the wait is
  the transport's to say.
- **shortcut**: one group carries every room of its members, so they see
  the sizes and recipients of each other's traffic. A group per room is
  the design that makes a room's membership govern who can observe it:
  see "Rooms the transport carries" below.
- **shortcut**: posts are plain JSON; a box holds 1549 bytes.

#### Rooms the transport carries (no MLS)

`Config::rooms` (2026-12-20). The mixnet already hides who talks to
whom and katzenqt1 already encrypts a group to its members, so MLS on
top bought post-compromise security at the price of most of the boxes.
With `rooms` set there is none:

- **A room of two is carried in the contact group the two share**
  (below): its events are posts there, named by room (`Post::Room`),
  taken only for a room that group carries. It has no group of its own,
  so nothing is spent getting into one. **built**
- **A larger room is a katzenqt1 group of its own.** Its create event
  says the room is carried (`org.matrix.experimental.photon.carried`),
  so the room's kind is the same for every member and never changes.
  The SDK makes no MLS group, leaf, Welcome, commit, arbiter or device
  group for it (`Transport::carries_rooms`). **built**
- **Where a room is, is room state**: the event
  `org.matrix.experimental.photon.place` (state key empty), whose id
  names the group and whose content gives a key (X25519, of the group's
  maker). A room with none rides a contact's group. Any member may set
  it (power level 0 in a carried room's first power levels), and where
  two do at once state resolution settles on one, so every member ends
  up in the same group. **built**
- **A room moves** when it must hold someone the group it is in does
  not, or must stop holding someone it does (katzenqt1 cannot take a
  reader out of a group): a third user invited to a room of two
  (`Transport::room_opening`, before the invite is written, so the
  bundle says where the room is), a user who left, a user who was
  removed. The mover makes a group, sets the place, and from then on
  posts there; the place event itself goes to the old group, which
  everyone keeps reading until the room moves again. Whoever removed
  someone moves the room, if still in it; else the first joined user by
  id (`moves`). **built**. **shortcut**: each device of that user moves
  it and one group is abandoned; a mover that is offline leaves the
  room where the departed can read; what is posted before a member has
  heard of the move goes to the old group.
- **Following a move** (`Post::Enter`): a member's device mints a
  voucher for the new group, signs it as the member
  (`Photon::portable_room_sign`: the key the self-signing key
  delegates, so any device of the user and nobody else), seals both to
  the place's key and posts that to the old group. The mover opens it,
  checks the signature is a joined member's
  (`Photon::portable_room_signer`) and lets the device in. Sealed
  because the departed user reads the old group and could answer a bare
  voucher with a group of their own; signed because anyone in the old
  group could otherwise ask to follow. **built**
- **Catching up**: nothing posted to a group before a device is let in
  is read by it. Every voucher carries the room's newest events as its
  device holds them, and whoever answers posts what the room has had
  since (`Photon::portable_room_missing`), once the newcomer is
  introduced: to the new group for a member following a move, back the
  way the voucher came otherwise. **built**
- **Leaving, or being removed**: a device whose user is no longer in
  the room's state drops the room's groups, after its own leave is
  written. **built**
- **A second device** gets into the group of its user's own devices by
  a voucher and has the identity by the recovery key. A device already
  there posts it the contacts (`Post::Contacts`) and each room's state
  (`Post::Invite` to ourselves, `Photon::portable_room_bundle` and
  `portable_room_adopt`); the newcomer asks into each contact's group
  (`Post::Join`) and each room's (`Post::Voucher`), all in the own
  group, and is posted what it lacks there. A room one device joins is
  handed to the others the same way. **built**. **shortcut**: every
  device already there answers; a room nobody was ever invited to is
  not handed over; history before the hand-over is not sent.
- **Events are posted as they are**: signed, deflated, not encrypted by
  us (`Transport::room_post`, `Photon::portable_room_receive`). Who
  wrote an event is who signed it, under a key the user's self-signing
  key delegates (as in a device group, `DESIGN.md` §6.2); the stream it
  arrived on is not asked. The DAG, auth rules and state resolution are
  untouched. **built**
- **A contact is a group of two users**, made by a voucher one hands
  the other out of band (`contact_voucher`, `contact_add`). Each posts
  their keys there (cross-signing identity and device keys; no
  KeyPackages), and it is where they hand each other invites and
  vouchers: a contact sees nothing of what passes between us and anyone
  else. The group hears one user, the first other than us to post keys
  there, and our own devices; whoever else either side lets in is
  dropped (`heard`). A further device of the contact's is posted our
  keys again. `Config::group` is left holding our own devices, and
  nothing is posted to it while there is one. **shortcut**: nothing
  ends a contact.
- **An invite** is the invite bundle, posted to the invitee's contact
  group (`Post::Invite`); the invite event also goes to the room.
  **Accepting** mints a voucher for the room's group and posts it to the
  contact group the invite came by (`Post::Voucher`), so only the
  inviter can answer; they do if
  the room's state shows the voucher's user (by the stream it came on,
  which speaks for one device) invited or joined
  (`Photon::portable_room_admits`). The join event is posted once the
  device is in. One voucher is answered at a time (a group takes in one
  newcomer at a time), from a queue.
- **An event of a room is taken from any stream of any group**: it is
  its signer's, and the room's auth rules decide. Only keys, letters,
  account data, invites and vouchers are bound to the stream they come
  on (`speaks_for`, a binding per group).
- **Boxes**, two users from nothing to a message each way, in memory:
  12 written in all, against 36 with MLS. Ours are 7: keys 2, the
  invite 2 (its bundle is 100 bytes over a box; the invite event is not
  posted again to a room nobody else is in), the join 1, a message each
  1. The other 5 are katzenqt1's, getting the second user into the
  contact group, once for good. With a group for the room too it was
  18. On the local mixnet the test took 64 s against 219 s
  (`README.md` in the crate). A voucher is answered only once the group
  answering it has nothing left to write: from a group made that moment
  the joiner waited three and a half minutes.
- **Tests** (in memory): a third user, a leave, a removal, a second
  device (`tests/pigeonhole.rs`). The three-user test writes 37 boxes
  in all, the leave and removal tests 44 and 45, the second-device test
  100. **not run on a mixnet yet.**
- **not built**: going back to a contact's group when a room is two
  users again; a member invited into a group that then loses a race
  between two moves (it is in neither the old group nor the winner);
  repair beyond catching up at entry; typing and receipts; history for
  a newcomer.

What is given up, against a room with MLS: forward secrecy and
post-compromise security beyond what katzenqt1 gives a group. Removal
is by moving: a removed user keeps what they read, reads the old group
for as long as anyone posts there (those who have not yet heard of the
move do), learns from the place event that the room moved, and cannot
follow it. A member who is still in the room can move it at will. What a member of the group can do that a member of
an MLS group cannot: nothing new, since both read everything; but the
group's membership is now the only thing between a room and a reader,
so `portable_room_admits` is the room's access control.

The crate links `pigeonhole_protocols`, which is AGPL-3.0-only: so is
any binary built with it. Nothing else in the workspace depends on it.
Never bridge these rooms: a bridge would see what the mixnet hides.

### 2.5 ActivityPub

Specified in `../transports/MSC-activitypub.md`. The handle
`alice@example.social` is `@alice.example.social:activitypub.invalid`
(Bridgy Fed's way of naming a fediverse user elsewhere).
A Mastodon server with a small patch keeps three things for an account
and reads none of them: a record per device (public, in a collection
the actor's `portableDevices` names, which other servers fetch), a
mailbox of letters (a `Create` of a `Letter` object to the recipient's
inbox, between servers) and account data (private, never federated).
The client talks to its own server as the Social Web CG's draft for
MLS over ActivityPub has it: it POSTs activities to its actor's outbox
and reads its actor's `messages` collection, resuming by `seekItem`;
other servers' actors it reads through `proxyUrl`. Mastodon's streaming
API tells it of new letters. Each device's last-resort KeyPackage is
also listed in the draft's `keyPackages`. What hadron needs beyond the
draft is the device records (device and cross-signing keys), a letter
type for Matrix to-device events (which are not bare MLS messages) and
account data. As on atproto, a KeyPackage is the user's last-resort
one.

### 2.6 Email

Specified in `../transports/MSC-email.md` (crate
`matrix-sdk-portable-email`): SMTP submission out, IMAP in, against an
unmodified mail server. `@alice:mail.example` is `alice@mail.example`.
There is no key server, so keys go the Autocrypt way: every mail's body
carries its sender's directory, and a reader remembers what it has
read. A first contact and every claim (a one-time key, a KeyPackage)
are a request mail and its reply, so the other user must have a device
online; a claimed key is given once. What a user mails their own
address is their account data and each change to their directory. Their
devices share the mailbox, each keeping its own place in it, and a new
device first reads the mailbox through for those mails alone.

## 3. A route

A second way to a user's devices (`portable::route::Route`, given to
`Photon::connect_route`). It replaces nothing: a client has it beside its
homeserver or its portable transport, and whatever the route cannot do
goes by the server. The one built is over iroh: QUIC connections dialled
by public key, hole-punched or relayed.

- **Addresses.** There is no directory of them. A device announces its
  address in a sealed control message (`SyncBody::Direct`, `DESIGN.md`
  §6.6) to the members of its rooms and to its user's other devices: at
  connect, to a member when it first hears from them, and every ten
  minutes. The route answers only addresses announced to it that way.
- **Messages.** Each to-device message is offered to the endpoints known
  for its recipient and must be acknowledged within 5 s. An endpoint that
  does not answer is left alone for 30 s.
- **When the server is skipped.** For one named device: when it
  acknowledges. For all of a user's devices (`*`): when every endpoint
  known for the user acknowledges *and* they are as many as the user's
  device group holds, which each acknowledgement states. Otherwise the
  server is sent the message as well, and a device reached both ways
  drops the second copy as a duplicate.
- **When the server does not answer.** A message the route could not
  carry to everyone is still sent: it is in the room, the route has taken
  it to whoever it reaches, and the rest pull it when they next hear the
  sender's heads (each resync). The send does not fail, because a caller
  that sent it again would add a second event, and a send queue stopped
  at the network error would hold back what the route can carry. So with
  a route on, "sent" says the message is in the room, not that the
  server or every member has it. Without a route a send fails as before.
- **Where a message has got to.** Because "sent" no longer says, the
  sender keeps, for each event it sends, which users took it directly,
  which the server took a copy for, and which are still waiting
  (`photon::delivery`, `Photon::delivery`). A waiting user moves on when
  this device answers their request for what they miss, or when the
  heads they announce show they hold it (another member gave it to
  them). An application
  shows the event as on its way until nobody is waiting. Kept on the
  sending device only, for its last 512 events.
- **Key queries.** A `/keys/query` is split by user. For each user with
  an endpoint known, a device of theirs is asked and answers with what
  `/keys/query` would say of its own user, from its own store: every
  device's keys and the master and self-signing keys. The server is
  asked only for the users no device answered for, and the two answers
  are merged.
- **KeyPackage claims.** A `/keys/claim` is split the same way. The
  device asked makes a fresh one-time KeyPackage for the asker (and, with
  one leaf per user, gives its user's other devices the private half as
  it does for the ones it publishes). At most 20 a minute; past that it
  answers nothing and the asker goes to the server.
- **What stays with the server.** Key uploads (so that whoever cannot
  reach us directly still finds our keys there), queries and claims for
  our own user, Olm messages (`m.room.encrypted`) and Olm one-time keys,
  account data.

### 3.1 Finding a device (iroh)

An announced address is an endpoint id and the addresses it had then. A
device remembers the ones it was told across restarts (in the state
store). Addresses go stale; the id is looked up again:

- **On the local network, by mDNS, always.** Each endpoint advertises its
  id and addresses under the service `hadron`. Two devices that have met
  reach each other on one network with no relay and no server: messages,
  key queries and claims all work with the homeserver unreachable.
- **Through n0's DNS and relays**, if the application asks for them
  (`connect(client, relay)`).

### 3.2 Meeting on the local network (iroh)

A device we share no room with has not told us its endpoint id, so by
default the first key query, claim and invite to a stranger go by the
server. *Being discoverable* lifts that on one network, as being
discoverable does on Bluetooth. It is off until the application turns it
on (`set_discoverable`), and can be turned off again. While it is on, a
device:

- advertises its user id with its endpoint;
- answers a key query or claim from any endpoint, and takes messages
  from any endpoint under whatever sender it names;
- for a user none of whose devices has announced itself to it, uses the
  endpoints advertising that user id (`nearby` lists them), for `*`
  only: an advert does not say which device it is.

Two discoverable strangers on one network can then query, claim, invite,
join and talk with no server carrying any of it. Once they share a room
they announce themselves there, and adverts are no longer used between
them.

**shortcut**: a device counts its device group every 10 s. For that long
after a user admits a new device, a message may reach their other devices
directly and the new one only by repair (the exchange of heads, about
once a minute). Each time a device announces itself (every ten minutes)
it forgets the endpoints of users it shares no room with any more and of
its own user's devices that have left the device group. Another user's
device that is gone for good is not known to be, so it keeps that user's
messages going by the server as well.

A route carries hadron's own to-device types only (what it receives goes
to hadron's handlers, not the crypto machine: a verification or key
request sent by it would be lost). An address is learnt only from a
device of ours or a joined member of the room the announcement names.
Nothing is read from an endpoint nobody announced unless the device is
discoverable; what arrives is queued up to 256 events, and past that is
not acknowledged (it goes by the server). At most 32 devices of a user
are kept, one endpoint to a device, and an endpoint one user announced
is not taken from another. Once closed, a route announces, learns and
sends nothing until the client restarts.

## 4. What changes in the threat model

`THREAT_MODEL.md` trusts the user's homeserver for liveness and for one
thing more: that a session it logged out stays logged out (S15).

**A portable transport is trusted for liveness, as a homeserver is, and
gives no S15.** It carries ciphertext, serves keys that are checked
against cross-signing, and holds account data that is sealed. It can
withhold, delay, replay and delete. What it cannot do is log a device
out, so nothing witnesses a leaf's move: a device the user removed that
kept the leaf's old key can move the leaf from the same place to a key of
its own, and members cannot tell which move is the user's (`DESIGN.md`
§6.7). On a homeserver the later-witnessed move wins. **accepted**: on a
portable transport nothing settles it, and the user's remedy is a
recovery with the succession key.

| | Who can read the pipe | Who can write or delete |
|---|---|---|
| Folder | whoever can read the folder | whoever can write it: any participant can delete another's inbox, keys or account data (availability only; forgery is caught as on any transport) |
| atproto | the user's PDS (their own inbox and account space), and each sender's PDS (what that sender wrote) | each repo's owner and PDS |
| ActivityPub | the user's server and each correspondent's server, as with Matrix: who writes to whom, when and how much, a letter's type and size, the types and sizes of account data. Device ids are inside the letter, which the servers can read but do not route by | the same servers |
| XMPP | the user's server and each correspondent's server, as with Matrix: who writes to whom, when and how much, the types and sizes of account data | the same servers |
| Pigeonhole | the group's devices: who a letter is for, its type and size, and the types and sizes of each other's account data. The storage replicas and the network learn neither who is in the group nor who reads or writes when (Katzenpost's claim, not tested here) | a device in the group can say it is a device of any user, once, as its stream's first post (keys that fail cross-signing; the first identity seen for a user nobody has met is taken on trust, as everywhere). It cannot post as a device another stream already is, nor replace that device's keys. Nobody can delete |

**A route changes who learns what, not who can do what.**

- A room's members, and a user's own devices, learn each other's endpoint
  ids and through them IP addresses. No server is told an address;
  with relays on, n0's relay and address lookup learn that an endpoint
  exists and where it is.
- A message that goes directly shows the server nothing: no sender, no
  recipient, no size, no time. A server watching a user sees their
  traffic thin out, not who it went to.
- A user's keys come from a device of theirs, not from their server. A
  device can lie about its own user's keys and nobody else's, which a
  user's server always could; the checks are the same either way
  (cross-signing, the pinned identity, the leaf's signature on a
  KeyPackage). The server no longer sees whose keys we ask for or whom we
  are about to invite, once we share a room with them.
- A member can ask a device for KeyPackages, each of which is private key
  material the device keeps until it expires. The device makes at most
  20 a minute.
- mDNS tells the local network that an endpoint with our id is here and
  on what addresses. It does not say whose it is: only the members of our
  rooms were told the id is ours, and one of them on the same network
  learns we are there.
- The endpoints a device was told are kept in its state store: the IP
  addresses of the people it talks to, at rest.
- An event is taken only from the endpoint its sender announced, and a
  query or claim only from an announced endpoint, so a stranger cannot
  hand a device to-device events under someone else's name, nor ask it
  anything. Unless the device is discoverable:
- **A discoverable device gives whoever is on its network what its
  homeserver has.** They learn its user id and that it is there. Nothing
  proves an advert, so any of them can advertise any user id, answer a
  key query or claim for it, hand the device to-device events under any
  sender's name, and acknowledge (and so swallow) what the device sends
  to a user it has not yet met. Those are a homeserver's powers and the
  same checks stand against them: cross-signing and the pinned identity
  for keys, the leaf's signature for a KeyPackage, MLS and the sealed
  envelope for who sent a message. What is new is who holds them: the
  local network, for as long as the device is discoverable. With relays
  on, the user id is also published in n0's DNS, to whoever knows the
  endpoint id. A
  member can, as the homeserver always could: the sender named on a
  to-device event is trusted for nothing (MLS and the sealed envelope say
  who sent a message).
- An acknowledgement tells the sender how many devices the recipient's
  user has. A homeserver's device list says as much to anyone.
- It hides nothing from the other members and is no substitute for axion
  (`docs/axion/`), whose point is that members' servers do not learn the
  membership graph. The two have not been combined or tested together,
  and a room meant to hide its members from each other's servers gains
  nothing by showing the members each other's addresses.

## 5. Tests

Each transport's tests are in its crate (`tests/`); the atproto ones
need `PORTABLE_ATPROTO_PDS`, the XMPP ones `PORTABLE_XMPP_WS`, the email
ones `PORTABLE_IMAP` (a Stalwart whose admin API makes the mailboxes) and the
ActivityPub ones `PORTABLE_AP_NEW_ACCOUNT` (the script that makes an
account on the rig of two Mastodon servers; two users of different
servers chat there too); the
Pigeonhole ones run on an in-memory Pigeonhole unless `PORTABLE_KP_DAEMON`
names a Katzenpost client daemon. On each transport two users chat and a
second device typing the recovery key takes up its rooms; on XMPP, another user is refused a user's account data. Over
iroh,
with a folder as the server: messages leave nothing in the folder, fall
back when a route closes, and go both ways to a user with a device off
the route; a key query is answered by the user's device after their keys
are deleted from the folder, and an invite takes none of the KeyPackages
in it; two endpoints find each other by id alone over mDNS, and two
discoverable strangers meet, invite and talk with the folder holding no
keys of the invitee and carrying no message (both ignored by default:
they need multicast). In the SDK,
`tests/integration/portable_route.rs` runs a route that hands things
over in memory beside a mock homeserver, and checks the server is sent no
message and asked for no keys or KeyPackage, and that a message sent
while the server does not answer is in the room once and reaches a member
with no route when the server is back.

Pigeonhole on a real mixnet (2026-12-19, `PORTABLE_KP_DAEMON`): on the
local docker mixnet (20 packets/s, 20 ms a hop) both tests pass in 576 s
together, and in 123 s with the replicas' envelope keys changed from
Katzenpost's CTIDH1024-X25519 to X25519: the client daemon spends 0.9 s
encrypting each box with the former. Step by step, with the boxes each
posts, in `crates/matrix-sdk-portable-pigeonhole/README.md`. On the
public namenlos mixnet (1 packet/s, 1 s a hop) both pass: two users in
19 minutes (keys in 3, a message read in 2 to 3), the second device test
in 74 (its identity in 19, the room taken up 32 after that).

Not covered: XMPP between two servers, or a device catching up from the
archive after being offline; iroh through relays or across NATs (the tests run on one
machine), a restart with the server down, wasm for iroh (it is native
only), a room spanning transports, and none of the formal models has a
transport in it (they model the network as the adversary, which a
transport is).
