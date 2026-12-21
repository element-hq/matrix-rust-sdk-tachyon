# MSCxxxx: Rooms carried by Katzenpost Pigeonhole, with no homeserver

`docs/photon/MSC.md` (code name "photon") defines rooms whose state and
history are held by the members' devices, as a graph of events that
each sender signs. `docs/hadron/MSC.md` protects such a room with an
MLS group and asks a homeserver to publish keys, hand out KeyPackages,
deliver to-device messages and hold account data.

[Katzenpost](https://katzenpost.network) is a mix network. Its
Pigeonhole storage holds fixed-size encrypted *boxes* on replicas that
cannot tell who writes or reads them, and katzenqt1 (Katzenpost's group
chat client) builds *groups* on it: each device in a group writes a
stream of boxes of its own and reads every other member's, and a device
is let in by a *voucher* that it hands, out of band, to one already in.

This proposal runs rooms on such groups with no homeserver and no MLS
group. A room is its signed event graph, posted as it is to a group
whose members are the room's: the mixnet already hides who talks to
whom, and a group is already encrypted to its members. What is left of
a homeserver's work (publishing a user's keys, and handing a user's
further devices their secrets) is posts to groups too.

It does not specify the rooms, the event graph, or the checks made on
keys and events (`docs/hadron/MSC.md`, `docs/boson/MSC.md`,
`docs/photon/MSC.md`), nor Pigeonhole and katzenqt1 themselves. It
offers no media repository, no arbiter or witness, and nothing else
that `/sync` returns.

The implementation is `crates/matrix-sdk-portable-pigeonhole`, which
reaches the mixnet through the Katzenpost client daemon. Everything
here is implemented except what is marked *proposed* or *not built*.
What it costs in boxes and time, on a local mixnet and on the public
one (namenlos), is in that crate's `README.md`. Identifiers are
unstable.

## Proposal

### 1. Posts

A *post* is one JSON object in UTF-8 (not canonical JSON), compressed
with raw DEFLATE (RFC 1951, no zlib or gzip header) and sent to a
katzenqt1 group as a file attachment named `hadron`. katzenqt1 splits
it over as many boxes as it needs (a box holds 1549 bytes).

A reader takes every line of a group that has an attachment and was not
written by itself, inflates it, and parses it. It drops a post that
does not inflate, that inflates to more than 4 MiB (it stops inflating
there), or that does not parse. A group's lines that are not posts
(katzenqt1's own introductions and receipts, anything a person types)
are ignored.

The object has one key, the post's kind, whose value is the post's
fields:

| Kind | Fields | Section |
|---|---|---|
| `keys` | `user`, `device`, `directory`, `pool` | §4 |
| `hello` | `user`, `device` | §6 |
| `to-device` | `to`, `letter` | §5 |
| `account-data` | `user`, `type`, `content` | §6 |
| `room` | `room`, `type`, `content` | §8 |
| `invite` | `to`, `bundle` | §9 |
| `voucher` | `room`, `place`, `code`, `heads` | §9, §12 |
| `enter` | `room`, `place`, `sealed` | §10 |
| `contacts` | `users` | §12 |
| `join` | `contact`, `code` | §12 |

A stream is read in order, and nothing posted to a group before a
device was let in is read by it.

### 2. Whose stream it is

A voucher lets a device into a group and says nothing of which Matrix
user or device it is. In a device's own group and in a contact's (§3) a
stream says so itself: the first `keys` or
`hello` post on a stream fixes its user and device, unless another
stream of the same group has already claimed that pair, in which case
the post is dropped. From then on a reader takes from that stream only:

- `keys` and `hello` for that user and device;
- `to-device` whose `letter.sender` is that user;
- `account-data` whose `user` is that user.

It takes none of these from a stream that has not yet said whose it is.
`hello` exists for a device that must be heard before it posts its
keys (§6). The binding is per group.

Whether the device is in fact its user's is not checked here:
cross-signing says, as on any transport.

### 3. Groups

A room whose create event's content has
`"org.matrix.experimental.photon.carried": true` has no MLS group, leaf,
Welcome, commit, arbiter or device group. Its events are signed as in
any room of `docs/photon/MSC.md` (under a key the user's self-signing
key delegates, `docs/hadron/DESIGN.md` §6.2) and are not encrypted by
the client. The event graph, auth rules and state resolution are
untouched. Whether a room is carried never changes.

A device is in three kinds of group:

- **Its own**: the devices of its user. A further device is let in by a
  voucher and has the user's identity by the recovery key (§12).
  Nothing is posted here while the user has one device.
- **A contact's**: the user's devices and one other user's. One user
  mints a voucher and hands it to the other out of band. Each posts
  `keys` here (§4), and invites and vouchers pass here (§9). The group
  hears one other user, the first to post `keys` there, and the
  device's own user; any other stream is dropped.
- **A room's**: the devices of the room's members (§8). Its streams are
  not asked whose they are: an event is its signer's.

### 4. Keys

A `keys` post is the device's whole record:

| Field | Value |
|---|---|
| `user`, `device` | whose it is |
| `directory` | `{ts, device_keys, master_key, self_signing_key, user_signing_key}`, as `directory.json` in `MSC-folder.md` §3 |
| `pool` | `{one_time_keys, fallback_keys}`, both empty: nothing here claims a key |

Uploads of device keys, cross-signing keys and signatures change the
record as in `MSC-folder.md` §3. Once it has not changed for 2 s (the first
uploads come in a burst, and a post takes minutes on a real mixnet) the
device posts the record to each contact's group, and to its own group
if its user has another device. It posts it again to a group where a device it did not know shows up: that device
was let in after the last post and cannot read it.

`/keys/query` is answered from the `keys` posts read so far, with no
round trip; records of one user's devices merge as in `MSC-folder.md`
§3. A user whose keys have not been read is unknown.

### 5. To-device messages

`/sendToDevice` is one `to-device` post to the device's own group for
each distinct content:

| Field | Value |
|---|---|
| `to` | user id to that user's target device ids joined by `,`, or `*` |
| `letter` | `{sender, type, device, content}` as the message file of `MSC-folder.md` §5. `device` is not read |

A reader delivers `{type, sender, content}` if `to` names its user and
its device (or `*`). So a to-device message reaches the sender's own
devices only (secrets, between them); rooms need none.

### 6. Account data

`account-data`, in the own group, holds one global account data event:
`user`, `type` and `content`. It is for the user's other devices, so:

- a device whose user has no other device posts none;
- when a device of its user shows up that it did not know, a device
  posts `hello` and then all the account data it holds;
- otherwise it posts an event as it is set.

A reader keeps the newest content it has read for each type. Get
answers from what the device set or read, and `M_NOT_FOUND` otherwise.

### 7. Reading

A mixnet cannot push. katzenqt1 reads a stream with nothing new again
after 2 s, doubling to a minute. A client SHOULD instead take the rate
the mixnet's directory has clients send at (`LambdaP`), spend a quarter
of it on reading empty streams again, and give its groups' streams
turns: each such read rides in a slot that would otherwise have carried
a decoy, so it adds no traffic an observer can see.

### 8. Where a room is

A room of two users has no group of its own. Its events are `room`
posts in the contact group the two share:

| Field | Value |
|---|---|
| `room` | the room id |
| `type` | the event's type |
| `content` | the signed event, as the rooms layer sends it |

A reader takes a `room` post only for a room that it holds to be in the
group the post came by, from any stream of that group, and hands it to
the rooms layer, which checks the signature and the auth rules.

A larger room is in a group of its own, named by room state: the event
`org.matrix.experimental.photon.place` with an empty state key. Its
event id names the group, and its content is `{"key": <hex>}`, an
X25519 public key of the group's maker (§10). Any member may send it
(power level 0 in a carried room's first power levels). Where two do at
once, state resolution leaves one, and every member ends in that group.
A room with no `place` event is in a contact's group.

A room *moves* when it must hold someone that its group does not, or
stop holding someone that its group does (nobody can be taken out of a
katzenqt1 group):

- before a third user is invited to a room of two;
- after a user leaves;
- after a user is removed.

The mover makes a group and a key pair, sends the `place` event to
where the room is, and posts to the new group from then on. Every
member keeps reading the old group until the room moves again. Whoever
removed a user moves the room, if still joined; otherwise the joined
user whose id sorts first does.

### 9. Invites and joining

An inviter posts `invite` to the contact group it shares with the
invitee: `to` is the invitee and `bundle` is the invite bundle of the
rooms layer (the state an invitee needs to check the invite). The
invite event itself also goes to the room.

For a room that stays in that contact group, the invitee then posts its
join as a `room` post there. For a room with a group of its own it
first mints a voucher for that group and posts `voucher` to the contact
group the invite came by, so that only the inviter can answer:

| Field | Value |
|---|---|
| `room` | the room id |
| `place` | the id of the `place` event the device holds to be current, or null |
| `code` | the voucher; empty when the device asks only for events (§11) |
| `heads` | the ids of the room's newest events the device holds |

The inviter inducts the voucher if the room's state shows the user of
the stream it came on as invited or joined. It answers one voucher at a
time, and only once the group has nothing left to write. The invitee
posts its join event once it is in.

### 10. Following a move

A member's device that learns of a `place` event mints a voucher for
the new group and posts `enter` to the group the room was in:

| Field | Value |
|---|---|
| `room`, `place` | the room and the `place` event |
| `sealed` | hex: `{code, signature, heads}` as JSON, sealed to the `place` event's key (a sealed box, X25519) |

`signature` is the member's signature, under the key that signs its
events, over the UTF-8 string
`org.matrix.experimental.photon.enter|<room>|<place>|<code>`.

The mover opens it, checks that the signature is that of a user joined
to the room, and inducts the voucher. It is sealed because the user the
room moved away from still reads the old group, and could answer a bare
voucher with a group of their own. It is signed because anyone in the
old group could otherwise ask to follow.

### 11. Catching up

`heads` in `voucher` and `enter` says what the newcomer has. Whoever
answers posts the events of the room that the newcomer lacks: to the
new group once the newcomer is in it (for `enter`), back to the group
the voucher came by otherwise.

### 12. A second device

A device already in the user's own group posts the newcomer:

- `contacts`: `users`, the users it shares a contact group with;
- `invite` with `to` its own user, for each room: the room's state.

The newcomer posts, in the own group, `join` (`contact`, and `code`, a
voucher for that contact's group) for each contact, and `voucher` for
each room. A device already there inducts each and posts what the
newcomer lacks. A room that one device joins later is handed to the
others the same way.

### 13. Leaving

A device whose user is no longer joined to a room leaves the room's
groups, once its own leave event is written.

## Potential issues

- **Latency.** On the local mixnet two users went from nothing to a
  message each way in about a minute (12 boxes). On the public mixnet,
  where each step takes minutes, this has not been run.
- **To-device messages do not reach other users**, so nothing that
  needs them works between users: interactive verification, for one.
- **A mover that is offline** leaves the room where the departed user
  can read it. What is posted before a member hears of a move goes to
  the old group.
- **Every device of the moving user moves the room**, and all but one
  group is abandoned. A member inducted into a group that then loses
  to another `place` event is in neither the old group nor the winner.
  *Not built*: recovering from that.
- **A room never goes back** to a contact's group when it is two users
  again, and nothing ends a contact.
- **Every device answers** a newcomer of its user, each with the same
  posts.
- *Not built*: repair beyond §11, typing notices and read receipts,
  history from before a
  member joined, handing a second device a room that nobody was ever
  invited to.
- **`bundle`, `content` of `room`, and the voucher** are whatever the
  rooms layer and katzenqt1 produce. A second implementation needs
  them specified.
- **JSON in boxes.** A binary encoding would save the field names and
  punctuation that DEFLATE leaves, a few percent.
## Alternatives

- **Tunnelling hadron**: one group stands in for the homeserver, with
  KeyPackages, Welcomes and commits as posts, and hadron's rooms on
  top. It was built first (`rooms: false` in the crate). It buys
  forward secrecy and post-compromise security at three times the
  boxes (36 against 12 for two users; 19 minutes for that on the
  public mixnet), and every member of the one group sees the
  recipients, type and size of everyone's traffic.
- **A group for every room, rooms of two included**: 18 boxes against
  12 for two users, and nothing gained, since a contact's group
  already holds exactly those two.
- **A bare voucher to follow a move**: see §10.
- **Encrypting to the room's members ourselves on one shared group**
  would hide content but not who a post is for, its size, or when.

## Security considerations

The replicas, the courier, the mixes and the network learn neither who
is in a group nor who reads or writes when. That is Katzenpost's claim
and is not tested here. The client daemon is trusted with everything
its device posts and reads.

In a contact's group or a device's own, a member can say it is a device
of any user, once, as its stream's first post; such keys fail
cross-signing, and the first identity seen for a user nobody has met is
taken on trust, as on any transport. It cannot post as a device that
another stream already is, nor replace that device's keys. Nobody can
delete a post, and none passes through anyone who could withhold it.

A room's group's membership is the only thing between a room and
a reader, so the check that admits a voucher (§9, §10, §12) is the
room's access control. Against a room of `docs/hadron/MSC.md`, what is
given up is forward secrecy and post-compromise security beyond what a
katzenqt1 group has. Removal is by moving: a removed user keeps what
they read, reads the old group for as long as anyone posts there,
learns from the `place` event that the room moved, and cannot follow.
A member still in the room can move it at will. Who wrote an event is
who signed it; the stream it came by is not evidence.

A contact sees nothing of what passes between a user and anyone else.

These rooms must not be bridged: a bridge sees, and shows its other
side, what the mixnet hides.

## Unstable prefixes

| Name | Use |
|---|---|
| `org.matrix.experimental.photon.carried` | key in a create event's content |
| `org.matrix.experimental.photon.place` | state event type |
| `org.matrix.experimental.photon.enter` | first field of the string signed in §10 |
| `hadron` | attachment name of a post |

The kinds and field names of §1 are not namespaced yet.

## Dependencies

- `docs/photon/MSC.md`: the rooms and the event format.
  `docs/hadron/MSC.md`: the key that signs events, and cross-signing.
- `MSC-folder.md`: the key record and the message file.
- Katzenpost: the mixnet, Pigeonhole, the client daemon, and
  katzenqt1's groups and vouchers. The library the implementation
  links (`pigeonhole_protocols`) is AGPL-3.0-only, and so is any binary
  built with it.
