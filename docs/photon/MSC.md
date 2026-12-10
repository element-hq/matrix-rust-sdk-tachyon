# MSCxxxx: Serverless rooms over encrypted to-device messages (photon)

A proto-MSC for the wire behaviour of photon rooms: Matrix rooms held by
their clients and carried as encrypted to-device messages. It specifies
the event format, the transport, invites and repair. It does not specify a
new group key agreement (events are Megolm-encrypted; `docs/boson/MSC.md`
replaces that with MLS) and does not hide who talks to whom from a
homeserver. How the SDK implements it is in [`DESIGN.md`](DESIGN.md).
Identifiers are unstable.

## Summary

A room whose events never touch a homeserver's room DAG. Each participating
client keeps the room's DAG itself, authorises and resolves state with the
room version 12 rules plus MSC4242 state-DAG links, and exchanges events with
the other participants as Megolm-encrypted to-device messages. The homeserver is
reduced to its existing identity services: login, device lists and
cross-signing (`/keys/*`), one-time keys, and `/sendToDevice` with the
to-device section of `/sync`.

Who is in the room is decided by `m.room.member` events exactly as in a
normal room. Which devices receive the room's traffic is derived from the
Matrix device lists of those users: every device of a joined or invited user
that is signed by that user's cross-signing identity.

## Motivation

Encryption hides a room's content from the servers that hold it, but not
the room: membership, power levels, who spoke when and the shape of the
conversation are server-side state. Photon keeps the Matrix room model
untouched and moves the room to its clients, using the Olm channel that
every encrypted Matrix client already maintains as the transport. The
attraction is simplicity: no new cryptography, no group state to reconcile
with room state, and a homeserver that cannot see, store or reorder the
room.

## Proposal

### Room version

Rooms use room version 12 with MSC4242 state DAGs. Events carry
`prev_events` and `prev_state_events` and have no `auth_events` on the wire.
The state before an event is the resolution of the state after each of its
`prev_state_events`; an event is authorised against that state with the v12
rules, and `auth_events` are derived from that state for use in resolution.

The create event's `content.room_version` is `"12"` in the implementation.
An MSC would register an unstable identifier such as
`org.matrix.msc4242.12` or a photon-specific one; the choice only affects
what a client refuses to join.

### Event format

A photon event on the wire is the PDU minus everything a server would add:

```json
{
  "type": "m.room.message",
  "content": {"msgtype": "m.text", "body": "hi"},
  "sender": "@alice:example.org",
  "origin_server_ts": 1700000000000,
  "room_id": "!abc:…",
  "prev_events": ["$…"],
  "prev_state_events": ["$…"],
  "state_key": "…",
  "hashes": {"sha256": "…"},
  "signatures": {"@alice:example.org": {"ed25519:1": "…"}}
}
```

There are no `event_id`, `auth_events`, `depth` or `unsigned`. `hashes` is
the content hash, as in federation.

**Member ids.** A `sender`, a member `state_key` and a power-level entry
are a *member id*: `@<unpadded urlsafe base64 master key>:key.invalid` for
a user with a cross-signing identity, their mxid otherwise. A member
event's content lists the member's addresses as `locators`; they are used
to route traffic and to display the member, never to authorise anything.

**Signatures.** A member's own member event carries a `signing`
delegation: their published self-signing key (signed by the master key
that the member id is) and its signature over a signing key. The create
event carries its sender's delegation too. Every event is signed by that
key over its event id. A receiver verifies the signature against the
delegation in the state before the event, on every path by which the event
arrives, and drops an event that fails. So an event is its sender's
whoever relayed it. In a room created by an mxid there are no delegations
and events are unsigned; a client SHOULD refuse such rooms.

The event id is the v12 reference hash of the redacted canonical JSON
without `signatures`, with `prev_state_events` re-inserted after redaction
so that the id commits to the state ancestry (as MSC4242 requires):
`$` + unpadded base64url(sha256(canonical_json(redact(event) ∪
prev_state_events))). The room id of a create event is `!` followed by the
same hash, as in v12. `m.room.create` carries no `room_id`; every other event
carries one.

The canonical JSON of an event MUST be at most 65535 bytes.

### Transport

Room events are Megolm-encrypted once per sender and the same ciphertext is
sent to every recipient device as a plaintext to-device message. Megolm room
keys are shared over Olm exactly as in a normal encrypted room (`m.room_key`),
with the room's recipient set (below) in place of the server's member list.
Invite bundles go over Olm directly. Types:

| type | sent as | content | purpose |
|---|---|---|---|
| `org.matrix.experimental.photon.v1.encrypted` | plaintext to-device | `{"room_id": "!…", "ciphertext": <m.room.encrypted content>}` | one room event |
| `org.matrix.experimental.photon.v1.event` | Megolm plaintext | `{"event": <wire event>}` | the payload of the above |
| `org.matrix.experimental.photon.v1.ephemeral` | Megolm plaintext | `{"edu": {…}}` | typing or a read receipt (below) |
| `org.matrix.experimental.photon.v1.invite` | Olm to-device | `{"room_id": "!…", "events": [<wire event>, …]}` | an invite bundle (below) |
| `org.matrix.experimental.photon.v1.sync` | Olm to-device | `{"room_id": "!…", "body": {…}}` | repair (below) |

The sender of an event is authenticated by the device that shared the Megolm
session it decrypts with. A receiver MUST drop events whose payload is not a
`…photon.v1.event`, whose PDU `room_id` differs from the Megolm session's room,
or invite bundles that did not arrive over Olm.

The sender rotates its Megolm session whenever a device it was shared with
drops out of the recipient set (and on the usual message-count and age
limits), so a removed member never gets keys for events after its removal.
`room_id` is visible to the homeserver in the envelope; a receiver could look
sessions up by session id instead and drop it.

The ciphertext is addressed to each eligible device explicitly, not to `*`:
`*` would also deliver it to unverified or uncross-signed devices. They could
not decrypt it without the key, but it would still leak traffic and metadata
to devices we deliberately excluded.

### Server extension: shared to-device content

`/sendToDevice` repeats the same content once per recipient device, and the
recipient list itself grows with the room. Servers advertising
`org.matrix.experimental.photon.shared_to_device` in `/versions`
`unstable_features` accept an alternative body for
`PUT /_matrix/client/v3/sendToDevice/{eventType}/{txnId}`:

```json
{
  "content": { "...": "sent unchanged to every recipient" },
  "recipients": {
    "base": "<hash of a recipient set the server has seen from this device>",
    "add": [["@carol:example.org", "CAROLDEVICE"]],
    "remove": [["@bob:example.org", "BOBDEVICE"]]
  }
}
```

- `content` replaces `messages` (the two are mutually exclusive). Each
  recipient is a `[user_id, device_id]` pair; `device_id` may be `*`.
- The recipient set is `base`'s set, minus `remove`, plus `add`. Without
  `base` it is just `add`, i.e. a full list.
- The hash of a set is the unpadded standard base64 of the SHA-256 of the
  canonical JSON of its pairs, sorted. Clients compute it locally.
- The server remembers the resulting set under its hash for the sending
  device, in a cache it may evict at any time (an in-memory LRU suffices;
  it need not survive restarts or be shared between workers). If `base` is
  not in the cache it responds `400` with errcode
  `ORG.MATRIX.EXPERIMENTAL.UNKNOWN_RECIPIENT_SET`, and the client retries
  with the full list.
- Delivery is otherwise identical to the same content in `messages`; devices
  deleted since a set was cached are skipped as usual.

In the steady state a send costs one copy of the content plus 32 bytes and
the membership delta, instead of about 40 bytes per recipient. The server
learns nothing new: it already sees every recipient. A federation EDU
carrying the content once per destination server is the natural follow-up;
the implementation expands to ordinary per-device messages before
federating.

### Recipients of an event

When a client authors an event it accepts it into its own DAG first (so a
locally refused event is never sent), then sends it to every device of every
user whose membership is `join` or `invite` in the room's state either
before or after the event. The union matters for membership changes: a kick,
ban or leave still has to reach the user it removes, otherwise their copy of
the room never learns it ended.

Devices are the user's current device list from `/keys/query`, filtered to
devices signed by the user's cross-signing master key (via self-signing key).
Unsigned devices are skipped. The sender's own other devices are included;
the sending device itself and dehydrated devices are not.

Because photon users need share no server room, the homeserver never
reports their device-list changes in `/sync`, and must not be relied on to.
Instead every photon payload carries its sender's view of its own devices,
which the server always keeps fresh (own-user `device_lists.changed` needs no
shared room and works across federation):

- Each payload (the Megolm plaintext content of events and ephemeral data, and
  the Olm content of invites and repair messages) has a `devices` field: the
  unpadded standard base64 of the SHA-256 of the canonical JSON of the sorted
  `[device_id, ed25519_key]` pairs of the sender's eligible devices
  (cross-signed by the user, not dehydrated), including the sending device.
- A recipient computes the same hash over the sender's devices as it knows
  them. If they differ it re-queries the sender's keys, unless it already did
  for that same claimed value (so a sender with a briefly stale view, or a
  server hiding a device, doesn't cause a query per message).
- A client queries each user's keys once, when it first sends to them, and
  otherwise only on a mismatch, or when traffic arrives from a device it
  doesn't know or knows as unsigned.

The field is inside the encrypted, authenticated plaintext, so the server
can't forge mismatches; it can only withhold devices from `/keys/query`, as it
always could. A quiet sender's changes reach peers with its next message, at
worst the periodic heads exchange (see Repair); a device added in between
misses some events and repairs.

### Receiving an event

On receipt a client:

1. Decrypts and authenticates: the Megolm session's device belongs to the
   user `sender` names and (by default) is cross-signed by that user, and
   the event's signature verifies (*Event format*). Otherwise drop.
2. Checks the event is for a room it knows. For an unknown room it parks the
   event and asks the sending device for the room (`get_room`, below): the
   usual cause is that this device is new and its account is already in
   the room.
3. If any `prev_events` or `prev_state_events` are unknown, parks the event,
   asks the sending device for the missing events (`get_missing`, below)
   and retries it whenever another event for that room is accepted.
4. Runs the state-independent checks (v12 rules 1.1, 5.1, 9, 10.1-10.3), the
   MSC4242 reference checks (`prev_state_events` non-empty, each a
   non-rejected state event of this room; no rejected `prev_events`), then
   authorises against the state before the event. Failure rejects the event;
   rejected events are kept so their descendants can be rejected too.
5. For a non-state event, additionally authorises against the room's
   current state; failure soft-fails the event (kept, not shown, not an
   extremity). State events are never soft-failed.
6. If accepted and the client is joined, shows the event: it is injected
   into the client's normal sync pipeline as if a server had sent it.

### Invite bundles

An invited user has no copy of the room, so the inviter has to give them one.
When Alice invites Bob:

1. Alice authors the `m.room.member` invite for Bob and accepts it locally.
2. Alice sends Bob's devices an **invite bundle**: the room id and every
   accepted *state* event of the room in the room's canonical order,
   including the invite itself. Messages are not included: an invitee is
   not entitled to history, and the state DAG is self-contained under
   MSC4242 (its `prev_state_events` only reference state events).
3. Alice then fans the invite event out to the room's members as usual, so
   Bob also receives it as an ordinary event (a duplicate of what the bundle
   carried).

On receiving a bundle, Bob:

1. Rebuilds a DAG from the bundled events, in any order, starting from the
   `m.room.create` it contains. Unknown `prev_events` are tolerated here
   (the messages between state events were deliberately left out); unknown
   `prev_state_events` are not, and such events are dropped.
2. Verifies the create event hashes to the bundle's `room_id`. The bundle
   can therefore not be relabelled as another room.
3. Re-runs the full authorisation and resolution over the bundle. Every
   event is authorised against the state the bundle itself implies, from
   the create event down, so a bundle cannot invent state: an event that is
   not authorised by its ancestry is rejected exactly as it would be on an
   existing member's client.
4. Requires the resolved state to show Bob's membership as `invite`, sent by
   the Olm sender of the bundle. A bundle from anyone other than the inviter
   (a relay) or that does not invite the recipient is dropped. If Bob is
   already joined to the room the bundle is ignored.
5. Shows an invite: the room's create, join rules, name, topic, avatar,
   canonical alias and encryption events plus the two member events (the
   inviter's and Bob's) are rendered as stripped state, as a server's
   `invite_state` would be.

Events for the room that arrive while Bob is invited are accepted into his
DAG but not shown.

To join, Bob authors an `m.room.member` join citing the forward extremities
of the DAG he holds, accepts it, sends it to the members, and shows
everything he holds in canonical order. From then on he is an ordinary
member. Leaving is the same with `leave`; kicks, bans and unbans are
authored by the acting member and reach the target through the recipient
rule above. A client that sees its own membership become `leave` or `ban`
marks the room left; its later sends are refused by its own DAG.

What a bundle cannot protect against is **omission**. The inviter may hold a
stale or partial view, or deliberately leave out a branch. Bob's state is
then a correct resolution of a subset of the room. It converges when events
from other members arrive: those cite heads Bob lacks, so they park, and he
fetches the missing events from their senders (see Repair). Note that in a
normal room the same trust is placed in the inviting server's `invite_state`
and the joining server's `send_join` response, which also present one
server's view.

Bundles are one to-device message, so the whole state DAG must fit in a
single 64 KiB to-device event. That bounds room size and history to a few
hundred state events; an MSC would need to specify chunking
(`{"part": i, "of": n}` with reassembly on the receiver) or a pull model in
which the invitee fetches state from the inviter by event id.

### Typing and read receipts

Ephemeral data travels like room events (Megolm, same session, same
`…photon.v1.encrypted` envelope) but with the plaintext type
`…photon.v1.ephemeral`, only to the devices of *joined* users, and is never
part of the DAG. The `edu` is externally tagged:

- `{"typing": {"typing": bool, "timeout_ms": int}}`. Receivers show the sender
  as typing until `false` or the timeout (capped at 120 s).
- `{"receipt": {"receipt_type": "m.read", "event_id": "$…", "thread_id"?: "…", "ts": int}}`.
  Receivers record it as if it had arrived in an `m.receipt` EDU.

Receivers drop either from a user who is not joined in their state.
`m.read.private` is applied locally and never sent; `m.fully_read` lives in
server-side room account data, which photon rooms lack, and is ignored.
Receipts reach the sender's own other devices too, so they stay in step.

### Repair

Events can go missing: to-device delivery to a device can fail, a bundle can
omit a branch, and a member's new device holds nothing. Repair is pull-based
over a fourth type, `org.matrix.experimental.photon.v1.sync`, always
Olm-encrypted and addressed to a single device, whose content is
`{"room_id": "!…", "body": {<kind>: {…}}}`:

| kind | body | answer |
|---|---|---|
| `heads` | `{"heads": [event ids], "epochs": [{epoch, commit}]?, "reply": bool}` | `get_missing` for unknown heads; own `heads` (with `reply: true`) if they differ and this wasn't a reply. `epochs` is used only by rooms encrypted with MLS (`docs/boson/MSC.md` §3) |
| `get_missing` | `{"want": [event ids], "have": [event ids], "parked": [event ids]?}` | `events` |
| `events` | `{"events": [wire events], "more": bool, "continued": bool}` | `get_missing` again, once the last chunk (`continued` absent or false) arrives, if `more` and still incomplete |
| `get_room` | `"get_room"` | `room` |
| `room` | `{"events": [wire events]}` | (none) |

- **Heads** are a device's event and state extremities. Each client
  announces them to every device of the room's joined and invited users on
  startup and periodically. This is anti-entropy: a device that is behind
  learns of ids it lacks, and one that is ahead is told so by the reply.
- **`get_missing`** mirrors federation's `/get_missing_events`. The answerer
  walks back from `want` over `prev_events` and `prev_state_events`, nearest
  first, skipping every ancestor of the requester's `have`, and sends what
  it finds as up to 8 back-to-back `events` messages of 40 KiB each (all
  but the last marked `continued`), setting `more` if that cut the walk
  short. The requester asks for the next stretch only on the last chunk, so
  each request costs one walk. Only joined or invited users are answered.
  `have` is the requester's heads plus a sample of its history at
  exponentially growing distances back (1, 2, 4, … events), so an answerer
  that lacks the requester's heads (concurrent forks) still finds where
  their histories meet instead of walking back to the create event. A
  requester asks each parked event's sender for its missing parents, one
  request per peer at a time; ids already being fetched from another peer
  are left out of `want` and added to `have`, so the walks don't overlap.
  `parked` lists events the requester holds without their ancestors: the
  answerer does not send them again, and does not take them as a sign that
  the requester has what came before them. The answerer sends every state
  event on the walk but only the messages in whose state the requesting
  user was joined or invited.
- On **`events`**, the requester considers only events hash-reachable from ids
  it asked for or that its parked events cite; anything else is dropped.
  Then it retries its parked events. If the answer was complete (`more`
  false) it also accepts parked events whose `prev_state_events` are known
  but whose `prev_events` nobody could supply: auth depends only on the
  state DAG, so the gap costs ordering, not correctness.
- **`get_room`** is sent by a device that receives traffic for a room it holds
  no DAG for. The answer is the room's state DAG, as in an invite bundle, and
  is accepted only if it was asked for, its create event hashes to the room
  id, and its resolved state shows the requester's account as joined (the
  room is adopted as joined) or invited (handled exactly as an invite
  bundle). Messages from before the bootstrap are then fetched with
  `get_missing` as later events cite them.

### Persistence

Each client persists the events of each room it holds, with their place in
the canonical order. The verdicts (`auth_events`, rejected, soft-failed)
are a deterministic function of the events, so arrival order never leaks
into what a client holds.

### Ordering

Events are displayed in a topological order of the room DAG with ties broken
by `(origin_server_ts, event_id)`, the same on every client. When an event
arrives that sorts before events already shown (fetched history, or a
concurrent event with an earlier timestamp), the client moves it into place,
so every client converges on the same order. Unlike a server's order this
can change after display: a late concurrent event can appear above messages
already read. Timestamps are sender-chosen, so a sender can make its event
sort early within the concurrent set, but never before its own ancestors.

## Potential issues

- **Repair liveness.** Repair asks one device (the sender of the event that
  revealed the gap, or the announcer of the heads); if it is offline the gap
  persists until the next heads exchange with someone else.
- **History visibility.** `get_missing` gives a user the messages from
  while they were joined or invited, whatever `m.room.history_visibility`
  says: the setting is not consulted.
- **Quiet rooms.** A lost event that nothing cites is only found by the
  periodic heads exchange, so its latency is the announcement interval.
- **Device list freshness.** Peers learn of a user's device changes from the
  device-list hash in that user's next message, so a silent user's changes
  wait for its next heads exchange. A removed device keeps receiving until
  then (the server stops delivering to deleted devices regardless).
- **To-device limits.** Besides the 64 KiB bundle cap, homeservers rate-limit
  `/sendToDevice`. Without the server extension each event is uploaded once
  per recipient device.
- **Room visibility.** The homeserver sees who sends to-device traffic to
  whom and when, but not room ids, membership or content.
- **No server-side features.** No push notifications for the room's events
  (nothing reaches the server in a form it can push on), no search, no
  media repository integration beyond ordinary uploads, no aliases or public
  directory, no fully-read marker.

## Alternatives

- **Membership from an MLS group.** Derive who is in the room from a
  decentralised MLS group's roster and project `m.room.member` from it.
  See the comparison below.
- **MSC4242 rooms with ordinary federation:** the state DAG rules are the
  same; photon is the client-only transport for them.
- **Olm per event:** encrypt every event to every device over Olm. Simpler
  (no group key to rotate) but O(devices) encryptions per event.

### Compared with membership from an MLS roster

A design that makes the MLS roster the source of membership has two
sources of truth, the MLS epochs and the room DAG, and has to reconcile
them: park messages until the epoch they need exists, resolve forks with
extra commits, and avoid deadlocks between the two kinds of parking.
Photon has one source of truth, state resolution over `m.room.member`,
because Megolm keeps no group state. (`docs/boson/` adds MLS under photon
while keeping membership in room state.)

**Stale views behave the same in both.** A sender that has not yet
processed a removal keeps encrypting to the removed member: with MLS in
the old epoch, whose keys the removed member still holds, and in photon
because the member is still in the sender's resolved state. Once caught
up, both stop. Against a malicious member neither helps, since plaintext
can be forwarded.

What an MLS group adds:

- **Device admission.** A device gets group keys only through a commit every
  member sees, so a homeserver cannot silently add one. Photon relies on
  cross-signed device lists.
- **One recipient set per epoch.** Everyone encrypting in an epoch uses the
  same ratchet tree. In photon each sender derives recipients from its own
  state and `/keys/query` view, which leaves more room for device-list
  skew.
- **Group-wide post-compromise healing.** An MLS update commit heals the
  group. Megolm has none within a session; rotation heals only if the Olm
  channel carrying the new key has itself healed, which needs the recipient
  to reply.
- **Cheaper membership changes at scale.** An MLS commit is O(log n); a
  Megolm rotation re-shares over Olm, O(devices). Per message both are one
  encryption, and upload bytes are similar since both fan out over
  `/sendToDevice`.

What photon adds: history can be shared by resending events (MLS forward
secrecy seals pre-join epochs), standard v12 plus MSC4242 semantics, and a
far smaller surface.

## Security considerations

- Authorship rests on the event's signature, by a key that chains to the
  sender's cross-signing master key (*Event format*). It holds for events
  that arrive by repair, in a bundle or in a room bootstrap as for live
  ones. The price is deniability: a signed event is a transferable proof of
  who wrote it.
- Delivery is authenticated separately: the Megolm session an event
  decrypts with was shared over Olm by one device. A client MUST reject an
  event whose `sender` is not that device's user (or an invite bundle that
  does not come from the inviter), and SHOULD require the device to be
  cross-signed; accepting unsigned devices lets a homeserver inject a
  device and read the room. Since no server room is shared, a receiver may
  not have heard of the sender's new device: it re-queries the sender's
  keys before rejecting an unknown or unsigned device.
- In a room created by an mxid (no cross-signing identity) events are
  unsigned, and an event fetched by repair or carried in a bundle is bound
  only by hash to the authenticated event or heads announcement that cites
  it: whoever cites an event can forge it, subject to the auth rules. This
  is why a client SHOULD refuse such rooms.
- A relay can hand over an event with its content cut to the redacted form:
  the id still matches, and the first copy a client holds wins. A member
  event stripped this way MUST be refused, since it carries the
  delegation.
- Megolm gives forward secrecy only per ratchet step and no post-compromise
  security within a session: whoever steals a session key reads the rest of
  that session. Rotating on every recipient removal bounds this to the
  current membership; MLS-style sender keys would improve it.
- A compromised member device can only speak as its own user, and only as
  far as that user's power level allows: authorisation is re-run by every
  recipient from the create event.
- A member can fork the DAG or withhold events; state resolution handles the
  former deterministically and the latter is the omission problem above.
- Event ids are hashes of plaintext, so a device that learns an event id
  learns nothing about content; but the id of a known event lets anyone
  confirm that a candidate plaintext is that event.
- Room ids are derived from the create event; a room cannot be hijacked by
  reusing its id with different genesis.
- Clients MUST enforce the size limits and SHOULD enforce MSC4242's fan-in
  caps on `prev_events` and `prev_state_events` before doing any resolution
  work, since every member performs the work the server normally would. The
  implementation enforces the 64 KiB PDU limit only.

## Unstable prefix

Until an MSC number exists: to-device types
`org.matrix.experimental.photon.v1.encrypted`,
`org.matrix.experimental.photon.v1.event`,
`org.matrix.experimental.photon.v1.ephemeral`,
`org.matrix.experimental.photon.v1.invite` and
`org.matrix.experimental.photon.v1.sync`; the `/versions` flag
`org.matrix.experimental.photon.shared_to_device` and errcode
`ORG.MATRIX.EXPERIMENTAL.UNKNOWN_RECIPIENT_SET`; room marker in the SDK's own
store only (nothing on the wire identifies a room as photon except that its
events arrive this way).

## Dependencies

MSC4242 (state DAGs). Room version 12. The `experimental-send-custom-to-device`
feature of the SDK for encrypting arbitrary to-device content.
