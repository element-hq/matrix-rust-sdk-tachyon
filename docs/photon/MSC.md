# MSCxxxx: Serverless rooms over encrypted to-device messages (photon)

A photon room is a Matrix room that no homeserver holds. Each member's
client keeps the room's events itself, applies the auth rules and state
resolution itself, and exchanges events with the other members as
encrypted to-device messages. The homeserver keeps only the services it
already provides to every encrypted client: login, device lists and
cross-signing (`/keys/*`), one-time keys, `/sendToDevice` and the
to-device section of `/sync`.

Encryption hides a room's content from the servers that hold it, but not
the room: membership, power levels and who spoke when are server-side
state. Photon keeps the Matrix room model and moves the room to its
clients. It adds no new cryptography: events are encrypted with Megolm,
and keys and control messages travel over Olm.

This is a proto-MSC for the wire behaviour. It does not replace Megolm
(`docs/boson/MSC.md` does that, with MLS) and does not hide who talks to
whom from a homeserver. How the SDK implements it is in
[`DESIGN.md`](DESIGN.md). Identifiers are unstable.

## Proposal

### Terms

- **Event graph**: the room's events, each naming its parents in
  `prev_events`, as in any Matrix room (the spec calls it the DAG).
- **State graph**: the room's state events, each also naming the latest
  state events its sender held in `prev_state_events` (MSC4242).
- **Heads**: the events a device holds that no other event it holds names
  as a parent, in either graph (the spec's "forward extremities").
- **Park**: to hold a received event aside, unprocessed, until the events
  it depends on arrive.
- **Repair**: fetching missed events from another member's device (see
  *Repair*).
- **Canonical order**: the order every client shows a room's events in
  (see *Ordering*).
- **Cross-signed device**: a device signed by its user's self-signing
  key, which the user's master key signs.

### Room version

Rooms use room version 12 with MSC4242. Events carry `prev_events` and
`prev_state_events` and have no `auth_events` on the wire. The state
before an event is the resolution of the state after each of its
`prev_state_events`. An event is authorised against that state with the
v12 rules, and its `auth_events` are derived from that state for use in
state resolution.

The create event's `content.room_version` is `"12"` in the
implementation. An MSC would register an unstable identifier such as
`org.matrix.msc4242.12` or a photon-specific one. The choice only affects
what a client refuses to join.

### Event format

A photon event on the wire is a federation event without the fields a
server would add:

```json
{
  "type": "m.room.message",
  "content": {"msgtype": "m.text", "body": "hi"},
  "sender": "@<master key>:key.invalid",
  "origin_server_ts": 1700000000000,
  "room_id": "!abc:…",
  "prev_events": ["$…"],
  "prev_state_events": ["$…"],
  "state_key": "…",
  "hashes": {"sha256": "…"},
  "signatures": {"@<master key>:key.invalid": {"ed25519:1": "…"}}
}
```

There are no `event_id`, `auth_events`, `depth` or `unsigned`.
`m.room.create` carries no `room_id` and no `prev_events`. Every other
event carries both. The canonical JSON of an event MUST be at most 65535
bytes.

**Event id and content hash.** `hashes` is the content hash, as in
federation. The event id is the v12 reference hash: redact the event,
put `prev_state_events` back (so the id commits to the state ancestry, as
MSC4242 requires), remove `signatures`, and take
`$` + unpadded base64url(sha256(canonical JSON)). The room id is `!`
followed by the same hash of the create event, as in v12.

If an event's content does not match its `hashes`, the receiver replaces
the content with its redacted form (the id still matches). A member
event in that state MUST be refused instead, because later checks depend
on its content. The first copy of an event a client holds wins, so a
device that delivers an event first can strip its content this way.

**Member ids.** Every `sender`, every member event's `state_key` and
every key of `users` in the power levels is a *member id*. For a user
with a cross-signing identity it is
`@<unpadded urlsafe base64 of the master key>:key.invalid`. For a user
without one it is their Matrix user id.

A member's own member event carries `account_key` (the master key,
base64) and `locators`, the addresses the member can be reached at:
`[{"scheme": "matrix", "id": "@alice:example.org"}, …]`. An invite of a
user named by master key carries `locators` only (the address the
inviter reached them at). A kick or ban copies both fields from the
target's current member event.

Locators do not decide what is valid in the room. They decide where the
member's traffic goes and what name the member is shown under, and
nothing binds them to the member's key (see *Security considerations*).

**Signatures.** A member signs events with an Ed25519 *signing key*. A
*delegation* is the proof that this key belongs to the member id:
`"signing": {"key", "self_signing_key", "signature"}`, where `key` is
the signing key, `self_signing_key` is the member's published
self-signing key (including the master key's signature over it), and
`signature` is the self-signing key's signature over
`photon.signing_key|<member id>|<key>`. A member's own member event
carries the delegation in its content. So does the create event, for its
sender.

Every event from a member id of the key form is signed with the signing
key over the event id, under the key id `ed25519:1`. A signed event MUST
carry `hashes`.

A receiver checks the signature against the first delegation it finds
in:

1. the event's own content, if the event is the sender's own member
   event;
2. the event itself, where it carries one as the JSON string
   `signatures[sender]["delegation"]` (used when the sender's member
   event does not yet delegate the key they sign with);
3. the sender's member event in the state before the event.

The delegation must chain to the master key in the member id. Another
proposal may limit which delegation can follow an earlier one
(`docs/hadron/MSC.md`); this one does not. The check is made however the
event arrived, and an event that fails it is dropped. An event therefore
counts as its sender's whoever delivered it.

**Strict rooms.** A room is *strict* if its creator's member id is of
the key form. In a strict room an event whose sender is a Matrix user id
is dropped as unsigned, and a user with no cross-signing identity cannot
be invited. In a room created by a Matrix user id, events from Matrix
user id senders are unsigned and are accepted only from a device of that
user (senders of the key form must still sign). A client SHOULD refuse
such rooms.

**Redactions.** The auth rules let any member send a redaction. It takes
effect only if its sender also sent the target, is the creator (or an
additional creator), or has the room's `redact` power level. A member
event is never redacted: it holds the locators and the delegation that
later events are checked against.

### Transport

A sender encrypts each room event once with its Megolm session for the
room, and sends the same ciphertext to every recipient device as an
unencrypted to-device message. Megolm room keys are shared over Olm
exactly as in a normal encrypted room (`m.room_key`), to the recipients
defined below instead of a server's member list. Invites and repair
messages go over Olm directly.

| type | sent as | content | purpose |
|---|---|---|---|
| `org.matrix.experimental.photon.v1.encrypted` | unencrypted to-device | `{"room_id": "!…", "ciphertext": <m.room.encrypted content>}` | carries one Megolm ciphertext |
| `org.matrix.experimental.photon.v1.event` | Megolm plaintext | `{"event": <wire event>}` | one room event |
| `org.matrix.experimental.photon.v1.ephemeral` | Megolm plaintext | `{"edu": {…}}` | typing or a read receipt |
| `org.matrix.experimental.photon.v1.invite` | Olm to-device | `{"room_id": "!…", "events": [<wire event>, …]}` | an invite |
| `org.matrix.experimental.photon.v1.sync` | Olm to-device | `{"room_id": "!…", "body": {…}}` | repair |

A receiver MUST drop a Megolm payload that is neither a
`…photon.v1.event` nor a `…photon.v1.ephemeral`, an event whose own
`room_id` differs from the envelope's (the Megolm session's room), and
an invite that did not arrive over Olm. The implementation also drops a
repair message that did not arrive over Olm.

The sender rotates its Megolm session whenever a device it shared the
session with is no longer a recipient (and on the usual message-count
and age limits). A removed member therefore never gets keys for events
sent after the sender learned of the removal.

The homeserver sees who sends to-device messages to whom and when, and
the envelope's `room_id`, but not membership or content. A receiver could
find the session by its session id instead, and `room_id` could then be
dropped.

The ciphertext is addressed to each recipient device by id, not to `*`,
which would also deliver it to devices that are not cross-signed.

### Recipients of an event

A client that authors an event first accepts it into its own copy of the
room, so an event its own copy refuses is never sent. It then sends the
event to every device of every user whose membership is `join` or
`invite` in the room's state before or after the event. Using both
states matters for membership changes: a kick, ban or leave must still
reach the user it removes, or their copy of the room never learns it
ended.

A user's devices are those in their `/keys/query` device list that are
cross-signed and not dehydrated. The sender's own other devices are
included. The sending device is not.

Photon users need share no server-side room, so a homeserver does not
report their device-list changes to each other in `/sync`. Instead every
photon payload carries its sender's view of its own devices, which the
sender's server always keeps current:

- Each payload (the Megolm plaintext content of events and ephemeral
  data, and the Olm content of invites and repair messages) has a
  `devices` field: the unpadded standard base64 of the SHA-256 of the
  canonical JSON of the sorted `[device_id, ed25519_key]` pairs of the
  sender's eligible devices (cross-signed, not dehydrated), including
  the sending device.
- A recipient computes the same hash over the sender's devices as it
  knows them. If the two differ it queries the sender's keys again,
  unless it already did so for that same claimed value. (This stops a
  sender with a stale view, or a server hiding a device, from causing a
  query per message.)
- A client queries a user's keys when it first sends to them, when it
  invites them, on a mismatch, and when a message arrives from a device
  it does not know or knows as not cross-signed.

The field is inside the encrypted, authenticated plaintext, so the
server cannot forge a mismatch. It can only withhold devices from
`/keys/query`, as it always could.

### Receiving an event

On receiving a `…photon.v1.encrypted` message a client:

1. Decrypts it. If the Megolm key has not arrived yet, the event is
   dropped (repair brings it back). The device that shared the Megolm
   session must be cross-signed by its user: if the client does not know
   the device or knows it as not cross-signed, it queries the user's keys
   once more before dropping the message. An event whose `sender` is a
   Matrix user id must come from a device of that user. An event whose
   `sender` is of the key form is checked by its signature alone
   (step 4), so the delivering device need not be the sender's.
2. Checks that it holds the room. If not, it parks the event and asks
   the sending device for the room (`get_room`, see *Repair*). The usual
   cause is a new device of a user who is already in the room.
3. If any `prev_events` or `prev_state_events` are unknown, parks the
   event and asks the sending device for the missing events
   (`get_missing`). Parked events are retried whenever another event of
   the room is accepted. The implementation parks at most 4096 events
   per room, for at most 1024 rooms, and drops arrivals beyond that.
4. Checks the event, in this order:
   - the MSC4242 reference checks: `prev_state_events` is not empty and
     each is a state event that was not rejected, and no `prev_events`
     entry was rejected;
   - the signature (*Event format*), against the state before the
     event;
   - the checks that need no state (v12 auth rules 1.1, 1.3, 1.4, 5.1,
     9, 10.1-10.3);
   - the auth rules against the state before the event.

   An event that fails the signature check is dropped and not kept. An
   event that fails any other check is rejected. Rejected events are
   kept so that their descendants can be rejected too.
5. For a non-state event, also applies the auth rules against the room's
   current state. An event that fails is soft-failed, as on a server: it
   is kept but not shown, and does not become a head. State events are
   never soft-failed.
6. If the event is accepted and the client's user is joined, shows the
   event to the user in canonical order.

Each client stores the events of each room it holds, with the outcome of
these checks.

### Invites

An invited user has no copy of the room, so the inviter gives them one.
When Alice invites Bob:

1. Alice authors the `m.room.member` invite for Bob and accepts it
   locally.
2. Alice sends Bob's devices a `…photon.v1.invite` message: the room id
   and every accepted state event of the room, including the invite
   itself. This is the room's whole state graph. Messages are not
   included: an invitee is not entitled to history, and under MSC4242
   state events can be checked without them.
3. Alice sends the invite event to the room's members as usual. Bob
   receives it again this way.

On receiving the invite message, Bob:

1. Ignores it if he is already joined to the room.
2. Rebuilds the room from the events, in any order, starting from the
   `m.room.create` among them. Unknown `prev_events` are tolerated here,
   because the messages between state events were left out. An event
   with unknown `prev_state_events` is dropped. If Bob already holds the
   room (he left or was removed), the events are merged into his copy.
3. Checks that the create event hashes to the message's `room_id`, so
   the events cannot be passed off as another room.
4. Applies the signature check, the auth rules and state resolution to
   every event, from the create event onwards. An event that its
   ancestors do not authorise is rejected exactly as it would be on an
   existing member's client, so the message cannot invent state.
5. Requires the resolved state to show Bob's membership as `invite`,
   sent by a member who lists the Olm sender of the message among their
   locators (or is that user). Otherwise the message is dropped. So is
   an invite message forwarded by anyone other than the inviter.
6. Shows the invite. The create, join rules, name, topic, avatar,
   canonical alias and encryption events, plus the inviter's and Bob's
   member events, are presented as stripped state, as a server's
   `invite_state` would be.

Events for the room that arrive while Bob is invited are accepted into
his copy but not shown.

To join, Bob authors an `m.room.member` join whose parents are the heads
he holds, accepts it, sends it to the members, and shows everything he
holds in canonical order. Leaving is the same with `leave`. Kicks, bans
and unbans are authored by the acting member and reach the target
through the recipient rule above. A client that sees its own membership
become `leave` or `ban` marks the room as left.

The invite message cannot protect against **omission**. The inviter may
hold a stale view, or deliberately leave out a branch. Bob's state is
then a correct resolution of a subset of the room. It converges when
events from other members arrive: they name parents Bob lacks, so he
fetches those from their senders. A normal room places the same trust in
the inviting server's `invite_state` and the `send_join` response.

The invite is one to-device message, so the whole state graph must fit
in one to-device event (taken as 64 KiB). That limits a room to a few
hundred state events. An MSC would need to specify chunking
(`{"part": i, "of": n}` with reassembly on the receiver) or have the
invitee fetch state from the inviter by event id.

### Typing and read receipts

Typing notices and read receipts are sent like room events (same Megolm
session, same `…photon.v1.encrypted` envelope) with the plaintext type
`…photon.v1.ephemeral`. They go only to the devices of *joined* users
and are never part of the event graph. `edu` has one key naming its
kind:

- `{"typing": {"typing": bool, "timeout_ms": int}}`. Receivers show the
  sender as typing until `false` or the timeout (capped at 120 s).
- `{"receipt": {"receipt_type": "m.read", "event_id": "$…", "thread_id"?: "…", "ts": int}}`.
  Receivers record it as if it had arrived in an `m.receipt` event.

A receiver drops either kind from a user who is not joined in its own
copy of the state. `m.read.private` is applied locally and never sent.
`m.fully_read` lives in server-side room account data, which photon
rooms do not have, and is ignored. The sender's own other devices
receive these too, so they stay in step.

### Repair

Events can go missing: delivery to a device can fail, an invite can omit
a branch, and a member's new device holds nothing. A device fetches what
it lacks from another device with `org.matrix.experimental.photon.v1.sync`
messages. They are always Olm-encrypted and sent to one device (except
`heads`). The content is `{"room_id": "!…", "body": {<kind>: {…}}}`:

| kind | body | answer |
|---|---|---|
| `heads` | `{"heads": [event ids], "epochs": [{epoch, commit}]?, "reply": bool}` | `get_missing` for heads the receiver lacks, and the receiver's own `heads` (see below). `epochs` is used only by rooms encrypted with MLS (`docs/boson/MSC.md` §3) |
| `get_missing` | `{"want": [event ids], "have": [event ids], "parked": [event ids]?}` | `events` |
| `events` | `{"events": [wire events], "more": bool, "continued": bool?}` | `get_missing` again if needed (see below) |
| `get_room` | `"get_room"` | `room` |
| `room` | `{"events": [wire events]}` | (none) |

Other proposals add kinds to this message (`docs/hadron/MSC.md` §4). A
client drops a kind it does not know.

**`heads`.** A client joined to a room announces its heads in both
graphs to every device of the room's joined and invited users, on
startup and periodically. A device that is behind learns of event ids it
lacks and asks for them. A device that holds a head the announcement did
not list answers with its own `heads`, with `reply: true`. A reply is
not answered with another reply. Heads from a user who is neither joined
nor invited are dropped. Heads for a room the receiver does not hold
make it send `get_room`.

**`get_missing`** mirrors federation's `/get_missing_events`.

- `want` lists the events the requester needs.
- `have` is the requester's heads plus a sample of its recent history:
  the 1st, 2nd, 4th, 8th (and so on, up to the 256th) most recent events
  it holds. If the two devices' histories have forked, the answerer may
  not hold the requester's heads. The sample still lets it find where
  the histories meet, instead of walking back to the create event.
- `parked` lists events the requester has parked. The answerer does not
  send them again, and does not assume the requester holds their
  ancestors.

The answerer walks back from `want` over `prev_events` and
`prev_state_events`, nearest first, and skips `have` and its ancestors.
It sends every state event on the walk. It sends a message only if, at
that message's place in the answerer's canonical order, the requesting
user was joined or invited. The answer is up to 8 consecutive `events`
messages of at most 40 KiB of events each. All but the last have
`continued: true`. `more` is true if the limit ended the walk early.

Joined and invited users are answered. A user whose current membership
is `leave` or `ban` is answered only for those wanted ids that are the
event that removed them or its ancestors, so that their own removal can
reach them.

A requester has one request outstanding per room. It asks no other
device for 30 seconds, and the same device again only after 90 seconds.
An answer covers everything from what is wanted back to what is held, so
a second device would only send the same events.

**`events`.** The requester keeps only events that it asked for, that
its parked events name as parents, or that such events in turn name as
parents. It drops the rest. This ties each fetched event by hash to an
event or heads announcement the requester already authenticated. It then
retries its parked events. On the last message of an answer
(`continued` absent or false) it asks again for anything still missing.
If that answer was complete (`more` false), the requester also accepts a
parked event whose `prev_state_events` are all known and whose only
unknown `prev_events` are ones it asked for and did not receive.
Authorisation depends only on the state graph, so such a gap affects the
event's position in the order, not whether it is valid.

**`get_room`** is sent by a device that receives traffic for a room it
does not hold. It is answered only to a joined or invited user. The
`room` answer is the room's state graph in one message, as in an invite,
with the same size limit. The requester accepts it only if it asked for
it, does not already hold the room, the create event hashes to the room
id, and the resolved state shows the requester's user as joined or
invited. If joined, the device takes the room as joined. If invited, it
handles the answer exactly as an invite message. Earlier messages are
then fetched with `get_missing` as later events name them.

### Ordering

Events are shown in a topological order of the event graph, with ties
broken by `(origin_server_ts, event_id)`. This canonical order is the
same on every client. When an event arrives that sorts before events
already shown (fetched history, or a concurrent event with an earlier
timestamp), the client moves it into place. Unlike a server's order,
this can change after display: a late concurrent event can appear above
messages already read. Timestamps are chosen by the sender, so a sender
can make its event sort early among concurrent events, but never before
its own ancestors.

### Server extension: shared to-device content

`/sendToDevice` repeats the same content once per recipient device, and
the recipient list grows with the room. A server that advertises
`org.matrix.experimental.photon.shared_to_device` in `/versions`
`unstable_features` accepts an alternative body for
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

- `content` replaces `messages` (a request has one or the other). Each
  recipient is a `[user_id, device_id]` pair. `device_id` may be `*`.
- The recipient set is the set named by `base`, minus `remove`, plus
  `add`. Without `base` it is just `add`, a full list.
- The hash of a set is the unpadded standard base64 of the SHA-256 of
  the canonical JSON of its pairs, sorted. Clients compute it locally.
- The server remembers the resulting set under its hash for the sending
  device, in a cache it may evict at any time (it need not survive
  restarts or be shared between workers). If `base` is not in the cache
  the server responds `400` with errcode
  `ORG.MATRIX.EXPERIMENTAL.UNKNOWN_RECIPIENT_SET`, and the client
  retries with the full list. (The implementation retries this way on
  any `400` response to a request with `base`.)
- Delivery is otherwise identical to the same content in `messages`.

Once the server has cached a set, a send costs one copy of the content,
a 43-byte hash and the changes to the set, instead of one copy of the
content per recipient. The server learns nothing new: it already sees
every recipient. A federation EDU carrying the content once per
destination server is the natural follow-up; the implementation expands
to ordinary per-device messages before federating.

## Potential issues

- **Repair depends on one device.** A request goes to one device (the
  sender of the event that revealed the gap, or the announcer of the
  heads). If it is offline the gap stays until another device's `heads`
  arrive.
- **Quiet rooms.** A lost event that no later event names as a parent
  is found only by the periodic `heads`, so it can be late by the
  announcement interval.
- **History visibility.** `get_missing` gives a user the messages from
  while they were joined or invited. `m.room.history_visibility` is not
  consulted.
- **Device list freshness.** Other members learn of a user's device
  changes only from that user's next message or `heads` announcement. A
  device added in between misses some events and fetches them by repair.
- **To-device limits.** Homeservers rate-limit `/sendToDevice`. Without
  the server extension each event is uploaded once per recipient device.
- **Order after a long repair.** The implementation moves a late event
  into place only within the last 64 events shown. Beyond that, fetched
  events are appended out of order until the timeline is rebuilt.
- **Sending needs the self-signing key.** In the implementation the
  signing key is derived from the private self-signing key, so a device
  that does not hold that key cannot send in a room where its user has a
  member id of the key form.
- **No server-side features.** There are no push notifications for the
  room's events (nothing reaches the server in a form it can push on),
  no search, no aliases or public directory and no fully-read marker.
  Media is uploaded to the media repository as encrypted files, as in an
  encrypted room. The implementation refuses to set a room avatar, and
  refuses any request to the homeserver about the room itself (tags,
  `m.direct`, reports, per-room push rules).

## Alternatives

- **MSC4242 rooms with ordinary federation.** The state graph rules are
  the same. Photon is a client-only transport for them.
- **Olm per event.** Encrypt every event to every device over Olm. There
  is no group key to rotate, but every event costs one encryption per
  device.
- **Membership from an MLS group.** MLS (RFC 9420) is a group key
  agreement protocol. A change to its group is a *commit*, and each
  commit starts a new *epoch* with new keys. A design could take room
  membership from the MLS group's member list. It then has two records
  of who is in the room, the MLS epochs and the room's events, and must
  reconcile them: hold messages until the epoch they need exists,
  resolve forks with extra commits, and avoid deadlock between the two.
  Photon has one record, state resolution over `m.room.member`, because
  Megolm keeps no group state. (`docs/boson/MSC.md` adds MLS under
  photon while keeping membership in room state.) An MLS group would
  add:

  - A device gets group keys only through a commit that every member
    sees, so a homeserver cannot silently add one. Photon relies on
    cross-signed device lists.
  - Everyone encrypting in an epoch uses the same member list. In photon
    each sender derives recipients from its own state and its own
    `/keys/query` results, which can differ between senders.
  - A commit that replaces a member's keys restores secrecy for the
    whole group after a compromise. A Megolm rotation does so only if
    the Olm channel that carries the new key has itself recovered.
  - A membership change costs O(log n). A Megolm rotation shares the new
    key over Olm with every device.

  Photon in turn can share history by sending events again (MLS keys
  from before a join are not available to the joiner), and has much less
  to specify.

## Security considerations

- **Authorship** rests on the event's signature (*Event format*),
  however the event arrived. A signed event may be delivered by anyone,
  and the deliverer gains nothing by it. The cost is deniability: a
  signed event is a transferable proof of who wrote it.
- **Delivery** is authenticated by the device that shared the Megolm
  session or sent the Olm message. A client MUST reject an event with a
  Matrix user id `sender` that is not that device's user, and an invite
  message that does not come from the inviter. It SHOULD require the
  device to be cross-signed: accepting other devices lets a homeserver
  add a device and read the room.
- **Locators are self-asserted.** A member can list an address that is
  not theirs. The room's keys and events are then also sent to that
  address's devices (the member is giving away their own access), that
  address's repair requests are answered, its ephemeral data counts as
  the member's, and a client that shows the first locator shows the
  member under the borrowed name. Clients SHOULD show the member's key,
  or check an address against the master key its homeserver publishes,
  before showing it as verified.
- **Repair amplifies.** One request from any member makes the answerer
  send up to 320 KiB. Answerers SHOULD rate-limit per requester.
- **Rooms created by a Matrix user id** have unsigned events. An event
  fetched by repair or carried in an invite is then tied only by hash to
  the authenticated event or `heads` announcement that names it, so
  whoever names an event can forge it, within the auth rules. This is
  why a client SHOULD refuse such rooms.
- **Megolm** does not recover from compromise within a session: whoever
  steals a session key reads the rest of that session. Rotation
  (*Transport*) limits this to the current membership.
- **A compromised member device** can only speak as its own user, and
  only as far as that user's power level allows. Every recipient applies
  the auth rules itself, from the create event.
- **Forks and withholding.** A member can fork the event graph or
  withhold events. State resolution handles forks deterministically.
  Withholding is the omission problem in *Invites*.
- **Event ids** are hashes of plaintext. An id alone reveals nothing
  about content, but it lets anyone confirm that a candidate plaintext
  is that event.
- **Room ids** are derived from the create event, so a room cannot be
  hijacked by reusing its id with a different create event.
- **Resource limits.** Clients MUST enforce the size limits and SHOULD
  enforce MSC4242's limits on the number of `prev_events` and
  `prev_state_events` before doing any resolution work, since every
  member does the work a server normally would. The implementation
  enforces only the 65535-byte event limit.

## Unstable prefix

Until an MSC number exists, the five `org.matrix.experimental.photon.v1.*`
to-device types in *Transport*, the `/versions` flag
`org.matrix.experimental.photon.shared_to_device` and the errcode
`ORG.MATRIX.EXPERIMENTAL.UNKNOWN_RECIPIENT_SET` are used.

These have no prefix yet and must be named before this is an MSC: the
content fields `signing`, `account_key` and `locators`, the `devices`
field of each payload, the carried delegation
`signatures[sender]["delegation"]`, the member id domain `key.invalid`,
and the signed label `photon.signing_key`.

Nothing on the wire marks a room as photon except that its events arrive
this way.

## Dependencies

MSC4242 (state DAGs). Room version 12. MSC4430, of which member ids and
signed events are a reduced form.
