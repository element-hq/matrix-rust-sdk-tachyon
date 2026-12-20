# MSCxxxx: An XMPP server in place of a homeserver, for rooms held by devices

`docs/hadron/MSC.md` (code name "hadron") defines end-to-end encrypted
rooms whose state and history are held by the members' devices and
protected by an MLS group. Such a room asks four things of a
homeserver: to publish device and cross-signing keys, to hand out
one-time keys and MLS KeyPackages (what an inviter needs to add a member
to the group), to deliver to-device messages, and to hold global account
data.

This proposal specifies how an XMPP server does those four things, so
that the rooms work with no homeserver. Keys and account data are items
in PEP (XEP-0163, the publish-subscribe service each XMPP account has).
To-device events are `<message>` stanzas, kept by the server's message
archive (MAM, XEP-0313). It does not specify the rooms. It offers no
media repository (large payloads are sent inline), neither of the server
roles the rooms proposals define (the arbiter, and the witness described
under Security considerations), and nothing else that `/sync` returns.

The implementation is `crates/matrix-sdk-portable-xmpp`. Everything
here is implemented except what is marked *proposed*. Identifiers are
unstable.

## Proposal

A client sends the same client-server requests it would send a
homeserver. The sections below say what answers each.

### 1. Identity

The bare JID (an XMPP address without a resource) `local@domain` is the
Matrix user `@local:domain`, and the other way round. The device id is
the XMPP resource (the part of an address that names one connected
client), bound as given. A client refuses to start unless its JID
matches its Matrix user id.

### 2. Connection

The client opens a WebSocket (RFC 7395) with `Sec-WebSocket-Protocol:
xmpp` and sends one element per text frame:

1. `<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' to='domain'
   version='1.0'/>`, then waits for `<features>`, which it does not read.
2. SASL PLAIN with an empty authorisation id, in padded base64. For
   `alice` and `secret`: `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl'
   mechanism='PLAIN'>AGFsaWNlAHNlY3JldA==</auth>`. A `<failure>` fails
   the session.
3. On `<success>`, `<open>` and `<features>` again, then resource
   binding with IQ id `bind` and the device id as the resource. Any
   answer but `type='result'` fails the session.
4. An IQ `set` with id `carbons` holding
   `<enable xmlns='urn:xmpp:carbons:2'/>` (the answer is not awaited),
   then an empty `<presence/>`. Carbons (XEP-0280) make the server copy
   a user's messages to each of their connected clients.
5. It publishes its device record and key pool (§3), then catches up
   from the archive (§5).

Each handshake step and each IQ waits 20 s. Connecting fails if the
first session has not reached the end of its publishes in step 5 within
30 s. Other IQ ids are `pm1`, `pm2` and so on. An IQ `get` or `set` from
anyone is answered with `<error type='cancel'>` holding
`<service-unavailable/>`.

A `<close>` frame, a stream error or the socket closing ends the
session, and outstanding IQs fail. The client reconnects after 1 s,
doubling to at most 60 s, and from 1 s again after a session that lasted
over 60 s. To stop, it sends `<close
xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>` and does not reconnect.
There is no keepalive: no ping (XEP-0199), no stream management.

### 3. PEP nodes

| Node | Item id | Payload | `pubsub#access_model` |
|---|---|---|---|
| `urn:xmpp:portable-matrix:0:directory` | the publishing device's id | a device record | `open` |
| `urn:xmpp:portable-matrix:0:keys` | the publishing device's id | a key pool | `open` |
| `urn:xmpp:portable-matrix:0:account` | the account data event type | the event's content | `whitelist` |

Every item holds one `<pm xmlns='urn:xmpp:portable-matrix:0'>` whose
text is a JSON object. Every publish is an IQ `set` with no `to` and
carries the same publish-options but for the access model:

```xml
<iq xmlns='jabber:client' type='set' id='pm7'>
  <pubsub xmlns='http://jabber.org/protocol/pubsub'>
    <publish node='urn:xmpp:portable-matrix:0:keys'>
      <item id='DEVICEID'><pm xmlns='urn:xmpp:portable-matrix:0'>{"one_time_keys":{},"fallback_keys":{}}</pm></item>
    </publish>
    <publish-options>
      <x xmlns='jabber:x:data' type='submit'>
        <field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/pubsub#publish-options</value></field>
        <field var='pubsub#access_model'><value>open</value></field>
        <field var='pubsub#persist_items'><value>true</value></field>
        <field var='pubsub#max_items'><value>max</value></field>
      </x>
    </publish-options>
  </pubsub>
</iq>
```

An item is read with an IQ `get` to the owner's bare JID holding
`<pubsub><items node='…'><item id='…'/></items></pubsub>`, or
`<items node='…'/>` alone for every item. An `item-not-found` error
reads as no items.

**A device record** is what the device-key, signing-key and signature
uploads would have stored, as the publishing device knows it:

| Field | Value |
|---|---|
| `ts` | when the item was published, in ms since the epoch |
| `device_keys` | device id to that device's keys, as uploaded |
| `master_key`, `self_signing_key`, `user_signing_key` | the cross-signing keys, each omitted if unknown |

A signature upload adds its signatures on the user's own devices and
cross-signing keys to the uploader's record. Signatures on other users'
keys are not published.

**A key pool** is `{"one_time_keys": {…}, "fallback_keys": {…}}`, each a
map of `algorithm:key_id` to the key as uploaded (Olm keys and
KeyPackages alike). An uploaded fallback key replaces the one of its
algorithm. A one-time key is never removed. `/keys/upload` answers with
the pool's one-time key counts.

A device keeps its record and its pool in its own store and republishes
both whole on every change and every connect.

**Account data**: setting global account data publishes its content
under its type. Getting it reads that item from the user's own bare JID,
and no item is `M_NOT_FOUND`. Room account data is not carried.

### 4. To-device messages

`/sendToDevice` sends, for each recipient user, one stanza per distinct
content, to the user's bare JID:

```xml
<message xmlns='jabber:client' to='bob@host' type='chat' id='RANDOM'>
  <pm xmlns='urn:xmpp:portable-matrix:0' type='m.room.encrypted'
      device='DEVICEA,DEVICEB'>{"algorithm":"…"}</pm>
  <store xmlns='urn:xmpp:hints'/>
</message>
```

`type` on `<pm>` is the event type and its text is the event content as
JSON. `device` is the target device ids joined by commas, or `*` for
all of the user's devices. `id` is a fresh random string (the request's
transaction id is not used). There is no `<body>`, and `<store/>`
(XEP-0334) is the only hint sent. The request succeeds once the stanza
is handed to the socket and fails if there is no connection. Nothing is
queued.

A receiving device takes a `<message>` bare, or forwarded
(`<forwarded xmlns='urn:xmpp:forward:0'>`) inside a
`<result xmlns='urn:xmpp:mam:2'>` (§5) or a
`<received xmlns='urn:xmpp:carbons:2'>`. A wrapper with no forwarded
message, and a `<sent>` carbon, are dropped. Then, of the inner message:

1. Its **archive id** is the `id` of the MAM `<result>`, else the `id`
   of a `<stanza-id xmlns='urn:xmpp:sid:0'>` (XEP-0359) whose `by` is
   the device's own bare JID, else none.
2. Its duplicate key is the archive id, else its own `id`, else none. A
   message whose key is among the last 2048 seen since the process
   started is dropped.
3. An archive id becomes the device's position (§5), whether or not
   the message is for this device.
4. The sender is the bare JID of `from`, as a user id (§1). A message
   with no `from`, or one that does not make a valid user id, is
   dropped.
5. A device-list notification (§7) is handled here and goes no further.
6. A message with no `<pm>` is dropped, as is one whose `device` is
   neither `*` nor a list holding this device's id. With no `device`
   attribute it is taken.
7. A `<pm>` with no `type`, or whose text is not JSON, is dropped.
   Otherwise `{"type", "sender", "content"}` is delivered as a to-device
   event.

### 5. Catching up from the archive

A device remembers one position: the archive id of the last message it
handled, stored after the batch of messages holding it has been
processed. On every connect it reads its user's archive forward from
there, in pages (XEP-0059):

```xml
<iq xmlns='jabber:client' type='set' id='pm9'>
  <query xmlns='urn:xmpp:mam:2' queryid='RANDOM'>
    <set xmlns='http://jabber.org/protocol/rsm'><max>100</max><after>POSITION</after></set>
  </query>
</iq>
```

The query has no filter. Results arrive as messages and are handled as
in §4. The device asks for the next page after the `<last>` of
`<fin>`, until `<fin complete='true'>` or a `<fin>` with no `<last>`.

A device with no position asks for the last item only (`<max>1</max>`
and an empty `<before/>`), takes the `<last>` of `<fin>` (if there is
one) as its position and asks for nothing more: what was sent before it
existed is not for it.

If the server answers a query with `item-not-found`, the device forgets
its position. Its next connect starts from the end again, unless a live
message has given it a position in the meantime.

### 6. Key queries and claims

`/keys/query`: for each user, read every item of their
`…:directory` node and merge the records in the order given. A device
found in several records keeps its first entry and the union of the
signatures. A record with a `master_key` and a `ts` not less than the
newest taken so far supplies all three cross-signing keys. For its own
user a device merges its own copy of its record last. The answer holds
the devices asked for (all, if none are named), and an empty map for a
user with no node.

`/keys/claim`: for a named device, read that device's item of the
user's `…:keys` node (a device uses its own copy of its own pool). The
key given is the pool's fallback key of the algorithm, or failing that
its first one-time key. Nothing is consumed: nobody can take a key out
of someone else's node. So an invite always uses the device's reusable
(last-resort) KeyPackage where one is published.

A claim may name the device `*`. In these rooms all of a user's devices
share one member entry (one MLS leaf) per room, so a KeyPackage
published by any of them will do. For `*` every item is read, the first
pool with a key of the algorithm answers, and the key is returned under
device `*`. No key is no entry, not an error.

In both requests, a failed read is reported under the user's server
name in `failures`.

### 7. Device-list changes

A device that uploads cross-signing keys or signatures marks its own
user's device list as changed. A `<message>` holding
`<event xmlns='http://jabber.org/protocol/pubsub#event'>` with
`<items node='urn:xmpp:portable-matrix:0:directory'>` marks the user it
is `from` as changed. The client does nothing to ask for these: it
sends no capabilities (XEP-0115), so no `+notify`, answers `disco#info`
with an error, and subscribes to nobody. *Proposed*: advertise
`urn:xmpp:portable-matrix:0:directory+notify`.

### 8. What the server must support

| Needed | For |
|---|---|
| RFC 7395 WebSocket, subprotocol `xmpp` | §2 |
| SASL PLAIN and resource binding (RFC 6120), with the resource the client asks for | §1, §2 |
| XEP-0163 PEP, with XEP-0060 publish-options, persistent items, `pubsub#max_items` of `max`, and item retrieval by id by any JID for an `open` node | §3, §6 |
| XEP-0223 (`whitelist` access on a PEP node) | account data |
| XEP-0313 MAM (`urn:xmpp:mam:2`) with XEP-0059 paging, archiving every message with a `<store/>` hint (XEP-0334) though it has no body | §5 |
| XEP-0359 `<stanza-id>` on live messages, `by` the bare JID | duplicates, position |
| XEP-0280 carbons, XEP-0297 forwarding | reaching every device |

## Potential issues

- **Wrappers are not authenticated.** A carbon or MAM `<result>` is
  unwrapped whoever the outer message is from, and `queryid` is not
  checked. So any JID can name any sender on a to-device event, and can
  set a device's position to an id of its choosing. The next catch-up
  then fails, the position restarts at the end and messages are lost.
  *Proposed*: take wrappers only from the device's own bare JID.
- **The archive holds what the user sent.** The query has no filter and
  `to` is never checked, so on catch-up a device takes its own user's
  outgoing `*` messages as events from itself. Nor is the message
  `type` checked: a `type='error'` bounce echoing a `*` payload is
  taken as an event from the recipient.
- **`ts` is the time of publishing**, and a device republishes on every
  connect. A device that still holds cross-signing keys which were since
  reset elsewhere wins the merge of §6 when it reconnects.
- **The first catch-up is not empty**: the one item asked for is
  handled like any other. A forgotten position is stored as an empty
  value. What a restart then sends as `<after>` is unspecified.
- **Live and archived messages interleave** during a catch-up, and the
  position is whichever was handled last. If the catch-up then fails,
  messages between may be skipped. Without `<stanza-id>` a live message
  is checked for duplicates by an id its sender chose, and its archived
  copy is not recognised.
- **Delivery of a `type='chat'` message to a bare JID** (to which
  resources, whether a body-less one is carbon-copied or kept offline)
  is the server's rule.
- **Publishing is best effort.** A failed publish of the record or pool
  is not retried until the next change or connect. A node that exists
  with another configuration fails the publish-options precondition,
  and the client never reconfigures a node. Reading all items sends no
  `max_items`, so the server's default applies.
- **Items are never deleted.** A `*` claim may be answered from the
  pool of a device since removed, whose KeyPackage is for a leaf key
  since replaced. The invite made with it is refused.
- **Nothing in §7 is known to fire** for another user: their new
  device is found only when the client next queries their keys.
- **A dead connection is not noticed** until the socket errors. The
  JID the server binds is not compared with the one asked for. An
  `item-not-found` is recognised by searching the error's text.
- **Unspecified**: a device id containing a comma or equal to `*`; a
  local part or resource that XMPP normalises away from the Matrix
  spelling; stanza size limits against inlined payloads.

## Alternatives

- **A message per device, to its full JID.** What a server does with
  one for an offline resource varies, and it costs a stanza per device.
- **OMEMO's nodes (XEP-0384).** They hold Signal bundles. These rooms
  need Matrix device keys, cross-signing keys and KeyPackages as JSON.
- **One device record per user.** Two devices would overwrite each
  other. With an item per device, readers merge as a homeserver does.

## Security considerations

The user's server sees the password, every stanza, the device ids, all
published keys, who writes to whom, when and how much, and the types
and sizes of account data. PLAIN needs TLS under it. The client does not
insist on `wss`, and the native build has no TLS compiled in. Each
correspondent's server sees the same of the traffic between the two
users. Either can withhold, delay, replay, reorder and delete messages
and items, serve different keys to different readers, and name any
sender on a message. Any JID can read the two `open` nodes: a user's
devices, their keys and when each last connected (`ts`).

The layers above the transport make the same checks as with a
homeserver (`docs/hadron/TRANSPORTS.md` §4). Device keys are checked
against cross-signing and against the identity the client has already
recorded for the user. A KeyPackage is checked against the signature of
the MLS leaf it is for. The sender on a to-device event is trusted for
nothing: the rooms layer authenticates who sent a message itself (by
MLS, and by the encryption it wraps its control messages in). Account
data is encrypted by the client before it is published; the `whitelist`
access model is the server's to enforce.

One protection of the rooms proposal is missing. There, a user's
homeserver logs a removed device out and countersigns each replacement
of the user's leaf key, so that members can tell the user's replacement
from one made by a removed device that kept the old key
(`docs/hadron/MSC.md` §2.2). An XMPP server does neither, so nothing
settles which replacement is the user's. The user's remedy is to
recover from secret storage (`docs/hadron/DESIGN.md` §6.7).

## Unstable prefixes

| Concept | Identifier |
|---|---|
| payload element | `<pm xmlns='urn:xmpp:portable-matrix:0'>`, attributes `type` and `device` |
| device record node | `urn:xmpp:portable-matrix:0:directory` |
| key pool node | `urn:xmpp:portable-matrix:0:keys` |
| account data node | `urn:xmpp:portable-matrix:0:account` |
| notification feature (*proposed*) | `urn:xmpp:portable-matrix:0:directory+notify` |

The `urn:xmpp:` namespace is the XSF's to issue; none of these has been
asked for.

## Dependencies

- `docs/hadron/MSC.md` and `docs/boson/MSC.md`: the rooms, and the
  KeyPackage algorithm names.
- RFC 6120, RFC 7395 and the XEPs listed in §8.
