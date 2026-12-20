# MSCxxxx: A direct route between hadron devices, over iroh

Hadron (`docs/hadron/MSC.md`) is a proposal for MLS-encrypted rooms
whose state is held by the members' devices. Its traffic is to-device
messages, key queries and KeyPackage claims. This proposal lets two
devices exchange those directly, without their homeserver (or whatever
stands in for it) seeing them.

It uses [iroh](https://iroh.computer), a library that gives each
*endpoint* (one per device) an Ed25519 key, its *endpoint id*, and
dials QUIC connections by that id: directly on one network,
hole-punched across NATs, or through a relay. iroh does not say which
endpoint id belongs to whom. Here a device tells its endpoint id only
to the people it shares rooms with, in an encrypted message inside the
room, so no server ever sees one and there is no public list of them.

This proposal specifies how a device learns another's endpoint id, the
protocol between two endpoints, and when a sender may leave the server
out. It replaces nothing: whatever cannot go directly goes by the
server, and a client without it loses only the privacy and the
independence from the server that it gives. The design and its threat
model are in [`../hadron/TRANSPORTS.md`](../hadron/TRANSPORTS.md) §3
and §4. Everything here is implemented (native clients only) except
what is marked *proposed*. Identifiers are unstable.

Terms used below:

- **Server**: the client's homeserver, or the service standing in for
  one (`../hadron/TRANSPORTS.md` §2).
- **Leaf key**: in hadron a user has one MLS leaf (one member entry)
  per room, shared by all their devices. Its signing key is the leaf
  key, and every device of the user holds it.
- **Device group**: the MLS group of a user's own devices
  (`docs/hadron/MSC.md` §7).
- **Control message**: hadron's to-device message between members
  (`docs/hadron/MSC.md` §4). Its payload has the event type
  `org.matrix.experimental.photon.v1.sync`. It is signed by the
  sender's leaf key and HPKE-encrypted to the recipient user, and
  travels as an `io.element.hadron.sealed` to-device event.
- **Announcement**: the control message in which a device gives its
  address (§2).
- **n0**: the company that runs iroh's public relays and DNS lookup.

## Proposal

### 1. The endpoint

- A device has one iroh endpoint. Its secret key is made on first use
  and kept in the client's store, so the id is the same after a
  restart. The key is not derived from, or signed by, any Matrix key:
  the announcement (§2) is what ties it to a device.
- The endpoint speaks one ALPN (the protocol name negotiated in the
  QUIC handshake), `io.element.hadron.direct/1`.
- Its *address* is iroh's `EndpointAddr` serialised as JSON: the
  endpoint id (the public key, 64 hex digits) and the transport
  addresses it had when serialised, each `{"Ip": "<socket address>"}`
  or, if relays are on, `{"Relay": "<relay URL>"}`:

  ```json
  {
    "id": "2967be0fe7c1a9d45b3e8f60a1d2c3b4e5f60718293a4b5c6d7e8f9011223344",
    "addrs": [
      {"Relay": "https://euw1-1.relay.n0.iroh.link./"},
      {"Ip": "192.168.1.23:51820"},
      {"Ip": "[fe80::1c2d:3e4f:5a6b:7c8d]:51820"}
    ]
  }
  ```

  `addrs` may be empty: the id alone is enough where it can be looked
  up (§3).

### 2. Learning an endpoint id: the announcement

A device announces its address in a control message whose body is of
kind `direct`:

```
{"room_id": "!…", "body": {"direct": {"addr": "<EndpointAddr JSON>", "signature": "<base64>", "reply": false}}}
```

`addr` is a string holding the JSON of §1, not a nested object:
`"addr": "{\"id\":\"2967be0f…\",\"addrs\":[{\"Ip\":\"192.168.1.23:51820\"}]}"`.
`signature` is the signature of the sending device's own Ed25519 device
key over `hadron.direct|<user id>|<device id>|<addr>`. It may be
absent. `reply` is false if absent.

The signature is needed because the control message itself is signed
by the leaf key, which proves the user but not which of their devices
sent it.

- **To whom.** The joined members of the device's hadron rooms, each
  user once (in the first room shared). The user's own other devices
  are told the same way. A member who cannot yet be sent a control
  message (an invitee, whose member event does not yet carry the key
  to encrypt to) is not told.
- **When.** On opening the direct route, with `reply` false (it asks
  for theirs). Every 600 seconds after that, with `reply` true (it
  only refreshes the device's own). And, with `reply` false, to a
  joined member of a room when a control message or room message
  arrives from them and they have not been told since the last of
  those periodic announcements (a room made, or a member met, since
  then).
- **Taking one.** The receiver checks, in order:
  1. An announcement naming the receiver's own user and device is
     ignored.
  2. If the receiver holds the named device's key, the signature must
     be present and valid, or the announcement is dropped.
  3. If it does not hold that key and the sender is its own user, the
     announcement is dropped.
  4. If it does not hold that key and the sender is another user, the
     announcement is taken as *unsigned*.
  5. The sender must be the receiver's own user or a joined member of
     the room the announcement names. If not, the announcement is held
     (the 64 most recent are kept, in memory) and taken if a later
     message from the sender arrives once the room shows them joined.
  6. An address that does not parse is dropped. That includes one with
     a transport address of a kind the receiver's iroh does not know.

  The receiver then records `(user, device) -> address`, replacing
  what it had for that device, and keeps the table in its store across
  restarts. It does not record the address if:
  - the endpoint id is already recorded for a different user;
  - the announcement is unsigned and the device is already recorded
    at a different endpoint id;
  - the device is new and 32 devices are already recorded for the
    user.

  An endpoint id recorded for one device of a user is removed from any
  other device of that user.
- **Answering.** A receiver that gets as far as recording (whether or
  not it records) answers an announcement whose `reply` is false with
  its own, `reply` true. An announcement with `reply` true is not
  answered.
- **Forgetting.** Each time it announces to everyone (on opening the
  direct route and every 600 seconds), a device forgets the
  endpoints of users it no longer shares a room with, and of its own
  user's devices that have left the device group.

Nothing else introduces an endpoint: not a server, not a published
record, not a device's keys. A device that shares no room with another
has not been told its id, and the first key query, claim and invite to
it go by the server (unless §6 applies).

### 3. Finding an endpoint whose id is known

The addresses in an announcement go out of date. The id does not, and
iroh looks it up again:

- **On the local network, by mDNS, always.** Each endpoint advertises
  its id and addresses under the service name `hadron`
  (`_hadron._udp.local`), with iroh's mDNS address lookup. Two devices
  that have exchanged announcements reach each other on one network
  with no relay, no DNS and no homeserver. The advertisement says an
  endpoint with this id is present. It does not say whose it is.
- **Through n0's public DNS and relays**, only if the application asks
  for them when it opens the direct route. Then the endpoint also
  publishes its addresses to n0's address lookup, and the announced
  address names its relay.

If mDNS could not be started, an endpoint is reached only at the
addresses last announced.

### 4. The protocol between two endpoints

There is one request per bidirectional QUIC stream. The asker writes
one JSON object and finishes its side. The answerer writes one JSON
value and finishes. A request or answer is at most 16 MiB. A
connection is kept and reused. An asker waits 5 seconds for a
connection and an answer together. An endpoint that does not answer in
time is not tried again for 30 seconds, or until an announcement
arrives from it.

| `op` | Request | Answer |
|---|---|---|
| `event` | `{op, sender, device, type, content}`: a to-device event from `device` of `sender` | the number of devices in the receiver's device group (0 if it does not know) |
| `query` | `{op}` | what `/keys/query` says of the receiver's user, or `null` |
| `claim` | `{op, device, algorithm}` | `[key id, key]`, a one-time key made for the asker, or `null` |

**Who is answered** (unless the device is discoverable, §6).

- Nothing is read from an endpoint that no device has announced to the
  receiver. The connection is closed.
- An `event` is taken only from the endpoint that `device` of `sender`
  announced. From any other endpoint the connection is closed. So a
  stranger who can reach a device cannot hand it events under someone
  else's name, which otherwise only its server could.
- A `query` or `claim` is answered for any endpoint announced to the
  receiver, and only about the receiver's own user.

**`event`.** The receiver queues the event for the handlers that take
to-device events from sync, as `{type, sender, content}`, and answers
at once: the acknowledgement means queued, not acted on. The queue
holds 256 events. If it is full the event is not acknowledged and the
connection is closed. Events on one connection are taken in order.

**`query`.** The answer is `{ts, device_keys, master_key,
self_signing_key}`: every device of the user that the answering device
knows of, as uploaded, and the user's master and self-signing keys
(each omitted if it has none). `ts` is 0. The user-signing key is not
included.

**`claim`.** Answered only for the KeyPackage algorithm
(`docs/hadron/MSC.md` §6), and only if `device` is the answering device
or `*`. The device makes a fresh KeyPackage for the asker (and hands
its user's other devices the private half as it does for those it
publishes). It makes at most 20 in any 60 seconds; past that it answers
`null`. Olm one-time keys are never given this way.

### 5. What goes directly instead of by the server

The client tries three requests directly before sending them to its
server:

- **`/sendToDevice`**, for hadron's own event types only (those
  starting `io.element.hadron.`, `org.matrix.experimental.photon.` or
  `org.matrix.experimental.fermion.`), and never `m.room.encrypted`.
  Any other to-device message goes by the server: what arrives
  directly is given to hadron's handlers only, so a verification or
  key request sent this way would be acknowledged and lost.

  For each recipient the message is sent as an `event` to the
  endpoints recorded for it, all at once. The server's copy is left
  out:
  - for one named device, when that device acknowledges;
  - for all of a user's devices (`*`), when every endpoint recorded
    for the user acknowledges *and* they are as many as the user's
    device group holds. Each acknowledgement states that number.
  - for all of the sender's own devices (`*`), by the same rule, with
    the sender leaving its own endpoint out, counting itself in, and
    also using its own count of its device group (taken every 10
    seconds). If that count is 1, the server's copy is left out with
    nothing sent.

  Otherwise the server is sent the message as well, and a device
  reached both ways drops the second copy as hadron drops any
  duplicate.
- **`/keys/query`.** Split by user, leaving out the client's own user.
  For each user with an endpoint recorded, their devices are asked in
  turn until one gives an answer that is not `null`. The server is
  asked for the rest, and the answers are merged. If the server does
  not answer, the server names of the rest go in `failures`.
- **`/keys/claim`.** Split the same way, by user, device and
  algorithm.

Left with the server: key uploads (so that whoever cannot reach a
device directly still finds its keys), queries and claims for the
client's own user, Olm messages and Olm one-time keys, account data,
media.

Once the application closes the direct route, the client sends,
announces and records nothing by it.

### 6. Being discoverable

Discoverable mode is for meeting someone on the local network with
whom no room is shared, and so no announcement. It is off until the
application turns it on, and can be turned off again. While it is on, a
device:

- adds its Matrix user id to its mDNS advertisement (iroh's *user
  data* for address lookup, the `user-data` TXT attribute). With
  relays on, the same user data goes to n0's DNS, for whoever knows
  the endpoint id;
- answers a `query` or `claim` from any endpoint, and takes an `event`
  from any endpoint under whatever sender it names;
- for another user none of whose devices is recorded, uses the
  endpoints advertising that user id, for `query` and for `*` requests
  only (an advertisement does not say which device it is).

Every device listens for such advertisements whether or not it is
discoverable, and uses them only while it is. Two discoverable users
on one network who share no room can therefore query keys, claim a
KeyPackage, invite, join and exchange messages with no server carrying
any of it. Once they share a room their devices announce themselves
there, and advertisements are no longer used between them.

## Potential issues

1. **Another user's dead device is not forgotten** until its user
   leaves every shared room (§2, *Forgetting*). Until then it never
   acknowledges, so that user's `*` messages also go by the server,
   and its endpoint stays able to ask for keys. *Proposed*: have a
   user's devices say which of their endpoints are gone.
2. **The device count lags.** A device counts its device group every
   10 seconds. For that long after a user adds a new device, a message
   may reach their other devices directly and the new one only when
   hadron's periodic repair (members compare what events they hold,
   about once a minute) fetches it.
3. **A user with a device that has no direct route** (a browser: iroh
   here is native only) never has every device acknowledge, so
   everything sent to that user also goes by the server. The same
   holds for the sender's own user.
4. **The acknowledgement means queued.** A device that crashes between
   acknowledging and acting has lost a message no server holds.
   Hadron's repair recovers room events; a control message is lost.
5. **An unsigned announcement is taken** from a device whose key the
   receiver does not hold (§2): the first to name a device id of
   another user has it, until that device's key is known.
6. **The address format is iroh's serialisation**, not specified here,
   and has changed between iroh releases.
7. **Background.** A phone app that is not running answers nothing.
   Messages to it go by the server after a 5 second wait, then at once
   for the next 30 seconds, then wait again.

## Alternatives

- **A published list of endpoint ids** (account data, a field in
  device keys, a well-known record): one lookup and no announcement,
  but the server then knows every endpoint id, can dial it, and can
  swap it.
- **Deriving the endpoint key from the device's Ed25519 key.** No
  announcement needed to know the id, but anyone who knows a device
  key (its server, every room member, forever) can then find the
  device's addresses by mDNS or n0's lookup, and the key could not be
  rotated apart from the device.
- **The endpoint id in the member event.** Visible to every member for
  good, and one per user where a user has many devices.
- **WebRTC data channels, signalled over to-device.** Works in
  browsers, but needs a signalling exchange per pair before any
  message and STUN/TURN servers in place of relays.

## Security considerations

`../hadron/TRANSPORTS.md` §4 is the full treatment.

- **Members learn addresses.** A room's members, and a user's own
  devices, learn each other's endpoint ids and through them IP
  addresses. No server is told one. With relays on, n0's relay and
  lookup learn that an endpoint exists and where.
- **What the server stops seeing.** A message that goes directly shows
  it no sender, recipient, size or time. A key query or claim answered
  directly does not show whose keys are wanted or who is about to be
  invited.
- **Keys from a device are checked as keys from a server are**: device
  keys against cross-signing and the identity the client has pinned
  for the user, a KeyPackage by its MLS signature. A device can lie
  about its own user's keys and nobody else's, which that user's
  server always could.
- **The sender named on an `event` is unproven**, as it is when a
  homeserver names one: MLS and the signature inside the control
  message say who sent a message.
- **mDNS** tells the local network that an endpoint with this id is
  present. Only the members of the device's rooms know whose it is;
  one of them on the same network learns the device is there.
- **At rest**, a device's store holds the addresses of the people it
  talks to.
- **A discoverable device gives its local network a homeserver's
  powers over it**: anyone there learns its user id, can advertise any
  user id, answer for it, hand the device events under any name, and
  swallow what it sends to a user it has not met. The same checks
  stand against them. It is for use as Bluetooth discoverability is:
  briefly, among people one can see.
- **KeyPackages on demand** are private key material the device keeps
  until they expire, hence the limit of §4.
- A direct route hides nothing from other members. It is no substitute
  for axion (`docs/axion/MSC.md`, a proposal to hide from servers who
  talks to whom); the two have not been combined.

## Unstable prefixes

| Concept | Identifier |
|---|---|
| ALPN | `io.element.hadron.direct/1` |
| mDNS service | `hadron` (`_hadron._udp`) |
| announcement | kind `direct` of `org.matrix.experimental.photon.v1.sync` |
| signed statement in an announcement | `hadron.direct\|<user id>\|<device id>\|<addr>` |
| requests | `op`: `event`, `query`, `claim` |

## Dependencies

- Hadron (`docs/hadron/MSC.md`): the control messages that carry
  announcements, the device group whose size an acknowledgement
  states, and KeyPackages as one-time keys.
- iroh 1.x and its mDNS address lookup, for the endpoint, its address
  format and local discovery.
