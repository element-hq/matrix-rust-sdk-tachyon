# MSCxxxx: Hadron rooms over ActivityPub

Hadron (`docs/hadron/MSC.md`) is a proposal for MLS-encrypted rooms
whose state is held by the members' devices. It uses a homeserver only
to publish keys, deliver to-device messages and store account data.
This proposal specifies how a client gets those three services from an
ActivityPub server instead: which objects hold keys and to-device
messages, how they pass between servers, and how a client reaches its
own server.

The room model and the MLS group are unchanged (`docs/boson/MSC.md`).
This proposal provides no media repository and no `/sync`, and neither
of the optional homeserver roles (boson's *arbiter*, hadron's
*witness*; see *Security considerations*).

It follows the Social Web CG's draft *Messaging Layer Security in
ActivityPub* (https://swicg.github.io/activitypub-e2ee/, revision of
28 July 2026; "the draft" below) for how a client talks to its server
(the outbox, the `messages` collection, `seekItem`) and for
`keyPackages`, and says where it parts from it and why (§9).

Everything here is implemented, for Mastodon 4.7 (a patch of about 300
lines: branch `matthew/portable-hadron-1` of the mastodon checkout,
`PORTABLE.md` there) and in `crates/matrix-sdk-portable-activitypub`,
except what is marked *proposed*. Identifiers are unstable.

Terms used below:

- **Actor**: an ActivityPub account, named by a URL; its **handle** is
  `user@domain`, resolved to the actor by WebFinger.
- **Inbox**: the URL other servers POST activities for an actor to.
- **Outbox**: the URL an actor's own client POSTs activities to.
- **Letter**: the object that holds one to-device message.
- **Mailbox**: the actor's `messages` collection (the draft's): the
  letters its server holds for it.
- **Home server**: the server of the client's own account.

## Proposal

### 1. Names

- **Users.** The handle `alice@example.social` is the Matrix user
  `@alice.example.social:activitypub.invalid`: the user name, a dot,
  the domain, lower-cased (as Bridgy Fed names a fediverse user
  `alice.example.social.ap.brid.gy` on other networks). A port's `:`
  is written `/` (`alice.localhost/3000`). The first dot ends the user
  name, so a user name with a dot of its own has no user id (Mastodon
  makes none; other software does).
- **Display names.** A client puts its handle, `@alice@example.social`,
  as the `displayname` of its own `m.room.member` events, so that apps
  of other networks show it and not the user id. It is a claim like any
  Matrix display name: the user id is what is proven.
- **Devices.** The Matrix device id is used unchanged.

### 2. Objects

Two object types and one actor property of our own, in the JSON-LD
context `urn:io.element.portable:` (written `portable:` here), beside
the draft's `KeyPackage`, `keyPackages` and `messages` and the
ActivityPub API's `seekItem`:

```json
{"@context": ["https://www.w3.org/ns/activitystreams",
  {"portable": "urn:io.element.portable:",
   "Letter": "portable:Letter", "Device": "portable:Device",
   "deviceId": "portable:deviceId",
   "portableDevices": {"@id": "portable:devices", "@type": "@id"}}]}
```

As in the draft, an object carries an opaque payload in `content`,
typed by `mediaType`; here the payload is a JSON text
(`"mediaType": "application/json"`, no `encoding`), which a server
stores and forwards without reading.

**Device.** One per device of the user, in a `Collection` that the
actor's `portableDevices` property names:

```json
{"id": "https://example.social/ap/users/1/portable_devices",
 "type": "Collection", "totalItems": 1,
 "items": [{"id": "https://example.social/ap/users/1/portable_devices#ABCDEFGH",
            "type": "Device", "deviceId": "ABCDEFGH",
            "attributedTo": "https://example.social/ap/users/1",
            "mediaType": "application/json",
            "content": "{\"directory\":{…},\"keys\":{…}}"}]}
```

The content is the device record of the other transports
(`MSC-atproto.md` §2): `directory` (the device keys this device
uploaded, the user's cross-signing keys and when it last set them) and
`keys` (`one_time_keys` and `fallback_keys`, each `<algorithm>:<id>`
to key; the user's last-resort KeyPackage is a fallback key).

**Letter.** One to-device message, sent to one actor:

```json
{"id": "https://example.social/ap/users/1/letters/<uuid>/activity",
 "type": "Create", "actor": "https://example.social/ap/users/1",
 "to": ["https://other.example/ap/users/2"],
 "object": {"id": "https://example.social/ap/users/1/letters/<uuid>",
            "type": ["Object", "Letter"],
            "attributedTo": "https://example.social/ap/users/1",
            "to": ["https://other.example/ap/users/2"],
            "mediaType": "application/json",
            "content": "{\"sender\":…,\"type\":…,\"device\":…,\"content\":{…}}"}}
```

The content's fields are `sender` (the writer's Matrix user id),
`type` (the to-device event type), `device` (target device ids joined
by `,`, or `*`) and `content` (the event content). Devices are named
only inside the payload: a server learns which account a letter is
for, not which device.

**KeyPackage.** Each device also lists its last-resort KeyPackage as
the draft has it, in the collection the actor's `keyPackages` names:

```json
{"id": "https://example.social/ap/users/1/key_packages#<sha256 of content>",
 "type": ["Object", "KeyPackage"],
 "attributedTo": "https://example.social/ap/users/1", "to": "as:Public",
 "mediaType": "message/mls", "encoding": "base64",
 "content": "<base64 of the MLSMessage>",
 "generator": {"type": "Application", "name": "ABCDEFGH"}}
```

`generator.name` is the device id. `ciphersuite` is given when the
suite has a registered name the client knows (suite 1 only, today).
Nothing in hadron reads these: an inviter needs the signature that
sits beside the KeyPackage in the device record (§5). They are there
so that a client of the draft can see the user and their KeyPackage.

A payload is at most 512 KiB (the Mastodon patch's limit; Mastodon
refuses an activity over 1 MiB).

### 3. Between servers

- **Keys.** A server reads another account's devices by fetching its
  actor, then the collection `portableDevices` names, with whatever
  signature it uses for other fetches (so an "authorized fetch" server
  is served). An actor without the property has no devices.
- **Letters.** The sender's server POSTs the `Create` to the
  recipient's own inbox (not a shared inbox), signed as any delivery
  is. The receiving server keeps the letter in the mailbox of each
  local actor in the object's `to` (at most 20), under the handle of
  the actor that signed the delivery. A letter makes no status, no
  notification and no conversation, and is not relayed further.
- As the draft has it for MLS messages, a letter is addressed only to
  actors, never to a collection or to `as:Public`, and each recipient
  is sent their own (the draft's "full mesh").
- The receiving server keeps the `Create` as it came, as an item of
  the recipient's `messages`.

### 4. Between a client and its home server

The client uses ActivityPub's client-to-server API as the draft does.
Mastodon has none, so the patch adds the part the draft needs, for
the account's OAuth token (`read` scope to read, `write` to POST):

| The client | How | Notes |
|---|---|---|
| publishes or replaces a device | POST the outbox: `Create` of a `Device` | replaces the device of that `deviceId` |
| lists a KeyPackage | POST the outbox: `Create` of a `KeyPackage`, then `Add` of its id to `keyPackages` | the patch lists it from the `Create` on, and accepts the `Add` |
| unlists a KeyPackage | POST the outbox: `Remove` (or `Delete`) of its id | |
| sends a letter | POST the outbox: `Create` of a `Letter`, `to` actors only (at most 20) | |
| reads its mailbox | GET the actor's `messages`, an `OrderedCollection` with `first` and `seekItem`; pages of 40 `Create` activities, latest first, with `prev` (later) and `next` (earlier) | only the account may read it |
| resumes from an activity | GET `<seekItem>?item=<activity id>`: `307` to the page that holds it and up to 39 later ones; `404` if the server no longer has it | |
| reads another actor or collection | its own server's: GET it. Another server's: POST `id=<url>` to the actor's `endpoints.proxyUrl`, which fetches it signed as the account | |

The outbox answers `201` with the id it gave the activity (a letter's)
or object in `Location`; the server assigns ids, `actor` and
`attributedTo`. A letter to an actor of the same server is filed at
once; to any other the delivery of §3 is queued and the answer does
not wait for it.

Three things are not ActivityPub, and use the Mastodon API:

- **Handles.** `GET /api/v2/search?q=<handle or actor id>&resolve=true&type=accounts`
  pairs a handle with its actor id (the server does the WebFinger). An
  actor of the home server is named by its own document
  (`preferredUsername`), since Mastodon's search does not find its own
  actors by id.
- **Push.** When a letter is filed, the server publishes an event
  `portable.letter` on the account's `user` stream of the Mastodon
  streaming API. The draft's server-sent events (`eventStream`) would
  do the same; they are not built.
- **Account data** (§7): `PUT` and `GET /api/v1/portable/account_data/<type>`,
  body `{"body": <event content text>}`.

### 5. Keys and claims

- `/keys/upload`, signature and cross-signing uploads change the
  device's record, which the client then publishes whole. A new
  last-resort KeyPackage is also listed in `keyPackages`, and the
  device's earlier one removed. When it connects
  it first reads its own record back, so keys published before a
  restart are kept.
- `/keys/query` merges the directories of all the user's devices (the
  newest cross-signing keys win) and remembers what they looked like;
  every 60 s the client fetches the devices of each user it has
  queried and reports those that changed, as a sync's device list
  would.
- `/keys/claim` answers with a **fallback key** of the wanted
  algorithm from the user's records (for device `*`, any device's):
  nothing can take a key out of someone else's collection, so a
  one-time key would not be used once. The draft has no claim either.
  A KeyPackage is therefore the user's last-resort one, usable for any
  number of invites.

### 6. Sending and reading

- `/sendToDevice` posts one letter per recipient and distinct content,
  naming every device it is for.
- The client reads its mailbox from a cursor (the id of the last
  activity read) kept in its state store, by `seekItem`. A device with
  no cursor takes the latest activity's id and reads nothing older:
  letters written before it existed are not for it. A letter is passed
  on only if the `sender` inside it is the user id (§1) of the handle
  of the activity's `actor`, and if it names this device or `*`.
- It holds the `user` stream open (`GET /api/v1/streaming/user`, a
  server-sent event stream) and reads the mailbox whenever anything
  arrives on it, the heartbeat included (so a missed event costs
  seconds). With no stream it reads every 5 s. A token is allowed 300
  API requests in five minutes, which rules out polling much oftener.

### 7. Account data

A text per event type that the home server keeps for the account
alone and never federates. What hadron puts there (secret storage,
saved rooms) is encrypted before it gets here; the event types are
not.

### 8. Users of other networks (optional)

A client may be configured with the handle of a **bridge**: an ordinary
account (`portable-matrix/bridge` is one, on any server with the patch)
that relays for users whose Matrix id is not on `activitypub.invalid`.
Everything goes by letter, so no server knows a bridge from a user.

- **Sending.** A letter for such a user is sent to the bridge, with one
  more field in its payload: `recipient`, the user id to pass it on to.
- **Receiving.** A letter from the bridge's handle may carry any
  `sender` that is not on `activitypub.invalid`.
- **Keys.** The client sends the bridge a letter of type
  `io.element.portable.keys_request`, content `{user, nonce}`; the
  bridge answers with a letter of type `io.element.portable.keys`,
  content `{nonce, record}`, where `record` is a device record (§2)
  holding the user's merged directory, or `null`. The client asks again
  every 60 s for users it watches.
- **Claims.** `io.element.portable.claim_request`, content
  `{user, device, algorithm, nonce}`, answered by
  `io.element.portable.claim`, content `{nonce, key}` with `key` a
  `{<key id>: <key>}` object or `null`. The bridge claims on the user's
  own network, where a one-time key can be used once.
- The client waits 10 s for an answer. Answers are not passed on as
  to-device events.

To the other networks the bridge presents ActivityPub users under
their user ids (§1): to a Matrix homeserver it is the server
`activitypub.invalid`, to atproto users an account that relays
(`MSC-atproto.md` §10).

### 9. What is and is not the draft

| The draft | Here |
|---|---|
| the client POSTs activities to its outbox | the same |
| the client reads `messages` (or its inbox), resuming with `seekItem` | the same: `messages` holds the `Create` activities of letters |
| `keyPackages` on the actor: `KeyPackage` objects, created and then added | the same, for each device's last-resort KeyPackage, with `generator` naming the device. Hadron does not read them: it trusts a KeyPackage through the device and cross-signing keys published in `portableDevices`, which the draft has no place for |
| `Create` of `PrivateMessage`, `Welcome`, `GroupInfo` to each participant | `Create` of `Letter` to each participant, the same shape (`mediaType`, `content`) with `application/json`. A letter is a Matrix to-device event, not a bare MLS message: hadron seals its Welcomes and invites so that a server cannot tell which a letter is, and names target devices inside. Calling one a `PrivateMessage` would be false, and a draft client could not parse it |
| no devices: a `generator` names the client | device ids inside the payload |
| no claim, no last-resort rule | a last-resort KeyPackage, said to be one |
| server-sent events (`eventStream`) | Mastodon's streaming API |
| group state in a `conversation` collection, ordered by a server or client | none: hadron orders its own commits |
| nothing for private client state | account data (§7), a Mastodon API call |

So what a server must add to the draft for hadron is one object type
it stores without reading (`Letter`), one public collection
(`portableDevices`) and private storage. This suggests two things for
the draft: an object for an encrypted payload that is not a bare MLS
message, and somewhere for a client to keep private state.

*Proposed*, not built: sending a letter whose payload is a bare MLS
message as the draft's `PrivateMessage`. A draft client could still
not join a hadron room: it would need the room model.

Where the draft and the ActivityPub API documents leave a choice, the
patch makes one: `messages` is latest first (as the draft says)
although MLS wants oldest first, so the client reverses each page;
`seekItem` answers with the page that *starts* at the item, so one
request resumes; the outbox answers `201` with `Location`.

## Potential issues

1. **A last-resort KeyPackage** gives an invite no forward secrecy
   against a later compromise of that KeyPackage's key, until the
   invited device's first commit. As on atproto.
2. **Letters are kept for good.** A device that has been away must
   still find them and nothing says when every device has. Expiry by
   age is *proposed*.
3. **Delivery is asynchronous and unconfirmed.** The outbox
   answers before a remote delivery is made; Mastodon retries failed
   deliveries for days and then drops them without telling the client.
4. **Order.** Letters from one sender to one recipient can arrive out
   of order (retries); hadron tolerates that as on any transport.
5. **A new device's first read** (of the latest page, to find where
   to start) races a letter arriving at that moment, which is then not read.
6. **Rate limits** (300 requests per token in five minutes) bound how
   fast a client can send: a room of N users costs a sender N requests
   a message, and reading costs two (the seek and the page). The server
   takes a letter `to` 20 actors; the client sending one such letter
   where the content is the same is *proposed*.
7. **One failing recipient** fails a whole `/sendToDevice`, and a
   partly sent one is not undone, so a retry duplicates letters.
8. **Device changes are polled** every 60 s per known user. A stream
   event or an `Update` of the actor is *proposed*.
9. **A bridge** sends every letter of every room it relays with one
   account's token, so the request limit of item 6 stops it within a
   few messages; the rig turns the limit off. A server that wants
   bridges must exempt them.
10. **Scopes.** Any application with the account's `read` and `write`
   scopes can read the mailbox and replace the device records. A scope
   of its own (as Mastodon's removed `crypto` scope was) is
   *proposed*.
11. **A browser client** cannot read the `Location` of a `seekItem`
    redirect, only follow it; it needs the server at the address its
    documents name.
12. **Unspecified**: actors that are not `user@domain` handles; user
    names with a dot (§1); an
    account that moves server (its user id changes with its handle);
    the order of devices in the collection (which decides merges and
    `*` claims on a tie); blocks (a letter from a blocked or
    domain-blocked actor is filed like any other).

## Alternatives

- **Direct messages** (statuses of `direct` visibility) carrying
  base64: works on an unpatched server, but each letter is a visible
  post to both users, limited to the server's post length, and keys
  would have to live in profile fields or posts.
- **Mastodon's removed end-to-end API** (`/api/v1/crypto`, 2020 to
  2024: devices, one-time key claims, `EncryptedMessage` deliveries
  addressed to a device). It was built around Olm: a claim endpoint
  that other servers call, and the server routing by device. Hadron
  needs neither, and a server that never learns device ids learns
  less.
- **The draft unchanged**: see §9. It carries MLS between actors; it
  does not carry the device keys, cross-signing and account data that
  hadron's rooms rest on.
- **Calls of the Mastodon API** for everything (`/api/v1/portable/…`:
  the first version of this proposal). Less to build, but nothing a
  server of the draft would recognise.
- **`@alice=example.social:activitypub.invalid`** as the user id (the
  first version): one to one, where the dotted form is not for user
  names with dots, but unlike anything users of bridges have seen.

## Security considerations

- **Who can read.** Device records are public: anyone learns a user's
  devices and keys, and that they use hadron. A letter is readable by
  the sender's server and the recipient's, which also learn who
  writes to whom, when and how much (as two Matrix homeservers do).
  The content of letters and account data is ciphertext; a letter's
  `type`, `device`, size and time, and account data's types, are not.
- **Who can write.** Any actor on any server can send a letter to any
  account, subject to the receiving server's signature check and
  domain blocks at the inbox. Only the account (and its server) can
  write its devices and account data.
- **Who can delete.** The home server: letters, keys and account
  data. The sender's server can drop a letter before it is delivered.
- **What is checked.** This layer takes a letter's sender on the word
  of the home server, which takes it from the HTTP signature of the
  delivery. None of this is relied on: device keys are checked
  against cross-signing and the identity the client has pinned for
  the user, a KeyPackage by its MLS signature, and a message's sender
  by Olm, by MLS and by the signature inside hadron's encrypted
  control messages. A server can withhold, delay, replay, reorder and
  delete, and can substitute a user's keys for someone who has never
  met them (the draft's "key substitution"; verification is the
  remedy there as here).
- **A bridge** reads what a server reads (who writes to whom, types
  and sizes) for every room it relays, and its word is taken for the
  sender of what it relays and for foreign users' keys, as a server's
  is; the same checks apply.
- **No witness.** Nothing here issues the signed statement of when a
  user replaced their MLS key, so that guarantee is absent: see
  `docs/hadron/TRANSPORTS.md` §4.
- **The token** used is the account's ordinary API token.

## Unstable prefixes

| Concept | Identifier |
|---|---|
| server name of ActivityPub users | `activitypub.invalid` |
| JSON-LD namespace | `urn:io.element.portable:` |
| object types | `Letter`, `Device` |
| properties | `portableDevices` (actor), `deviceId` |
| paths (Mastodon) | `<actor>/portable_devices`, `<actor>/key_packages`, `<actor>/messages`, `<actor>/messages/seek`, `<actor>/letters/<uuid>` |
| API | `/api/v1/portable/account_data`, `/api/v1/portable/proxy` (`proxyUrl`) |
| stream event | `portable.letter` |
| letter types to and from a bridge | `io.element.portable.keys_request`, `.claim_request`, `.keys`, `.claim` |
| state store key of the cursor | `portable.activitypub.cursor` |

## Dependencies

- ActivityPub server to server delivery, WebFinger and HTTP
  signatures, as Mastodon implements them.
- The Mastodon API's OAuth tokens, account search and streaming API.
- *Messaging Layer Security in ActivityPub* (Social Web CG draft) for
  the object shape and addressing rules of §2 and §3, `keyPackages`,
  `messages` and the client's use of the outbox; the ActivityPub API's
  `seekItem`; ActivityPub's `proxyUrl`.
- Hadron (`docs/hadron/MSC.md`, `docs/hadron/TRANSPORTS.md`) and the
  KeyPackage algorithms of `docs/boson/MSC.md` §2.
