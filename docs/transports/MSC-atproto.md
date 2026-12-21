# MSCxxxx: Hadron rooms over atproto spaces

Hadron (`docs/hadron/MSC.md`) is a proposal for MLS-encrypted rooms
whose state is held by the members' devices. It uses a homeserver only
to publish keys, deliver to-device messages and store account data.
This proposal specifies how a client gets those three services from
the AT Protocol (atproto) instead: which records hold keys, to-device
messages and account data, and which API calls move them.

The room model and the MLS group are unchanged (`docs/boson/MSC.md`).
This proposal provides no media repository and no `/sync`. It also
provides neither of the two optional homeserver roles the room model
can use: boson's *arbiter* (a server that orders competing MLS commits)
and hadron's *witness* (a homeserver's signed statement of when a
user's MLS key was replaced; see *Security considerations*).

To-device messages and account data use atproto *spaces* (permissioned
data, atproto proposal 0016): a set of records with an access policy,
spread over the repositories of the accounts that write to it. The
spaces API is an alpha and may change; this document describes only the
parts the implementation calls.

Everything here is implemented (`crates/matrix-sdk-portable-atproto`)
except what is marked *proposed*. Identifiers are unstable.

Terms used below:

- **DID**: an atproto account identifier, here always `did:plc:<id>`.
- **PDS**: the server that hosts an account's repository ("repo") of
  records. Each record lives in a *collection* under a *record key*.
- **PLC directory**: the service that maps a `did:plc` to its PDS.
- **XRPC**: atproto's HTTP API. Each method has a dotted name (an NSID)
  such as `com.atproto.repo.putRecord`. Method names below drop the
  `com.atproto.` prefix after first use.
- **Letter**: the record that holds one to-device message.
- **Inbox**: the space a user's letters are written to.
- **Bridge**: an atproto account that relays for users of other
  networks (§10).

## Proposal

### 1. Names

- **Users.** `did:plc:<id>` is the Matrix user
  `@<id>:plc.atproto.invalid`, and a user id on that server name is
  `did:plc:` followed by its localpart. Only `did:plc` is mapped.
- **Display names.** A client puts its handle, `@alice.bsky.social`
  (the first `at://` entry of `alsoKnownAs` in its own DID document),
  as the `displayname` of its own `m.room.member` events, so that apps
  of other networks show it and not the user id. It is a claim like any
  Matrix display name: a receiver that needs it to be true resolves the
  DID itself.
- **Devices.** The Matrix device id is used unchanged as a record key.
- **PDS of a DID.** The client's own PDS is configured. For any other
  DID the client calls `GET <plc>/<did>` on the configured PLC
  directory and takes the `serviceEndpoint` of the first `service`
  whose `id` ends `#atproto_pds`, less trailing slashes. The result is
  cached until the process exits.
- **Spaces.** A user's inbox is
  `at://<did>/space/io.element.portable.inbox/self` and their account
  space is `at://<did>/space/io.element.portable.account/self`.
- **Calls.** Every method is `<host>/xrpc/<nsid>`. Queries are GET with
  URL parameters. Procedures are POST with a JSON body.

### 2. Records

Every record is `{"$type": <collection>, "body": <string>}`, where
`body` is a JSON text. Matrix JSON is not put in the record directly
because the atproto data model has no floats and gives `$type` and
`$bytes` keys a meaning.

| Collection | Lives in | Record key | `body` | Written by | Read by |
|---|---|---|---|---|---|
| `io.element.portable.device` | the user's ordinary (public) repo | device id | `{directory, keys}`, below | the device, `com.atproto.repo.putRecord` | anyone, unauthenticated |
| `io.element.portable.letter` | the *sender's* repo of the *recipient's* inbox space | chosen by the PDS (none is sent) | a letter, below | the sender, `com.atproto.space.createRecord` | the space's owner |
| `io.element.portable.accountData` | the user's repo of their account space | the event type | the event's content | the user, `com.atproto.space.putRecord` | the user |
| `io.element.portable.foreign` | a bridge's ordinary repo (§10) | a user id less its `@`, with `=`, `/` and `+` written `~e`, `~s` and `~p` | as a device record | the bridge | anyone |
| `io.element.portable.claim` | a bridge's ordinary repo (§10) | the request's nonce | `{<key id>: <key>}` | the bridge | anyone |

The body of a device record:

| Field | Type | Meaning |
|---|---|---|
| `directory.ts` | integer (ms since the epoch, default 0) | when this device last set the cross-signing keys below |
| `directory.device_keys` | object, device id to `DeviceKeys` | device keys as uploaded: the device's own, and any of the user's devices it uploaded a signature on |
| `directory.master_key`, `.self_signing_key`, `.user_signing_key` | cross-signing key objects, each omitted if absent | the user's cross-signing keys |
| `keys.one_time_keys` | object, `<algorithm>:<id>` to key | every one-time key uploaded (Olm keys and MLS KeyPackages alike) |
| `keys.fallback_keys` | object, `<algorithm>:<id>` to key | at most one per algorithm: an upload replaces the older one. The user's last-resort KeyPackage (one that may be used for any number of invites) is here |

The body of a letter:

| Field | Type | Meaning |
|---|---|---|
| `sender` | user id | the writer |
| `type` | string | the to-device event type |
| `device` | string | target device ids joined by `,`, or `*` for all |
| `content` | object | the event content |
| `recipient` | user id, only to a bridge | whom the bridge passes it on to |

When it connects, a client first reads its own device record back
(§4), so the keys it published before a restart are kept. It then
creates both spaces on its own PDS with
`com.atproto.space.createSpace`, body
`{spaceType, skey: "self", policy}`. The inbox's policy is
`{"$type": "com.atproto.memberspace.policy", "publicWrite": true}`
(anyone writes, only the owner reads). The account space's policy is
`{"$type": "com.atproto.personalspace.policy"}`. An error containing
`SpaceAlreadyExists` is success.

### 3. Authentication

| Call | Credential |
|---|---|
| PLC lookup, `repo.listRecords`, `repo.getRecord` | none |
| `repo.putRecord`, `space.createSpace`, `space.createRecord`, `space.putRecord`, `space.getRecord`, `space.getDelegationToken`, `com.atproto.server.getServiceAuth`, all on the client's own PDS | `Authorization: Bearer <session access JWT>`. It must be a full-access session: space methods refuse an app password's |
| `space.authorizeSpaceSync` on the client's own PDS | no header: the delegation token in its body |
| `space.listWriters` (own PDS), `space.listRepoOps` (each writer's PDS) | a space credential and a request signature, below |
| the notify relay (§8) | a service-auth JWT to subscribe, then the relay's token |

The application supplies the session token and replaces it when it
refreshes the session. The client does not refresh it.

**Space credential.** Each time it connects, the client makes a fresh
P-256 key. The key's name is `did:key:z` followed by the base58btc
encoding of the bytes `0x80 0x24` and the compressed point. The client
calls `space.getDelegationToken?space=<inbox>` (answer `{token}`), then
`space.authorizeSpaceSync` with
`{space, credentialKey: <did:key>, delegationToken, notify?}` (answer
`{credential}`). It reuses the credential for 480 s (it is taken to
live 600 s) and drops it early on a `401`.

**Signed request.** With `<aud>` the DID of the repo being asked (the
client's own for `listWriters`):

```
authorization: Atproto-Space-Credential <credential>
atproto-space-audience: <aud>
signature-input: sig=("authorization" "atproto-space-audience");tag="atproto-space-credential"
signature: sig=:<base64>:
accept-signature: mac=("atproto-space-commit";sf);keyid="<did:key>";tag="atproto-space-commit"
```

The signature is ECDSA P-256 with SHA-256, as 64 bytes `r || s`, over
the RFC 9421 signature base
`"authorization": <value>\n"atproto-space-audience": <aud>\n"@signature-params": <the signature-input value after "sig=">`.
The `accept-signature` header asks the host for a MAC over its commit.
The host requires the header; the client does not check the MAC it
gets back.

### 4. Keys

`/keys/upload`, `/keys/device_signing/upload` and
`/keys/signatures/upload` change the device's own record, which the
client then rewrites whole with `repo.putRecord`
(`{repo, collection, rkey, record}`). An uploaded signature is merged
into the matching device or cross-signing key in the record. The answer
to `/keys/upload` counts the record's one-time keys by algorithm.

A device that has been given the user's cross-signing keys (from secret
storage) can copy them, with their `ts`, into its own record
(`publish_identity`), so they stay published when the device that made
them is gone.

`/keys/query` for a user is
`repo.listRecords?repo=<did>&collection=io.element.portable.device&limit=100`
on their PDS, one page. The device id is the last path segment of each
record's `uri`. A record whose body does not parse is skipped. A `400`
means the user has no devices. The records are merged in the order
listed:

- A device present in several records keeps the first body and the
  union of the signatures.
- The three cross-signing keys are taken together from each record that
  has a master key and a `ts` not below the newest taken so far.
- For the client's own user, its in-memory record is merged last.

A user who cannot be read puts their server name in `failures`.

**Device-list changes.** There is no push. Every 10 s the client reads
again each user it has successfully queried (itself included). If the
concatenated JSON of their records' `directory` objects differs from
last time, it reports the user's device list as changed. The client's
own signing-key and signature uploads report its own user at once.

### 5. Claims

`/keys/claim` reads the user's device records as in §4. For each
`(device, algorithm)` it answers `{<key id>: <key>}` from the named
device's record, or for device `*` from the first record listed that
has a key of the algorithm. Within a record it takes the fallback key
of the algorithm, and only if there is none, the first one-time key. A
device with no such key is left out of the answer.

Nobody can remove a key from someone else's repo, so a claimed key is
not consumed. A device that has published a last-resort KeyPackage is
therefore always claimed with it, and an invite on atproto never uses
a one-time KeyPackage.

With each batch of received traffic, the client reports as its
one-time-key counts those of its own record, and as unused every
algorithm it has a fallback key for.

### 6. Sending a to-device message

For each recipient user, the targets with equal content are grouped
into one letter whose `device` names them all (`*` for all devices).
Each letter is one `space.createRecord` on the sender's own PDS:
`{space: <recipient's inbox>, repo: <sender's did>, collection:
"io.element.portable.letter", record}`.

### 7. Reading the inbox

Each device keeps a cursor `{space_rev, repos: {<did>: <rev>}}` in its
state store under `portable.atproto.cursor`, and repeats:

1. `space.listWriters?space=<inbox>&limit=1000[&cursor=<space_rev>]`
   on its own PDS. The answer's `repos` are taken to be the writers
   changed since the cursor, oldest first, each
   `{repo, spaceRev, repoRev}`. `space_rev` becomes each `spaceRev` in
   turn. Only one page is read. A writer with no `repoRev` is not read.
2. For each writer,
   `space.listRepoOps?space=<inbox>&repo=<writer>&limit=1000[&since=<rev>][&cursor=<page>]`
   on the writer's PDS, following the answer's `cursor` until it has
   none, then storing `commit.rev` as that writer's `<rev>`.
3. Each op whose `collection` is the letter collection and whose
   `value.body` parses is delivered as the to-device event
   `{type, sender, content}` if both hold:
   - `sender` is the user of the writer's DID (§1), or the writer is
     the configured bridge and `sender` is not on
     `plc.atproto.invalid`;
   - `device` names this device or is `*`.

   Anything else is dropped silently.
4. The cursor is stored if step 1 listed anyone. Then the events are
   handed on as one batch. Batches are processed in order.

A device with no stored cursor does not read letters on its first
successful pass: it records each writer's `repoRev` and starts from
there. Letters are ordered within one writer as its PDS lists them, and
not across writers. If reading a writer fails, the failure is logged
and the writer is read again from its old `<rev>` when it next writes.

The wait between passes is 1 s, or the notify relay's long poll (§8).

### 8. The notify relay (optional)

A relay is an HTTPS origin `<relay>`. The user's PDS tells it of each
write to the inbox, and the device holds a long poll on it.

1. `server.getServiceAuth?aud=did:web:<relay host>[%3A<port>]&lxm=io.element.portable.notify.subscribe`
   on the client's PDS gives `{token}`, a JWT.
2. `POST <relay>/subscribe?space=<inbox>` with
   `Authorization: Bearer <JWT>` gives `{token}`. If either call
   fails, the device waits 1 s, reads the inbox and tries again.
3. The device drops its cached space credential, so that the next read
   calls `authorizeSpaceSync` (§3) again, now with
   `notify: {endpoint: <relay>, token}`. Each later call renews the
   registration. If the PDS answers `RegistrationNotConfirmed`, the
   call is repeated without `notify`, and the device polls every 1 s
   until its next credential.
4. `GET <relay>/wait?token=<token>&since=<seq>` (`seq` starts at 0)
   returns `{seq}` when the inbox has changed or the relay's own
   timeout passes. The device reads the inbox after either. A `404`
   means the relay forgot the token: the device subscribes again. Any
   error is followed by a 1 s wait.

What the PDS sends the relay, and the relay's timeout, are not part of
this implementation.

### 9. Account data

Set is `space.putRecord` with
`{space: <account space>, repo: <did>, collection:
"io.element.portable.accountData", rkey: <event type>, record}`. Get is
`space.getRecord` with the same four as parameters, answering the
parsed `value.body`. An error containing `RecordNotFound` is
`M_NOT_FOUND`. What hadron stores there (secret storage, and its saved
copy of each room) is encrypted before it reaches this layer.

### 10. Users of other networks (optional)

A client configured with a bridge's DID reaches through it every user
whose server name is not `plc.atproto.invalid`. The bridge's side is
not specified here.

- **Keys.** `repo.getRecord` of
  `io.element.portable.foreign/<user id less @>` in the bridge's repo.
  If it is absent, the client writes a letter of type
  `io.element.portable.keys_request`, device `*`, content `{user}`, to
  the bridge's inbox, then tries the read again up to 20 times, 500 ms
  apart.
- **Claims.** A letter of type `io.element.portable.claim_request`,
  content `{user, device, algorithm, nonce}`. The answer is the record
  `io.element.portable.claim/<nonce>`, awaited the same way.
- **To-device messages.** A letter in the bridge's inbox with
  `recipient` set. Letters from the bridge are accepted as §7 step 3
  says.

### 11. Sizes

The implementation sets no size limit and splits nothing. An MLS
Welcome is one letter and a saved room is one account-data record, each
a JSON text escaped inside a JSON string, so the PDS's limit on a
record bounds both. That limit is not stated in the code. A write over
it fails with the PDS's error.

## Potential issues

1. **Nothing is ever deleted.** Neither sender nor reader deletes a
   letter, no one-time key is removed from a record, and a device
   record stays after its device is gone. A `*` claim can therefore
   return a stale device's KeyPackage (the invite is then refused).
2. **A claim without a fallback key** returns a one-time key that two
   claimers can both get.
3. **Delivery is at most once.** The cursor is stored before the batch
   is processed, and there is no deduplication beyond the cursor. A
   read that fails part-way through a writer delivers its first pages
   again later. An update or delete op is not told from a create:
   whatever carries a letter body is delivered.
4. **Letters can be skipped at start.** The cursor is stored only when
   a writer was listed, so a device that has seen none starts from the
   current position again after a restart. A letter sent between a new
   device's key upload and its first read is skipped.
5. **Single pages.** 100 device records per user; 1000 writers per
   read (more catch up on later reads).
6. **Record keys are not escaped.** Whether a device id, an event type
   or a bridged user id is a legal record key is not checked. A device
   id containing `,` cannot be addressed.
7. **Errors are matched by substring** of the status and body
   (`SpaceAlreadyExists`, `RegistrationNotConfirmed`, `RecordNotFound`,
   ` 400 `, ` 401 `, ` 404 `).
8. **Polling never stops.** Without a relay, each device calls
   `listWriters` once a second. A queried user is polled every 10 s
   until the process exits. Account-data changes are not announced at
   all.
9. **A partly sent `/sendToDevice` is not undone**, so a retry
   duplicates letters. With no bridge configured, one user who is not
   on `plc.atproto.invalid` fails a whole claim or send. A failed query names `plc.atproto.invalid`, which all
   atproto users share, in `failures`.
10. **Unspecified**: `did:web` and other DID methods; the order of
    `listRecords` (which decides merges and `*` claims on a tie); a
    PDS migration (the cached host is never refreshed); low-S
    signatures; the signature's base64 is unpadded, where RFC 9421
    asks for padding; the relay token is not URL-encoded in `/wait`,
    which has no client timeout.

## Alternatives

- **Structured records** instead of a JSON string: ruled out by the
  data model (§2).
- **Jetstream** (atproto's public event stream) filtered on the device
  collection, instead of the 10 s poll: the records are public.
  *Proposed*, not built.
- **A push to the client itself** instead of a relay: a client has no
  URL to be pushed at.

## Security considerations

- **Who can read.** Device records are public: anyone learns a user's
  devices and keys, and that they use hadron. A letter is readable by
  the sender's PDS (which stores it) and by the inbox's owner. The
  recipient's PDS learns who writes to the inbox and when, and holds
  the account space. Each sender's PDS sees the recipient's device
  fetch from it. The content of letters and account data is
  ciphertext; a letter's `type`, `device`, size and time are not.
- **Who can write.** Anyone with an atproto account can write to any
  inbox, and so make a device fetch from the PDS their DID names. The
  credential presented there is bound to the audience and to a signed
  request.
- **Who can delete.** Each repo's owner and its PDS. A sender or its
  PDS can remove a letter before it is read. The user's PDS can remove
  keys and account data.
- **What is checked.** This layer takes a letter's `sender` on the
  word of the PDS serving the repo, and on a bridge's word for any
  user of another network. The commit MAC is not verified. None of
  this is relied on: device keys are checked against cross-signing and
  the identity the client has pinned for the user, a KeyPackage by its
  MLS signature, and a message's sender by Olm, by MLS and by the
  signature inside hadron's encrypted control messages. A PDS can
  withhold, delay, replay, reorder and delete.
- **No witness.** On a homeserver, a user who replaces their MLS key
  (to shut out a device they logged out) gets the server's signed
  statement of when, so the logged-out device cannot later make a
  competing replacement that wins. Nothing here issues that statement,
  so that guarantee is absent: see `docs/hadron/TRANSPORTS.md` §4.
- **The relay** learns the inbox's URI (so the DID), when it changes
  and the device's network address, and nothing else.
- **The session token** is full-access to the user's atproto account.

## Unstable prefixes

| Concept | Identifier |
|---|---|
| server name of atproto users | `plc.atproto.invalid` |
| inbox space type | `io.element.portable.inbox` |
| account space type | `io.element.portable.account` |
| space key of both | `self` |
| device record | `io.element.portable.device` |
| letter | `io.element.portable.letter` |
| account data record | `io.element.portable.accountData` |
| bridged user's device record | `io.element.portable.foreign` |
| bridge's claim answer | `io.element.portable.claim` |
| letter types to a bridge | `io.element.portable.keys_request`, `io.element.portable.claim_request` |
| service-auth method for the relay | `io.element.portable.notify.subscribe` |
| relay endpoints | `POST /subscribe`, `GET /wait` |
| state store key of the cursor | `portable.atproto.cursor` |

## Dependencies

- atproto: the PLC directory, `com.atproto.repo.{listRecords,
  getRecord, putRecord}` and `com.atproto.server.getServiceAuth`.
- atproto spaces (proposal 0016, alpha):
  `com.atproto.space.{createSpace, createRecord, putRecord, getRecord,
  getDelegationToken, authorizeSpaceSync, listWriters, listRepoOps}`
  and the two policy types of §2.
- RFC 9421 (HTTP message signatures) and `did:key` for P-256.
- Hadron (`docs/hadron/MSC.md`, `docs/hadron/TRANSPORTS.md`) and the
  KeyPackage algorithms of `docs/boson/MSC.md` §2.
