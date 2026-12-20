# MSCxxxx: Mailboxes, lockers and blind tokens: a homeserver that stores no membership graph (axion)

This proposal ("axion") builds on hadron (`docs/hadron/MSC.md`), in which
a room is an MLS group held by its members' devices and the homeserver is
never shown a room id, room state or membership. Even so, a hadron
homeserver can still work out who talks to whom, from how traffic is
addressed and from what each account stores:

- each to-device message names its sender and its recipient;
- a claim of a KeyPackage says who is inviting whom;
- a key query says who is in whose rooms;
- account data says how many rooms a user has and when each changed.

Axion moves these off the account. Room traffic goes to *mailboxes* that
belong to no account. Saved rooms go to *lockers* that belong to no
account. Requests that would name another user are made with no access
token and are paid for with single-use *tokens* that cannot be linked to
the account that obtained them. The goal is that a homeserver's database
(seized, leaked, or read by an administrator) does not say which user is
in which room.

This document specifies the server's endpoints, what a client puts in the
room, and what the server must not keep. Two things are out of scope:

- A server that records requests as they arrive can still link them
  (*Potential issues*, 1).
- That a user has an account, and that they were invited to something, is
  still visible.

The reasons for the design are in [`DESIGN.md`](DESIGN.md), the
guarantees in [`INVARIANTS.md`](INVARIANTS.md) and the adversaries in
[`THREAT_MODEL.md`](THREAT_MODEL.md). Everything here is implemented
except what is marked *proposed*. Identifiers are unstable.

## Proposal

### Terms

| Term | Meaning |
|---|---|
| **Mailbox** | An append-only log of ciphertexts on a homeserver, with a random id and an Ed25519 *read key*. It replaces to-device delivery. |
| **Locker** | One overwritable ciphertext on a homeserver, with an id and an Ed25519 *write key*. It replaces account data. |
| **Token** | A single-use RSA blind signature. It proves that some account on this server was entitled to something, without saying which account. |
| **Anonymous request** | A request sent with no access token, authorised by a token or by a mailbox or locker key. |
| **Leaf** (MLS) | A member's position in the MLS group, with a signature key. In hadron all of a user's devices share one leaf per room, and so one *leaf key*. |
| **KeyPackage** (MLS) | A published, signed object that lets someone else add its owner to a group. |
| **Welcome** (MLS) | The message that gives a newly added member the group's secrets. |
| **Commit** (MLS) | The message that changes the group's membership or keys. |

Mailboxes, lockers and tokens are not users. None has a login, a profile
or a device list, and the server stores no row linking one to an account.
The account keeps what has to be reachable by user id: the login, the
cross-signing public keys, secret storage and published KeyPackages.

### Common request format

Unless stated otherwise, an endpoint is `POST
/_matrix/client/unstable/org.matrix.experimental.axion.v1/{name}` with a
JSON object as body and as response. Only `tokens` takes an access token.

A request authorised by a key carries `ts` (the client's time in seconds)
and `signature`: the key's Ed25519 signature, in base64, over the message
given for that endpoint with `|<ts>` appended. The server refuses a `ts`
more than 300 seconds from its own clock. A `<digest>` in a signed
message is the base64 SHA-256 of the string named.

### 1. Tokens

| Endpoint | Request | Response |
|---|---|---|
| `tokens_key` | `{}` | `{period, n, e}`: the RSA public key of the current period (`n` and `e` big-endian, base64) |
| `tokens` (access token) | `{blinded: [...]}` | `{period, signed: [...]}` |

- Tokens are RSA blind signatures (RFC 9474, RSABSSA-SHA384-PSS, 48-byte
  salt, 2048-bit keys; a client refuses a shorter modulus). The client
  picks a random 32-byte nonce, blinds it, and sends it in `blinded` as
  base64, padded to the length of the modulus. It unblinds each entry of
  `signed`, checks the result against the public key, and keeps the
  token `{period, nonce, signature}`.
- At issue the server sees only blinded values. When a token is spent,
  the server checks the signature, checks that the nonce has not been
  spent, and stores the nonce.
- The period is the week number: seconds since 1970 divided by 604,800.
  A client refuses tokens whose `period` is not the current week by its
  own clock (allowing one hour either way). If a server could choose a
  period per account, each token would identify its owner.
- The server accepts a token during the week it was issued in and the
  following week, and then drops that period's spent nonces. The client
  discards its stock seven days after fetching it.
- The server records only how many tokens each account has had this
  period (at most 4,096, and 256 per request). This is the only quota.
- A token issued and spent in the same second can be linked by time, so
  a client keeps a stock and fetches ahead of need. The implementation
  fetches 16 at a time when fewer than 4 remain, 60 seconds after the
  spend that found the stock low. On first use, or when the stock is
  empty, it fetches and spends at once.
- If `tokens_key` fails with 400, 404 or 405, the client treats the
  server as not supporting this proposal. Once `tokens_key` has
  succeeded, the client remembers that, and later failures are errors.
  A server cannot switch a client back to account-addressed traffic by
  refusing.
- Tokens are valid only at the server that issued them.

A token is spent to create a mailbox, to write a locker for the first
time, to renew either, to upload media, to claim a KeyPackage, to query a
user's keys, and to leave an invite. A request with a missing, invalid or
spent token gets 401.

### 2. Mailboxes

| Endpoint | Request | Authorised by | Effect |
|---|---|---|---|
| `mailboxes_create` | `{token, read_key}` | the token | Returns `{mailbox_id, server}`: a new empty mailbox with a random id. `read_key` is the public key. |
| `mailboxes_send` | `{from, mailboxes: [[id, server], ...], content, wake, ts, signature}` | the read key of mailbox `from`, over `axion.mailbox.send\|<from>\|<digest of content>` | Appends the string `content` to each listed mailbox. |
| `mailboxes_fetch` | `{mailboxes: [{mailbox_id, after, ts, signature}], timeout}` | each mailbox's read key, over `axion.mailbox.fetch\|<mailbox_id>` | Returns `{entries, gone, at}` (see below). If there is nothing new, waits up to `timeout` milliseconds (30 seconds at most). |
| `mailboxes_renew` | `{mailbox_id, token, ts, signature}` | the token and the read key, over `axion.mailbox.renew\|<mailbox_id>` | Extends the lease. |
| `mailboxes_delete` | `{mailbox_id, ts, signature}` | the read key, over `axion.mailbox.delete\|<mailbox_id>` | Deletes the mailbox at once. |
| `mailboxes_wake` | `{mailbox_id, slot, gateway, handle, ts, signature}` | the read key, over `axion.mailbox.wake\|<mailbox_id>\|<digest of "<slot>\|<gateway>\|<handle>">` | Sets or clears a push handle (§6). |

The fetch response:

- `entries` maps a mailbox id to a list of `[sequence, content]` pairs
  with sequence greater than `after`.
- `gone` lists the requested mailboxes that no longer exist. A client
  stops reading them and does not take them up again.
- `at` maps a mailbox id to its latest sequence number, for each mailbox
  requested with `after: null`. A device that starts reading a mailbox
  created by another device sends `null` first and continues from `at`.

Rules:

- The server stores no sender. A stored entry is `(mailbox, sequence,
  content)`. The server checks the signature and that mailbox `from`
  exists, and keeps neither. The receiver identifies the sender from the
  leaf key's signature inside the ciphertext, as for hadron's encrypted
  control messages.
- A mailbox is a log, not a queue. Entries are kept for 30 days and are
  not deleted when read. Each device stores its own position locally.
  The server sees a position only while handling the request that
  carries it.
- Sequence numbers are per mailbox. A server-wide counter would give all
  of one client's mailboxes the same value.
- Anyone who knows a mailbox's id and holds a mailbox of their own can
  write to it. The id is published only inside the room (§3).
- A mailbox expires 30 days after it was created or last renewed. A
  client renews at a random time in the last 10 days, one mailbox per
  request.
- Limits: 20,000 entries per mailbox; 256 entries and 4 MiB per fetch;
  2,048 mailboxes per request.
- A device fetches all its mailboxes in one request. The server links
  them in memory while it handles the request and must not record the
  link (§7).
- Federation: a write to mailboxes on another server is sent as an EDU
  of type `org.matrix.experimental.axion.v1.mailbox` with content
  `{mailboxes, content, wake}`. The sending server queues it until
  delivered. The receiving server trusts the sending server to have
  checked the sender, and rate-limits per origin. An entry may be
  delivered twice.

An entry's `content` is the JSON text of `{type, content}`: the type and
content the to-device event would have had. The types are
`org.matrix.experimental.fermion.v1.encrypted` (an MLS message of the
room) and `io.element.hadron.sealed` (hadron's encrypted control
messages). A client drops any other type.

### 3. In the room

A member's `m.room.member` content names their mailbox:

```
"io.element.axion.mailbox": {"id": "<mailbox id>", "server": "example.org",
                              "key": "<read key, public>", "nonce": "<base64>"}
```

- The read key is derived from the member's leaf key and `nonce` (16
  random bytes). Every device that holds the leaf key can therefore read
  the mailbox with no further key exchange, and the read key changes
  when the leaf key does.
- To send to a room, a client makes one `mailboxes_send` request that
  lists the mailbox of every recipient. It signs with the read key of
  its own mailbox in that room.
- When the leaf moves to a new key (weekly, and when a device leaves:
  hadron §2.3), the member sends a new member event naming a new
  mailbox. Devices keep reading the old mailbox for as long as the old
  leaf key is kept (30 days) and then delete it.
- A recipient with no mailbox in the room is sent to-device, as in
  hadron. So is every recipient if the sender has no mailbox or the
  `mailboxes_send` request fails. This shows sender and recipient to
  both servers.

**Mailbox-only rooms.** A room whose `m.room.create` content has
`"io.element.axion.only": true` is reached only by mailbox, for every
member and permanently. In such a room:

- a member with no mailbox is not sent to;
- a failed `mailboxes_send` is an error, not retried to-device;
- a client that cannot name a mailbox of its own does not create or join;
- an invite fails if the invitee's KeyPackage names no mailbox, or if
  the server refuses the anonymous claim or the anonymous invite (§4);
- a file known to belong to the room is not fetched with the access
  token (§5).

Key queries, media uploads, fetches of files whose room is not known,
and locker reads that find nothing still fall back to the account. The
flag decides only where messages are sent. It never decides whether an
event is valid.

### 4. Anonymous claims, queries and invites

| Endpoint | Request | Effect |
|---|---|---|
| `claim` | `{token, one_time_keys}` | as `/keys/claim` |
| `query` | `{token, device_keys}` | as `/keys/query` |
| `invite` | `{token, user_id, type, content}` | delivers `content` as a to-device event of type `type` to every device of `user_id`, with sender `@_axion:<server>` |

- The inviter claims the invitee's KeyPackage with `claim`, and sends
  the encrypted invite and the Welcome (hadron §6) with `invite`. The
  invitee's server needs no change. A client ignores the sender of an
  event from `@_axion:<server>` and identifies the real sender from the
  signature inside.
- A client queries one user per `query` request, so no request shows
  which users are asked about together. It does not query a user whose
  cross-signing identity it already holds.
- **Reception mailboxes.** An invitee's leaf is in the MLS group from
  the moment of the invite, so they must receive the room's traffic from
  then. Each KeyPackage is therefore published with a mailbox of its
  own, in `io.element.axion.mailbox` on the published package (hadron
  §6), covered by the leaf key's signature on the package. The owner
  creates it when publishing. The inviter copies it into the invite
  member event. The room sends to it, and the invitee signs its own
  sends with it. The invite and the Welcome themselves are not written
  to it. On joining, the invitee's member event names a new mailbox. The
  owner deletes a reception mailbox when its KeyPackage expires.
- If the server refuses any of these requests (no such endpoint, no
  tokens left), the client repeats the request with its access token.
  For `claim` and `invite` it does not do so in a mailbox-only room.

### 5. Lockers and media

| Endpoint | Request | Authorised by | Response |
|---|---|---|---|
| `lockers_put` | `{locker_id, value, write_key, token?, ts, signature}` | the write key, over `axion.locker.put\|<locker_id>\|<digest of value>`; also a token on the first write | `{}` |
| `lockers_get` | `{locker_ids: [...]}` | knowing the id | `{lockers: {<locker_id>: <value>}}`, omitting empty lockers |
| `lockers_renew` | `{locker_id, token, ts, signature}` | the token and the write key, over `axion.locker.renew\|<locker_id>` | `{}` |

- `value` is a string. `write_key` is the public key. A client writes
  without a token first, and repeats the request with one if the server
  answers 401.
- Hadron's saved rooms, the list of them and the saved device group
  (hadron §8) are stored in lockers instead of account data. Their
  encryption is unchanged.
- A locker's id and write key are derived (HMAC-SHA-256) from the name
  of the account data event it replaces and the key its content is
  encrypted under. A device that can decrypt a locker can therefore find
  it, and nobody else can tell whose it is.
- Saved rooms are encrypted under a key derived from the leaf key
  (hadron §8), so their lockers change when the leaf key does. A device
  left on an old key finds and writes only the old lockers, which nobody
  else reads.
- A locker holds at most 16 MiB and expires 30 days after its last write
  or renewal. A client renews it as it renews a mailbox.
- If a locker is empty, the client reads account data instead. If the
  server has no lockers, the client reads and writes account data.

Media is uploaded and fetched with no access token:

```
POST …/org.matrix.experimental.axion.v1/media                       (body: the file)
GET  …/org.matrix.experimental.axion.v1/media/{server}/{media_id}
Authorization: Axion <base64 of a JSON object>
```

- For an upload the JSON object is `{token}`. The response is
  `{content_uri}`.
- For a fetch it is `{from, ts, signature}`, where `from` is the
  fetcher's mailbox in the room the file was sent to and the read key
  signs `axion.media.get|<from>|<server>/<media_id>`. If the client does
  not know which room the file belongs to, it is `{token}`.
- If either request fails, the client uses the ordinary media endpoints
  with its access token (but see mailbox-only rooms, §3).

### 6. Push

A pusher registered per mailbox would link a device's mailboxes by its
push key. Instead:

- The push gateway publishes an X25519 public key (`GET
  /_matrix/push/v1/axion_key`).
- A device encrypts `{app_id, pushkey, data, until}` (what a pusher
  holds, plus an expiry time in seconds) to that key with HPKE (RFC
  9180: X25519, HKDF-SHA256, AES-128-GCM, `info`
  `io.element.axion.push`). The base64 of the encapsulated key followed
  by the ciphertext is a *push handle*. Each handle is different, and
  the gateway stores nothing.
- A device gives each mailbox it reads a fresh handle with
  `mailboxes_wake`. `slot` is an identifier the device derives per
  mailbox, so its slots at two mailboxes cannot be linked. `gateway` is
  the gateway's `/_matrix/push/v1/notify` URL. A `null` handle clears
  the slot. The server stores `(mailbox, slot, gateway, handle)`, at
  most eight per mailbox.
- The implementation sets `until` 45 days ahead and replaces each handle
  every 20 to 30 days.
- `mailboxes_send` carries `wake`. It is true for a message event and
  false for state events, commits and control messages. If true, the
  server sends each written mailbox's handles to their gateways
  (`/notify`, with each device given as `{"sealed": <handle>}`), and the
  gateway pushes a wake-up with no content.
- The device wakes, fetches its mailboxes, and decides what to show.

### 7. What the server must not keep

The guarantee concerns the server's storage, so it holds only if the
server keeps none of these:

| Do not keep | Because |
|---|---|
| request bodies or mailbox ids in access logs | one fetch lists all of one client's mailboxes |
| IP addresses or session ids alongside mailbox ids, anywhere | the same |
| creation or last-read times on mailboxes and lockers | a mailbox is created near an invite; one client's are read together |
| exact lease expiry (keep the day only) | it reveals the creation time |
| serial row ids | their order is a clock shared with every other table |
| token issue times alongside spend times | they link a spend to an issue |
| metrics or traces keyed by mailbox or connection | they are a log by another name |

A server may restrict a user's device list to that user (cross-signing
keys stay public). Nobody in hadron needs another user's device list.

## Potential issues

1. **A server that watches live traffic is not defended against.** The
   combined fetch shows one client's mailboxes to whoever observes it.
   Defending needs a relay (Oblivious HTTP or a mixnet), one mailbox per
   request, and random delays. This is *proposed*, not built, and costs
   several times as much.
2. **The server is trusted not to keep what §7 lists.** Hadron relies on
   no comparable promise.
3. **A removed member still knows mailbox ids** and can fill those
   mailboxes with junk until their owners change mailbox. *Proposed*:
   change mailbox on every removal.
4. **Deactivation takes effect by expiry.** A deactivated account gets
   no more tokens. Its mailboxes and lockers last until their leases
   end.
5. **A reception mailbox is known to the invitee's server**, because the
   account uploads the KeyPackage that names it. That server sees that
   an invite to this account is receiving traffic, and from which
   servers. The last-resort KeyPackage's mailbox serves every invite
   made with it.
6. **Still tied to the account**: the arbiter (the service that orders a
   room's commits, defined in `docs/boson/MSC.md`) is told which account
   reports a commit; device keys are still uploaded; unencrypted media
   and thumbnails are fetched with the access token.

## Alternatives

- **A pseudonymous account per room.** Each would still be an account,
  with a session, a device list and keys held by the server, and the
  proof linking it to a real account would have to be stored somewhere.
  A token is that proof, checked once and not stored.
- **Sealed sender over to-device.** This hides the sender of a stored
  message but not the recipient, and the set of recipients is the room.
- **Private information retrieval for fetches.** This would defend
  against a watching server, at a cost far above that of a sync.
- **A separate invite mailbox per account** (the first design). Delivery
  to-device from `@_axion:<server>` achieves the same and needs nothing
  from the invitee's server.

## Security considerations

[`THREAT_MODEL.md`](THREAT_MODEL.md) is the full treatment. A server's
storage still shows:

- **The shape of each room**: a set of mailboxes written to together,
  hence the room's size and activity, and which mailbox writes. These
  are not linked to accounts or to other rooms.
- **Per account**: that it exists, its sessions, its cross-signing
  public keys, how many tokens it took, and roughly when it was invited
  to something.
- **Timing and size** of traffic.
- **Write-ahead logs, replicas and backups**, which record when rows
  were written. This shows when each mailbox was written to. Lease
  renewals also write rows, which is why a client spreads them out.

It does not show which account a mailbox belongs to, that two mailboxes
belong to one user, a user's devices, who invited whom, or who uploaded
or fetched a file.

A mailbox's read key is derived from the leaf key. Someone who copies a
leaf key can read what is sent to its owner until the leaf key changes
(a week at most), and for up to 30 days more whatever is still sent to
the old mailbox by members who have not seen the change.

The push gateway and the homeserver together can link a device to its
mailboxes. Neither can alone.

## Unstable prefixes

| Concept | Identifier |
|---|---|
| endpoints | `/_matrix/client/unstable/org.matrix.experimental.axion.v1/…` |
| federation EDU | `org.matrix.experimental.axion.v1.mailbox` |
| mailbox (member content, published KeyPackage) | `io.element.axion.mailbox` |
| mailbox-only room (create content) | `io.element.axion.only` |
| sender of anonymous invites | `@_axion:<server>` |
| media authorisation scheme | `Axion` |
| HPKE `info` for push handles | `io.element.axion.push` |
| gateway key | `GET /_matrix/push/v1/axion_key` |

## Dependencies

- Hadron (`docs/hadron/MSC.md`) with one leaf per user. A member is
  already addressed as one unit there, so one mailbox per member fits.
- RFC 9474 (RSA blind signatures) for tokens. The token has the shape of
  Privacy Pass's publicly verifiable token (RFC 9578).
- A push gateway that can decrypt push handles, for push.
