# Axion

Axion (`experimental-axion`) is a layer over hadron's shared leaf
(`docs/hadron/DESIGN.md` §6) that stops a homeserver from storing
anything that says which user is in which room, or which devices a user
has: room traffic goes to mailboxes that belong to no account, saved
rooms go to lockers, and both are paid for with blind-signed tokens. It
does not hide the membership graph from a server that records requests
as they arrive (tier B, §10, is not built), and it does not hide that a
user has an account or was invited.

§2 to §12 are the design; §13 says which parts are built and where the
build differs from the design. The SDK side is `photon/axion.rs`; the
server side is an `axion` module of a Synapse fork
(`experimental_features.axion_enabled`) and endpoints under
`org.matrix.experimental.axion.v1`; push needs a Sygnal fork (§12).
Neither fork is in this repository. Hadron works without axion.

- [`INVARIANTS.md`](INVARIANTS.md): what is guaranteed and what checks
  it (U1 to U18).
- [`THREAT_MODEL.md`](THREAT_MODEL.md): what an adversary can still do.
- [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md): what is open or accepted.

In this file `DESIGN.md` and `THREAT_MODEL.md` without a path mean
hadron's.

Status words: **decided** (follows from the goal), **proposed**
(designed, not settled), **open** (needs a decision or more thought),
**built** (in code, tested).

## 1. Goal and adversary

The goal: the homeserver persists nothing that links

- a user to a room, or two rooms to the same user;
- a user to their devices, or a device to a room.

Two adversaries, and the design is in two tiers to match:

| | Adversary | What it has |
|---|---|---|
| **A** | Reads the server's storage later (a seized or leaked database, a backup, a curious administrator) | Every table, log and backup the server kept. Not memory, not live traffic. |
| **B** | Runs or watches the server live | All of A, and every request as it arrives: its connection, address, timing and contents. |

Tier A is the baseline and most of this file (§3 to §9). Tier B is what
has to be added on top (§10). **open**: which tier is wanted. Tier A
needs the server to be honest about what it does not keep (§9), which
is a weaker promise than hadron makes anywhere else: everything else in
`THREAT_MODEL.md` holds against a server that lies.

Not a goal: hiding that a user has an account on a server, how many
login sessions it has, or that somebody invited them (§6).

## 2. What links users to rooms in hadron

The room's own contents are already opaque (no server is shown a room
id, state or membership event). What gives the graph away is how the
traffic is addressed and what the account holds:

| What the server stores | What it links |
|---|---|
| To-device messages: sender user and device, recipient user (and device, in rooms of a leaf per device) | The recipient set of an envelope is the room's membership; the sender is who spoke |
| Device lists, device keys, and who tracks whose | A user's devices; the contact graph |
| KeyPackage claims | Who invited whom |
| Account data: saved rooms under HMAC names | How many rooms a user has, and when each changed |
| Media uploads (Welcomes, bundles, big commits) | Uploader, and who fetched |
| Arbiter reports | Who commits in which (hashed) room |
| Pushers | Every device of a user, by push token |
| Access logs, row timestamps, serial row ids | All of the above again, by time |

## 3. The shape

("Mailbox", not inbox: a member's *inbox key* is already what control
traffic is sealed to, `DESIGN.md` §6.6.)

Three server-side primitives replace the account as the thing traffic
and storage hang off. None of them is a user: none has a login, a
profile, a device list, or a row that names an account.

| Primitive | What it is | Replaces |
|---|---|---|
| **Mailbox** | An append-only log of ciphertexts with a read key | To-device delivery |
| **Locker** | One overwritable ciphertext with a write key | Account data |
| **Token** | A blind-signed, single-use proof of "some account here was entitled to this" | The access token, wherever using it would link |

The account keeps what has to be reachable by name: the login, the
cross-signing public keys, secret storage, published KeyPackages, and
one mailbox that invites arrive in (§6).

Why mailboxes and not per-room user ids: a per-room user would still be an
account, with a session, a device list and keys the server keeps, and
each of those is a place for linkage to return. The proof that links a
per-room identity to a real account, which must not be persisted, is
the token: it is checked and then only its nonce is kept.

**built**: a room may be made **reached by mailbox only** (its create
event carries `io.element.axion.only`, so it is so for everyone and
for good). In such a room nothing falls back to the account:
- a member with no mailbox is not sent to (they catch up by the room's
  repair if they come to have one), and a write that fails is not sent
  to-device instead;
- a user whose KeyPackage names no mailbox, or whose package or invite
  the server will not handle for nobody, is not invited;
- a client that cannot name a mailbox does not join or make one.
The mark decides where copies go and what we are willing to do, never
whether an event is valid. Not covered, since neither is asked per
room: key queries and uploads, which still fall back to the account
where the server refuses a token. Other rooms fall back to the
account, with a warning.

**decided**: this is for rooms of shared leaves (§6 of `DESIGN.md`).
There a member is already addressed as one unit (`*`, and control
traffic sealed once per user), so one mailbox per member per room fits
with no change to what is sent. Rooms of a leaf per device and
sequenced rooms can use a mailbox per device, which works but shows each
member's device count (§11).

## 4. Tokens

The unpersisted proof.

- **Issue.** An account asks its server for tokens with its access
  token. The server blind-signs them (Privacy Pass, publicly verifiable:
  RFC 9578's blind RSA type) and records only how many that account has
  had this period. It never sees a finished token.
- **Spend.** A token is presented with no other credential. The server
  checks the signature and that the nonce is unspent, and stores the
  nonce. Nothing ties the spend to the issue.
- **Limits.** A fixed number per account per period bounds how many
  mailboxes and lockers one account can make, which is the only quota
  left (§8).
- **Key rotation.** The issuing key changes each period, so the spent
  list is dropped a period after its key.
- **The period is the week by anybody's clock** (days since 1970,
  over seven). A client takes no other from the server (within an hour
  of the week's turn, the one before or after): a period made up for
  each account would have every token name its owner. **built**
- **Once a server has shown it has mailboxes, a client holds it to
  that**: it is noted on the device, and a later refusal to say the
  token key is a failure, not a server without mailboxes. **built**
- **Never issue and spend together.** A client keeps a stock, fetched in
  batches ahead of need at times unrelated to their use. A token issued
  and spent in the same second is linked by the clock.

Spent on: creating a mailbox or locker, renewing its lease, uploading
media, claiming a KeyPackage, asking for a user's keys, and leaving an
invite.

**open**: tokens over federation. A token is only good at the server
that issued it. Writes to another server's mailboxes are vouched for by
the sending server, which rate-limits per origin as it does for
to-device traffic.

## 5. Mailboxes

### 5.1 Semantics

A mailbox is `(id, read key, lease, entries)`.

| Operation | Authorised by | Effect |
|---|---|---|
| create | a token, and the public read key | A new empty mailbox with a random id |
| put | knowing the id | Appends a ciphertext; it gets the next sequence number of this mailbox |
| fetch after N | a signature by the read key over the id and a time window | Entries after N, or waits |
| renew | a token, and the mailbox's key | Extends the lease |
| delete | a signature by the read key | Gone at once |

- **No sender is stored.** An entry is `(mailbox, sequence, ciphertext)`.
  The receiver authenticates the sender by the leaf signature inside,
  as it does for hadron's sealed traffic.
- **A log, not a queue.** Entries are kept for a fixed age (**proposed**:
  30 days) and never deleted on read. Each device of the member keeps
  its own position, on the device. The server never learns a position
  beyond the request that carries it, so there is no acknowledgement to
  store and no trace of who has read what.
- **A device away longer than the retention** has a gap, and fills it
  the way any device with a gap does: heads and repair
  (`DESIGN.md` §3). Nothing new.
- **Sequence numbers are per mailbox.** A server-wide position would give
  every mailbox one client reads the same value, which links them.
- **The id is the write capability.** It is published only in the
  member's own member event, inside the room. **open**: a removed member
  still knows it and can fill the mailbox with junk until it is changed.
  Proposed: a member makes a new mailbox and re-issues its member event
  when anyone is removed, as cheaply as a leaf rotation; the server
  caps a mailbox's size and rate regardless.

### 5.2 In the room

- A member's locator (`DESIGN.md` §4) becomes its mailbox address,
  `<mailbox id>@<server>`, instead of its mxid. The member id is still the
  master key, the leaf still chains to it, and names still come from the
  member event. The mxid need not appear in the room at all.
  **open**: whether it should, for display and for inviting someone on
  from a room. As built the mxid stays the locator (§13 item 1).
- The read key is shared by the member's devices through the device
  group, as the leaf key and KeyPackage halves are (`DESIGN.md` §6.2).
- Sending is one put per member, as it is one to-device message per
  member in hadron. A batch put names the room's whole mailbox set in one
  request, which reveals nothing new: that set is the room's shape (§11).
- Device lists are not consulted for room members in hadron's shared
  leaf, and need not exist: the tree is the device list, and the member
  event carries the master key. Device keys stop being uploaded (§7;
  not built).

### 5.3 Reading

- **Tier A: one request for all of them.** A fetch carries a list of
  `(mailbox, position, signature)` and the server waits on all at once.
  The link between them exists in the server's memory for the life of
  the request and in no table. The cost is that of a single sync.
- This only helps cost. It is the same linkage the design hides, held
  briefly; it is acceptable against A and fatal against B (§10).
- **No connection state.** Nothing like sliding sync's stored
  per-connection state: every request is whole in itself.

### 5.4 When a leaf's key moves

A mailbox's read key comes from the key its owner's leaf signs with, so
whoever holds that key reads it. Hadron moves a leaf to a fresh key
once a week, and when a device leaves (`docs/hadron/DESIGN.md` §6.6,
§6.7); the member event is said again with a new mailbox, of the new
key. The old one is read for as long as the old key is kept (30 days:
members who have not seen the new member event still write there),
then deleted at the server by its key, and the key dropped. So a copy
of a leaf key reads what is written to its owner for a week at most,
and stragglers' writes for 30 days more. A mailbox published with a
KeyPackage is deleted when the package runs out. **built**

## 6. Invites

The one thing that must reach a user by name.

- An account has an **invite mailbox**, addressed by mxid. Its entries
  are deleted when fetched, since the account is already known.
- The inviter claims a KeyPackage and puts the sealed invite bundle
  (`DESIGN.md` §6.5) into the invite mailbox, each with a token and no
  access token. The server learns that somebody claimed a package of
  this user's and left something, and when. Not who.
- The same package adds the invitee's leaf, and the Welcome goes to the
  invite mailbox too.
- Each KeyPackage is published with a **reception mailbox** its owner
  made, which the invite event names: the room writes there from the
  invite until the invitee's own member event names another (§13 item
  4 says why they cannot simply be sent nothing, and what the server
  learns from it).

As built there is no separate invite mailbox: the bundle and the Welcome
arrive to-device from `@_axion:<inviter's server>` (§13 item 4).

What remains: "this user was invited at about this time", and a mailbox
appearing soon after. §9 blunts the second (creation is not
timestamped), not the first.

## 7. The account, devices and saved rooms

- **Devices.** A login session per device stays (the server issues
  tokens to it and serves the invite mailbox), so the number of sessions
  stays visible. What goes is everything hung on them: no device keys,
  no one-time keys, no device list for others to query. A device is
  vouched for inside the device group, by a sibling's say-so, as in
  hadron.
  **built**, the part that others see: nobody looks at another user's
  devices (hadron `DESIGN.md` §6.6), and a server with
  `experimental_features.axion_hide_devices` tells a user's devices to
  that user alone, to no other user and to no other server (their
  cross-signing keys, to anyone). Off unless set: Olm, Megolm and a
  leaf per device need the lists. **open**: a user's own devices still
  find each other by the device keys the account uploads, which the
  user's own homeserver therefore holds (it sees each device sign in
  regardless); verification reads them.
- **The device group** is a room like any other: a mailbox per device,
  unlinked to the account. It shows that some user has that many
  devices, not which user.
- **Finding it again.** In hadron this is a pointer in account data,
  sealed under the pointer key. Here it is a locker whose id and write
  key are derived from secret storage. Secret storage is required to
  exist, and stays on the account: it is the one thing a new device
  can reach with only a login and a recovery key.
- **Saved rooms** (`DESIGN.md` §7) move from account data to lockers,
  one per room and one for the list. Their ids are derived as hadron's
  account data names are (HMACs under the snapshot key), so a
  device that can open them can find them and nobody else can tell
  whose they are. Sealing, the wrap for the succession key and the
  rule against writing over what cannot be opened are unchanged.
- **Media** is kept and fetched with no access token. **built**:
  - Kept for a token: every upload the client makes where the server
    has axion, the protocol's own payloads (a Welcome, bundle or commit
    too big to send inline) and attachments alike.
  - Fetched vouched for by the fetcher's mailbox in the room the file
    was sent to (the client notes each file's room as the event naming
    it is shown), so the server sees a room's mailboxes fetch what was
    sent to them and nothing more. A file whose room is not known (a
    Welcome's payload) is fetched for a token.
  - The bytes are the request's or the response's body, as for any
    media (`POST …/media`, `GET …/media/{server}/{media_id}`), up to
    the server's upload limit; who may (the token, or the mailbox's
    signature) is in `Authorization: Axion <base64 of JSON>`.
  - **shortcuts**: unencrypted files
    (avatars) and server-made thumbnails are still fetched by the
    account; an upload does not know its room, so a room reached by
    mailbox only cannot refuse an upload's fallback (it does refuse a
    fetch's).
- **The arbiter** takes reports signed by the reporter's mailbox read
  key, so it sees which mailbox commits in which room: the same per-room
  shape as §11, and no account. Not built: the arbiter is still told
  the account (§13).

## 8. Leases, quotas, abuse, erasure

The server cannot list a user's mailboxes, so anything a server does
per user is done by expiry or by the client.

- **Leases.** Mailboxes and lockers lapse unless renewed (**proposed**: 30
  days, renewed at a random point in the last third, never several in
  one request).
- **Deactivation.** The account gets no more tokens; what it had lapses
  within a lease. There is no immediate cut-off. **open**: whether that
  is acceptable to operators.
- **Erasure.** The user's client deletes its mailboxes and lockers. A user
  with no devices left waits out the lease.
- **Quota.** Tokens per period, and a size and rate cap per mailbox.
- **Abuse.** A server cannot tie an abusive mailbox to an account. It can
  delete the mailbox. Whatever moderation the room does is by member key,
  inside the room, unchanged.

## 9. What the server must not keep

Tier A stands on these. Each is a place where linkage returns by time
or order even though no column names a user.

| Do not keep | Because |
|---|---|
| Request bodies or mailbox ids in access logs | A batched fetch lists one client's mailboxes |
| Addresses or session ids alongside mailbox ids, anywhere | Same |
| Creation or last-read times on mailboxes and lockers | Created near an invite; read together |
| Exact lease expiry | It is a creation time. Keep a coarse bucket (a day) |
| Serial row ids | Their order is a clock shared with every other table |
| Token issue times against spend times | Use is linked to issue |
| Metrics or traces keyed by mailbox or connection | A log by another name |

And what it cannot avoid keeping: the write-ahead log, replicas and
backups record when rows were written. With no deletes on read (§5.1)
and no stored positions, what they show is when each mailbox was written
to, which is the sender's act, not the reader's. **open**: lease
renewals do write, and a client's renewals must be spread over days for
that reason.

## 10. Tier B: a server that watches

Everything above fails against a live observer at one point: the
batched fetch. What B needs in addition:

- **A relay** between client and server (Oblivious HTTP, or the mixnet
  transport behind the seam `DESIGN.md` §9 lists), so no request shows
  an address.
- **Separate fetches**, one mailbox per request, each through the relay
  as an unrelated request. Long polls through a relay are awkward, so
  this is short polls: slower delivery and more traffic.
- **Jitter** on everything a client does for several mailboxes at once:
  starting up, renewing, fetching after a push. Without it the mailboxes
  are linked by starting together.
- **Cover** for sending, if the writer is to be hidden as well: a put
  through the relay with a token, in place of one vouched for by an
  mailbox key.

A middle setting: fetch in small fixed groups of mailboxes over separate
relayed connections, which bounds what one observed connection gives
away to a handful of rooms. **open**: whether B is wanted at all; it is
several times the work of A and costs battery and latency for good.

## 11. What is still seen

Under tier A, from the server's storage:

- **The shape of each room**: a set of mailboxes written to together, so
  its size, its activity, and (where puts are vouched for by a mailbox
  key) which of them writes. Unlinked to accounts and to other rooms.
- **Per account**: that it exists, its sessions, its cross-signing
  public keys, how many tokens it took, and that it was invited at
  about some time.
- **Device count**, only in rooms of a leaf per device and in the
  device group, and there as "this mailbox set", not "this user".
- **Other servers** see a mailbox's server, as they see an mxid's in
  hadron.
- **Timing and size** of traffic, as in hadron.

Not seen: which account a mailbox belongs to, that two mailboxes are one
user's, a user's devices, who invited whom, who uploaded or fetched a
file.

## 12. Push

A pusher per mailbox would link them by push token. Instead:

- **Handles.** The push gateway has a key. A device seals what a
  gateway needs to push to it (app id, push token, an expiry) to that
  key, with fresh randomness each time: a *handle*. No two are alike,
  nobody but the gateway can open one, and the gateway keeps nothing.
- **A mailbox is given a handle** by each device that reads it, under a
  slot of that device's own, by the mailbox's key. The server holds
  `(mailbox, slot, gateway, handle)`.
- **A send says whether it wakes.** A message does; state, commits,
  control traffic and what keeps devices in step do not. The server
  then gives the gateway the mailbox's handles, a request a mailbox,
  and the gateway pushes a wake-up with no content.
- **The device wakes and fetches** as in §5.3, and decides for itself
  what to show.

**built**: the gateway (a Sygnal fork: `sygnal/axion.py`, a device given
as `{"sealed": …}` in `/notify`, its key at `/_matrix/push/v1/axion_key`),
the server (`mailboxes_wake`, `wake` on `mailboxes_send` and across
federation), and the client (`Photon::set_pusher`). Not built: an app
that takes the wake-up (a notification extension that fetches).

What each party sees:
- The server: which mailboxes have someone to wake, how many slots each
  has (the member's devices that take push), the gateway's address, and
  which writes wake. Nothing of the device.
- The gateway: a push token at the moment of each wake, and tokens woken
  together (the devices of one member). No mailbox, room or server
  beyond the address the request came from.
- The push provider: wake-ups, as with any push.

**open**: the gateway is trusted not to log, as the server is in §9;
the two together can link a device to its mailboxes. The slots show a
member's device count; devices sharing their pushers in the device
group, with one of them writing a padded set, would hide it. A wake is
sent for every waking write, with no coalescing. An invite (which goes
to the account, §6) wakes nobody.

## 13. What it takes

The parts, in an order in which each works without the next. All but
the last need server work (the Synapse fork, behind
`experimental_features.axion_enabled`).

1. Mailboxes carrying room traffic. **built** (`photon/axion.rs`),
   and made by token. As built:
   - The mxid stays in the room as the locator; the mailbox is a field
     of the member event (`io.element.axion.mailbox`: id, server, read
     key, nonce). §5.2's question stays open.
   - The read key is derived from the leaf's signature key and the
     nonce, so every device holding the leaf can read with nothing more
     shared. It changes when the leaf does.
   - A write is vouched for by the sender's own mailbox key (the server
     checks the signature and that the mailbox exists, and keeps
     neither). A member with no mailbox, or on a server without them,
     is sent to-device as in hadron, which shows the pair to both
     servers.
   - A write to another server's mailboxes is kept by the sending
     server until that server has had it (Synapse: the to-device
     outbox), so a partition delays it and does not lose it. The
     receiver may be given it twice; the client takes an event it
     holds already as nothing new. A server writes what arrives
     together in one transaction: the members of a room are written to
     together, so writes one at a time queue behind each other.
   - All of a device's mailboxes are read in one long poll (tier A). A
     device that takes up a mailbox another made starts at its head;
     what it missed is covered by the room's repair.
   - Leases are renewed in their last third, one to a request, by a
     token. A mailbox the server says is gone is not read again, and
     the member event is said again with a new one.
   - Only clients with a shared leaf make or write to mailboxes. Rooms
     of a leaf per device and sequenced rooms are as in hadron (§14
     item 7).
2. Lockers for saved rooms and the device group pointer. **built**: the
   id and write key come from the account data name they replace and
   the key the content is sealed under. For saved rooms and their list
   that is the key the leaf's key gives, so they move when the leaf's
   key does (weekly, and when a device leaves): a device that kept an
   old key finds and writes only the old lockers, which nobody reads
   once the list is saved under a later key and nobody renews. The
   device group pointer, the wrapped key and what admits a device stay
   under the pointer key (all a new device has), where a write is
   checked by signature and a bad one costs a login its shortcut, no
   more. Account data is still read as a fallback, and written
   where the server has no lockers. A device renews the lockers it has
   read or written; one no device of the user touches for thirty days
   lapses, and with it that saved room.
3. Tokens. **built**: RSA blind signatures (RFC 9474, SHA-384, PSS salt
   48), issued sixteen at a time to a logged-in account, spent on
   making a mailbox, a first write to a locker, and renewing either.
   The server takes a token for the week it was issued in and the next;
   the client drops its stock after a week.
4. Invites by token. **built**, as:
   - The inviter claims the KeyPackage as nobody, for a token, and
     leaves the sealed bundle and the Welcome for the invitee the same
     way. They arrive to-device from `@_axion:<inviter's server>`, so
     the invitee's server needs nothing new; who sent them is said only
     by the signature inside. There is no separate invite mailbox.
   - Key queries go the same way (`query`): the inviter's for the
     invitee, the invitee's for the inviter, and a member's for the
     others in a room. One user to a request, so none says who is
     asked about together, and a user whose identity we hold is not
     asked about again (a changed identity reaches us by the room: a
     member under another key, or a device we do not know, is looked
     up then). So the server sees that somebody asked about a user,
     once per asker's device, as it sees that somebody invited them.
   - **built**: the room's traffic to an invitee, by a **reception
     mailbox**. An invitee's leaf is in the tree from the invite, and
     they commit once for it when they first come online, so they must
     hear the room or fork from it (an invitee sent nothing replays
     commits against a room that has moved on, refuses them, and ends
     on an epoch of its own). So each KeyPackage is published with a
     mailbox of its own, made by its owner on their server and signed
     for by the package's own leaf key (U15); the inviter
     copies it into the invite event, the room writes there, and the
     invitee writes to the room vouched for by it. Their join names a
     fresh mailbox, as any member's does. What this costs:
     - The invitee's server knows whose a reception mailbox is (the
       package is the account's), so it sees that an invite of this
       account's is getting traffic, how much and from which servers.
       Not from whom, nor which room. The mailbox the join names can be
       tied to it by the traffic moving over.
     - The fallback package's mailbox serves every invite made with it:
       those rooms' traffic to the invitee is one stream to the server.
     - A token a package (eleven an upload), and a mailbox that is read
       until its package's lifetime ends, used or not.
     - The invite and the Welcome themselves still go by `invite`, to
       the user by name: a device that takes up the mailbox later
       starts where its log is by then.
     Not taken: an invitee who stays out of the tree's business until
     they answer (needs a replayed commit judged by the room as it was
     at that commit, which hadron's `INVARIANTS.md` §1 wants anyway),
     and the room's traffic by `invite` (a token a message).
   - Where the server refuses (no such endpoint, no tokens left) each
     of these is asked as the account, with a warning (not in a room
     reached by mailbox only, §3).
5. The device group off Olm, then device keys off the server. Not
   built.
6. Push handles. **built** (§12), short of an app that takes the
   wake-up.
7. The server's side of §9. Not done: the tables hold what §9 allows,
   but request logs, metrics and row order do not
   (`KNOWN_ISSUES.md`).
8. Tier B, if wanted. Not built.

Also not built: the arbiter still records the account that reports a
commit.

## 14. Open decisions, gathered

1. Tier A or tier B (§1, §10).
2. Whether the mxid appears in the room at all (§5.2).
3. Junk from removed members: change mailbox on every removal, or a
   write key the server can check (§5.1).
4. Retention and lease lengths (§5.1, §8).
5. Whether deactivation by expiry is acceptable (§8).
6. Tokens across federation (§4).
7. Whether rooms of a leaf per device and sequenced rooms are in scope,
   given they show device counts (§3).
