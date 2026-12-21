# MSCxxxx: MLS for photon rooms, with forking commits and an optional homeserver to order them (boson)

A proto-MSC for encrypting a photon room with one MLS group. A *photon
room* (`docs/photon/MSC.md`) is a Matrix room that exists only on its
members' clients: its events travel as to-device messages and no server
holds the room. This document specifies the wire format, how members
process MLS commits when two commits can be made at once, the protocol of
the server that orders commits, and how room state is tied to that order.
It does not specify the rooms themselves (photon does) or how a device
joins when no member is online (`docs/hadron/MSC.md`, called *Hadron*
below). The reasons for the design, and how the SDK implements it, are in
[`DESIGN.md`](DESIGN.md). Everything here is implemented except what is
marked *proposed*.

[MLS (RFC 9420)](https://datatracker.ietf.org/doc/rfc9420/) changes a
group's membership and keys by *commits*. Each commit starts a new
*epoch* (one version of the group's keys), and MLS requires a strict
order: every commit is built on the current epoch, and when two members
commit at once a Delivery Service picks one winner. A photon room has no
server-side room that could be that service.

Boson instead lets commits fork and may have a homeserver order them,
without its being able to refuse them:

- The group is *decentralised MLS* (DMLS, see *Dependencies*): two
  commits built on the same epoch each start an epoch, members keep both,
  and a later commit closes the fork.
- The room's creator may name one homeserver, the *arbiter*. A member
  reports each commit to the arbiter before sending it. The arbiter signs
  a receipt, a *ruling*, saying the commit is the Nth it has heard of in
  the room. The commit carries its ruling into the room, and a fork is
  closed on the branch the arbiter heard of first.

The arbiter never joins the group, never sees a commit or the room's
state, and cannot tell a valid commit from an invalid one. Every member
validates every commit itself, so whatever order the arbiter gives is
safe to follow. This is the trust model of ERA (Dougal, *ERA:
Epoch-Resolved Arbitration for Duelling Admins in Group Management
CRDTs*, PaPoC '26, arXiv:2601.22963): one server trusted for ordering
only, whose dishonesty members can detect.

## Proposal

### Terms

- **Leaf**: a member's entry in the MLS group's tree. Here each leaf is
  one device. Its *credential* names the device (§2).
- **KeyPackage**: the MLS object a device publishes so that others can
  add it to a group. **Welcome**: the MLS message that gives an added
  device the group's state.
- **Eligible device**: a device of a user who is joined or invited in
  the room's state and, by default, cross-signed by that user (§2).
- **Bound**: a leaf is bound to a device when its credential passes the
  check of §2 for that device.
- **Epoch id**, **epoch name**: the two identifiers of an epoch (§1).
- **Held epoch**: an epoch whose MLS group state the device stores.
- **Extremity**: a held epoch that no commit the device has accepted
  builds on or closes. A device with more than one extremity sees a
  **fork**; each extremity is the tip of a **branch**.
- **Refused commit**, **tainted epoch**: a commit that fails the checks
  of §4, and the epoch it starts.
- **Reconcile**: compare the group's leaves with the room's eligible
  devices and commit the difference (§5.2).
- **State heads**: the `prev_state_events` of an event, the latest state
  events its sender had seen (MSC4242 state links).
- **Seal**: the state heads that the winning epoch's commit recorded
  (§7).
- **Repair**: photon's mechanism for fetching events a device is missing
  from another member.

### 1. Epoch identity

An epoch has two identifiers.

Its **epoch id** is an MLS exporter secret,

```
epoch_id = MLS-Exporter("DMLS epoch ID", "", Hash.length)
```

which every member computes from the epoch's key schedule. Two members
hold the same epoch id if and only if they hold the same group state. The
epoch id keys the stored group state and routes messages on the wire.

Its **epoch name** is what the arbiter is told: the SHA-256 of the
TLS-serialised MLS commit message that started the epoch. The first epoch
(genesis) is named by the room's name to the arbiter instead, a hash of
the room id (§5.1), so the arbiter is never shown the room id. A member
learns a commit's hash on receiving it, whether or not it can merge it,
so it can tell the arbiter about a commit it refused (§5.4). The epoch
id cannot serve here because only a member who merges the commit can
derive it, and the commit's event id cannot because the event contains
the ruling, which names the commit.

Epoch ids, epoch names and ruling names (§5.1) are written in unpadded
standard base64.

Each device sees epochs as a directed graph: a commit is an edge from the
epoch it is built on to the epoch it starts, and a commit that closes a
fork has several parents. Devices do not exchange or agree on this graph.
What the rules below keep in agreement is the set of extremities.

### 2. The wire

The identifiers use the name `fermion`.

| Event | Where | Content |
|---|---|---|
| `org.matrix.experimental.fermion.v1.encrypted` | plain to-device | `{epoch, message, ruling?}`: an MLS application message encrypted in `epoch` (the epoch id), with the group id and epoch number removed from its header. It names no room: a receiver finds the room by the epoch id. It carries a photon event or ephemeral payload. `ruling` appears only in a sequenced room (§5.8). |
| `org.matrix.experimental.fermion.v1.commit` | room event (a photon event), sent as an application message of the epoch it is built on, also to the users it removes | `{epoch, commit, packed?, base, resolves?, ruling?}`: `epoch` is the MLS epoch number the commit starts; `commit` is the TLS-serialised `MLSMessage` carrying the commit (a public message); `base` is the epoch id it is built on; `resolves` lists the other epoch ids it closes; `ruling` is the arbiter's signed receipt (§5.1), absent if the committer could not reach the arbiter. A commit over 24 KiB travels in `packed` instead, with `commit` empty: `{"deflated": <base64>}` (raw DEFLATE) if the deflated bytes are at most 24 KiB, else `{"file": <EncryptedFile>}`, an encrypted upload of the deflated bytes. A receiver inflates at most 64 MiB. |
| `org.matrix.experimental.fermion.v1.welcome` | Olm-encrypted to-device, to the added device | `{room_id, payload}`. `payload` is packed like a commit's `packed` and holds `{welcome, commit, history, history_cut, ruling?}`: the MLS Welcome, the commit event that added the device, the commit's ancestors that the device's user may read (latest first), whether that list was cut short, and in a sequenced room the commit's ruling (§5.8). |
| `org.matrix.experimental.fermion.v1.arbiter` | photon state event (encrypted like any room event, so no server sees it), state key `""`, sent by the creator when the room is created | `{server_name, vanilla_mls?}`: the homeserver that is the room's arbiter, and whether the room is sequenced (§5.8, default false). Members honour it only if the room's creator sent it. |
| KeyPackages | one-time keys, algorithm `org.matrix.experimental.fermion.v1.key_package`, with `.xwing` appended for the X-Wing ciphersuite | shaped like `signed_curve25519` keys; a last-resort KeyPackage is published as the fallback key |

A client uses one ciphersuite,
`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` or
`MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, and refuses a KeyPackage
of the other. Each ciphersuite's KeyPackages are published under their
own algorithm name, so a client never claims one it cannot use
(`docs/hadron/MSC.md` §1).

`base` tells a receiver which held epoch to apply the commit to.
`resolves` is the sender's claim about which other extremities the commit
closes: the other branches of a fork, and the epochs of commits the
sender refused (§5.4). Servers can see both, so they can observe the
shape of the epoch graph but not membership or content.

The MLS group id is the room id. Commits are MLS public messages.
Welcomes carry the ratchet tree. The plaintext of an application message
is `{"type", "content"}`, the to-device event it stands for.

**Credentials.** A leaf's credential is
`{user_id, device_id, key, signatures}`. `key` is the leaf's MLS
signature key, and the device's Ed25519 device key signs the canonical
JSON of `{user_id, device_id, key}`. (Hadron adds fields,
`docs/hadron/MSC.md` §2; a receiver ignores fields it does not know.) A
receiver accepts a leaf only if the credential names a device of a joined
or invited user, the device's signature verifies, and the device is
cross-signed by its user. The cross-signing requirement is a client
setting, on by default; a client SHOULD NOT turn it off, since without it
a homeserver can add a device. The sender of a commit event must be the
user named by the credential that signed the commit.

A receiver that cannot see a joined member's device list (for example
because that member's server is unreachable) cannot check that member's
leaves. It accepts them from a Welcome or commit whose own signer it has
checked, since that signer checked them when it added them. When the
device list arrives, the next reconcile removes any leaf that fails the
check. This exception never applies to an invited user's leaves, to the
signer of a commit or Welcome, or to the sender of an event.

### 3. Receiver state and processing

Per room, a device keeps:

- the MLS group state of each held epoch, keyed by epoch id;
- its extremities: the *current epoch* (the one it sends in) and any
  others;
- the *past*: epochs that stopped being extremities, and when. Their
  group state is kept for an hour so late messages can be read, then
  deleted (§6);
- for each recent epoch, who authored the commit that started it, that
  commit's event id, and the epoch's name;
- the event ids of the last 256 commits it applied, and the last 16
  commits it refused (event id, epoch name, sender, the epoch the commit
  would have started, and when);
- the last 256 rulings it verified (§5.1).

Rules:

- **Application message in epoch E**: decrypt with the group state of E.
  Messages from every branch of a fork stay readable. A message for an
  epoch the device does not hold is kept (up to 1,024 across all rooms,
  since such a message names no room) and retried after every merge: its
  commit or Welcome has not arrived yet.
- **Commit based on the current epoch**: process it, validate it (§4),
  and merge it. The extremities lose `base` and everything in `resolves`
  and gain the new epoch.
- **Commit based on another held epoch** (another extremity, or a past
  epoch): load that epoch's group state and process, validate and merge
  the commit there. The new epoch becomes an extremity. It becomes the
  current epoch only if `resolves` names the current epoch. Both branches
  stay in use until a commit closes the fork.
- **Commit based on a tainted epoch** (§4): process and merge it there.
  The epoch it starts is tainted too and the commit counts as refused,
  unless the commit *mends* the branch: it passes §4, and every leaf left
  in the group after it is bound to an eligible device, with no two
  leaves bound to the same device. A commit that mends is treated as a
  commit based on any other held epoch, so members who refused the branch
  and members who accepted it end up on the same epoch again. A branch
  can be mended only if each refusal on it was for a reason that depends
  on the room state the receiver held at the time (the signer was not an
  eligible device, an added leaf was not bound to one, or a removed leaf
  was), since members may have judged those differently. A branch refused
  for any other reason (for example a proposal §4 does not allow, or a
  seal that does not build on its base's) is never mended. A branch that
  removed an eligible device's leaf is mended only by a commit after
  which that device has a leaf again (in Hadron, under the key the
  room's state has for it). Otherwise a second commit built on a refused
  one would stand with the refused change still in it.
- **Commit whose event is soft-failed** (its sender was kicked before it
  arrived): treat it as refused and merge it into a tainted epoch. A
  member who had not yet heard of the kick may have accepted it and built
  on it.
- **Commit based on an epoch not held**: leave the event in the room. It
  is retried after every merge, in case its base arrives. A commit that
  was merged, as an extremity or as tainted, is not retried.
- **Entries of `resolves` that name an epoch not held** remove nothing,
  so a peer cannot make a device drop an extremity it is using. The
  device remembers them (256 per room): if that epoch's commit arrives
  later, the epoch goes straight to the past and is never an extremity. A
  commit that resolves every extremity a device holds moves the device to
  the new epoch. *Proposed*: a limit on the length of `resolves`; there
  is none.
- **Duplicates**: a device may receive the same commit several times
  (live, by repair, inside a Welcome). It applies each commit event once,
  by event id.
- **Order**: a commit event is applied only once the room has accepted
  it, so after every event it cites. To make that safe, a sender encrypts
  each event under the epoch it was built in and never starts a new epoch
  between building an event and encrypting it. Receivers can then read
  all of a commit's parents under epochs they hold before the commit.

**Fetching missing commits.** Commits are room events, so photon's
repair (its MSC, *Repair*) carries them: a device fetches a commit whose
parents are missing from its sender with `get_missing`, and photon's
periodic `heads` announcement finds commits that nothing cites yet. The
announcement also lists the announcer's extremities as
`epochs: [{epoch, commit}]`: the epoch id and the event id of the commit
that started it (absent for genesis, or for an epoch the announcer
entered by a Welcome). A receiver that does not hold an announced epoch
fetches the commit if it lacks the event. If it has the event, the two
devices' groups have diverged (the receiver refused the commit or could
not apply it), and only a commit that closes the fork, or a new Welcome,
fixes that. Messages for an epoch not held wait for its commit and are
never fetched.

**Forks are closed only by commits.** A receiver never picks a winner
among its extremities and drops the rest on its own. If it did, it would
drop a branch other members still use, with nothing to bring them
across.

### 4. Validating a commit

Every path by which a commit enters local state runs the same checks,
after staging the commit and before merging it:

- the commit is signed by a leaf whose credential names the event's
  sender and is bound to an eligible device, and the event is not
  soft-failed;
- if the commit replaces the committer's leaf, the new leaf is bound to
  the same device as the old one;
- every added leaf is bound to an eligible device (per the receiver's
  resolved room state), and that device is not already in the group;
- no removed leaf is one that is bound to an eligible device and whose
  user is also joined or invited in the state at the commit event's own
  `prev_state_events` (the state its committer saw). A removal that the
  committer's state justified is accepted even where the receiver's
  state does not justify it; a device removed wrongly this way is added
  back by the next reconcile;
- the commit carries no proposal other than Add, Remove, and the one
  that sets the seal: a GroupContextExtensions proposal that sets
  extension `0xf5ea` to the commit event's `prev_state_events` and
  changes nothing else (§7). Every member's commit must carry it. (Hadron
  also allows ExternalInit, `docs/hadron/MSC.md` §3.);
- the seal it sets builds on the seal of its base epoch: every event in
  the base epoch's seal is one of the new seal's events or their
  state-DAG ancestors.

"Room state" here is photon's: the client's own resolution of the events
it holds. Because a commit is applied only after the events it cites, the
membership event it reacts to is already in that state when the commit is
checked.

A commit that fails is **refused**. The device records the refusal (§3)
and leaves its extremities unchanged, but still merges the commit, into
a **tainted** epoch. The device holds a tainted epoch so that it can read
messages sent under it and process commits built on it, but never sends
in it, never builds a commit on it, and never counts it as an extremity.
It deletes a tainted epoch on the schedule of §6. It ignores a refused
commit's `resolves`. (A sequenced room handles a refused commit
differently, §5.8.)

A refused commit is judged once. It stays refused even if the receiver's
state later catches up (*Potential issues*, 1). Only a commit that could
not be staged at all is retried.

**Welcomes** are checked the same way. The Welcome's group id must be the
room's. Every leaf of its tree must pass the leaf check of §2. The leaf
that signed its GroupInfo must be bound to the device that sent the
Welcome over Olm, which must be an eligible device in the room as the
joiner's copy of it describes. The commit event inside the Welcome must
be from the signer's user.

### 5. The arbiter

#### 5.1 Reports and rulings

The arbiter is the homeserver named in the arbiter event (§2). The event
is optional: a room without one has no arbiter and closes forks as in
§5.5. (A sequenced room, §5.8, always has one.)

A member reports every commit it makes to its own homeserver, before
sending it:

```
POST /_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits
{"arbiter": "creator.example", "base": "<c1>", "epoch": "<c2>", "resolves": ["<c1b>"]}
```

`{roomId}` is the room's name to the arbiter:
`!<urlsafe base64 of SHA-256("org.matrix.experimental.hadron.arbiter_room" ‖ room id)>:arbiter.invalid`.
Every member derives the same value and no server learns the room id from
it. `base`, `epoch` and `resolves` are epoch names (§1): the epoch the
commit is built on, the epoch it starts, and the epochs it closes. If the
member's homeserver is the arbiter it answers itself. Otherwise it relays
the report over federation
(`PUT /_matrix/federation/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits`).

The arbiter signs a ruling for every commit reported and replies
`{ruling}`. It keeps the room's last 64 rulings. A commit reported again
gets the ruling it already has while that ruling is among the 64; after
that it gets a second ruling at a new index (*Potential issues*, 8).

A ruling is a signed JSON object
`{room_id, index, canonical, base, prev?, ts, signatures}`, signed with
the arbiter's federation signing key:

- `room_id` is the room's name to the arbiter;
- `index` counts the room's rulings from 0, in the order the arbiter
  heard of the commits;
- `canonical` is the name of the epoch the commit starts, and `base` the
  name of the epoch it was reported as built on;
- `prev` is the **name** of the previous ruling, absent at index 0. A
  ruling's name is the SHA-256 of its canonical JSON, with `unsigned`
  and every signature except the arbiter's removed first, so that
  whoever relays a ruling cannot change its name.

A room's rulings therefore form one hash chain: the arbiter's log of the
commits it was told of, in order.

A commit's event carries its ruling (§2), so every member who receives
the commit has it, and a commit without one is known to have been made
without reaching the arbiter. A member verifies every ruling it receives
(§5.3) and drops one that is for another room or has no valid signature
by the arbiter. It gets the arbiter's keys from
`GET /_matrix/key/v2/query/{serverName}` on its own homeserver and
accepts only key objects the arbiter signed itself. (If that returns
nothing, it reads `GET /_matrix/key/v2/server`, which serves the case
where the arbiter is the member's own homeserver.) It caches the keys
until their `valid_until_ts` and fetches them again when a signature
fails to verify, which covers a key rotated early. Keys listed under
`old_verify_keys` verify rulings signed before a rotation. If the member
cannot fetch the keys it drops the ruling and tries again the next time
it sees one.

A member that receives a commit with no ruling reports it, as its author
would have. The arbiter gives the same ruling to everyone who reports the
same commit (within the 64 it keeps), so the commit is ordered late
rather than never. If the arbiter declines to rule a commit, every member
that holds the commit sees that (*Security considerations*).

#### 5.2 Who commits, and when

Every member reconciles whenever the room changes: it compares the
group's leaves with the room's eligible devices. If they differ, the
member with the lowest leaf index commits at once. Each other member
waits its rank (the number of leaves below its own) times the commit
delay (`commit_delay_ms`, default 10 s) and commits only if the
difference is still there. The usual result is one commit per change.

A member that holds a fork closes it (§5.3) if it authored the commit
that started the fork's lowest extremity, comparing epoch ids as bytes.
It does so at once, and the same commit carries any membership difference
too. Every other member closes the fork itself after its rank plus one
delays, in case that author is gone. A member whose fork-closing commits
keep crossing other members' doubles its delay each time, up to 64 times
the delay.

Before building a commit, the member asks the arbiter for the room's
latest rulings
(`GET /_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits?arbiter=…`,
relayed over federation like a report; the arbiter returns the latest
eight). If a ruling newer than any the member holds names a commit the
member does not hold, that commit is on its way and committing now would
fork it, so the member waits one commit delay and looks again. It waits
at most once per commit that arrives: only a commit arriving (from
anyone) allows another wait. An arbiter that names commits nobody made
therefore costs one delay per real commit and cannot stall a committer.
The member does not verify this answer; the worst a false answer does is
cost that delay.

The member then builds the commit, reports it, sends it with the ruling
in the event, and merges it. If it cannot reach the arbiter it commits
without a ruling. Commits built at the same time still fork (§3); the
arbiter's order decides how the fork is closed.

#### 5.3 Closing a fork on the earliest ruling

For each extremity, take the commits on its branch since the point where
the branches diverged, and find the lowest `index` among their rulings.
The fork's **winner** is the extremity whose branch has the lowest such
index. A branch with no ruling loses to any branch with one. Among
branches still tied, the extremity with the lowest epoch id (compared as
bytes) wins, as without an arbiter (§5.5). (Hadron inserts one more
tie-break before the epoch id, `docs/hadron/MSC.md` §2.2.)

The comparison is over the whole branch, not just its last commit, so a
commit built on an old epoch cannot beat a branch whose commits were
ruled before it, however late it is reported. Nothing a sender controls
decides the order.

The member that closes the fork (§5.2) builds a commit on the winner
that changes no membership and lists the other extremities in
`resolves`. Every member picks the winner the same way over the
extremities it holds. A fork-closing commit from a member that held
fewer extremities is itself an extremity to compare, and the commit the
arbiter heard of first wins again, so the room converges. Whatever the
losing branches changed is redone on the winning one by the next
reconcile. That includes adding back a device that joined on a losing
branch, which receives a new Welcome.

A member that holds a fork and receives a commit with a ruling it had
not seen reconciles again, in case it should now close the fork.

Rulings are ordered by `index` only. Who relayed a ruling, and where the
commit that carries it sits in the room, mean nothing. A verified ruling
that contradicts one already held is an **equivocation**: it has an
index already held but names another commit, or its `prev` is not the
name of the ruling held at the previous index, or the ruling held at the
next index does not name it. A member that sees an equivocation ignores
all of the room's rulings from then on and closes forks as in §5.5.

#### 5.4 Refused commits

The arbiter rules commits that members go on to refuse (§4), because it
cannot check them. A refused commit's epoch is tainted and never an
extremity, so its ruling plays no part in any fork.

Members close a refused branch explicitly. A member's next commit lists
in `resolves` the epochs of the commits it refused at least one commit
delay ago. A member that holds one of those epochs as an extremity (the
refused commit's author, or a member whose state accepted it) then moves
to the new commit by the ordinary rule of §3. Because a commit built on
a refused one is refused in turn unless it mends the branch (§3), one
commit closes a refused branch of any length.

The delay gives a commit that could not be staged yet time to arrive
before it is closed. It does not rescue a commit that was staged and
refused because the receiver's state was behind (for example a commit
that removes a kicked user, applied before the kick event); see
*Potential issues*, 1.

#### 5.5 Without the arbiter

When members cannot reach the arbiter, or the room has none, forks are
closed by epoch id alone: the author of the lowest extremity builds a
commit on that extremity that lists the others in `resolves` and changes
no membership. Members who were in the group before the fork hold every
branch, because they applied each of the forking commits on the epoch it
was built on, so they can apply this commit whichever extremity it
picks. That holds while they still have the epoch the fork started from
(§6): members who each committed on it and deleted it before receiving
the other's commit cannot apply that commit, and the fork stays open
(*Potential issues*, 4). Two members closing the same fork at once fork again, and the
next such commit closes the smaller fork.

When the arbiter is reachable again, the next commit gets a ruling like
any other. A commit made without the arbiter is reported by whoever
receives it (§5.1). It is ordered as of that report, and so loses any
fork to a branch ruled before it (§5.3).

#### 5.6 What the arbiter can and cannot do

The arbiter does not know who is in the room and asks for no proof of
membership, because a ruling grants nothing. It rules a report from a
non-member, from a kicked device, or for a commit that was never sent
like any other. If such a commit exists, every member refuses it (photon
soft-fails an event from a user who is not joined, and §4 refuses a
commit signed by a device that is not eligible) or cannot stage it, so
nobody builds on it. A commit nobody holds plays no part in anyone's
fork. Nothing the arbiter says can block the room, because members build
only on commits they hold and accepted.

What the arbiter can do is choose the order (§5.3). What it learns is the
epoch names in each report (`base`, `epoch` and `resolves`, which
together show the shape of the epoch graph), which server and user sent
each report, and when. The servers that relay reports learn the same.

#### 5.7 Changing the arbiter, and having several (proposed)

*Proposed.* Nothing in this section is implemented.

The arbiter event names a list of servers, `{"servers": [..]}`
(`server_name` stays as its first entry for older clients), and the
room's initial power levels put the event at the creator's level, so only
an admin changes it. Changing it is a state event like any other under
§7: it counts while the sealed state authorises its sender, and the
admin commits at once to seal it. Rotation needs nothing else; what has
to change is how rulings are counted.

**Which rulings count.** A commit's *electorate* is the server list in
the arbiter event of the state its `prev_state_events` resolve to (the
state it seals, §7). A committer reports to every server in its
electorate in parallel. It sends the commit once a majority has answered
or a short timeout has passed, with every ruling it got (`rulings` in the
commit content; `ruling` stays as the first for older clients). A member
that receives a commit lacking a ruling from one of its electorate
reports it there (§5.1). A ruling counts for a branch only if its signer
is in the electorate of the first commit on that branch, and each server
has its own chain of rulings. So the commit that carries a new arbiter
event is scored by the new servers, and the old arbiter has no say over
its own replacement. Members already resolve the state each commit
seals, so they can compute every electorate without a round trip.

**Who wins a fork.** Take the union of the electorates of the fork's
branches. For each server in it, find the branch that server heard of
first, by the lowest ruling index on the branch as in §5.3; a branch
without that server's ruling loses to one with it. The winner is the
branch that wins under the most servers. A tie, including every branch
winning under none, goes to the lowest epoch id as in §5.3. With one
server throughout this is exactly §5.3, so rooms that keep one arbiter
are unaffected.

**What it gives.** An admin replaces an arbiter that withholds rulings
(*Security considerations*) with a state event and one commit, which the
old arbiter cannot block. With three servers, one that withholds rulings
or is down is outvoted by the other two. With two down, branches tie and
the epoch id decides, so the room behaves as in §5.5 rather than
stopping. Two admins rotating to different servers at once produce two
branches, each scored by its own server; the tie goes to the epoch id,
and state resolution picks between the two arbiter events by power level
as for any conflicting state. A colluding majority of servers can still
choose among honest commits made at the same time, as a single arbiter
can. No number of them can forge a commit, read one, or change
membership (§5.6).

**Costs.** One report per server per commit, one ruling per server in
the commit event (about 300 bytes each), and one state resolution per
applied commit to find its electorate, which the receiver stores with
the epoch. A server named for the first time starts its chain at index
0. The arbiter server itself needs no change: it already keeps one chain
per room and needs no knowledge of the other servers.

#### 5.8 Sequenced rooms: the arbiter keeps an encrypted log

A room created with `vanilla_mls: true` in its arbiter event is
*sequenced*: it never forks, so a client that holds a single epoch can be
a member. (Such a client is still not an unmodified RFC 9420 client: the
message format of §2 and the key schedule of §6 are this document's.)
The arbiter keeps a log of the room's commits in encrypted form, which it
cannot read. Members apply the log in order, and every member reaches
the same decision on every entry.

The wire:

- A report carries `vanilla_mls: true` and `commit`: the base64 of the
  commit exactly as it will be sent to the room, that is the `message`
  value of the `…fermion.v1.encrypted` to-device content (§2) that
  carries the commit event, encrypted under the epoch the commit is
  built on. `epoch` is the SHA-256 of those bytes, which the arbiter
  checks. The ruling's `canonical` is therefore the hash of the
  ciphertext, and that hash is the name of the epoch the commit starts.
  The arbiter accepts a report only if its `base` is the room's name to
  the arbiter (genesis) or the name of an entry the log still holds.
  Otherwise it issues no ruling and replies `{tip}`, the name of the
  last entry. A `commit` over 256 KiB gets `413 M_TOO_LARGE`, and an
  `epoch` that is not the hash of `commit` gets `400 M_INVALID_PARAM`.
  The arbiter keeps each entry's ciphertext for seven days.
- The ruling travels beside the ciphertext, not inside the commit event:
  in `ruling` of the to-device content, and in `ruling` of the Welcome
  payload for the commit that added the joiner. A receiver ignores a
  `ruling` whose `canonical` is not the hash of the `message` beside it.
- `GET …/commits?arbiter=…&since=N` returns `{rulings, commits}`: the
  log's rulings with index greater than `N`, oldest first, at most 64,
  and the ciphertexts the log still holds for them, keyed by
  `canonical`. `since=-1` reads from the start. Without `since` it
  returns the latest eight rulings with their ciphertexts.

The client:

- **Order.** A member tracks the index of the last log entry it
  processed. It does not apply a commit that arrives from the room with
  a ruling index beyond the next one. Instead it reads the log from its
  own index and processes each entry in turn: it decrypts the entry
  under its current epoch and applies it, or skips it for good if it
  does not decrypt, is not a commit, or does not apply. It does not
  apply an entry whose ruling's `base` is not the name of its current
  epoch. An entry whose ruling fails to verify stops the read. The
  decision on an entry depends only on that entry and the ones before
  it, so every member skips and applies the same entries. A member that
  holds a logged commit it cannot apply yet (its event is waiting for
  earlier events) makes no commit until it can.
- **The committer.** It reads the log before building. It sends nothing
  without a ruling: if the arbiter refuses the report or cannot be
  reached, the committer discards its commit and tries again after a
  delay. If the ruling's index is beyond the next one it expected, it
  first reads the entries in between. If one of them moved its epoch, it
  discards its commit (but records the ruling, so later reads pass it).
  Otherwise it merges and sends.
- **Refused commits are followed.** A commit that applies but fails §4
  is merged as the current epoch, not held as tainted. The outcome of §4
  depends on device lists that members may not see alike at that
  moment, and in a sequenced room members who decided differently would
  be in different groups for good. Leaves that such a commit added are
  *unaccepted*: members drop application messages from them, and the
  next reconcile removes them (a reconcile removes any leaf not bound to
  an eligible device) and adds back any eligible device the commit
  removed. This limits the damage to one round of commits, except for a
  ruled commit that removes every other leaf, which leaves nobody to
  undo it.
- **A second Welcome** makes the joiner start over from it. (In a room
  that is not sequenced, the epoch of a second Welcome becomes another
  extremity, or the Welcome is dropped if the device holds that epoch or
  knows the room has moved past it.)

What a member can do to the log: an entry that is not a valid commit is
skipped by everyone and costs the arbiter storage. A commit built on an
epoch the room has left is logged and skipped by everyone else; an
author that merged it anyway is left alone on its epoch. An entry with
no commit behind it cannot exist, since the arbiter stores what it
rules. Compared with other rooms, the arbiter additionally learns the
size of each commit's ciphertext, which it holds for the seven days.

The cost is that of any Delivery Service: without the arbiter nobody can
commit. Members cut off from it keep sending in their current epoch but
cannot add or remove anyone or rotate keys until it is back. To keep
that safe, **membership is frozen** while the arbiter is unreachable: a
client checks that the arbiter answers before sending a membership
event, and fails the change if it does not. A kick is therefore never
shown as done while the kicked device can still read the room. As a
second safeguard for the time between a kick and its commit, a member
whose group still has a leaf of a user the room's state has removed
sends nothing until the commit arrives.

A member that is further behind than the log's seven days cannot catch
up: it reads past the entries whose ciphertext is gone and stays behind.
*Proposed*: it asks to be removed and re-added.

With `vanilla_mls` unset none of this applies: the extra fields are
absent and the arbiter keeps no log.

### 6. Forward secrecy with several held epochs

MLS deletes an epoch's secrets as soon as the next epoch starts. Holding
several epochs weakens that. The MLS library (`DESIGN.md` §7) limits the
loss in two ways:

- **Between epochs.** The `init_secret` that links one epoch to the next
  is derived through a puncturable PRF (a keyed function whose key can
  be updated so that a chosen output can no longer be derived). Deriving
  a child epoch updates the parent's key in this way. The held parent
  can still decrypt its own messages and process other commits built on
  it, but can no longer derive that child's secrets.
- **Within an epoch.** Each sender's message keys, used or skipped, are
  kept for an hour (the library's default is to keep none). That covers
  messages replayed after a federation outage, and it means a ciphertext
  replayed within the hour decrypts again. On entering an epoch (by
  creating the group, by a Welcome, or by a merge) the member derives
  each sender's starting key and then deletes the epoch's secret tree,
  including its root. The stored state of an epoch then yields only the
  keys each sender has reached and the skipped keys still within their
  hour, never the rest of the epoch's keys.

A device deletes an epoch's group state an hour after the epoch stopped
being an extremity (or, for a tainted epoch, an hour after it was
merged). The hour is measured on the local clock and does not wait for
any other member. Messages for a deleted epoch cannot be decrypted. The
same step deletes the HPKE key pairs left by that epoch's commits: a
member keeps only its own leaf key at each epoch it still holds, and a
KeyPackage's private keys until a Welcome uses them.

Post-compromise security is as in MLS: every commit replaces the
committer's leaf keys. A commit that closes a fork does not carry over
newer leaf keys from the losing branches; the next reconcile's commit
replaces them.

### 7. Room state is sealed to the commit order

Room state is Matrix state events, carried as application messages and
resolved by every client with state resolution v2 over MSC4242 state
links. Who is in the group, and who may change it, is room state, so
every member of an epoch must read the same state for it. The **seal**
ties state events to the commit order.

The seal is the `prev_state_events` of the commit event that started the
winning epoch (§5.3). That commit also writes it into the MLS group
context (§4), and members read it from there. The *sealed state* is the
resolved state at those events. A state event **counts** under a seal if
any of these holds:

- it is one of the seal's events or their state-DAG ancestors (the
  committer had seen it);
- one of its own `prev_state_events` is in the seal or descends from it
  (it was written on top of the sealed state);
- it passes the auth rules against the sealed state (its sender is
  still allowed to send it there). This admits what a member wrote
  while cut off that the winning committer never saw, provided the
  winning side did not change that member's rights. State resolution
  then merges it like any concurrent event.

Any other state event is **void**. A void event is kept so that events
citing it remain valid, is soft-failed, is not part of the resolved
state, and is never cited as a state head by the member's own events. A
user's own membership events (their join or leave) are never void: a
join needs a valid invite and a leave only gives up access, and a joiner
whose join was void would see itself as still invited.

A device decides whether a state event counts when the event arrives,
against the current seal. When the winner changes (a commit arrives, a
fork closes, a ruling arrives) the seal changes with it, and the device
works out again which state events count. If any answer changed, it
rebuilds the room from its events under the new seal and shows the
resulting state. Whether an event counts depends only on the room's
events, the epochs and the rulings, never on arrival order, so members
who briefly disagree converge once they hold the same data.

An event that fails the auth rules against the state before it, and has
a soft-failed state event among its state-DAG ancestors, is soft-failed
rather than rejected. Such an event may have failed only because of what
a seal made void (for example a join whose invite is void). Rejecting it
would reject its descendants on some members and not on others,
depending on whether the seal moved before or after it arrived.

Two rules bring in state that is void but legitimate:

- A member that has sent a power-levels or arbiter event which still
  counts and which the seal's committer had not seen commits at once (a
  commit that only replaces its own leaf keys, if it has nothing else to
  commit), so that the next seal covers it. The author of a membership
  change already commits for it. Other state (name, topic and so on) is
  not sealed.
- A member whose state event a seal made void sends it again on top of
  the sealed state, unless someone else has changed the same state key
  since.

What ends up void and legitimate is a change whose sender relied on a
right the seal's committer had not seen: for example a promotion and the
promoted member's first action, both made while a commit was in flight.
Such a change is void for one round trip and then applies again.

## Potential issues

1. **A member can force extra commits until it is kicked.** The arbiter
   cannot tell a valid commit from a refused one, so a member who keeps
   making refused commits, or keeps forking valid ones, makes the group
   spend an epoch closing each. After a kick every member refuses its
   commits (§4), and one commit closes a refused branch of any length
   (§5.4). It can still make the arbiter issue rulings, which cost only
   the arbiter. Separately, a member whose state is behind (its view of
   device lists, say) refuses a valid commit for good (§4). The
   committer is then moved onto the commit that closes the branch, and
   the next reconcile redoes its change.
2. **Adds are checked against the receiver's current state**, not the
   state where the commit was made. That state includes events from
   other branches, so a kick on one branch can cause an add that was
   valid where it was made to be refused, for good on that receiver (1).
   Removals are also checked against the state the committer saw (§4).
3. **Storage** grows with the number of extremities and the epochs past
   or tainted within the last hour. Deleting old key pairs (§6) loads
   every held epoch's group state.
4. **A re-added device starts over** from its Welcome and cannot read
   messages that slower members encrypted under epochs it held before.
   Keeping its old epochs across the new Welcome would fix that. The
   events still reach it by repair. Being added again is also the only
   way back for members on two sides of a split who each committed and
   then deleted the epoch they shared (§6) before the other's commit
   arrived: neither can apply the other's commits, and nothing in this
   proposal re-adds them. *Proposed*: such a member asks to be added
   again, as in a sequenced room (§5.8).
5. **A change of seal can rebuild the room** from every event the device
   holds (§7): a walk of all state events and a fresh check of every
   event. This happens only when the new seal changes whether some state
   event counts. Recomputing from the earliest affected event would be
   cheaper.
6. **A void state change costs a round trip** (§7): it is shown,
   reverted, sent again and shown again. Only a change the sealed state
   does not authorise is void, so this takes a change in the sender's
   rights at the same time as the event.
7. **A room without an arbiter has a weaker order.** Forks close by
   epoch id (§5.5) and the seal follows, but a committer can try many
   commits to get a low epoch id, and so choose the order.
8. **The arbiter keeps 64 rulings per room.** A commit reported again
   after 64 others gets a second ruling at a later index. That is not an
   equivocation (§5.3), but members holding different rulings for one
   commit can rank its branch differently. The arbiter should keep every
   ruling it may still be asked for.
9. **One arbiter for the life of the room** (§5.7 is only proposed). An
   arbiter that withholds rulings or has gone away is visible to the
   room but cannot be replaced. In a sequenced room (§5.8) an arbiter
   that has gone away also stops every commit.

## Alternatives

- **RFC 9420 unchanged, with the homeserver as Delivery Service.** This
  needs a server-side room in which to order commits and a server that
  picks winners. Photon rooms have neither, and every room would pay
  §5.8's cost (no commits without the server).
- **An arbiter that validates commits** and refuses invalid ones. It
  would need the room's state, which photon keeps from servers.
- **No arbiter.** This is §5.5 for every room, and is what a room gets
  if its creator names none. The order is then by epoch id, which a
  committer can influence (*Potential issues*, 7).
- **Several arbiters from the start.** This is §5.7, proposed.

## Security considerations

- **The arbiter is trusted for ordering only** (§5.6). It cannot add or
  remove anyone, because every member runs §4, and it cannot read
  anything. If it equivocates (§5.3), any member holding both rulings
  can see it, and the two signed rulings are proof to show the server's
  operator. Because every ruling travels in the commit it names, an
  arbiter that shows two members different histories has to keep two
  chains apart for good: the first ruling of either chain to reach a
  member who holds the other chain's previous ruling exposes it. What an
  arbiter can do without being detected is choose which of several
  commits made at the same time it rules first. That decides forks no
  more than a misbehaving member's forking would, and the rulings record
  it.
- **Withholding rulings.** The arbiter can decline to rule a commit, and
  a branch without a ruling loses to one with (§5.3), so it can keep a
  member's commits from winning. It cannot do so unseen: every member
  that holds the commit reports it (§5.1), gets no ruling, and sees the
  commit sitting in the room without one. Stopping it takes a change of
  arbiter (§5.7, proposed).
- **Whoever relays a ruling is not trusted.** A ruling is only as good
  as its signature. A member can withhold or delay a commit, but the
  next member to commit carries the next ruling.
- **The arbiter's keys are not pinned.** A member takes them from its
  own homeserver's key query. That homeserver can therefore pass off a
  key of its own as the arbiter's to that member. Pinning needs the key
  in the arbiter state event.
- **Every commit is validated.** Commits from forks, retried commits and
  the commit inside a Welcome all go through §4. A tainted epoch holds
  secrets that a device the room rejected also holds. A member who
  refused the commit never sends under that epoch, so nothing of that
  member's is exposed. What the rejected device can read there is what
  the misbehaving committer sent, which it could read anyway.
- **Forward secrecy** is weaker than RFC 9420's only in the ways §6
  describes.
- **History visibility.** Photon's repair and the Welcome's `history`
  carry plaintext events over Olm, so they decide what a member can read
  of the past. A device answering a request sends another device every
  state event (the events an invitee is sent already include all state,
  and auth needs it) but only the messages sent while that device's user
  was joined or invited. A joiner reads nothing from before its invite
  and a former member nothing from after its removal. This is per user,
  as with key backup: a user's new device can read what the user could,
  not only what that device's own leaves were present for.
- **Denial of service.** A member can fork and make refused commits
  repeatedly; each costs the group a commit to close. Kicking the member
  is the remedy (*Potential issues*, 1). Anyone a homeserver relays for
  can fill the arbiter's storage; that is bounded per room, and the
  arbiter knows the reporting server and user.

## Unstable prefixes

| Concept | Identifier |
|---|---|
| encrypted payload | `org.matrix.experimental.fermion.v1.encrypted` |
| commit | `org.matrix.experimental.fermion.v1.commit` |
| Welcome | `org.matrix.experimental.fermion.v1.welcome` |
| arbiter state event | `org.matrix.experimental.fermion.v1.arbiter` |
| KeyPackage one-time-key algorithm | `org.matrix.experimental.fermion.v1.key_package`, `…key_package.xwing` |
| seal extension | group context extension `0xf5ea` |
| report | `POST /_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits` |
| latest rulings | `GET /_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits?arbiter=…` |
| federation relay | `PUT` and `GET /_matrix/federation/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits` |
| arbiter keys | `GET /_matrix/key/v2/query/{serverName}` (the federation key query, called by the client) |
| exporter label | `"DMLS epoch ID"` |
| room's name to the arbiter | hash label `org.matrix.experimental.hadron.arbiter_room`, domain `arbiter.invalid` |

A server acts as arbiter only where its configuration enables it
(Synapse: `experimental_features.fermion_arbiter_enabled`). There is no
`/versions` flag.

## Dependencies

- RFC 9420 with the changes of Hubert Chathi's
  [*Decentralised MLS*](https://matrix.uhoreg.ca/mls/decentralised.html):
  `init_secret` derived through a puncturable PRF, epoch ids from the
  exporter, several epochs held at once (§1, §3, §6), and the rule that
  the author of the lowest extremity closes a fork. This document names
  those changes and does not specify them. They change the key schedule,
  so a client cannot be built from this text and RFC 9420 alone; an MSC
  needs them written down, or an MLS extension to cite.
- ERA (arXiv:2601.22963) for the arbiter's trust model.
- Photon (`docs/photon/MSC.md`) for the rooms.
- MSC4242 for state links (`prev_state_events`).
