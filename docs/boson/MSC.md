# MSCxxxx: MLS for photon rooms, ordered by a homeserver that judges nothing (boson)

A proto-MSC for encrypting a photon room (`docs/photon/MSC.md`) with one
MLS group. It specifies the wire format, how members process commits when
commits may fork, the arbiter's protocol, and how room state is bound to
the commit order. It does not specify the rooms themselves (photon does)
or how a device joins with no member online (`docs/hadron/DESIGN.md`).
The reasons for the design, and how the SDK implements it, are in
[`DESIGN.md`](DESIGN.md). Everything here is implemented except what is
marked *proposed*.

[MLS (RFC 9420)](https://datatracker.ietf.org/doc/rfc9420/) advances
epochs in a strict total order: every commit is built on *the* current
epoch, and when two members commit concurrently a Delivery Service is
expected to pick exactly one winner. Photon rooms have no server-side
room to be that service. Boson follows ERA (Dougal, *ERA: Epoch-Resolved
Arbitration for Duelling Admins in Group Management CRDTs*, PaPoC '26,
arXiv:2601.22963): one trusted orderer whose fraud is detectable and
whose trust extends to no member. The orderer, the *arbiter*, is the
room creator's homeserver. It never joins the group, never sees a
commit, and holds no room state; it judges nothing. Each commit is
reported to it before it is sent, and it signs a receipt, a *ruling*,
saying the commit is the Nth it has heard of in the room; the commit
carries its ruling into the room, and a fork between concurrent commits
is resolved on the one the arbiter heard of first.

Because the arbiter cannot judge (it is unreachable at times, and it
will receipt a commit members refuse), the group underneath is
*decentralised MLS* (DMLS): commits may fork, the epoch history is a
DAG, and a fork is closed by a commit. The arbiter's order decides which
branch the closing commit is built on; the DMLS rules make any answer of
the arbiter's safe to follow.

## Proposal

### 1. Epoch identity

An epoch is named by what it is: its **epoch id** is an MLS exporter
secret,

```
epoch_id = MLS-Exporter("DMLS epoch ID", "", Hash.length)
```

computed by every member from the epoch's key schedule, so two members
hold the same epoch id iff they hold the same group state. It is the key
of the epoch's storage partition and the routing key on the wire.

An epoch has a second name, for the arbiter: **the SHA-256 of the
TLS-serialised MLS commit message that started it**, base64. The genesis
epoch is named by the room's name to the arbiter, which is a hash of the
room id shaped like a room id (§5.1): the arbiter is never shown the room
id. Every member learns a commit's hash on receiving it, whether or
not it merges it, which is what lets a member tell the arbiter about a
commit it refused (§5.4). The epoch id, by contrast, is derived from
secrets only a member who merges the commit has. The commit's event id
would do as well, except that the event carries the arbiter's ruling on
the commit (§5.1), which names it.

Epochs and their parent/child relationships form each device's witnessed
**epoch DAG**: an ordinary commit is an edge, a concurrent commit creates
a sibling (a **fork**), a resolution is the only multi-parent edge, a
Welcome roots a joiner's view. The DAG is not transferred or agreed; what
is agreed is the **extremity set**, the epochs not yet superseded, which
the rules below keep convergent.

### 2. The wire

The identifiers carry the name `fermion`, the MLS plumbing these events
belong to.

| Event | Where | Content |
|---|---|---|
| `org.matrix.experimental.fermion.v1.encrypted` | plain to-device | `{epoch, message, ruling?}`: an MLS application message encrypted in `epoch` (base64 epoch id), with the group id and epoch number cut from its header. Names no room: the epoch id, an exporter secret, picks the room for whoever holds the epoch. Carries a photon PDU or ephemeral payload. `ruling` only in a sequenced room (§5.8). |
| `org.matrix.experimental.fermion.v1.commit` | room event (a photon PDU), fanned out as an application message of the epoch it closes, also to the users it removes | `{epoch, commit, packed?, base, resolves, ruling?}`: the MLS epoch number it starts, the TLS-serialised `MLSMessage` carrying the commit (a public message), `base` the epoch id it is built on, `resolves` the epoch ids it closes besides `base`, and `ruling`, the arbiter's signed receipt for it (§5.1), absent if the committer could not reach the arbiter. A commit too big for an event is an encrypted file instead, named in `packed` by key and hash, with `commit` empty |
| `org.matrix.experimental.fermion.v1.welcome` | Olm-encrypted to-device, to the added device | `{room_id, payload}`: a deflated, possibly media-offloaded `{welcome, commit, history, history_cut, ruling?}`: the MLS Welcome, the commit event that added the device, and the commit's ancestors that the device's user may read, latest first |
| `org.matrix.experimental.fermion.v1.arbiter` | photon state event (in the encrypted DAG, invisible to servers), state key `""`, sent by the creator at genesis | `{server_name, vanilla_mls?}`: names the homeserver that arbitrates the room, and whether the room is sequenced for vanilla MLS (§5.8, default false). It is not itself a ruling: the arbiter never sees it, and members honour it only if the creator sent it |
| KeyPackages | one-time keys, algorithm `org.matrix.experimental.fermion.v1.key_package` | shaped like `signed_curve25519` keys; a last-resort package as the fallback key |

`base` is the routing key that makes forks tractable: a receiver knows
which group state to apply the commit to instead of guessing from a
counter. `resolves` is the sender's claim about which other extremities
its commit supersedes: the other branches of a fork it resolves, and the
commits it refused (§5.4). Both are visible to servers, which can observe
the DAG's shape but not its membership or content.

Sender authentication is the MLS leaf's credential,
`{user_id, device_id, key, signatures}`: the device's Ed25519 device key
signs the leaf's MLS signature key (`key`). A receiver takes a leaf only
if the credential names a cross-signed device of a joined or invited
user and that device's signature verifies. A commit's event sender must
be the user named by the credential that signed it.

A receiver that cannot see a joined member's device list (the member's
server unreachable, as across a partition) cannot bind that member's
leaves. It takes them on the signer's trust: the leaves of a joined
member with no device known to the receiver are accepted from a Welcome
or a commit whose own signer is bound, as that signer bound them when it
added them, and are checked once the device list arrives, when the next
reconcile removes any that do not bind. An invitee's leaves, a signer and
a sender are never taken on trust.

### 3. Receiver state and processing

Per room, a device keeps:

- a **storage partition** per held epoch: the full MLS group state at that
  epoch, keyed by epoch id;
- the **extremity set**: the current epoch (the one it sends in) and any
  sibling extremities;
- the **past**: epochs that left the extremity set, with when; their
  partitions are retained an hour for late traffic, then deleted;
- for each recent epoch, who authored the commit that started it and that
  commit's event id (its name to the arbiter);
- the event ids of the commits it has **applied** (256), and the commits
  it has **refused** (16): event id, sender, the epoch the commit would
  have started, and when.

Rules:

- **Application message in epoch E**: decrypt with partition E. Messages
  from any live branch of a fork stay readable; a fork never makes an
  honest member's traffic unreadable. A message for an epoch not held is
  parked (1,024 across all rooms, since an epoch not held names no room)
  and retried after every merge: it is from a future epoch, or the
  Welcome is behind it.
- **Commit based on the current epoch**: process, stage, validate (§4),
  merge. Extremities := extremities − {base} − resolves + {new}.
- **Commit based on another held epoch** (a sibling, or an epoch in the
  past): load that partition, process, validate and merge *there*; the
  new epoch joins the extremities as a sibling, unless `resolves` names
  the current epoch, in which case the new epoch becomes current. Both
  branches stay live until a resolution supersedes them.
- **Commit based on a tainted epoch** (one a refused commit started,
  §4): process and merge it there; the epoch it starts is tainted too,
  and the commit counts as refused (§5.4), unless it *mends* the branch:
  every leaf of the group it leaves is bound to a device the room wants,
  each to its own, and it passes §4 otherwise. A commit that mends is
  treated as one based on any other held epoch. Members who refused the
  branch and members whose state accepted it so meet again.
- **Commit whose event is soft-failed** (its sender was kicked before
  it arrived): treat as refused, and merge it into a tainted partition
  all the same. A member who had not heard of the kick may have followed
  it and built on it.
- **Commit based on an epoch not held**: leave it in the DAG; it is
  retried in DAG order after every merge, for when its base arrives. A
  commit that merged (into an extremity or a taint) is not retried.
- **`resolves` hygiene**: entries for epochs not held are ignored, so a
  peer cannot make us forget an extremity we live on, and the list is
  bounded. A commit that resolves everything we hold moves us to it.
- A device may be fed the same commit several times (live, by repair, by
  the Welcome that carries it): applied commits are remembered by event id.
- **Commits are applied in DAG order**: a commit event is applied once
  accepted into the DAG, so after every event it cites. A sender makes
  that safe by encrypting each event under the epoch it was built in,
  never starting a new epoch between building an event and encrypting it:
  a commit's parents are then all readable under epochs its receivers
  hold before it.

**Repair.** Commits are room events, so photon's repair (its MSC,
*Repair*) carries them: a commit whose parents are missing is fetched
from its sender by `get_missing`, and the periodic `heads` announcement
is the anti-entropy that finds a commit nothing cites yet. The
announcement also names the announcer's **epoch extremities**,
`epochs: [{epoch, commit}]` (the DMLS epoch id and the event id of the
commit that opened it, absent for genesis or an epoch a Welcome brought
it into). A receiver that holds no partition for an announced epoch
fetches the commit if it lacks the event; if it holds the event, the
groups have diverged (it refused or failed to apply the commit), which
only a commit resolving the fork, or a re-Welcome, mends. Messages of an
epoch not held are parked until its commit lands (§3), never fetched.

The extremity set is maintained **send-driven**: a receiver never elects a
winner among its extremities on its own. A receiver that collapsed a fork
locally would drop a branch others still live on with nothing to bring
them across. Convergence happens only through commits: ours, or someone
else's.

### 4. Validation at the merge point

Every path by which a commit enters local state (current epoch, sibling,
retried) runs the same check after staging and before merging:

- the commit is signed by a leaf whose credential names the event's
  sender;
- every Add is a device of a user the room's resolved state shows joined
  or invited, and one of that user's current cross-signed devices;
- every Remove is of a device that is not;
- it carries no proposal other than Add and Remove.

A rejection leaves the extremity set untouched and records the refusal
(§3), but the commit is merged all the same, into a **tainted**
partition: an epoch the receiver holds (so it can read traffic sent under
it and process a commit built on it) but is never at, never sends from,
never builds on, and never counts as an extremity; it is retired on the
clock of §6 like any past epoch. A tainted commit's `resolves` are not
honoured. Room state here is photon's: the client's own
resolution of the `m.room.member` events it holds. Since a commit is
applied only after its DAG parents, the membership event it reacts to is
in that state when it is checked; a refusal is forgotten once the commit
merges.

Welcomes are checked the same way: the Welcome's group id must be the
room's, the GroupInfo signer's leaf must be bound to the device that
sent the Welcome over Olm, that device must be one of a joined or invited
member of the room the invite bundle describes, every leaf of the tree
must pass the leaf check of §2, and the Welcome's commit event must be
from the signer's user.

### 5. The arbiter

#### 5.1 Reports and rulings

The arbiter is the homeserver named in the arbiter event. A member
reports every commit it makes to its own homeserver, before sending it,

```
POST /_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits
{"arbiter": "creator.example", "base": "<c1>", "epoch": "<c2>", "resolves": ["<c1b>"]}
```

where `{roomId}` is the room's name to the arbiter: `!<urlsafe base64 of
SHA-256("org.matrix.experimental.hadron.arbiter_room" ‖ room id)>:arbiter.invalid`,
which every member derives and from which no server learns the room id.
The member's homeserver answers itself if it is the arbiter and otherwise
relays over federation (`PUT /_matrix/federation/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits`).
`base`, `epoch` and `resolves` are epoch names (§1). The arbiter judges
nothing: it signs a **ruling** on every commit reported, its receipt,
and replies `{ruling}`. A commit reported again (a retry) gets the
ruling it already has.

The ruling is a signed JSON object `{room_id, index, canonical, prev,
ts, signatures}`, signed with the arbiter's federation signing key;
`index` counts the room's rulings from 0, in the order the arbiter heard
of the commits; `canonical` names the commit; `prev` is the previous
ruling's **name**, the SHA-256 of its canonical JSON (signatures
included) in base64 like an epoch's name, absent at index 0. The room's
rulings are one hash chain: the arbiter's log of the commits it was
told of, in order. The commit's event carries its ruling (`ruling` in
the commit content, §2), so every member who receives the commit holds
it, and a commit without one is known to have been made cut off from
the arbiter. A member verifies every ruling it sees (§5.3) against the
arbiter's keys from `GET /_matrix/key/v2/query/{serverName}` on its own
homeserver, which it trusts only for keys the arbiter signed itself; a
ruling for another room, or without a signature that verifies, is
dropped. Keys are cached until their `valid_until_ts` and fetched again
when a signature fails against them (*Potential issues*, 3).

A commit that arrives without a ruling (its author was cut off, §5.5)
is reported by every member that receives it, as its author would have.
The arbiter receipts a commit once however many report it, so they all
hold the same ruling, and the commit is ruled late rather than never.
An arbiter that will not rule a commit is thereby refusing it in front
of every member that holds it, not only its author (security
considerations).

#### 5.2 Who commits, and when

Every member reconciles: it diffs the group's leaves against the eligible
devices of the room's joined and invited users whenever the room changes,
and the lowest leaf with a diff commits at once, the others after a delay
(`commit_delay_ms`, 10s) times their rank, so the common case is one
commit per change. A fork a member holds is resolved by the author of its
lowest extremity, at once and whatever else it has to commit (the
resolution carries the difference too), and by any other member on that
branch after the delay.

Before building, the member asks the arbiter what it heard of last
(`GET …/rooms/{roomId}/commits?arbiter=…`, the room's latest rulings,
relayed like a report). A ruling newer than the latest the member holds
that names a commit it does not hold means a commit is on its way, and
committing now would fork it: the member waits one commit delay and
looks again. It waits at most once per commit that arrives: a commit
landing (anyone's) renews the wait, nothing else does, so an arbiter
naming commits nobody made costs one delay per real commit and cannot
stall a committer. The answer is advisory and unverified; the worst a
lying arbiter does with it is cost that delay. Then the member
builds the commit, reports it, fans it out with the ruling in the
event, and merges it. If the arbiter cannot be reached, the member
commits without a ruling. Commits built in the same window still fork
(§3); the arbiter's order is what the fork is resolved by (§5.3).

#### 5.3 Resolution by the earliest ruling

A fork's **winner** is the extremity on the branch the arbiter heard of
first: the one with the lowest ruling index over the commits on its
branch since the fork point. A branch without a ruling loses to any
with one; between branches without, the lexicographically lowest
extremity wins, as without an arbiter (§5.5). Weighing the branch, not
the extremity, means a commit built on an old epoch cannot unseat a
branch whose commits were ruled before it, however late it is reported:
the receipt log orders branches, and nothing a sender controls does. The
resolver (§5.2) builds the resolution on the winner: a commit built on
it, no membership change, `resolves` carrying the other branches. Every
member weighs a fork the same way over the extremities it holds, so a
resolution built by a member that held less is itself an extremity to
be weighed: the commit the arbiter heard of first wins the next round
too, and the room converges by commits, as §3 requires. A
member receiving a commit with a ruling that is news to it, while it
holds a fork, reconciles again, in case it is the resolver.

Rulings reach a member in the commits that carry them, whoever sent
those; the sender is a courier, and a ruling's position in the DAG means
nothing, since rulings are ordered by index. A verified ruling that
contradicts one held is an equivocation: one with an index already held
naming another commit, or one whose `prev` is not the name of the ruling
held at the index before (or which the ruling held at the index after
does not name). The member marks the room's arbiter equivocated and
takes no ruling into account after that, resolving as in §5.5.

A resolution changes no membership; whatever the losing branch did is
redone on the canonical one by the next reconcile, including re-adding a
member who joined on the losing branch, who receives a fresh Welcome.

#### 5.4 A refused commit

The arbiter cannot judge a commit: it has no room state (photon rooms
exist only on clients) and never sees the commit. So it receipts commits
members refuse (§4). A refused commit is merged into a tainted
partition, never an extremity, so its ruling counts for nothing in any
fork. Members resolve it away: a member's next commit's `resolves`
carries the epochs of the commits it refused at least a commit delay
ago (tainted on the resolver, live on whoever accepted them), so a
member that holds one as an extremity (its author, or a member whose
state accepted it) moves to the resolver by the ordinary rule of §3; a
commit continuing a refused branch is processed on the tainted
partition and refused in turn unless it mends the branch (§3), so a
branch of any depth is resolved in one commit. The delay is what keeps an honest refusal (a kick commit
that beat its kick event) from being resolved away: by the time the
member commits, the event has landed and the commit has merged.

#### 5.5 Without the arbiter

Cut off from it, members fork and resolve by epoch id: the author of
the lexicographically lowest extremity builds the resolution on that
extremity, `resolves` the rest, changes no membership. Members from
before the fork hold every branch (each sibling commit was applied on
its retained base), so whichever extremity the resolver chose, they can
apply the resolution. Two members resolving the same fork concurrently
fork again; the next resolution collapses the smaller fork. When the
arbiter is back, the next commit is receipted like any other; a commit
made while cut off is reported by whoever receives it (§5.1), so it is
ruled as of then, and loses any fork to a branch ruled before it (§5.3).

#### 5.6 What the arbiter cannot do

The arbiter never learns who is in the room, and needs no proof of it: a
ruling grants nothing. A report from a stranger, from a device the room
kicked, or for a phantom (a commit reported and never sent) is receipted
like any other; the commit, if it exists, is refused by every member
(the DAG soft-fails an event from a user who is not joined, and §4
refuses a commit signed by a device the room does not want) or cannot be
staged, so it is nobody's extremity and nobody's base, and a commit
nobody holds plays no part in anyone's fork. Nothing the arbiter says,
honestly or not, can wedge the room: members build only on what they
hold and trust. What the arbiter can do is order (§5.3), and what it
learns is epoch names, `base` and `resolves` (the commit DAG's shape),
which server and user reported, and when.

#### 5.7 Changing the arbiter, and having several (proposed)

*Proposed.* Nothing in this section is implemented.

The arbiter event names a list of servers, `{"servers": [..]}`
(`server_name` stays as its first entry for older clients), and the
genesis power levels put the event at the creator's level, so only an
admin changes it. Changing it is a state event like any other under §7:
counted while the sealed state authorises its sender, and the admin
commits at once to seal it, as for any state of their own. Nothing else
is needed for rotation; what has to change is how rulings are counted.

**Which rulings count.** A commit's *electorate* is the list named by
the arbiter event in the state its `prev_state_events` resolve to, the
state it seals (§7). A committer reports to every server in its
electorate, in parallel, and sends once a majority has answered or a
short timeout has passed, carrying every ruling it got (`rulings` in the
commit content, `ruling` staying as the first for older clients); a
member that receives a commit lacking a ruling from one of the commit's
electorate reports it there (§5.1). A ruling counts for a branch only if
its signer is in the electorate of the branch's opening commit, and
rulings form one chain per server. So the commit that carries a new
arbiter event is scored by the new servers and the old one has no say
over its own replacement, whatever it rules or declines to rule; and
members, who already resolve the state a commit seals, can compute every
electorate without a round trip.

**Who wins a fork.** For each extremity, its branch's electorate (the
union over the extremities, where they differ); for each server in that
union, the branch it heard of first, by the lowest ruling index on the
branch since the fork point as in §5.3, a branch without that server's
ruling losing to one with it. The winner is the branch that wins under
the most servers; a tie, including every branch at zero, falls to the
lowest epoch id as in §5.3. With one server throughout this is §5.3
exactly, so it changes nothing for rooms that stay at one arbiter.

**What it buys.** A censoring arbiter (security considerations) is
replaced by an admin's state event and one commit, which it cannot
block. With three servers, say the admins' homeservers, one that
censors or is down is outvoted by two, so the room neither freezes nor
hands the choice to one operator; two down leave ties, which the epoch
id breaks, so liveness degrades to §5.5 rather than stopping. Two
admins rotating to different servers at once produce two branches each
scored by its own server, a tie broken by epoch id, and state
resolution picks between the two arbiter events: an admin fight, settled by the power levels like any other. A majority of
colluding servers can still choose among honest concurrent commits
(*Potential issues*, 1), as one can; nothing lets any number of them forge a
commit, read one, or move anyone (§5.6).

**Costs.** One report per server per commit, one ruling per server in
the commit event (about 300 bytes each), and one state resolution per
commit applied to find its electorate, which the receiver keeps with the
epoch. A server named for the first time starts its chain at index 0.

#### 5.8 Sequenced (vanilla MLS) rooms: the arbiter as an encrypted log

A room created with `vanilla_mls: true` in its arbiter event has no
forks, so a vanilla MLS client (one holding a single epoch, with no
sibling extremities and no resolutions) can be a member. The arbiter
keeps a log of the room's commits, encrypted so that it reads none of
them, and members apply the log in order, every one of them reaching
the same verdict on every entry.

The wire:

- A report carries `vanilla_mls: true` and `commit`: the commit as it is
  fanned out, the TLS-serialised MLS application message carrying the
  commit event, encrypted under the epoch the commit is built on
  (§2), base64. `epoch` is the unpadded-base64 SHA-256 of those bytes,
  which the arbiter checks; the ruling's `canonical` is therefore the
  ciphertext's name, and the epoch the commit starts is named by it.
  The arbiter refuses (`{tip}`, the last entry's name) a report whose
  `base` is neither the room id (genesis) nor an entry it still holds,
  and a blob over 256 KiB. It keeps the blob for seven days.
- The ruling rides beside the ciphertext: the to-device envelope
  (`…fermion.v1.encrypted`) gains `ruling`, and the Welcome payload
  gains `ruling`, the ruling on the commit that added the joiner. A
  receiver ignores a `ruling` whose `canonical` is not the hash of the
  `message` beside it. The commit event itself carries no ruling in a
  vanilla room.
- `GET …/commits?arbiter=…&since=N` answers `{rulings, commits}`: the
  log's rulings with index greater than `N`, oldest first, at most 64,
  and the blobs it still holds for them by `canonical`. Without
  `since`, the latest eight rulings, with their blobs.

The client:

- **Order.** A member holds the index of the last entry it processed
  (the highest ruling it has noted). A commit arriving by fan-out whose
  ruling's index is not the next one is not applied; the member reads
  the log from its index and processes each entry in turn: decrypt
  under its current epoch and apply, or skip for good if the entry does
  not decrypt, is not a commit, or does not apply. An entry whose
  ruling fails to verify stops the read. The verdict on an entry is a
  function of the entry and the ones before it, so every member skips
  and applies alike.
- **The committer.** It reads the log before building. It sends nothing
  without a ruling: refused, or unable to reach the arbiter, it clears
  its pending commit and commits again after a delay. If the ruling's
  index is not the next it expected, it reads the entries between
  before merging; if its epoch moved, it discards its commit (noting
  the ruling, so the log is read past it); if not, it merges and sends.
- **Refused commits are followed.** A commit that applies but fails §4
  (a leaf not bound to a wanted device, a wanted device removed) is
  merged all the same, instead of held tainted: the §4 verdict depends
  on a device list members may not see alike at the moment, and a
  split verdict in a vanilla room is a split group. The leaves such a
  commit added are *unaccepted*: application messages from them are
  dropped, and the next reconcile removes them (a reconcile removes any
  leaf not bound to a wanted device). A wanted device it removed is
  re-added.
- A second Welcome starts the joiner over.

What a member can do to the log, and what it costs: garbage is skipped
by everyone and costs the arbiter storage; a commit on a stale base is
logged, skipped by everyone else and strands its author; a fictitious
entry cannot exist, since the arbiter holds what it rules. What the
arbiter learns beyond §5's DMLS case is each blob's MLS epoch number
and size, for the retention window.

The cost is the Delivery Service's: without the arbiter nobody can
commit, so a partition that does not hold it keeps sending in its epoch
but can add, remove or rotate nobody until the arbiter is back. It
fails safe: **membership is frozen** while the arbiter is unreachable
(a client checks before sending a membership event, and refuses the
change if the arbiter does not answer), so a kick is never shown as
done while the kicked leaf still reads the room. As a backstop for the
moment between a kick and its commit (the arbiter lost in between, or
the kick received before the commit), a member whose group holds a leaf
of a user the state has removed sends nothing until the commit is in. A
member further behind than the log's retention cannot catch up and is
removed and re-added. With `vanilla_mls` unset nothing changes: the new
fields are absent and the log is not kept.

### 6. Forward secrecy with retained epochs

Keeping several epoch partitions is in tension with MLS's rule to delete
old epoch secrets at once. The MLS library (`DESIGN.md` §7) bounds the
loss of forward secrecy along two axes:

- **Across the epoch chain**: the `init_secret` chaining between epochs
  runs through a puncturable PRF. Deriving a child epoch punctures the
  parent's state at that point: the retained parent can still decrypt its
  own traffic and process already-witnessed sibling commits, but cannot
  re-derive the child's secrets.
- **Within an epoch**: a sender's message keys, used or skipped, are kept
  an hour (the library's default is to keep none), which covers the
  replay after a federation outage; a ciphertext replayed within the
  hour decrypts again. On entering an epoch (creation, Welcome, or
  a merge, on the live group or a loaded sibling) the member *compacts*
  it: each sender's ratchet is initialised and the secret tree, root
  included, is dropped and the compacted head written to the partition.
  A stored partition then yields only the keys its ratchets have reached
  and the skipped keys within their hour, never the rest of the epoch.

A partition is retired an hour after its epoch left the extremity set, a
wall-clock bound on the local device, not conditioned on any member's
liveness. Traffic for a retired epoch is undecryptable, as if forward
secrecy had been enforced eagerly. Retirement also sweeps the HPKE key
pairs: the store's global index keeps every key a commit path wrote (so a
fork-merge can find a member's own leaf key whichever partition wrote
it), and a sweep keeps only the member's own leaf key at each held epoch.
A KeyPackage's private keys live in its stored bundle, out of the sweep's
reach until a Welcome consumes it.

Post-compromise security is MLS's: every commit rotates the committer's
leaf. Fresher leaves from a losing branch are not folded in at a merge: a
resolution changes nothing, and the next reconcile rotates.

### 7. Room state is sealed to the commit order

The arbiter orders commits. Room state is Matrix state events carried as
application messages in the room DAG and resolved by every client with
state resolution v2 (MSC4242 state links). Who is in the group, and who
may change it, is room state, so every member of an epoch must read the
same state for it. The **seal** binds state events to the commit order.

The seal is the `prev_state_events` of the commit event that opened the
winning epoch (§5.3), as every member computes it, and the *sealed
state* is the resolved state at those heads. A state event *counts*
under a seal iff it is a state-DAG ancestor of the seal (the committer
saw it), or one of its own `prev_state_events` is the seal or descends
from it (it was built on the sealed state), or it passes the auth rules
against the sealed state (its sender may still send it there). The last
admits what a partitioned member wrote that the winning committer never
saw, where the winning side left that member's standing alone; state
resolution then merges it as it does any concurrent event. Any other
state event is **void**: kept in the DAG for the events that cite it, soft
failed, no part of the resolved state and never a head of the member's
own events. A user's own membership events are never void (a join needs
a live invite, a leave only loses, and a joiner whose join a seal voided
would see itself invited meanwhile).

Whether a state event counts towards state resolution is decided when
it arrives, against the seal then in force. When the winner moves (a commit
lands, a fork resolves, a ruling arrives) the seal moves with it and
whether each state event counts is recomputed from the DAG; if any
answer changed, the room is rebuilt from its events under the new seal
and the state that results shown. Whether an event counts is a function
of the DAG, the epochs and the rulings alone, never of arrival order, so
members that momentarily disagree converge once they hold the same.

An event that fails the auth rules against the state before it, and has
a soft-failed state event among its state-DAG ancestors, is soft failed
and not rejected. It may fail only for what a seal voided (a join whose
invite is void), and rejecting it would reject its descendants on some
members and not others, by whether the seal moved before or after it
arrived.

Two rules bring in the honest state that is left. A member that
holds a live power-level or arbiter event of its own the seal's
committer had not seen commits at once (a rotation if it has nothing
else to commit), as the author of a membership change already does;
other state (name, topic, ...) is not worth an epoch and is not sealed.
A member whose state event
a seal voided re-issues it on the sealed state, unless the slot has moved
on since (its current event is not among the void event's state
ancestors: someone else's change took it, and the void one is let go).
What is void and honest is thus a change whose sender relied on a grant
the seal's committer had not seen (a promotion and the promoted member's
first act, both made while a commit was in flight); it is void for one
round trip and lands again.

## Potential issues

1. **A current member can churn until kicked.** The arbiter cannot tell a
   good commit from a refused one, so a member who keeps committing on a
   dead branch, or keeps forking good ones, churns the group until it is
   kicked. After the kick its commits are refused by every member (§4),
   and tainted partitions mean a refused branch of any depth is resolved
   in one commit; it can still make the arbiter mint rulings, which cost
   nobody anything but the arbiter's log. What remains is the
   cost: each resolution is an epoch, and a member who refuses an honest
   commit for want of state (its device list behind the room's) taints
   it for good rather than retrying it, so the honest committer is moved
   onto the resolution and its change is redone by the next reconcile.
2. **Validation against current, not positional, state.** A commit is
   validated against the receiver's resolved state once its parents are
   in, which also includes events on other branches; a concurrent kick on
   a sibling branch can refuse an add that was valid where it was made.
   The delay in §5.4 keeps it harmless.
3. **The arbiter's keys are cached** until the key object's
   `valid_until_ts`, and fetched again when a signature fails against
   what is held (a key rotated before the old one expired); old keys
   listed under `old_verify_keys` verify rulings signed before the
   rotation. A client that cannot reach its homeserver for the keys drops
   the ruling and looks again next time.
4. **Epoch names leak the commit DAG's shape** to the arbiter and to the
   servers relaying reports, as epoch ids leak it on envelopes.
5. **Storage growth**: retained partitions cost O(extremities × an hour),
   compacted. The key sweep loads every held partition's group; an index
   would do if the past set gets long.
6. **A re-added device starts over** from its Welcome and cannot read
   messages lagging members encrypted under the epochs it held before.
   Keeping its old partitions across a re-Welcome would fix that. The
   events still reach it by repair.
7. **A seal moving rebuilds the room** from every event it holds when
   whether any state event counts changes (§7): a walk of the whole state
   DAG and a re-acceptance of every event. Rare (a state change the
   new seal no longer authorises, or newly does) and cheap at the rooms
   tried; an
   incremental recompute from the earliest changed event is the upgrade.
8. **A voided state change costs a round trip** (§7): it is shown, then
   reverted, then re-issued and shown again. Only a change the sealed
   state does not authorise is voided, so this takes a change in its
   sender's standing concurrent with it.
9. **A room without an arbiter has no seal that moves**: cut off, forks
   resolve by epoch id (§5.5) and the seal follows the winner, so the
   seal still binds state to that order; the order itself is then the
   weaker one.
10. **One arbiter, for life** (§5.7 is proposed only): a censoring or dead
   arbiter is visible to the room but stays. In a vanilla MLS room
   (§5.8) a dead arbiter also stops every commit. §5.7's electorate is the
   arbiter list in the state each commit seals, so the change is to the
   scoring in §5.3, the report fan-out and the commit content, and to
   nothing in the arbiter server, which already keeps one chain per
   room and needs no knowledge of the others.

## Security considerations

- **The arbiter is trusted for ordering only.** It cannot add or remove
  anyone (§4 runs on every member), cannot read anything, and its fraud,
  two rulings with one index naming different commits, or a ruling whose
  `prev` is not the ruling before it, is visible to anyone holding both:
  a member that sees it (§5.3) ignores the arbiter's rulings from then on
  and resolves forks as without it (§5.5). The two signed rulings are
  the proof, for whoever wants to take it up with the server's operator.
  Every ruling rides in the commit it names, so an arbiter keeping two
  members on two histories must keep two chains apart for good: the first
  ruling of either chain to reach a member holding the other's previous
  link is the proof, whatever it names. What an honest-looking arbiter
  can do is order: receipt the commit of its choice first among
  concurrent ones, which decides forks the way a misbehaving member's
  churn would and no more, and is a matter of record.
- **A ruling's courier is not trusted.** A ruling is only as good as its
  signature, whichever commit carries it; a member can withhold or delay
  a commit, and the next member to commit carries the next ruling.
- **`resolves` filtering and bounding** (§3): a commit cannot evict an
  extremity the receiver lives on by naming it, only by being a commit the
  receiver merges that supersedes it.
- **The validation hook has no bypass**: forks, retries and the Welcome's
  commit all pass through it; a rejection leaves the extremities
  untouched. The tainted partition a rejected commit is merged into holds
  secrets the unwanted device also holds; nothing is ever sent under
  them by a member who refused the commit, so nothing of theirs is
  exposed, and what the unwanted device can read there is what the
  misbehaving committer sent, which it could read regardless.
- **Sender binding**: the event's sender must be the user of the credential
  that signed the commit; a member cannot commit as another.
- **Forward secrecy deltas from RFC 9420** are those of §6: per-message
  within an hour, PPRF-bounded across branches, full after retirement.
- **History visibility**: photon repair and the Welcome's history carry
  plaintext events over Olm, so they are what decides whether forward
  secrecy holds against members rather than the network. An answerer
  sends a device every state event (an invitee's bundle is the whole
  state DAG already, and auth needs it) but only the messages in whose
  state that device's user was joined or invited; a joiner reads nothing
  from before its invite, an ex-member nothing from after its removal. This is per user, like key backup: a member's new device
  reads what its user could, not only what its own leaves held.
- **State is sealed to the order** (§7): every member of an epoch reads
  the room's state as its committer saw it.
- **No membership proof to the arbiter** (§5.6): a ruling grants
  nothing, so none is needed. A report from a stranger, a kicked device
  or a phantom (a commit reported and never sent) is receipted like any
  other and moves nobody: members build only on commits they hold and
  did not refuse, and a commit nobody holds plays no part in anyone's
  fork. Nothing the arbiter says can wedge the room: a commit it names
  that nobody holds costs a committer one delay, not a wait per name
  (§5.2).
- **The arbiter's keys are not pinned.** A member takes them from its own
  homeserver's key query, trusting only keys the arbiter signed itself.
  A member's homeserver can therefore pass off a key of its own as the
  arbiter's to that member. Pinning needs the key in the arbiter state
  event.
- **Censorship.** The arbiter can decline to rule a commit, and an
  unruled branch loses to a ruled one (§5.3), so it can keep a member's
  commits from standing. It cannot do so quietly: every member that
  holds the commit reports it (§5.1) and sees the refusal, and the
  commit sits in the room unruled for all to see. What it can still do
  unseen is choose, among concurrent honest commits, which it receipts
  first. Ending censorship takes a change of arbiter (§5.7,
  proposed): a majority of several servers, if the room has them, or an
  admin's state event naming another, which the old one cannot block.
- **Denial of service**: a member can fork and refuse prolifically; each
  costs the group a resolution. Kicking them is the remedy, with the
  caveat of *Potential issues*, 1. Anyone a homeserver relays for can fill the
  arbiter's log; it is bounded per room, and the reporting server and
  user are known to it.

## Unstable prefixes

| Concept | Identifier |
|---|---|
| encrypted payload | `org.matrix.experimental.fermion.v1.encrypted` |
| commit | `org.matrix.experimental.fermion.v1.commit` |
| Welcome | `org.matrix.experimental.fermion.v1.welcome` |
| arbiter designation (state event) | `org.matrix.experimental.fermion.v1.arbiter` |
| KeyPackage one-time-key algorithm | `org.matrix.experimental.fermion.v1.key_package` |
| report | `POST /_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits` |
| latest rulings | `GET /_matrix/client/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits?arbiter=…` |
| federation relay | `PUT` and `GET /_matrix/federation/unstable/org.matrix.experimental.fermion.v1/rooms/{roomId}/commits` |
| arbiter keys | `GET /_matrix/key/v2/query/{serverName}` (the federation key query, from the client) |
| Synapse versions flag | `org.matrix.experimental.fermion.arbiter` |
| exporter label | `"DMLS epoch ID"` |

## Dependencies

- RFC 9420 with the MLS library's extensions (`DESIGN.md` §7): per-epoch
  storage partitions, PPRF-punctured `init_secret` chaining, epoch ids
  from the exporter, and the id of the epoch a staged commit would start.
- Hubert Chathi's [*Decentralised MLS*](https://matrix.uhoreg.ca/mls/decentralised.html)
  for the epoch DAG (§1, §3, §6) and the election of a fork's resolver by
  lowest extremity. The branch it resolves on is the arbiter's choice
  (§5.3).
- ERA (arXiv:2601.22963) for the arbiter's trust model.
- Photon (`docs/photon/MSC.md`) for the rooms.
