# Boson: known issues

What is open or deliberately accepted in fermion and boson
(`DESIGN.md`), in the arbiter server, and in the MLS library they run on.
Each entry says what the issue is, what it costs, and why it stands.
Photon's own are in `docs/photon/DESIGN.md` §12. The entries come from
reading the code; none has been exercised with a proof of concept.

## 1. Accepted

**Forward secrecy lags by an hour.** Message keys, used or skipped, are
kept an hour, and a partition is kept an hour after its epoch leaves the
extremity set (indefinitely while it stays one). A device compromise
exposes the last hour of received traffic in every held epoch, and a
ciphertext replayed within the hour decrypts again (events are dropped as
duplicates; a typing notice or receipt is applied again). This is the
price of reading traffic and applying commits that arrive late or on
another branch. The windows are policy (`set_retire_ms`, the ratchet's
time to live), not protocol.

**MLS state is protected at rest as room state is.** The device's MLS
signing key and every partition are in the state store's custom values,
not the crypto store. The SQLite store encrypts custom values with the
store's key, as it does room state (it wrote them as given before the
audit of 2026-12-17; a value from before is still read, and is encrypted
when next written).

**A member can commit on any epoch others still hold.** `base` and
`resolves` are honoured as given, without a check against the fork's
winner. A member can commit on an epoch up to an hour old and move
members who hold it there; rulings name commits by hash only, so a member
can also have a commit ruled, withhold it, and win a later fork with it.
Both need a current member, who can hand over plaintext anyway; a commit
from a removed device is refused whatever its base, and a leaf that the
old base still held is removed by the next reconcile.

**A Welcome needs no continuity with the group held.** A bound member can
build a fresh group with the room's group id and Welcome another member,
who tracks it as a sibling branch. Every leaf must still be wanted and
the sender bound, so this is a member splitting the group, which the next
reconcile mends. `resolves` in a Welcome is honoured because converging
joiners need it.

**In a sequenced room a ruled commit is followed even when refused.** A
member can therefore log a commit that removes every other leaf, and the
room does not recover: this is inherent to following a sequencer that
cannot read (any MLS member can remove the others, and refusing a ruled
commit would fork from the log). Recovery is a new room. Up to 64 planted
leaves are remembered as unaccepted per room.

**Invited users hold the group's keys before they accept**, and are
answered by repair as members (state, and messages from their invite on).

**Metadata.** The recipient set is on every envelope, so homeservers see
which devices talk to which. Every report to the arbiter carries the
reporting user and the relaying server, so the arbiter learns who commits
in which (hashed) room, and its rulings are readable by any user of that
homeserver and any federated server. Epoch ids and epoch names show the
shape of the commit DAG.

**History is gated per user, not per device.** A member's new device is
sent what its user could see, as with key backup. State events pass the
gate whatever the reader's membership at the time, so a re-invited user
receives the state changes from while they were out.

**Between a kick and its commit** (one commit delay per rank of the lowest
live leaf), traffic is still encrypted under an epoch the kicked device
holds. Only the recipient set keeps it out, so a server that forwarded
the ciphertext would let it read. A device deleted from an account is
noticed only when its owner's next message shows a changed device list.

## 2. Open

**The arbiter's signing key is not pinned.** It is fetched through the
member's own homeserver and trusted where the arbiter signed it itself,
so a member's homeserver can impersonate the arbiter to that member.
`old_verify_keys` are accepted without regard to their expiry. Pinning
needs the key in the arbiter state event, a wire change, and Matrix key
objects carry no old-to-new continuity to pin on first use.

**The arbiter cannot be replaced, and there is only one.** A censoring or
dead arbiter is visible to the room and stays; in a sequenced room a dead
arbiter stops every commit. `DESIGN.md` §3.7 is the proposal.

**The arbiter has no rate limits.** Anyone a homeserver relays for can
make it sign rulings for any room name, so its table of rooms can be
filled (rulings are bounded per room, rooms are not). In a sequenced room
the same anyone can fill the log with blobs the arbiter cannot judge,
bounded only by retention (seven days) and a size cap (256 KiB). Nothing
leaks and no room is wedged; it is a storage cost.

**The arbiter takes `vanilla_mls` on each request's word.** A report that
does not set it gets a ruling without a log entry, and a client reading
the log does not check that the indices it is given are contiguous.

**Smaller items in the sequenced mode.** A committer merges on a ruling
it has not verified; an epoch is named from an envelope's ruling before
that ruling is verified; whether a room is sequenced is taken from the
Welcome's history, so from its sender. In the arbiter server: no
membership check (by design, but also no abuse control), a malformed
`since` is a server error, and two concurrent reports can be given the
same index.

**Client resource bounds.** A Welcome is inflated (to at most 64 MiB)
before its sender is authenticated, and an offloaded payload's file is
downloaded without a size cap. Junk for unknown epochs evicts real
messages from the 1,024-entry waiting queue and can trigger reads of the
arbiter's log.

**A refusal for want of state is permanent.** A member whose view of a
device list is behind the room's refuses an honest commit and taints it,
rather than retrying it: the honest committer is moved onto the refuser's
resolution and its change is redone by the next reconcile. Costs an
epoch, not correctness: a commit on the refused branch that leaves only
wanted leaves stands (`DESIGN.md` §3.3), so members who followed the
branch and members who refused it meet again.

**A kicked device's commit is merged by everyone who receives it**, as
a refused epoch (held an hour, readable, never sent from), where before
a member who had heard of the kick dropped it. A kicked device can so
cost each member a merge and a retained partition per commit, on epochs
it still holds.

**Validation uses current state, not the state at the commit.** A commit
is checked against the receiver's resolved state once its parents are in,
which includes events on other branches, so a concurrent kick on a
sibling branch can refuse an add that was valid where it was made.
The refusal is resolved away like any other.

**A split longer than the retirement window is not closed.** A partition
is deleted an hour after its epoch leaves the extremity set (§1). If
members on both sides of a split commit, and the split outlasts that
hour, each side has deleted the epoch the other's commit is built on:
neither can apply the other's commits, so no member holds both branches
and no commit can close the fork. The commits stay in the room and are
retried in vain, a heads exchange only logs that the peer is on an epoch
out of reach, and reconcile sees nothing to do, since every leaf is
still in each tree. Events still cross by repair, a heads round late,
so a kick still reaches both sides and each removes the leaf from its
own tree; a leaf key replaced on one side stays the old one in the
other's tree. Nothing re-adds the stranded devices: the way back is to kick and
invite again. A side that did not commit keeps the shared epoch as an
extremity and is not affected. Hadron's remedy is a ticket
(`docs/hadron/KNOWN_ISSUES.md`); a longer window (`set_retire_ms`)
trades forward secrecy for it. Test:
`fermion::test_a_split_longer_than_retirement_is_not_closed`.

**A re-added device starts over.** A device kicked and added again starts
from its Welcome, with none of the epochs it held before, so messages
that lagging members encrypt under those epochs are lost to it until
repair brings the events.

**Joiners under load.** A joiner gets events concurrent with its Welcome
only through repair, a round trip per branch it discovers.

**Cost of commits.** A commit costs every receiver an MLS merge, a state
check, a store write and a timeline injection. A fork costs a resolution,
a joiner whose add lost a fork is welcomed again, and a state change the
winning seal does not authorise is void and re-issued (one more round
trip). A seal that moves rebuilds the room from every
event held when it changes whether any state event counts. Not measured
in release builds.

**Retained partitions are stored whole**, and the sweep of HPKE keys
loads every held partition's group.

## 3. The MLS library

The fork of OpenMLS (`DESIGN.md` §7).

- **Not wire compatible with RFC 9420**: key-schedule labels differ, and
  the key-schedule known-answer tests are disabled.
- **It is behind upstream OpenMLS.**
- **An external commit's init secret is not puncturable** (accepted,
  inherent to MLS external joins): anyone holding the base epoch's
  partition can derive the joined epoch. Boson makes no external commits;
  hadron does (`docs/hadron/KNOWN_ISSUES.md`).
- **The library deletes nothing by itself** (accepted): forward secrecy
  rests on the SDK retiring partitions and sweeping keys.
- **Commits on any held old epoch are accepted** (accepted): policy is the
  application's.
- **Open, low**: a crash between merging a commit and writing the
  punctured secret back leaves that point unpunctured (partition clones
  are not transactional); the init secret type can be cloned; two paths
  still panic on local storage errors; the in-memory store creates a
  partition on every access, with a caller-chosen epoch id; a member that
  removes itself stops following sibling branches; the epoch on the wire
  is not checked against the derived epoch id; a replayed Welcome made
  with a last-resort KeyPackage may overwrite a partition and undo its
  puncturing (not verified).
