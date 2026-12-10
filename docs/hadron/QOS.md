# Hadron: delivery priority (proposed)

*Proposed.* Nothing here is built. Hadron (`DESIGN.md`) delivers every
room as to-device traffic in one queue; this note proposes how a
homeserver could prioritise that queue without learning rooms or events.
It does not change what is encrypted or who can read it. It answers one
question: can a hadron device catch up the way a paginated sync
([MSC4525]) client does (most active rooms first, newest messages first,
bounded responses), when the server cannot see rooms or events at all?

[MSC4525]: https://github.com/matrix-org/matrix-spec-proposals/pull/4525

## 1. The problem

A hadron room exists only as to-device traffic. A device that comes back
after a week gets every payload of every room in arrival order, one queue,
oldest first. It cannot paint a room list until the queue is drained, and
the newest message of the busiest room is the last thing to arrive. That
throws away exactly what sliding sync, MSC4525 and sticky events were
built to give.

The server cannot fix this because it has nothing to sort by: it sees no
room id (`docs/boson/MSC.md` §2), only a recipient device and a blob.

## 2. What MSC4525 gives, and what each part needs from the server

| MSC4525 | Needs the server to know |
|---|---|
| `page_size` rooms per response, most recently active first | which payloads belong together, and when each group last had activity |
| `limit` newest events per room, `limited` + `prev_batch` | the same grouping, arrival order, and that dropping the older ones is safe |
| `pending`, `total_rooms` | a count of groups |
| fairness slice for the longest-waiting room | how long each group has waited |
| no connection expiry, no `M_UNKNOWN_POS` | a per-group delivery position per device |
| history is `/messages`'s job | somewhere to fetch what was skipped |
| `required_state` | room state (the server has none here) |

So the server needs three things: a grouping, a notion of which payloads
may be skipped, and a place the skipped ones can be recovered from. It
does not need room ids, senders, membership or content.

## 3. Design

### 3.1 Stream tags

Every to-device payload for a room carries an opaque *stream tag*:

    tag = HMAC(room secret, recipient user id || recipient device id)

computed by the sender per recipient device. The room secret is derived
from the room id, which no server is shown.

- The server sees that two payloads for one device belong to the same
  stream. It cannot tell that alice's stream X and bob's stream Y are the
  same room, since the tags differ per recipient.
- The recipient computes its own tag for each room it holds, so it maps
  tag to room locally. An unknown tag is an invite or a room being
  restored from a snapshot; its payloads are handled as now.
- Payloads with no tag (Olm session setup, key requests, anything not
  hadron) form the *untagged* stream, always delivered first and in order.

### 3.2 Two payload classes

The sender marks each payload with one bit.

- **Control**: commits, Welcomes, group tickets, `Join`, state events, and
  the repair exchange (`heads`, `get_missing`, `events`). Delivered in
  order, never skipped by `limit`.
- **Elidable**: MLS application messages carrying timeline events.
  Delivered newest first, subject to `limit`.

The class is visible to the server, so it learns the ratio of control to
message traffic per stream. That is the main new leak after the grouping
itself (see §4).

Skipping elidable payloads is safe for three reasons that already hold:

1. Timeline events are nodes of the room DAG. A device that skips some
   sees the gap as missing parents and fetches them with the existing
   repair exchange, or accepts the newer events over the gap and fills the
   hole later (`photon/repair.rs`).
2. The fork's message keys come from a puncturable PRF, so message *n* of
   an epoch opens without message *n-1*.
3. Nothing in an application message changes group state.

Control payloads cannot be skipped the same way (a missed commit strands
the device), so they are bounded differently: a per-stream cap. Past it
the server reports the stream `limited` on the control class too, and the
device does what a stranded hadron device already does: asks a peer for a
group ticket and rejoins by external commit. This is where hadron helps:
boson had no way back in without an online member's Welcome.

### 3.3 Request and response

The to-device part of sync becomes paged like rooms are in MSC4525, with
the same parameters and the same meaning:

    request:  { page_size, limit, history, timeout, pos }
    response: {
      pos,
      untagged: [ ...events ],
      streams: {
        "<tag>": {
          control:    [ ...events, oldest first ],
          events:     [ ...at most `limit` elidable events, newest ],
          limited:    true,
          prev_batch: "<token>",
          bump_stamp: 1796488371055
        }
      },
      pending: 37,
      total_streams: 212
    }

- **Ordering**: streams sorted by `bump_stamp` (arrival time of the newest
  elidable payload), most recent first; the first `page_size` are
  returned, the rest counted in `pending`.
- **`history`**: for a stream never sent on this connection, how many
  elidable events to send (1 paints a room list).
- **Fairness**: as MSC4525, a slice of each page goes to the streams that
  have waited longest.
- **Draining**: while `pending` is non-zero the client syncs again at once.
- **No expiry**: the position is per device per stream; a device a month
  behind gets every stream `limited`, in bounded pages, never a reset.
- **Acknowledgement**: to-device events are deleted once delivered today.
  Here, delivered events are deleted as now; *skipped* elidable events are
  kept for a retention window (§3.4).

Response size is bounded by `page_size * (limit + control cap)`.

### 3.4 Filling a gap

Two sources, in this order:

1. **The server**: `GET /to_device/stream/<tag>?from=<prev_batch>&dir=b`
   returns older skipped payloads for that tag, the analogue of
   `/messages`. This needs the server to retain skipped payloads, which is
   new: retention of ciphertext it would otherwise have delivered and
   deleted. A window (say 30 days) with a per-stream byte cap keeps it
   bounded; past the window the gap falls to peers.
2. **Peers**: the existing repair exchange. Always available while any
   member is reachable, costs the server nothing, but is slower and is
   withheld for events from before the reader's invite.

The client decides which gaps to fill and when (the room on screen first),
exactly as MSC4525 leaves history to the client.

### 3.5 Sticky-like data

For payloads where only the latest matters (presence-like state, call
membership, read receipts), the sender may add a *collapse key*: an opaque
value per stream. The server keeps only the newest payload per (tag,
collapse key) and delivers it with the control class. The sender derives
the key from the secret, so the server learns only "these replace each
other".

### 3.6 What replaces `required_state`

The server holds no state, so it cannot send any. The device has two
substitutes already:

- its own encrypted account-data snapshot of each room (state, heads,
  group ticket), which a new login restores from;
- state events are in the control class, so they are never skipped while
  the stream is under its cap.

A device over the cap rejoins and takes state from the ticket's bundle.

## 4. What the server learns, and what it does not

New, compared with today's opaque queue:

- for each device, how its traffic partitions into streams, and how many
  streams (roughly its room count) it has;
- per stream: activity over time, and the control to message ratio;
- which payloads replace each other (collapse keys).

Still hidden: room ids, which devices share a room (tags differ per
recipient), senders beyond what to-device already shows, membership,
content.

To-device already shows sender and recipient of every payload, so the
social graph leaks today regardless; stream tags add the *partition* of
that graph into rooms as seen from one device. Timing correlation across
recipients (the same burst lands on n devices) links their streams, with
or without tags.

Mitigations, none free:

- **Epoch-scoped tags**: derive the room secret from the MLS exporter, so
  tags rotate with the epoch and an ex-member cannot name a stream. Costs
  the server its long-lived per-stream position (a stream becomes a chain
  of tags the client must stitch).
- **Class padding**: mark a share of messages as control, or send cover
  control payloads, to blur the ratio.
- **Coarse bump stamps**: round to a minute.

A member who has left knows the room id, hence every current device's tag.
Colluding with a server it could map streams to the room. Epoch-scoped
tags close that.

Abuse: anyone who learns a tag can send to it. Payloads that fail to
decrypt are dropped by the device as now, but they can push real ones past
`limit` or the control cap. The cap's failure mode is a rejoin, not loss,
and the server can rate-limit per sender per tag.

## 5. Over a mixnet

With the Katzenpost transport there is no server to sort for us. The same
semantics come out client-side: one mailbox per stream instead of one per
device, and the client polls mailboxes most-recent-first, newest slots
first. The mixnet hides the partition from everyone, at the price of one
poll per stream.

## 6. What it takes to build

1. **Client, no server change** (useful by itself): tag and class on
   every payload; receiver processes a drained batch per stream, control
   first, newest elidable first, rather than in arrival order. Gives the
   render order but not the bounded responses.
2. **Server**: paged to-device in sync (ordering, `limit`, `pending`,
   fairness, per-stream positions), retention of skipped payloads and the
   backfill endpoint. This is the bulk of the work and would be its own
   MSC on top of MSC4525.
3. **Collapse keys**.
4. **Epoch-scoped tags**, if the ex-member leak matters enough to pay for
   stitching.

## 7. Decided

- Leaking each device's partition of its traffic into streams to the
  homeserver is acceptable. The design in §3 stands.

## 8. Open questions

- Control cap size. Too low and busy rooms force rejoins; too high and a
  cold start is slow again. A measured rate of 3 to 10 commits per 700 events
  suggests tens is enough.
- Should repair traffic be control at all? It is bulky (up to 8 chunks of
  40KB per answer) and could instead be a third class delivered last.
- Retention of skipped ciphertext is a storage and a policy change for
  homeservers.
- Federation: to-device EDUs are per destination server, so the tag and
  class must ride in the EDU; nothing else changes between servers.
