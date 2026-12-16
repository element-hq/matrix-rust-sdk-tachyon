# Photon: Matrix rooms held by their clients

Photon (`experimental-photon`) runs a Matrix room with no server-side room.
Each participating client keeps the room's event DAG, authorises events and
resolves state itself, and exchanges events with the other members' devices
as encrypted to-device messages. It adds this to the upstream SDK without
changing the room list, timeline or send queue: what a client accepts is
injected into the normal sync pipeline. It does not attempt a new group
key agreement (it uses Megolm as it stands; MLS is the next layer,
`docs/boson/DESIGN.md`), it hides nothing about who talks to whom from a
homeserver, and it has no push, search or server-side history.

The wire behaviour, written as a proto-MSC, is in [`MSC.md`](MSC.md). This
file describes how the SDK implements it.

## 1. Shape

| Concern | In a photon room |
|---|---|
| Who is in the room | `m.room.member` events, resolved by each client |
| Which devices get traffic | the devices of every joined or invited user, as `/keys/query` lists them, cross-signed by their owner (by default) |
| Encryption and transport | one Megolm session per sender per room; the ciphertext is a plain to-device message, the session key is shared over Olm |
| Room version | 12, with MSC4242 state-DAG links (`prev_events`, `prev_state_events`, no `auth_events` on the wire) |
| Auth rules and state resolution | the v12 rules and state resolution v2.1, run on the client |
| Event id | the v12 reference hash of the event, covering `prev_state_events` |
| Room id | `!` and the hash of the create event (the v12 rule) |
| Who wrote an event | the event's signature, by a key the sender's member event delegates (§4) |
| Reaching the rest of the SDK | a synthetic sliding sync (MSC4186) response through `process_sliding_sync` |

The homeserver is used for login, `/keys/*`, `/sendToDevice` and the
to-device part of `/sync`.

## 2. Code map

All under `crates/matrix-sdk/src/photon/`.

| File | Holds |
|---|---|
| `event.rs` | The event (`PduWire`, `Pdu`): canonical JSON, the content hash, the event id, the room id of a create event, the size limit, signing |
| `identity.rs` | Member keys: member ids, locators, the signing-key delegation (§4) |
| `neutrino/` | Auth rules, auth-event selection and state resolution (§5) |
| `dag.rs` | `RoomDag`: accepting an event, verdicts, extremities, current state, the canonical order |
| `time.rs` | Fractional-index strings that place an event in the canonical order |
| `store.rs` | Loading and saving a room's DAG in the event cache store; the walks that answer repair requests |
| `transport.rs` | The to-device content types |
| `mod.rs` | The `Photon` handle (`Client::photon()`): sending, recipient selection, receiving, parking |
| `lifecycle.rs` | Create, invite, join, leave, kick, ban |
| `repair.rs` | Heads announcements, fetching missing events, bootstrapping a room on a new device |
| `ephemeral.rs` | Typing notices and read receipts |
| `inject.rs` | Feeding accepted events to the rest of the SDK |

Storage is in the event cache store of `matrix-sdk-base` (trait and memory
store), `matrix-sdk-sqlite` and `matrix-sdk-indexeddb`.

## 3. Events

An event on the wire is the Matrix PDU minus what a server would add:
`type`, `content`, `state_key`, `sender`, `origin_server_ts`, `room_id`
(absent on the create event), `prev_events`, `prev_state_events`, `hashes`
and `signatures`. There is no `event_id`, `auth_events`, `depth` or
`unsigned`. The event id is derived by every receiver; `hashes` is kept by
redaction, so the id commits to the content. An event is at most 65,535
bytes of canonical JSON.

`Pdu` is the wire event plus what the client derives: its id, and the
verdicts (`auth_events`, rejected, soft-failed) the DAG reaches when it
accepts the event. Verdicts are never sent and never trusted from storage
written by anyone else: they are a function of the events.

## 4. Who a member is, and who wrote an event

Inside the DAG a `sender`, a member `state_key` and a power-level entry are
a *member id*. For a user with a cross-signing identity it is
`@<unpadded urlsafe base64 master key>:key.invalid` (`.invalid` is reserved
by RFC 2606, so it is never a server). A user without one is identified by
their mxid.

Addresses are in member event content as `locators` and are used only at
the edges: to find a member's devices and route to-device traffic, and to
give the base store and the UI a readable id.

A member's events are signed by a *signing key* that their own member event
delegates (the creator's delegation is in the create event too, since no
member event precedes it). The chain is: the master key (the member id)
signed the self-signing key, which signed the signing key. The signing key
is derived from the self-signing key's seed, so every device of the user
that holds the cross-signing keys can write and no other can. Every event
carries the sender's signature over its event id, and `RoomDag::accept`
checks it on every path by which an event arrives (live, repair, invite
bundle, room bootstrap), against the delegation in the state before the
event. An event that fails is dropped, not kept as rejected, because the id
does not cover the signature and the real event has the same id.

A room created by an mxid (a user with no cross-signing identity) has no
delegations and its events are unsigned. A client that requires
cross-signed devices (the default, `set_require_cross_signed_devices`)
refuses to hold such a room.

What this does not give: deniability (a signed event is a transferable
proof of authorship), and protection of content from a relay that cuts an
event down to its redacted form (the id still matches; the first copy a
client holds wins). A member event that arrives stripped of its content is
refused, because it carries the delegation.

## 5. Auth rules and state resolution

`photon::neutrino` is a copy of three files of neutrino-room, the reference
implementation of MSC4242 on room version 12: `auth_rules.rs`,
`auth_events.rs` and `state_res.rs`, with the event type bound to the
photon `Pdu` and the state provider implemented by `RoomDag`. They keep
neutrino's AGPL-3.0 licence and say so at the top. `neutrino/mod.rs` holds
what those files imported, plus the state-independent checks the auth rules
assume have already run.

Why a copy and not ruma's `state-res`: neutrino already has what MSC4242
needs (validation of `prev_state_events`, the state before an event as the
resolution of the state after each of its `prev_state_events`, selection of
`auth_events` from that state, rules named after the spec's rule numbers),
and ruma's crate covers only the rules and the resolver. Why a copy and not
a dependency: neutrino is built against a different ruma.

The resolver is model checked through `RoomDag`
(`tests/photon_model.rs`): rooms are driven through every order of a few
concurrent state events, and checked for agreement between members who
hold the same.

Two points of the resolver matter to every layer above: rejected events are
excluded from resolution, and the conflicted subgraph is the spec's set of
events on auth paths between conflicted events.

## 6. The DAG

`RoomDag` is a synchronous working set over what the store holds for a
room. `accept` takes one event and returns a verdict:

- **Rejected**: it fails the shape checks, the MSC4242 reference checks
  (`prev_state_events` non-empty, each an accepted state event of this
  room; no rejected `prev_events`) or the auth rules against the state
  before it. It is kept so that events citing it can be rejected too.
  (Under a seal, one that fails the auth rules and stands on a void event
  is soft-failed instead, `docs/boson/DESIGN.md` §3.6.)
- **Soft-failed**: a message authorised by the state before it but not by
  the room's current state (its sender was removed meanwhile). Kept for its
  descendants, not shown, not an extremity. State events are not
  soft-failed against current state.
- **Accepted**, or **Duplicate**.

An event with unknown parents is not judged: the caller parks it and asks
for the parents (§9).

Whatever the working set has not loaded it asks for by returning
`DagError::Need`; the caller loads that and calls again (`Photon::with_dag`
in `store.rs`). Every lookup that can miss comes before any mutation, so
the retry is safe, and accepting an event is idempotent.

**Order.** Each event has a *time*: a string that sorts in the room's
canonical order, a topological sort of both parent links with ties broken
by `(origin_server_ts, event_id)`. Times are fractional indices
(`time.rs`), so a late event is given a time between its neighbours and no
other event's time changes. The order is the same on every client that
holds the same events.

**Storage.** Event contents are stored as cached events; links, verdicts
and times as photon records; the state history as rows that say which
event held a `(type, state_key)` slot over which range of times. Verdicts
are re-derivable from the events, and a store written by this client is
the only one trusted for them.

**Redactions** are judged when shown: one takes effect only if its sender
is the target's sender or has the room's `redact` power level.

**The seal.** `RoomDag` can be given a *seal*: a set of state heads such
that a state event counts only if it is an ancestor of the seal, built on
it, or authorised by the state at it. Photon rooms set none. It is how the MLS layer binds room state to the
order of its commits (`docs/boson/DESIGN.md` §3.6).

## 7. Sending and receiving

`Room::send` and the send queue route to `Photon::send_event` for a photon
room. The client builds the event on its current extremities, accepts it
into its own DAG (so an event it would refuse is never sent), and encrypts
it once with the room's outbound Megolm session. The same ciphertext goes
to every recipient device as a plain to-device message.

Recipients are the devices of every user who is joined or invited in the
state before or after the event (the union, so that a kick reaches the user
it removes). Devices are the user's device list, without dehydrated
devices and, by default, without devices their owner has not cross-signed.
The Megolm session is rotated when a device it was shared with leaves the
recipient set.

No server tells a photon client when another user's devices change, since
the users share no server-side room. Each payload therefore carries a hash
of its sender's own device list, and a recipient queries the sender's keys
when the hash differs from its own view (`MSC.md`, *Recipients of an
event*).

Where the homeserver advertises it, the recipient list is sent as a delta
against a set the server has cached (`MSC.md`, *Server extension*).

On receipt a client authenticates the Megolm session's device, checks the
event's `sender` belongs to that device's user, and offers the event to the
DAG. Events for an unknown room, or with unknown parents, are parked (up to
4,096 per room, in up to 1,024 rooms) and retried when another event for
the room is accepted.

## 8. Rooms: create, invite, join

`create_room` writes the genesis: create, the creator's join, power levels,
join rules (invite) and optionally a name. Nothing is sent, as nobody else
is in the room.

An invite is two things. The inviter authors the `m.room.member` invite and
accepts it, then sends the invitee's devices an *invite bundle* over Olm:
every accepted state event of the room. Then it fans the invite event out
like any other. The invitee rebuilds the DAG from the bundle, re-running
authorisation from the create event, and shows an invite with the stripped
state a server's `invite_state` would carry. On join it authors a join on
the extremities it holds and shows what it has. The checks on a bundle and
what it cannot protect against (omission) are in `MSC.md`, *Invite
bundles*.

Kicks, bans and leaves are membership events like any other. A client that
sees its own membership become `leave` or `ban` marks the room left.

## 9. Repair

Events go missing: delivery fails, a bundle omits a branch, a member's new
device holds nothing. Repair is pull-based, over Olm, between two devices
(`MSC.md`, *Repair*, has the messages):

- `resync()` announces a room's extremities (*heads*) to every member
  device. The application calls it on startup and periodically.
- A device that learns of an event it cannot place asks the device that
  cited it (`get_missing`), and accepts only what is hash-reachable from
  what it asked for. An unanswered request keeps other peers from being
  asked for the same ids for 30 seconds, and the same peer for 90.
- A device that hears of a room it holds no DAG for asks for the room
  (`get_room`), and adopts the answer only if its resolved state shows the
  device's user joined or invited.

History is gated per user: an answer includes every state event (auth needs
them) but only the messages in whose state the asking user was joined or
invited.

## 10. Injection

`inject.rs` builds a synthetic sliding sync response for the events a room
gained and passes it through the real `process_sliding_sync`. That updates
the state store and `RoomInfo` (room list, display name, membership)
without touching the sync token or the crypto to-device processor. The
event cache is then fed synchronously and the sync handlers run without
the room-updates broadcast, so the cache's own listener does not deliver a
second copy.

A room is marked as photon in `RoomInfo`. That marker, not the room's
encryption state, is what routes or suppresses the server calls that have
no meaning for it: `/members`, typing, receipts, read markers, `/join`,
`/leave`, `/invite`, kick and ban, sliding sync subscriptions and
back-pagination. The send queue skips its eager save of the unencrypted
copy.

When an accepted event sorts before events already shown (fetched history,
or a concurrent event with an earlier timestamp), the client injects the
canonical tail again from that event onwards, and the event cache moves
the re-delivered events to the end.

Rules the injection path keeps:

- A synthetic response never reaches the crypto to-device processor.
- There is exactly one writer per event id into the event cache.
- Injection takes the state-store lock itself and is never run under the
  sliding sync guard.
- After a state change the whole resolved state is projected again, never
  a diff.

## 11. Shortcuts

Each is marked `Shortcut:` in the code, with its ceiling.

- **Order repair re-sends the timeline tail** (§10). An event cache API to
  insert at a position would avoid it.
- **Repair asks one peer at a time** for a given event, and does not move
  to another while the first has not answered within the patience above.
- **An invite bundle is one to-device message**, so the room's state DAG
  has to fit in one (`MSC.md` discusses chunking).
- **The room id is on the envelope** of every encrypted event, visible to
  the homeserver.
- **Pre-invite history is not shared**: an invitee's history starts at the
  state bundle.

The FFI surface (`bindings/matrix-sdk-ffi/src/photon.rs`) is enabling
photon, creating a room, `resync` and exporting a room for debugging;
everything else goes through the ordinary room API.

## 12. Known issues

Open or accepted. None has been exercised with a proof of concept.

- **Some queues are bounded only indirectly.** Parked events are capped
  (§7), as are the rooms a device has asked for. The bookkeeping of what
  is wanted, lacking and being asked for is bounded only through those
  caps. A member, or a stranger who can address a device, can make it
  hold up to those limits.
- **Delivery checks are looser than they could be.** A sender device whose
  user identity has a verification violation, or is not pinned, is still
  accepted; with cross-signed devices not required, so is a session whose
  sender does not match. The Megolm envelope is given a constant event id
  and timestamp, which probably defeats Megolm's replay detection (not
  verified; the DAG drops a replayed event as a duplicate).
- **Repair can be made to work for a peer.** `get_missing` is answered to
  any joined or invited user with up to 320 KiB per request, and the room
  list's activity stamp is taken from `origin_server_ts`, which the sender
  chooses.
- **Who may fetch a message is judged by one fork's state.** An answer
  holds back a message sent while its asker was neither joined nor
  invited, by the state after the last state event before it in the
  room's order, on whichever fork that was. Where two forks each hold
  state the other lacks, a message that joins them can be held back from
  a member the other fork let in, until a state event joins them too. A
  group's commits are sent to any member who asks, whatever the rows say
  (a device that cannot fetch a commit cannot follow the group, and a
  commit says no more of the room than state does).
- **Repair liveness.** A gap is asked of the device that revealed it; if
  that device is offline the gap waits for another peer's heads.
- **A relay can strip an event's content** to its redacted form (§4); the
  copy with matching content is not preferred if it arrives later.
