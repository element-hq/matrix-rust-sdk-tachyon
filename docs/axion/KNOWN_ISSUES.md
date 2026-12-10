# Axion: known issues

What is open or deliberately accepted in axion (`DESIGN.md`), in the SDK
and in the Synapse and Sygnal forks it needs. Each entry says what the
issue is, what it costs and why it stands. Hadron's own are in
`docs/hadron/KNOWN_ISSUES.md`. The entries come from reading the code;
none has been exercised with a proof of concept.

## 1. Accepted

**Tier A only.** A server that records requests as they arrive learns
the graph: one fetch names all of a device's mailboxes, and a send comes
from the sender's address. Defending against it is tier B (`DESIGN.md`
§10), which is not built.

**Stock Olm machinery still runs** beside axion: device keys, Olm
one-time keys, cross-signing, verification, secret gossip (which carries
the self-signing seed), key backup and dehydration. A user's own
homeserver therefore still holds their device list.

**Key reuse.** The pointer key is used as an AES key, an HMAC key and
HPKE key material; one sealing label serves inbox keys and KeyPackage
init keys, so an invite sealed to an inbox key is taken (the recipient
cannot be swapped: the signed body names it). No exploit found.

**A leaf key copied once reads its owner's mailboxes for up to a week**
(U14), with no login and no trace: the server keeps no reader positions,
by design.

## 2. Open: what the server keeps

`DESIGN.md` §9 lists what a server must not keep for tier A to hold.
The Synapse fork's tables keep to it; the following do not.

- **Request logs.** Stock Synapse logs IP, requester, size and path for
  every request. A write releases every waiting fetch at once, so each
  send's log line is followed by one per local member's IP, and those
  IPs also make authenticated requests. Media ids are in download
  paths. Nothing enforces §9 here; it rests on the operator.
- **Row order.** A first use issues a token, spends it and creates a
  mailbox in adjacent rows, one of which names the account. The
  federation outbox, media rows and the to-device inbox carry times and
  serial ids.
- **Whether storage-order and timing links are in scope** for the
  adversary who copies the database is undecided.
- **Token keys are unencrypted in the database.** A copy mints tokens
  for two weeks. Tokens of honest users stay unlinkable.
- **The token key is not pinned** across sessions or devices, so a
  server can issue under a key per account and link every token to its
  account. The client cannot tell.

## 3. Open: what can still be linked

- **An invitee's account is tied to the room.** The reception mailbox id
  is in the KeyPackage the account uploads, and the same ciphertext lies
  in every recipient's mailbox, so the room's local mailboxes join up.
  The last-resort package's mailbox serves every invite made with it,
  for up to a year.
- **The arbiter is told the account**, also in a room reached by mailbox
  only (U11 does not cover it).
- **A room reached by mailbox only still falls back to the account** for
  a file whose room is not known (an invite's or Welcome's payload), for
  saved rooms when a locker read comes back empty, and for key queries
  and uploads.
- **Wakes go out one request per mailbox per write**, so the gateway and
  the push provider see which devices are woken together, message by
  message, which is the room. Handles are bound to no mailbox, slot or
  homeserver, and the gateway has one key with no rotation.
- **Whoever knows a mailbox id can wake its devices in a pattern**
  (`wake` is an unsigned flag, unvouched across federation), and a
  pattern seen at a device or gateway ties the mailbox to it.
- **Device lists, where withheld (U13), still leak**: a claim for any
  device walks the devices in turn, and device-list updates still go to
  servers that share an ordinary room with the user.
- **The server says which mailbox ids exist** (it answers differently
  for a missing mailbox and a refused one). A device renews everything
  it takes up within a day of logging in. The wake table holds the
  gateway's address and handles of one length per device.
- **Another homeserver** sees which of its mailboxes form a room, the
  origin server, sizes and times. Nothing is padded.

## 4. Open: abuse and replay

- **Anyone with a token** can make mailboxes and fill them, leave
  to-device messages for any user and claim their KeyPackages, unnamed.
  A server can count tokens (4,096 a week per account) or refuse a whole
  server, not block an account. Nothing limits writes to a mailbox once
  it exists. A removed member still knows the others' mailbox ids until
  their leaves next move.
- **Claims are free and cost the victim**: each replaced package costs
  its owner a token and a mailbox to read for the package's lifetime;
  past 2,048 mailboxes a fetch is refused.
- **Signed requests** are good for 300 seconds either way, carry no
  nonce and are bound to no server. A send's signature covers the sender
  and the content's hash, not the recipients or `wake`.
- **A removed device can delete or replace the lockers under the pointer
  key** (the saved device group, the wrapped key, admissions). Each is
  checked by signature, so this delays a new login and plants nothing.
- **Tokens do not work across federation**; a write to another server's
  mailbox is vouched for by the sending server.

## 5. Not built

Tier B; the device group's own traffic and device keys moved off the
account; arbiter reports by mailbox key; an app that takes the wake-up;
unencrypted files and thumbnails fetched without the account.

## 6. Not determined

- Whether a room made by a creator whose devices are unsigned can pass
  for a device group and so fall out of the shared-leaf mode.
- Whether the SDK's own sync loop later queries by account the users it
  first queried as nobody.
- The design's open decisions (`DESIGN.md` §14).
