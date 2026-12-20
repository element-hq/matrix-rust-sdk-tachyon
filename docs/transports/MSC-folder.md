# MSCxxxx: A shared folder in place of a homeserver, for rooms held by devices

`docs/hadron/MSC.md` (code name "hadron") defines end-to-end encrypted
rooms whose state and history are held by the members' devices and
protected by an MLS group. Such a room asks four things of a
homeserver: to publish device and cross-signing keys, to hand out
one-time keys and MLS KeyPackages (what an inviter needs to add a member
to the group), to deliver to-device messages, and to hold global account
data.

This proposal specifies files that do those four things in a folder
that every participant can read and write (one disk, a network share, a
synced folder), so that the rooms work with no homeserver. It does not
specify the rooms, the MLS group, or the checks made on keys and
messages (`docs/hadron/MSC.md`, `docs/boson/MSC.md`). It offers no
media repository (large payloads are sent inline), neither of the server
roles those proposals define (the arbiter, and the witness described
under Security considerations), and nothing else that `/sync` returns.

The implementation is `crates/matrix-sdk-portable-fs`. Everything here
is implemented except what is marked *proposed*. Identifiers are
unstable.

## Proposal

A client sends the same client-server requests it would send a
homeserver. Each section below says which files answer a request.

### 1. Layout

All paths are relative to the shared folder. `<user>` is a user's folder
name (§2) and `<DEVICE>` a device id.

| Path | Holds | Written by | Stands in for |
|---|---|---|---|
| `users/<user>/devices/<DEVICE>/directory.json` | the device's record of device and cross-signing keys (§3) | that device | `/keys/upload` device keys, `/keys/device_signing/upload`, `/keys/signatures/upload`, `/keys/query` |
| `users/<user>/devices/<DEVICE>/otk/<id>.json` | one one-time key or KeyPackage (§4) | that device; a claimer renames and deletes it | `/keys/upload`, `/keys/claim` |
| `users/<user>/devices/<DEVICE>/fallback.json` | the device's fallback keys (§4) | that device | `/keys/upload`, `/keys/claim` |
| `users/<user>/inbox/<ts>-<id>.json` | one to-device message (§5) | any sender | `/sendToDevice`, `/sync` |
| `users/<user>/account_data/<type>.json` | the content of one global account data event (§7) | the user's devices | account data get and set |

`<id>` is a fresh random name: 32 lowercase hex digits (a version 4 UUID
without hyphens). Every file is one JSON value in UTF-8, not canonical
JSON. A reader ignores a file it cannot parse. In `otk/` and `inbox/` it
also ignores any name that does not end in `.json` or that starts with
`.`.

Every file is written whole under a temporary name in the same folder
(the final name with `.json` replaced by `.tmp-<id>`), then renamed into
place. The rename that claims a key (§4) is the only other step that
must be atomic.

On connecting, a device creates its `otk/` folder and its user's
`inbox/`, reads back its own `directory.json` if one exists, and writes
it again (possibly with no keys in it yet).

### 2. Names

- `@local:domain` has the folder `users/local@domain`. Nothing is
  escaped. A reader maps a folder name back by splitting at the first
  `@`.
- A device id is used as a path component as it is.
- An account data type has every `/` and `\` replaced by `_`.

### 3. Device and cross-signing keys

`directory.json` is the device's record:

| Field | Value |
|---|---|
| `ts` | integer, ms since the epoch: when this device last uploaded cross-signing keys. Absent means 0 |
| `device_keys` | device id to that device's keys as uploaded to `/keys/upload`. Absent means empty |
| `master_key`, `self_signing_key`, `user_signing_key` | the cross-signing keys as uploaded; each omitted if the device holds none |

A device rewrites the whole file when it uploads:

- device keys: it sets `device_keys[<own device id>]`;
- cross-signing keys: it sets those present in the upload and sets `ts`
  to now;
- signatures: it keeps only the entries under its own user id. An
  object whose `device_id` equals its key has its `signatures` merged
  into `device_keys[<that id>]` (the object is inserted whole if there
  is no such entry). Any other object that has a `usage` list is merged
  the same way into `master_key` if the list holds `master`, into
  `self_signing_key` if it holds `self_signing`, and otherwise into
  `user_signing_key`. `ts` does not change. Everything else in the
  upload is dropped, including signatures on other users' keys. The
  answer's `failures` is always empty.

`/keys/query` for a user reads every `devices/*/directory.json` of
theirs and merges the records in the order the folder lists them,
starting from an empty record with `ts` 0:

- a device present in two records keeps the keys read first and the
  union of the `signatures` (per user, per key id; a later value
  replaces an earlier);
- if a record has a `master_key` and its `ts` is not below the merged
  `ts`, all three cross-signing keys and `ts` are taken from it (a key
  it lacks becomes absent).

The querier first creates `users/<user>/` if it is missing (a bridge
may take that as a request to fill the folder in). For a user other
than its own, while the merged `device_keys` is empty it reads again
every 250 ms, for up to 5 s. For its own user it merges the record it
holds in memory last, so that an upload it has just made shows in the
answer. The request's device filter applies; `timeout` is ignored, and
`failures` is always empty.

### 4. One-time keys, KeyPackages and fallback keys

A one-time key is one file, `otk/<id>.json`: `{"id": <key id>, "key":
<the key object as uploaded>}`. Olm keys and KeyPackages are stored
alike and told apart by the algorithm of the key id. `fallback.json` is
`{"one_time_keys": {}, "fallback_keys": {<key id>: <key object>}}`. It
holds at most one key per algorithm: an upload replaces that algorithm's
key.

To claim a key of algorithm A from a device:

1. For each file name in `otk/`, in ascending byte order: rename it to
   `otk/.claim-<id>-<name>` (`<id>` fresh). If the rename fails, another
   claimer took the file: go on to the next. Otherwise read the renamed
   file and delete it. If it parses and its key id is of algorithm A,
   that key is the answer. If not, go on to the next (the file stays
   deleted).
2. If no file gave a key: read `fallback.json` and answer with the first
   entry of algorithm A in `fallback_keys`, else in `one_time_keys`. The
   file is not changed.

A claim may name the device `*`. In these rooms all of a user's devices
share one member entry (one MLS leaf) per room, so a KeyPackage
published by any of them will do. Such a claim runs step 1 over every
folder under `devices/` in the order listed, then step 2 over them, and
is answered under the device id `*`.

A claim that finds nothing is repeated every 250 ms for up to 5 s. After
that the device is left out of the answer.

`/keys/upload` answers with the device's one-time key counts, which it
gets by reading its own `otk/`. A device reports every algorithm in its
`fallback.json` as an unused fallback key.

### 5. To-device messages

`/sendToDevice` writes message files into each recipient user's
`inbox/` (created if missing), one file per distinct content per user:
`{sender, type, device, content}`.

| Field | Value |
|---|---|
| `sender` | the sender's user id, as the writer states it |
| `type`, `content` | the event's type and content |
| `device` | the target device ids joined by `,`, or `*` for all of the user's devices |

The file is named `<ts>-<id>.json`. `<ts>` is the writer's clock in ms
since the epoch, as 13 decimal digits, zero-padded. The request's
transaction id is not used.

A reader keeps a position: the greatest inbox file name it has passed
(by byte order). A device starts with its position at the greatest name
present. On each scan (§6) it takes the names above its position in
ascending order, moves the position to each, and delivers
`{type, sender, content}` for each file whose `device` is `*` or lists
its device id. Files are never deleted, and the reader removes no
duplicates.

### 6. Noticing changes

A reader watches the shared folder recursively and scans 50 ms after any
change. With a watcher it also scans every 10 s; where it has none, it
scans every 1 s.

A scan reads the inbox (§5) and the modification time of every
`users/*/devices/*/directory.json` but the reader's own. A file that is
new, or whose time differs from the last scan, marks its user's device
list as changed (a file under a folder name that does not map back to a
user id is skipped). The times read at start are a baseline and mark
nothing. A device marks its own user changed when it uploads
cross-signing keys or signatures.

### 7. Account data

`account_data/<type>.json` holds the event's `content`. Set replaces the
file. Get reads it, and answers `M_NOT_FOUND` if it is missing or cannot
be parsed. Other devices are not told of a change.

## Potential issues

- **A claim destroys keys of other algorithms.** Step 1 of §4 deletes
  every file it takes, including those not of algorithm A that sort
  before the first that is.
- **One-time keys are one-time on one filesystem only.** Two replicas
  of a synced folder can both rename the same file. A claimer that stops
  between rename and delete leaves a `.claim-` file for good.
- **The position is not kept.** A device that restarts begins at the end
  of the inbox again and never reads what arrived while it was stopped.
  A message file whose name sorts below the position (a slow clock, a
  late sync) is never read. An unparseable one is passed, not retried.
- **Names are not escaped.** A localpart or device id may hold `/`, and
  nothing refuses `..`. A server name with a port holds `:`. A device id
  may hold `,`, which `device` cannot express. Two account data types
  can map to one file. A second implementation cannot fix these alone.
  *Proposed*: percent-encode every byte outside `[A-Za-z0-9._=-]`.
- **`device` of `D,*`.** A request sending one content to `*` and to a
  named device yields a list holding `*`, which a reader does not treat
  as all devices.
- **Unspecified orders.** Which device answers a `*` claim, which record
  wins on equal `ts`, and which record's copy of a device's keys is
  kept, all follow the order in which the folder is listed. One-time
  keys are taken in name order, not upload order.
- **A device learns that its keys were claimed** only on the next scan
  that finds a message for it or a device-list change.
- **Nothing is removed**: message files, a departed device's folder, and
  the keys of departed devices in other devices' `device_keys` all stay.
  A deleted `directory.json` is not noticed. Fallback keys are never
  reported as used.
- **Modification times** may not survive a folder syncer, or may change
  with no change of content. Whether a syncer shows half a file is the
  syncer's affair: the write-then-rename rule of §1 covers only writers
  of this format.
- Size limits and file permissions are unspecified.

## Alternatives

- One file of keys per device instead of a file per key: there would be
  no rename to claim with, so every claim would get the fallback key (as
  in `MSC-xmpp.md` and `MSC-atproto.md`).
- An inbox per device: `*` would need the device list, and a message to
  several devices would need several files.
- Deleting message files once read: one device of a user would delete
  what another has not read.

## Security considerations

Whoever can read the folder reads who writes to whom, when and how much,
every event type, every published key, and the types and sizes of
account data. Whoever can write it can delete or replace any user's
keys, inbox and account data, take every one-time key, and write a
message under any `sender`. Nothing authenticates a writer.

The layers above the transport make the same checks as with a homeserver
(`docs/hadron/TRANSPORTS.md` §4). Device keys are checked against
cross-signing and against the identity the client has already recorded
for the user. A KeyPackage is checked against the signature of the MLS
leaf it is for. `sender` is trusted for nothing: the rooms layer
authenticates who sent a message itself (by MLS, and by the encryption
it wraps its control messages in). Account data is encrypted by the
client before it is set. What a reader or writer of the folder can still
do is withhold, delay, replay and delete.

One protection of the rooms proposal is missing. There, a user's
homeserver logs a removed device out and countersigns each replacement
of the user's leaf key, so that members can tell the user's replacement
from one made by a removed device that kept the old key
(`docs/hadron/MSC.md` §2.2). A folder can do neither, so nothing settles
which replacement is the user's. The user's remedy is to recover from
secret storage (`docs/hadron/DESIGN.md` §6.7).

## Unstable prefixes

Nothing is namespaced yet. Every path component and JSON field name in
§1 and §3 to §5 (`users/`, `devices/`, `directory.json`, `otk/`,
`.claim-`, `fallback.json`, `inbox/`, `account_data/`, `.tmp-`, and the
fields of each file) would need a registered name.

## Dependencies

- `docs/hadron/MSC.md` and `docs/boson/MSC.md`: the rooms, and the
  KeyPackage algorithm names.
- The Matrix client-server API: the shapes of device keys,
  cross-signing keys, one-time keys and to-device events.
- A filesystem with atomic rename within a folder.
