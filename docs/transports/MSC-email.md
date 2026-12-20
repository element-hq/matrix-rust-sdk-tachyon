# MSCxxxx: A mailbox in place of a homeserver, for rooms held by devices

`docs/hadron/MSC.md` (code name "hadron") defines end-to-end encrypted
rooms whose state and history are held by the members' devices and
protected by an MLS group. Such a room asks four things of a
homeserver: to publish device and cross-signing keys, to hand out
one-time keys and MLS KeyPackages, to deliver to-device messages, and to
hold global account data.

This proposal specifies mails that do those four things between
ordinary mailboxes (SMTP submission to send, IMAP to read), so that the
rooms work with no homeserver and with no change to a mail server. It
does not specify the rooms, the MLS group, or the checks made on keys
and messages (`docs/hadron/MSC.md`, `docs/boson/MSC.md`). It offers no
media repository, neither of the server roles those proposals define
(the arbiter and the witness), and nothing else that `/sync` returns.

Email has no key server. Autocrypt's answer, which Delta Chat lives on,
is to not need one: every mail carries its sender's keys and a reader
remembers them. This proposal does the same, and adds a request mail
and its reply for the two things Autocrypt does not need: keys for
someone who has never written to us, and keys that are used once.

The implementation is `crates/matrix-sdk-portable-email`. Everything
here is implemented except what is marked *proposed*. Identifiers are
unstable.

## Proposal

### 1. Names

`@local:domain` has the address `local@domain`, and an address maps
back by splitting at the first `@`. Nothing is escaped, so a user id
whose localpart is not a valid address local part cannot be used.

### 2. A mail

Every mail has the subject `hadron`, one recipient, and a `text/plain`
body that is one JSON object, the envelope:

| Field | Value |
|---|---|
| `type` | `to-device`, `keys-request`, `keys`, `claim-request`, `claim` or `account-data` |
| `device` | the sending device's id |
| `directory` | the sender's directory (§3) |
| `request` | on a request: a fresh id |
| `reply` | on an answer: the `request` it answers |
| `letter` | on `to-device` (§5) |
| `claim` | on `claim-request` and `claim` (§4) |
| `account_data` | on `account-data` (§7) |

The sender is the address in `From`. A reader ignores a mail with
another subject or a body it cannot parse, and a mail whose `From` is
its own user and whose `device` is its own.

### 3. Device and cross-signing keys

A directory is the record the folder transport keeps per device
(`MSC-folder.md` §3: `ts`, `device_keys`, `master_key`,
`self_signing_key`, `user_signing_key`), here covering every device of
the user that the sending device knows: its own item merged with those
its user's other devices have mailed (the item with the later `ts`
gives the cross-signing keys).

- A reader keeps, per sender and sending device, the last directory it
  read, and answers `/keys/query` for a user with the merge of those.
  A directory that differs from the one kept is a change to that user's
  device list.
- When a device uploads device keys that differ, cross-signing keys or
  signatures, it also mails a `keys` envelope with no `reply` **to its
  own address**. That is how the user's other devices learn of it, and
  what a later device finds (§6).
- `/keys/query` for a user of whom nothing is kept sends that user a
  `keys-request` and waits up to 15 seconds for a `keys` whose `reply`
  matches. Every device of the user answers. No answer means no keys,
  and the inviter tries again later: someone who has never written and
  is offline cannot be invited.

### 4. One-time keys, KeyPackages and fallback keys

A device keeps the one-time keys, KeyPackages and fallback keys it
uploads; they are not published.

`/keys/claim` sends the user a `claim-request` whose `claim` is
`{"device": <device id or "*">, "algorithm": <algorithm>}` and waits
up to 15 seconds for a `claim` whose `reply` matches. `*` asks for a
KeyPackage of the user's one MLS leaf, which any of their devices can
give.

A device the request names (or any device, for `*`) answers with
`claim: {"id": <key id>, "key": <the key>}`: a one-time key of the
algorithm, which it then forgets, else its fallback key of the
algorithm, which it keeps. A device with neither does not answer. The
claimer takes the first answer. A claim on the claimer's own device is
answered from its own keys, with no mail.

### 5. To-device messages

`/sendToDevice` sends each recipient user one `to-device` mail per
distinct content, whose `letter` is as in `MSC-folder.md` §5:

| Field | Value |
|---|---|
| `sender` | the sender's user id |
| `type` | the event type |
| `device` | the device ids it is for, joined by `,`, or `*` |
| `content` | the event content |

### 6. Reading the mailbox

A user's devices share one mailbox (`INBOX`). Nothing is flagged, moved
or deleted: each device keeps the UID of the last mail it read, and
reads the mails after it in UID order.

A device with no place in the mailbox reads all of it once, taking only
mails from its own user's address (their directories and account data,
§7) and ignoring the rest, then keeps the last UID. So a new device
answers no old request and reads no message sent before it existed.

The implementation polls every second with `NOOP` and `UID SEARCH`;
IMAP IDLE is *proposed*.

### 7. Account data

Setting global account data mails an `account-data` envelope to the
device's own address, with `account_data: {"type": <event type>,
"content": <the content>}`. The value of a type is the content of the
last such mail in the mailbox from the user's own address. A device
answers a read from what it has read of the mailbox (and what it set
itself), so another device's write is seen once it is read.

## Potential issues

- **Request and reply need the peer online.** A first contact and
  every claim wait for a device of the other user to answer. A
  published key directory (WKD, say) for directories and last-resort
  KeyPackages would remove the wait for both.
- **A mailbox only grows.** Every mail stays, and a new device reads the
  whole inbox. A folder of its own for what a user mails themselves,
  and deleting to-device mails every device has read, are *proposed*.
- **Old devices are never forgotten.** A directory mailed once is merged
  for ever, as with the other transports that publish records.
- **`*` claims cost a KeyPackage per device** when several devices of a
  user are online: each answers, one answer is used.
- **Mail servers limit senders.** Stalwart's defaults (25 mails an hour
  from a domain to an address, ten mails on a connection) are below
  what joining one room sends. The implementation retries a refused
  mail on a new connection; rate limits have to be raised on the
  server.
- **Spam filters and size limits** apply as to any mail: a JSON body
  under an unvarying subject is unusual, and a large Welcome may exceed
  a limit. Neither was met on the test server.
- The implementation speaks clear-text IMAP and SMTP with PLAIN
  authentication and does not check `UIDVALIDITY`.

## Alternatives

- **Autocrypt headers** in place of a directory in the body: they hold
  one OpenPGP key, not device and cross-signing keys.
- **`\Seen` as the place in the mailbox** (the first version of this
  transport): simpler, and one device per mailbox.
- **IMAP `APPEND`** for what a user mails themselves: no SMTP round
  trip, at the cost of writing from a second IMAP session.
- **An IMAP `METADATA` entry or a draft** for account data.

## Security considerations

A mail server reads who writes to whom, when and how much, every
envelope type and event type, every key in a directory, and the types
and sizes of account data. It, and anyone who can send mail with a
forged `From`, can write a message, a directory or an answer under any
address: nothing here authenticates a sender (DKIM, where checked,
binds a mail to a domain, not to a device).

The layers above the transport make the same checks as with a
homeserver (`docs/hadron/TRANSPORTS.md` §4): device keys are checked
against cross-signing and against the identity already recorded for a
user; a KeyPackage against the signature of the MLS leaf it is for;
`sender` and `From` are trusted for nothing; account data is encrypted
by the client before it is set. A forged `account-data` mail from the
user's own address can replace account data with something the client
cannot decrypt, or with an older value, which is the withholding and
replay any transport allows. Anyone can take a device's one-time keys
and KeyPackages by asking, until only the fallback ones are left.

As with the folder, there is no witness: nothing settles which
replacement of a user's leaf key is the user's
(`docs/hadron/MSC.md` §2.2), and the remedy is to recover from secret
storage.

## Unstable prefixes

Nothing is namespaced yet: the subject `hadron`, the envelope's field
names and its `type` values would need registered names.

## Dependencies

- `docs/hadron/MSC.md` and `docs/boson/MSC.md`: the rooms, and the
  KeyPackage algorithm names.
- `MSC-folder.md`: the directory record and the letter.
- The Matrix client-server API: the shapes of device keys,
  cross-signing keys, one-time keys and to-device events.
- SMTP submission (RFC 6409) and IMAP4rev1 (RFC 3501).
