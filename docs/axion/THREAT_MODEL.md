# Axion: threat model

Who axion (`DESIGN.md`) defends against and what it leaves undefended.
Everything in `docs/hadron/THREAT_MODEL.md` still stands under it; this
file is only what axion adds or changes. `DESIGN.md` §1 names the two
adversaries (A reads the server's storage later, B watches it live) and
§11 lists what is still seen. Axion does not defend against B.
`KNOWN_ISSUES.md` lists what is open.

## 1. What is hidden, and from whom

- **The membership graph**, from adversary A. Mailboxes keep it out of what a server stores: a later
  reader of its database finds logs under random ids and not whose they
  are. A server that records requests as they come still learns it:
  one fetch names all of a device's mailboxes, a send comes from the
  sender's address, and arbiter reports are sent logged in. Files
  are kept for a token and fetched vouched for by a mailbox of the
  room they were sent to, so a room's mailboxes are seen fetching
  them; avatars and thumbnails are still fetched logged in. Invites, Welcomes, KeyPackage claims and key queries
  carry no login, but come from an address (a key query names one
  user, and is made once per user a device comes to know). Members without a mailbox are sent
  to-device, which names both ends, except in a room made to be
  reached by mailbox only, where they are not sent to. An invitee is written to at the
  mailbox their KeyPackage was published with, which their own server
  knows is theirs: it sees an invite of theirs getting traffic, and
  from which servers, and can tie the mailbox their join names to it. **open** (tier B, or a mixnet: `DESIGN.md` §10)
- **Trust.** Tier A needs the server honest about what it does not
  keep (`DESIGN.md` §9), which is weaker than anything hadron asks.

## 2. What axion lets an adversary do

- **A removed member** still knows the others' mailbox addresses and can
  write junk to them. It fails to decrypt and is dropped; the mailbox
  moves when the leaf does.
- **Anyone with a token** can make mailboxes and fill them, leave
  to-device messages for any user and claim their KeyPackages, without
  being named. A server cannot block them by account, only count tokens
  (4096 a week each) or refuse a whole server. Nothing limits writes to
  a mailbox once it exists. **open**
- **What is left for a user by nobody** opens only if sealed to a
  KeyPackage of theirs and signed by a leaf under the sender's master
  key; the rest is dropped. Running a user out of one-time KeyPackages
  leaves their fallback, as in hadron.
- **A server** can drop or hold back a mailbox's entries, as it could
  to-device messages. One that issues tokens under a key per account,
  instead of one for all, links them again: the client cannot tell.
  **open**
- **A server on the path of a KeyPackage claim** cannot name the mailbox
  an invitee is written to: the package's leaf key signs it (U15). It
  still sees that somebody claimed a package of the user's, so that an
  invite is coming.
- **Whoever invites** says where the room writes to the invitee until
  they join, so can lose them that traffic (they could withhold the
  invite as well) or point a room's traffic at somebody else's mailbox.
- **A copy of a leaf key** reads its owner's mailboxes with no login and
  no trace, for a week at most (the leaf moves weekly), plus what
  stragglers write to the old mailbox in the 30 days before it is
  deleted (U14).
- **A device that was removed** cannot find or write the user's saved
  rooms or room list (U18). It can still delete or replace the lockers
  under the pointer key (the device group as saved, the wrapped key,
  admissions), which makes a new login wait for a device of the user's
  or the succession key and plants nothing (each is checked by
  signature).
- **Push.** A homeserver learns which mailboxes have devices that take
  push, how many, and which writes wake them (so: messages, as against
  everything else). A push gateway learns a device's token when it is
  woken and which tokens are woken together. The two colluding link a
  device's token to its mailboxes, and so its rooms' mailboxes to each
  other. Anyone who learns a handle can wake that device until the
  handle runs out (45 days), and no more than wake it (U17); the
  gateway's own limits are what stop a flood.
- **Device lists.** With `axion_hide_devices` another user or another
  server is not told a user's devices (U13); the user's own homeserver
  still holds them.
