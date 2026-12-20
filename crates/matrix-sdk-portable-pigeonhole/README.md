# matrix-sdk-portable-pigeonhole

Hadron rooms over the Katzenpost mixnet's Pigeonhole storage: a katzenqt1
group in which each device writes a stream of its own and reads every
other. The design and what a device posts are in
`docs/hadron/TRANSPORTS.md` §2.4 and the crate's module documentation.

This crate links `pigeonhole_protocols`, which is AGPL-3.0-only.

## Running the tests

```sh
# In memory (no mixnet), about half a minute:
cargo test -p matrix-sdk-portable-pigeonhole

# Over a mixnet, through its client daemon:
PORTABLE_KP_DAEMON=127.0.0.1:33000 PORTABLE_WAIT_SECS=3600 \
  cargo test -p matrix-sdk-portable-pigeonhole --test pigeonhole -- --nocapture --test-threads=1
```

`RUST_LOG=warn,matrix_sdk_portable_pigeonhole=debug` lists every post with
its size in bytes and boxes. `--nocapture` prints how long each step
waited.

## What it costs (2026-12-19)

Measured on two mixnets. A box is 1549 bytes. Hadron's default
ciphersuite (X25519), not X-Wing. Both users' devices share one client
daemon, and so its send rate.

- **namenlos**, the public Katzenpost mixnet: 1 s mean delay a hop,
  clients sending a packet a second.
- **local**, a docker mixnet (`portable-matrix/katzenpost/local.sh`): 3
  mixes in 3 layers, 1 gateway, 1 courier, 3 replicas, 20 ms a hop,
  clients sending 20 packets a second, decoys on. Run twice: as
  Katzenpost ships, and with one constant changed, the key exchange the
  replicas' envelopes use (`ReplicaNIKEScheme`, compiled into the client
  daemon, courier and replicas), from `CTIDH1024-X25519` (which namenlos
  runs too) to `X25519`.

A step's time is how long the test waited for it, checked every 2 s; its
boxes are those posted during it. Boxes are our posts only: the
group's own client writes more (a voucher and its reply for each device
that joins, introductions, receipts). In memory, where every box can be
counted, the two-user test writes 36 in all for our 25, and the second
device test 121 for our 90. Making the room, the invite and the
join are not a step of their own: their boxes are under the first
message, which waits for them.

### Two users

Alice and Bob each join the group, publish their keys, Alice makes a room
and invites Bob, Bob joins, and each reads a message from the other
(`test_two_users_chat_over_pigeonhole`).

| Step | Boxes | namenlos | local, CTIDH1024-X25519 | local, X25519 |
|---|---|---|---|---|
| A voucher (the founder and the joiner in the group) | 1 | 130 s | 4 s | 2 s |
| A place in the group | 1 | 140 s | 8 s | 6 s |
| Each has the other's keys | 4 to 8 | 168 s | 18 s | 6 s |
| Room, invite, Welcome, join, and Alice reads Bob | 17 to 19 | 126 s | 20 s | 4 s |
| Bob reads Alice | 1 | 168 s | 6 s | 2 s |
| The whole test | 26 to 28 | 1127 s (19 min) | 104 s | 28 s |

In memory the same test posts 25 boxes: keys 7, the Welcome 7, the invite
4, the join 2, the joiner's commit for a slot to send from 3, a message
each 2. Over a mixnet a device's keys are sometimes posted once more (2
boxes), which is the spread above.

### A second device

Alice and Bob as above, with one message; then Bob logs in on a second
device, which learns his identity, opens secret storage with his recovery
key, takes the room up and says something both others read
(`test_a_second_device_takes_up_its_rooms_over_pigeonhole`).

| Step | Boxes | namenlos | local, CTIDH1024-X25519 | local, X25519 |
|---|---|---|---|---|
| A voucher | 1 | 50 s | 4 s | 2 s |
| A place in the group | 1 | 46 s | 8 s | 6 s |
| Each has the other's keys | 4 to 6 | 142 s | 18 s | 6 s |
| Room, invite, Welcome, join, and Bob reads Alice | 19 | 96 s | 10 s | 2 s |
| The second device: a voucher | 0 | 26 s | 4 s | 2 s |
| The second device: a place in the group | 1 | 60 s | 16 s | 6 s |
| It has Bob's identity (his account data is posted for it) | 21 | 1158 s | 110 s | 22 s |
| It opens secret storage and imports the secrets | 0 | 0 s | 0 s | 0 s |
| It takes the room up | 29 | 1943 s | 200 s | 30 s |
| Alice and Bob read what it says | 12 to 14 | 453 s | 54 s | 10 s |
| The whole test | 90 to 92 | 4467 s (74 min) | 472 s | 95 s |

These were run before a stream was bound to its device (a `hello` of one
box from each of Bob's devices to the newcomer: 2 boxes more here, none
in the two-user test).

### One box

On the local mixnet, straight to the client daemon:

| | CTIDH1024-X25519 | CTIDH512-X25519 | X448 |
|---|---|---|---|
| The daemon encrypts a write or a read (no network) | 0.9 s | 0.24 s | 1 to 3 ms |
| Write a box | 1.8 to 2.1 s | 0.71 to 1.16 s | 0.33 to 0.51 s |
| Read a box (the same for one not written yet) | 1.9 to 2.2 s | 0.66 to 0.98 s | 0.30 to 0.49 s |
| Four at once | 5.5 to 5.7 s | not timed | not timed |

(X25519 was not timed box by box; X448 ran the tests in the same time as
X25519, 129 s against 123 s. The tests were not run on CTIDH512.) With
CTIDH1024 the daemon spends 0.9 s encrypting each request and 0.26 s
decrypting each reply, one request at a time, so a device moves about a
box every 2 s however fast the mixnet is. The mixnet's own share is three
round trips of about 0.2 s: the request, then two more to collect the
answer from the courier.

### Before

As first built the two-user test posted 84 boxes and the second device
176; on namenlos the two users took over 40 minutes and the second
device test failed after an hour. What changed: a letter is one post for
all it is for, account data waits for a second device, posts are
deflated, the Welcome goes ahead of the invite, nothing is posted for
our own user while it has one device, and empty streams are read again
at a quarter of the mixnet's send rate in place of a backoff to a minute
(`docs/hadron/TRANSPORTS.md` §2.4).
