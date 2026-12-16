# Hadron invariants

What hadron (`DESIGN.md`) guarantees, where each guarantee is enforced,
and what checks it. It covers what hadron adds to boson, and the
guarantees of the layers below that hadron depends on; it does not cover
what a homeserver learns (`docs/axion/INVARIANTS.md`). Who the guarantees
defend against is in `THREAT_MODEL.md`.

A change that adds, weakens or removes a guarantee changes this file, and
a new rule is checked against §1 before it is added. Ids are stable: code
comments cite them.

Status of each line:

- **holds**: enforced in code, with the test named.
- **holds if**: enforced only under the stated condition.
- **open**: wanted, not enforced. Do not rely on it.

Terms: the *recovery key* is the one the user types (it opens secret
storage, 4S). The *succession key* is hadron's: a signing key kept in
secret storage and on no device, the only thing that can start a line
which replaces another. A *leaf* is a member of a room's MLS group. In rooms of one leaf
per user (`experimental-hadron-shared`) a user's devices share it, sign
with the *leaf key*, and talk to each other in their *device group*. A
*line* is a leaf key and the keys that followed it, each signed by the
one before. `hadron_shared::` and `hadron::` are the integration tests in
`crates/matrix-sdk/tests/integration/`.

## 1. Nothing is judged by a clock or by where we are now

These come first because the others must not break them. A netsplit of
days is normal operation.

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| T1 | An event's validity depends only on its own signature, hashes and position in the DAG, never on the receiver's clock or current state. | holds | `RoomDag::accept` |
| T2 | A commit is judged against the epoch it was built on, not the epoch the receiver is on. A device that kept committing on its side of a split is accepted on that fork. | holds | `member.rs: apply_commit` (`was` is the leaf in the commit's own group) |
| T3 | Past epochs are kept as long as they may be needed; none is dropped by count. | holds | retirement by extremity (`Epochs`); no past epochs are kept inside a group's own state (`PAST_EPOCHS`) |
| T4 | Recovery numbers are times, but are only ever compared with each other. | holds | `Identity::recovers` |
| T5 | No message is refused for its age. | holds | no check on a sealed message's time is left (`inbox.rs: receive_sealed`); a replay costs a re-send to keys entitled to it, and one under a superseded key is dropped (S4). No test: there is no test clock. |
| T7 | Keys are dropped by this device's own clock, which never judges what arrives: an answer sealed to a reply key older than a day, or anything sealed to the inbox key of a leaf key left more than 30 days ago, is not refused but cannot be opened. An answer is asked for again. | holds, but for: two members cut off from each other for more than 30 days whose leaves both moved meanwhile (each moves weekly) hold no key the other seals to, and cannot repair between them; a third member, or a new invite, can. **open**: seal heads to a claimed KeyPackage when nothing is answered | `inbox.rs: reply_key`; `shared.rs: age_leaf_keys`; `hadron_shared::test_an_answer_is_sealed_to_a_key_kept_in_memory_only`, `test_a_leaf_key_is_changed_in_time_and_old_ones_dropped` |
| T6 | Whom we *listen to* may depend on current state (S4). That can delay a device that is behind; it never invalidates what it wrote. | holds | see S4 |

## 1a. Rows that hold less than they say

Each of these rows has a limit that its own line does not state. Do not
rely on them beyond it (`KNOWN_ISSUES.md` has the detail):

| Row | The limit |
|---|---|
| E5 | A removed device can still write the user's messages positioned before its removal, and whoever still holds that epoch reads them as the user's. Its move of the *leaf* from there loses (S15), and so does its member event (E8). |
| G1, G2 | Locators are self-asserted: a member who lists another's address is told apart from them only by the key their homeserver serves. |
| S3 (rotation on removal) | Starting the rotation depends on one device being up (the lowest id left), and on the server's device list saying who left. A room it did not reach is moved by any device of ours that holds the new key, at its next reconcile. |
| S4 | Enforced on sealed traffic only, not on MLS messages of an epoch still held. |

## 2. Who is in a group

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| G1 | Every leaf is bound to a Matrix identity: a device's leaf by that device's signature, a shared leaf by a chain from the user's master key. The master key is the one the room's state names (the member id whose locator the address is), not the one a homeserver serves for the address; a homeserver is asked only where no member under a key claims the address, or several do. | holds | `verify_identity`, `verify_shared`, `master_in`; `hadron_shared::test_a_master_key_the_homeserver_swaps_does_not_unseat_a_leaf` |
| G2 | A leaf is taken only for a user the room's state says is joined or invited. | holds | `wanted_devices`, checked in `apply_commit`, Welcomes and external commits |
| G3 | An external commit may remove only the joiner's own old leaf. A removed user cannot rejoin by one. | holds | `member.rs: apply_commit` (an external commit's leaf must be wanted, and it may remove that device's old leaf and nothing else) |
| G4 | A commit may carry only Add, Remove and ExternalInit proposals; a member's path leaf stays bound to its identity. | holds | `apply_commit` |
| G5 | In a shared-leaf room there is one leaf per user, whatever their devices. | holds | `hadron_shared::test_a_room_holds_one_leaf_per_user` |
| G6 | A user's leaf added where the tree has none, or in a tree a joiner takes whole (judged by the joiner's state when it takes it), is one the leaf their invite names may give way to (S1), or the leaf their own member event delegates by once they have joined: read from the state at the commit's heads, so every member judges one commit alike, whenever it arrives. A member event stripped of its content is refused (not taken as redacted), and an invite that replaces a member event naming a leaf must name one that leaf may give way to. The invite names the user's leaf as the inviter knows it from a room they share; the leaf is read from the user's member event or from the group's tree where the inviter holds one (the member event follows a move of the leaf, a while after), whichever is later. The inviter adds no KeyPackage that fails this, and neither does a member mending a fork (`current_packages`). | holds if the inviter shares a room with the user; otherwise **accepted**: any pinned line their master key vouches for is taken (first contact) | `identity::INVITED_LEAF`, `shared.rs: known_leaf`, `Wanted::bound`; `Wanted::follows_named_leaf`, `Wanted::accepts_in_tree`, `identity::named_leaves_in`, `identity::invite_keeps`, `PduError::Stripped`; unit tests `dag.rs: what_an_invite_names_stays_named`, `a_new_leaf_follows_what_the_member_event_said`; `hadron_shared::test_an_invite_names_the_leaf_it_is_for` (both cases), `test_a_key_package_from_before_the_leaf_moved_adds_nobody` (the fork path is by reading) |
| G7 | A device that holds a room's group does not go back to an epoch the room left: a Welcome for an epoch it held and retired, or knows a commit was built on, or whose MLS epoch number is below its group's, is dropped, however late or often it is delivered. So a leaf that moved to a new key since is not put back under the old one by it. Not of a device that holds no group for the room (an ordinary join), nor of a Welcome into the device's own epoch number or above (a fork, which the fork rule orders). | holds; checked over every schedule of three commits, retirements and replayed Welcomes between two members (three without replays) | `Mls::track_sibling`, `Epochs::left`; `epochs_model::a_replayed_welcome_is_not_taken` (and, with the check off, `a_replayed_welcome_brings_back_an_epoch_left_behind`); `hadron_shared::test_a_late_welcome_is_dropped`, `test_a_late_welcome_does_not_undo_a_leaf_key_move` |

## 3. Who may act as a user (shared leaf)


S11 and S10 are proved there too. S11: a device let back in after a
it takes the answer only of a key the user's devices made, unless a
thief holds the succession key or a key of the user's leaf (against a
leaf with no pin, the master key too: the shortcut of S6). S10: the
device group a device takes up, by any of the three ways in, is one a
device of the user's started, unless a thief holds a device of the
user's, a key of their leaf, the succession key, or (no pin) the master
key; the self-signing key names no group. The model does not cover
which of several groups it holds a device prefers.

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| S1 | A user's leaf gives way only to: the same key; a later key of its own line; or a later recovery vouched for by the succession key its line is *pinned* to (the one that vouched for the line, or the last one a link of the line names). | holds | `succeeds`, `Identity::pin`, in `apply_commit`; unit test `a_shared_leaf_gives_way_to_its_line_or_its_recovery_key` |
| S2 | A device that left the account cannot take the leaf back with the key it kept, nor with a line it extends itself. | holds | `hadron_shared::test_a_device_that_leaves_loses_the_leaf` |
| S3 | Only the succession key can start a line that replaces another. The self-signing key vouches only for a device's own first line, which outranks nothing. | holds | `verify_shared`; `hadron_shared::test_a_device_nobody_answers_replaces_the_leaf_and_hands_it_back` |
| S4 | Sealed control traffic signed with a key the sender's leaf has moved on from is not answered by other users. The sender's own devices answer it only as a device still in their device group, sealed to the key their devices share (S16), not at the key it names. | holds | `inbox.rs: receive_sealed`; same test as S2 |
| S5 | A succession key made later (by anyone holding the master key) replaces nothing of a user who has made one ("set recovery up" below means this). | holds | `hadron_shared::test_a_stolen_master_key_cannot_replace_the_leaf` |
| S6 | Every leaf of a user is pinned to a succession key: a leaf goes into no room, and no KeyPackage is published for it, until its line names one (setting recovery up, `Recovery::enable`, `reset_key`, does that), and members take no leaf without one. | holds (the sender's side tested; the members' refusal is `verify_shared`, by reading) | `shared.rs: require_pin`, `verify_shared`; `hadron_shared::test_a_leaf_needs_a_succession_key` |
| S7 | A device joins our device group (where it is given the leaf key) only by the signature of a device that has a leaf in the epoch its commit is built on. Holding the cross-signing keys is not enough, nor is the succession key by itself: a device there signs for one that shows the signature of the succession key its own leaf is pinned to (a login with the recovery key, S14). A device already there rejoins freely. What is said in the device group is acted on only from a device in it in the epoch held: a device that committed itself in unadmitted is in an epoch that was refused, where it can still speak. A device of ours that asks for a room, its events or its group's ticket is answered only if it is in the device group: by the room's state it is a member like any device of the user's. | holds | `shared::admitted`, in `member.rs: apply_commit` and before the joiner commits; unit test `shared.rs: a_device_is_let_in_by_a_sibling_there`; `hadron_shared::test_a_device_the_server_added_is_given_nothing`; `shared.rs: on_devices`, `test_an_unadmitted_device_hands_out_no_leaf_key`; `repair.rs: on_sync`, `test_an_unadmitted_device_is_given_no_room` |
| S9 | S7 is judged by the commit's own base epoch and what it carries, with one thing of the judge's: the device list (the signer's key, as for every leaf, G1). No clock. | holds | `shared::admits` |
| S10 | A device a sibling let in joins *that sibling's* device group, whatever account data points at: the say-so names the group, and is taken only from a device this one has itself verified (local trust, not the cross-signature), which includes one that proved it holds the leaf (S11, S14). Of device groups it holds, a device uses one it is in before one it was merely sent. | holds | `shared.rs: own_admit`, `device_group`; `hadron_shared::test_a_device_the_server_added_is_given_nothing` (a thief's group saved over ours, with a say-so of the thief's) |
| S14 | A device given the recovery key asks the user's devices to let it in before it replaces their leaf, and replaces it only if none does within a time (10s; a local timer, which decides what this device does and never what it accepts). It enters only the device group secret storage names (written with the recovery key, by whoever set recovery up or last recovered with nobody to ask), and only on the answer of a device that shows a leaf of the user's, on the line secret storage names by its first key (written beside the device group's name) and pinned to the succession key it was given, signed for it by that leaf's key (the self-signing key makes a line and can pin it to the user's succession key, but not one that starts at that key); with no line named it asks nobody; it trusts that device from then on. The device that lets it in checks the succession key's signature over the asker's device and device key against the key its own leaf is pinned to. | holds, but for: a server that serves an old copy of secret storage names an old device group, which a device since removed (and still listed by the server) can answer for with the group as it was (as it can for the current one, from the epoch it was last in: it holds an old key of the same line): the new device then sits in a group with it and gets no current key (the rollback class of R8); and the signature has no date, so a device that once came in this way and was removed can ask again until the pin changes (it saw the succession key anyway: R9's remedy) | `shared.rs: recover_with`, `enter_step`, `on_enter`, `on_entered`, `own_admit`; `hadron_shared::test_the_recovery_key_asks_a_device_before_it_replaces_the_leaf` (let in with the leaf untouched; nobody home: replaced, new group named), `test_a_login_takes_no_answer_from_another_line` |
| S12 | A device hears its device group's messages only from the device group it uses. | holds | `shared.rs: on_devices`; no test of its own |
| S15 | Of two lines of a user's leaf that part at a key both come from, the one the user's homeserver witnessed later (its signature over the link, with a count per user) takes the leaf from the other and wins a fork; a device that was logged out gets no witness after. Judged from the two lines alone: no clock, no current state. | holds where the user's homeserver witnesses (Synapse with the arbiter enabled), but for: a move left unwitnessed after three tries outranks nothing; a witness the removed device got while still logged in beats an *unwitnessed* move; the homeserver is trusted not to witness for a device it logged out; keys of a homeserver are fetched once a session, and through our own homeserver (as a notary), which can therefore pass off a witness of its own making as another server's to its own users; a fork is weighed by the committers' own leaves only | `Identity::outranks` in `succeeds`, `Epochs::winner`, `Photon::witnessed`; unit tests `a_line_the_homeserver_witnessed_later_takes_the_leaf`; `hadron_shared::test_a_device_that_left_cannot_move_the_leaf_from_before` (fails about every other run without it); Synapse `test_a_witness_is_signed_counted_per_user_and_needs_a_session` |
| S16 | What a user's devices say to each other outside a leaf is read only by holders of the self-signing key's seed, and heard only from a device the account lists, by that device's signature. | holds; forward secrecy only for answers (sealed to a reply key the asking device made, kept in memory a day); a device without the seed says nothing until it has it | `inbox.rs: seal_to_devices`, `receive_from_device`; `hadron_shared` tests assert no Olm between a user's devices (`olm_to_own_for_testing`) |
| S17 | No guarantee of a room of shared leaves rests on another user's device list: a leaf is bound to the master key the room names its user by, and a KeyPackage is taken for the leaf it carries, whichever device published it. | holds | `Adding::User`, `verify_key_package`, `Wanted::chained`; `test_nobody_is_told_anothers_devices`; Synapse `test_claim_from_any_device` |
| S18 | A client whose user's devices share a leaf takes nothing of photon's that arrived by Olm, sends nothing by it, and tells nobody when its device list changes. So no request is answered on a homeserver's word for whose device sent it: only on a leaf key chained to the master key the room names (sealed), or a device of our own by its signature (S16). | holds | `Photon::olm_off` in `authenticate`, `send_to_devices`, `send_sync`, `stamp`, `check_devices`; unit test `test_nothing_is_olm_where_leaves_are_shared`; every `hadron_shared` test runs with it |
| S19 | What answers a request (events, a room's state, the way into its group) is sealed to a key the asker made for it within the hour and never wrote down: a device taken later, or after a restart, opens none of it. A leaf's key signs for at most a week before the leaf moves to a fresh one (made at random, handed on in the device group), and a key the leaf signs with nowhere is dropped after 30 days: a copy of a leaf key somebody took opens the user's inbox, and in axion reads their mailboxes, for a week at most after it was taken. | holds, but for: only the device of the lowest id moves the key, so while it is away the key stays; heads, requests and a joiner's commit (ids and control, no message content) are still sealed to the inbox key; invites and Welcomes to a KeyPackage's key, whose private half sibling devices keep for the package's lifetime (`KNOWN_ISSUES.md`); T7 | as T7 |
| S13 | Only the user can change what their leaves are pinned to. | **does not hold** (accepted): any device holding the leaf's current key and the master key can (that is R9). A device not yet removed can pin the line to a key of its own, and the user's recovery key then replaces nothing. A device already removed cannot (its key is behind the line, S2). | `Link::pin`; remedies and their limits are in `THREAT_MODEL.md` §3.6 (a new identity holds; kick and re-invite is weak) |
| S8 | A user's devices never share a sending key: each sends from its own slot of the leaf's ratchet. | holds | `ensure_slot`; `hadron_shared::test_two_devices_take_a_slot_at_once` |

## 4. Who wrote an event

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| E1 | In a room made by a member key, an event is its sender's only by their signature, whoever relays it. | holds | `RoomDag::accept`; `dag.rs: only_its_senders_signature_makes_an_event_theirs` |
| E2 | A member's signing key is delegated by their own member event (or the create event), chained to their master key: by the self-signing key, or, where their devices share a leaf, by the leaf's key (the signing key is derived from it and moves with it). | holds | `identity::delegated_key`, `fermion::leaf_delegated` |
| E3 | In a shared-leaf room, a key the member's leaf moved on from signs nothing *positioned after* the move: not as it was, not by an event carrying its delegation, not by a member event going back to it, nor by the self-signing key's word. What it signed before the move stands whenever it arrives (T1). | holds | `RoomDag::authentic`, `identity::follows`; unit test `dag.rs: a_key_the_leaf_moved_on_from_signs_nothing_after_the_move`; rotation seen in `hadron_shared::test_a_device_that_leaves_loses_the_leaf` |
| E5 | A device that left can still write events positioned *before* the move (it forks from there). They are valid and stay valid; what keeps them out is that nobody takes delivery from it (S4). | holds by S4, not by validity | accepted: refusing them would refuse a netsplit's events |
| E6 | An event may carry its own delegation when the sender's member event has not caught up with their key, so nothing depends on the member event arriving first. It must be one their member event before it may go on to. | holds | `Pdu::carried`, `RoomDag::authentic`; same unit test |
| E7 | A member's first member event in a room is one the leaf their invite names may go on to. | holds if the invite names one (as G6); otherwise **accepted**: any delegation their master key chains to | `identity::follows`; same test as G6 |
| E8 | Of a member's own member events that conflict, one under a key their shared leaf moved to stands over one under a key it moved from (or a line that parted from it and is outranked, S15): a device that was logged out cannot take the member's slot back (and with it what signs for them). Nothing is rejected; this only orders the two. | holds | `RoomDag::supersedes`, `state_res::mainline_sort`, `identity::moved_on`; unit test `dag.rs: a_member_event_under_the_key_the_leaf_left_does_not_take_the_slot` (both arrival orders) |
| E4 | Rooms made by an mxid (no cross-signing) are unsigned; a client that requires cross-signing refuses them. | holds (by design) | `store.rs` |

## 5. What a stolen secret buys

What an attacker holds after dumping a device, and what it is worth once
that device has been removed from the account.

| Secret | On devices? | Worth after removal | Status |
|---|---|---|---|
| Leaf key (current line) | yes, rotates when a device leaves | Nothing in rooms that heard of the rotation (S1, S2, S4). | holds |
| Inbox private key | derived from the leaf key | Reads sealed traffic sent to the old key only. | holds |
| KeyPackage private halves | yes, shared between siblings | Opens an invite bundle sealed to one and a Welcome made with one (and sent to it, which takes the server's help), for a day after the device leaves: the remaining devices then delete the halves from before, and replace the packages on the server. A member who shares a room with the user adds them by no package from before the move, whatever the server serves (G6); one who shares none takes what it is served. | holds (a day; `Mls::retire_key_packages`, checked in `keys::tests::test_packages_are_signed_by_the_device_and_claimed_only_when_valid`; that a leaving device triggers it is by reading, `rekey_leaves`, `on_leaf_key`, `on_key_packages`) |
| Self-signing key | yes, static | Signs a device, which gets it nothing (S7); opens our device group as saved (below) and can write events there, which hand out no key. Signs events in rooms of leaves per device, and a first member event where the invite names no leaf (E7). | holds for the leaf key; first contact accepted (E7) |
| Master key | yes, static (cached by the SDK) | Makes a succession key, which replaces nothing (every leaf is pinned, S5, S6) but is taken where a room holds no leaf of the user and their invite names none (G6). It admits no device (S7). | holds, but for first contact (G6) |
| Succession key | **no**: secret storage only, in memory while unlocked | n/a | holds |
| Snapshot key (shared-leaf rooms) | derived from the leaf key, so it rotates when a device leaves | Reads what was saved under the keys it held; nothing saved after the rotation (R5). | holds if a succession key was made |
| Pointer key | derived from the self-signing seed, static | Reads our device group as saved (who our devices are, nothing of any room). In rooms of leaves per device, every saved room. | holds for the device group only |
| Past-epoch secrets | until the epoch retires | What was said in epochs not yet retired. An external commit's init secret is not puncturable (`KNOWN_ISSUES.md`). | accepted |

## 6. Recovery

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| R1 | No group secret is stored in secret storage; a device with only the recovery key enters by an external commit that replaces the leaf. | holds | `external_commit`; test as S3 |
| R2 | A device that has to replace the leaf without the succession key unlocked fails and keeps its ticket; the send fails with it (nothing it holds can sign the event as the user's), and it goes in when the key is unlocked. | holds | test as S3 |
| R3 | The succession key is never written to a device's store. | holds | `State::succession` is memory only |
| R5 | Where users share a leaf, saved rooms (the list, each room's state and ticket) are sealed under a key derived from the leaf key. The cross-signing keys alone open only our device group as saved. A device gets the rest from a sibling (with the leaf key) or with the succession key, which the snapshot key is wrapped for. | holds | `hadron.rs: snapshot_key`, `wrap_snapshot_key`; `hadron_shared::test_saved_rooms_open_with_the_leafs_key_or_the_succession_key` |
| R6 | The key of the saved rooms is wrapped for the succession key only: the cross-signing keys open the saved device group and no room. The wrap is signed by the leaf that made it (or by the succession key, for a device with no leaf yet), and opened only if that leaf verifies, is pinned to our succession key and is of the line secret storage names (`LEAF_SECRET`, read with the succession key): whoever can write account data cannot give a recovering device a key of their choosing, with the self-signing key or the master key either. With no line named, only a wrap the succession key signed is opened. A device since removed still holds such a leaf (as S14). | holds (`formal/saved_rooms.spthy`) | `wrap_snapshot_key`, `unwrap_snapshot_key` (no other wrapping exists), `unlock_succession_key`; `hadron_shared::test_saved_rooms_open_with_the_leafs_key_or_the_succession_key` |
| R7 | A device does not write over saved rooms it cannot open (it is new, or behind). | holds | `save_snapshots` (`open_index`); no test of its own |
| R8 | Saved rooms are not protected against rollback: the server can serve an old copy. | **does not hold** (accepted: the server is already trusted not to drop traffic, and an old copy is a room with traffic dropped) | `restore_rooms` makes no freshness check |
| R9 | The succession key survives a change of recovery key: carried over if the old key is given (`recover_and_reset`); otherwise the user's devices make another and the leaf's line names it, after which the old one replaces nothing. | holds | `store_succession_key`, `Mls::next_leaf_key`; `hadron_shared::test_setting_recovery_up_makes_the_succession_key_and_the_recovery_key_uses_it` |
| R4 | A device a sibling can reach needs no static key to act as the leaf: it is given the leaf key and the unspent KeyPackage halves on joining the device group. | holds | `hadron_shared::test_a_later_device_is_given_the_key_packages` |

## 7. Modes

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| M1 | A room arbitrated by the server as vanilla MLS keeps working beside hadron rooms. | holds | `test_a_vanilla_mls*`, `hadron::test_a_sequenced_room_works_beside_hadrons` |
| M2 | Boson (fermion and photon without hadron) is unaffected by hadron's features. | holds | the `fermion` integration tests and `photon` unit tests, run with every change |
