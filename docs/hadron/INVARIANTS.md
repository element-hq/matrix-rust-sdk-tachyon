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
which replaces another. A *leaf* is a member of a room's MLS group. A room holds one leaf
per user: a user's devices share it, sign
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
| T7 | Keys are dropped by this device's own clock, which never judges what arrives: an answer sealed to a reply key older than a day, or anything sealed to the inbox key of a leaf key left more than 30 days ago, is not refused but cannot be opened. An answer is asked for again. | holds, but for: two members cut off from each other for more than 30 days whose leaves both moved meanwhile (each moves weekly) hold no key the other seals to, and cannot repair between them; a third member, or a new invite, can. **open**: seal heads to a claimed KeyPackage when nothing is answered. (The answer of G13 names the new key to a sender whose message could not be opened, which should mend this too where the receiver still holds the room; not tried for this case.) | `inbox.rs: reply_key`; `shared.rs: age_leaf_keys`; `hadron_shared::test_an_answer_is_sealed_to_a_key_kept_in_memory_only`, `test_a_leaf_key_is_changed_in_time_and_old_ones_dropped` |
| T6 | Whom we *listen to* may depend on current state (S4). That can delay a device that is behind; it never invalidates what it wrote. | holds | see S4 |

## 1a. Rows that hold less than they say

Each of these rows has a limit that its own line does not state. Do not
rely on them beyond it (`KNOWN_ISSUES.md` has the detail):

| Row | The limit |
|---|---|
| T3 | An epoch is dropped by this device's clock, an hour after it leaves the extremity set, with no way to know that a member cut off from us has yet to commit on it. Their commit then cannot be applied. They come back by a ticket, but only once a commit is built on an epoch they never knew: after one commit on each side, that is the next commit by either, and until then neither side reads what the other says (S19). |
| E5 | A removed device can still write the user's messages positioned before its removal, and whoever still holds that epoch reads them as the user's. Its move of the *leaf* from there loses (S15), and so does its member event (E8). |
| G1, G2 | Locators are self-asserted: a member who lists another's address is told apart from them only by the key their homeserver serves. |
| S3 (rotation on removal) | Starting the rotation depends on one device being up (the lowest id left), and on the server's device list saying who left. A room it did not reach is moved by any device of ours that holds the new key, at its next reconcile. |
| S4 | Enforced on sealed traffic only, not on MLS messages of an epoch still held. A receiver with no group for the room (an invite, a Welcome or a ticket) holds the sender to the leaf it knows them by in the rooms it does hold; one that shares no room with the sender takes any key that chains to their master key. |

## 2. Who is in a group

G6 is proved for a joined user, for a symbolic model of
`Wanted::chained`, `Wanted::follows_named_leaf` and `succeeds`, in
[`formal/group_entry.spthy`](formal/group_entry.spthy): a leaf a member
adds for a user whose member event names a key of their leaf (or by
which one joins, with no leaf of theirs in the tree) is under a key
their devices made, unless a thief holds that key, a later key of the
leaf's, a key a recovery made, or the succession key. A tree a joiner
takes whole (a ticket's, a Welcome's, a sibling's) is asked the same
(`Wanted::accepts_in_tree`), by the joiner's state now: the model
builds no such tree from the self-signing key, the master key, or a
key the leaf moved on from. With `-DUNNAMED` (the tree asked only that
each leaf verify under the master key, as the code was) it builds one
from each.

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| G1 | Every leaf is bound to a Matrix identity: a device's leaf by that device's signature and, where cross-signing is required and the room names its user by a key, by their self-signing key's certificate for it under that key (so a leaf is taken neither on the identity a homeserver serves, nor on trust for a member whose devices cannot be seen; a member with no cross-signing identity gets no leaf, and a user's own devices that are not cross-signed are neither asked nor let into the device group, as MSC4153); a shared leaf by a chain from the user's master key. The master key is the one the room's state names (the member id whose locator the address is), not the one a homeserver serves for the address; a homeserver is asked only where no member under a key claims the address, or several do. | holds | `verify_identity`, `certified`, `Wanted::rooted`, `verify_shared`, `master_in`, `masters_named`; `hadron::test_a_device_under_an_identity_the_server_swapped_in_gets_no_leaf`, `fermion::tests::a_leaf_of_a_member_we_cannot_see_is_taken_by_the_rooms_key_for_them`; `hadron_shared::test_a_master_key_the_homeserver_swaps_does_not_unseat_a_leaf` |
| G2 | A leaf is taken only for a user the room's state says is joined or invited. | holds | `wanted_devices`, checked in `apply_commit`, Welcomes and external commits |
| G3 | An external commit may remove only the joiner's own old leaf. A removed user cannot rejoin by one. | holds | `member.rs: apply_commit` (an external commit's leaf must be wanted, and it may remove that device's old leaf and nothing else) |
| G4 | A commit may carry only Add, Remove and ExternalInit proposals and, where a member made it, the one GroupContextExtensions proposal that sets the seal (G11); a member's path leaf stays bound to its identity. | holds | `apply_commit` |
| M1 | The group follows the room: once everything sent has arrived, every member the room says is joined holds the same epoch, whose leaves are one each for exactly the users the room says are joined or invited; the joined read what is sent next, an invitee holds its keys, and nobody else does. In between, a leaf may outlast its user's removal until the commit that removes it, and a wanted user may lack one until a member adds it (G12). | holds on 60 random schedules of invites, joins, leaves, kicks, power-level changes and held or reordered traffic among three users (a sample, not a proof) | `hadron::test_the_group_follows_the_room_under_any_schedule` |
| G5 | In a shared-leaf room there is one leaf per user, whatever their devices. | holds | `hadron_shared::test_a_room_holds_one_leaf_per_user` |
| G6 | A user's leaf added where the tree has none, or in a tree a joiner takes whole (judged by the joiner's state when it takes it), is one the leaf their invite names may give way to (S1), or the leaf their own member event delegates by once they have joined: read from the state at the commit's heads, so every member judges one commit alike, whenever it arrives. A member event stripped of its content is refused (not taken as redacted), and an invite that replaces a member event naming a leaf must name one that leaf may give way to. The invite names the user's leaf as the inviter knows it from a room they share; the leaf is read from the user's member event or from the group's tree where the inviter holds one (the member event follows a move of the leaf, a while after), whichever is later. The inviter adds no KeyPackage that fails this, and neither does a member mending a fork (`current_packages`). | holds if the inviter shares a room with the user; otherwise **accepted**: any pinned line their master key vouches for is taken (first contact) | `identity::INVITED_LEAF`, `shared.rs: known_leaf`, `Wanted::bound`; `Wanted::follows_named_leaf`, `Wanted::accepts_in_tree`, `identity::named_leaves_in`, `identity::invite_keeps`, `PduError::Stripped`; unit tests `dag.rs: what_an_invite_names_stays_named`, `a_new_leaf_follows_what_the_member_event_said`; `hadron_shared::test_an_invite_names_the_leaf_it_is_for` (both cases), `test_a_key_package_from_before_the_leaf_moved_adds_nobody` (the fork path is by reading) |
| G7 | A device that holds a room's group does not go back to an epoch the room left: a Welcome for an epoch it held and retired, or knows a commit was built on, or whose MLS epoch number is below its group's, is dropped, however late or often it is delivered. So a leaf that moved to a new key since is not put back under the old one by it. Not of a device that holds no group for the room (an ordinary join), nor of a Welcome into the device's own epoch number or above (a fork, which the fork rule orders). | holds; checked over every schedule of three commits, retirements and replayed Welcomes between two members (three without replays) | `Mls::track_sibling`, `Epochs::left`; `epochs_model::a_replayed_welcome_is_not_taken` (and, with the check off, `a_replayed_welcome_brings_back_an_epoch_left_behind`); `hadron_shared::test_a_late_welcome_is_dropped`, `test_a_late_welcome_does_not_undo_a_leaf_key_move` |
| G8 | One leaf per user: whoever mends a fork leaves no leaf under a key the room's state has seen its user leave. It removes the leaf, and adds it again from a KeyPackage of the key they moved to if there is one; if not, their device adds itself again (a member a resolution puts out leaves every branch it resolved, so holds no group and asks for a ticket). (The tree is a copy of the room's state; the fork rule only picks a branch.) | holds, as the mending member knows the state; checked over every schedule of the scenario, either branch winning, with and without a KeyPackage, the user's device there and gone | `arbiter.rs: reconcile_as`; members take a commit that removes a wanted user's leaf only where it is behind the key the state names (`member.rs: judge`, `commit_model::a_wanted_leaf_is_removed_only_if_it_is_behind`); `membership_model::a_fork_takes_a_leaf_back_to_a_key_its_user_left`; `hadron_shared::test_a_leaf_key_move_undone_by_a_fork_is_made_again`, `test_a_leaf_a_fork_took_back_is_removed_where_its_user_has_no_key_package` |
| G9 | A commit that resolves a branch holds whichever of the two a member receives first: a branch whose resolution it has already followed is held as past from the moment its commit arrives, never as an extremity. So members with the same commits hold the same extremities, in whatever order they came. (A commit built further on the resolved branch is a fork as before, mended as any other: a netsplit's side is not discarded by this.) | holds; checked over every schedule of the membership model's scenarios | `Epochs::advance` (`resolved`); `fermion::tests::a_resolution_holds_in_either_order`; `membership_model` (*agreement*, which failed on `a_kick_and_a_re_invite_cross` without it) |
| G10 | A refusal does not leave the room in two parts. A member who hears, at a heads exchange, that a member of the room is on an epoch whose commit it refused a commit delay ago or more and has not resolved, reconciles as for a fork: its commit resolves that epoch and adds whoever its branch lacks. A device that added itself by a ticket asks for a ticket again when the room builds on the epoch the ticket was for, which it never held, on an epoch numbered higher than its own (or the same, with a lower epoch id: G13). (What was refused for the state its reader held then is judged again by nobody; the tree is brought back to the state instead.) | holds; checked over every schedule of the scenario; a removed device's refused commits move nobody, since only a member's epochs count | `hadron.rs: maybe_mend_refusal`, `stranded`, `Epochs::joined_from`; `arbiter.rs: reconcile_as`; `membership_model::a_kick_and_a_re_invite_cross` (which fails with it off); `hadron::test_a_kick_and_a_re_invite_that_cross_are_mended` (stuck for good before) |
| G11 | Whoever is on an epoch seals the room's state where the others on it do, however they came there. The seal (the state heads of the last commit a member made on the branch) is held in the group's context: a member's commit sets it to its event's state heads and changes nothing else there, an external commit cannot change it, and a joiner takes it with the GroupInfo, which is signed over it. A member's commit that names other heads, or none, is refused, as is one whose heads are not built on every head its base epoch sealed (the seal only moves forward: else any member could seal the room at state from before a ban or a demotion); heads a device does not hold seal nothing. | holds: by MLS, one epoch has one context, and a commit built on a GroupInfo whose context is not the epoch's is one no member's group takes (the second checked in the MLS library: a member refuses such a commit's signature, `external_init::a_join_on_a_group_info_over_another_context_is_refused`) | `fermion/mod.rs: SEAL`, `seal_context`, `sealed`; `arbiter.rs: commit`; `member.rs: apply_commit` (`uninspected`), `reseal`; `hadron::test_a_joiner_seals_the_room_where_the_members_do`, `test_a_commit_that_misnames_the_seal_is_refused` |
| G12 | One leaf per user: a user the room's state says is joined or invited, whose leaf the tree lacks with no fork to mend, is given one by a member, from a KeyPackage checked as any added leaf is (G1, G6): after two commit delays more than the member's rank, so whoever invited them adds first. (The tree is a copy of the room's state.) With no KeyPackage to claim, their device adds itself when it next asks. | holds on the two schedules that showed the lack (a join crossing a kick and a re-invite; an invite of a member crossing their kick) | `arbiter.rs: reconcile_as` (`late`); `hadron::test_a_kick_and_a_re_invite_that_cross_are_mended`, `hadron::test_the_group_follows_the_room_under_any_schedule` (seed 58) |
| G13 | Members whose leaves were both replaced find each other. A device sent something sealed to an inbox key an earlier member event of its user named, where the leaf is now under another key (a recovery with nobody to ask, S11), answers the sender with the key to seal to instead, unsealed and signed by the leaf's key. The sender takes it only where a room's state names the old key for that user and the leaf it knows them by gives way to the signer (S1), and then only as an address: it seals to the new key while the room still names the old one, and says its heads. Nothing of the room's state moves by it. A device that took the room up from a copy saved before a member joined does not know them: it fetches the events their heads name and judges them like any others, and tells them nothing until the room says they are a member. A commit is sent to any member who asks for it: which messages a member may fetch is judged by the state on one fork (`docs/photon/DESIGN.md` §12), and a device held to that for commits could not follow a group that joins two forks. Of two devices that each added themselves on the same epoch with nobody to follow, the one on the higher epoch id asks the other for a ticket (G10); the other stays. | holds for two users who both recover with no device of their own to ask (they sat in two groups for good before), and for one who recovers from a copy saved before the other joined (who never caught up before), and for three who recover from copies of three ages (one sat on a branch of its own for good before) | `inbox.rs: say_moved`, `receive_moved`, `inbox_of`; `hadron.rs: stranded`; `repair.rs: on_heads`; `hadron_shared::test_two_users_who_both_replace_their_leaves_find_each_other`, `test_a_room_saved_before_a_member_joined_is_caught_up`, `test_three_users_who_recover_from_copies_of_different_ages_end_up_in_one_group` (which passed before the last fix too: that one was seen in the playground only); `store.rs: is_commit` |

## 3. Who may act as a user (shared leaf)

S1, S2, S3 and S5 are also proved, for a symbolic model of
`verify_shared` and `succeeds`, in
[`formal/leaf_succession.spthy`](formal/leaf_succession.spthy)
(Tamarin; `tamarin-prover --prove`, about two minutes). The thief there
may hold the master key, the self-signing key and every key the leaf
moved on from. The model's bounds and what it leaves out (the witness of
S15, slots, the device group, MLS, first contact) are in its header; it
assumes that no signed string can be read as one of another kind, which
holds in the code while keys are parsed as base64.

S15 is proved likewise in
[`formal/leaf_witness.spthy`](formal/leaf_witness.spthy): a member that
holds a key the leaf was moved to with a witness gives it up to a line
that parted only for a key the user's devices made and no thief holds,
unless a thief holds that key, a key of the user's made after it, or had
a device not yet removed witnessed after it. So a device that was
removed, with all it held then, takes nothing back. The "made after it"
is of any line of the user's, not only the member's: a witness names the
user, the generation and the next key, and none of the keys before, so
it counts on any line that reaches that key (a thief with an old key of
one line and a later key of another can graft them). Having the witness
cover the line would narrow that; it is not built.

S7 and S14 are proved in
[`formal/device_group.spthy`](formal/device_group.spthy). S7: every
device in the device group is the user's, unless a thief holds the
succession key or a device that is in the group; the master key, the
self-signing key and leaf keys let nothing in. S14: a login with the
recovery key takes the answer only of a key the user's devices made,
unless a thief holds a key of the user's leaf (a removed device kept
one). The model found that this needs the line's name: without it
(`-DUNANCHORED`, as the code was) the prover builds the answer of a
thief who holds only the self-signing key.

S11 and S10 are proved there too. S11: a device let back in after a
recovery is one the user verified from the device that recovered (with
`-DLET_BACK_BY_KEY`, as the code was, one that signed with a leaf key
the recovery replaced: the prover then lets a removed device in), and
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
| S4 | Sealed control traffic signed with a key the sender's leaf has moved on from is not answered by other users. The sender's own devices answer it only as a device still in their device group, sealed to the key their devices share (S16), not at the key it names. | holds; where we hold no group for the room the message is about, judged by the leaf we know the sender by in the rooms we hold, and not at all if we hold none with them | `inbox.rs: receive_sealed_content`; same test as S2; `hadron_shared::test_an_invite_from_a_key_its_sender_left_is_dropped` |
| S5 | A succession key made later (by anyone holding the master key) replaces nothing of a user who has made one ("set recovery up" below means this). | holds | `hadron_shared::test_a_stolen_master_key_cannot_replace_the_leaf` |
| S6 | Every leaf of a user is pinned to a succession key: a leaf goes into no room, and no KeyPackage is published for it, until its line names one (setting recovery up, `Recovery::enable`, `reset_key`, does that; so does `Recovery::recover` where secret storage holds none, recovery having been set up without hadron), and members take no leaf without one. | holds (the sender's side tested; the members' refusal is `verify_shared`, by reading) | `shared.rs: require_pin`, `verify_shared`; `hadron_shared::test_a_leaf_needs_a_succession_key`, `test_a_recovery_with_no_succession_key_makes_one` |
| S7 | A device joins our device group (where it is given the leaf key) only by the signature of a device that has a leaf in the epoch its commit is built on. Holding the cross-signing keys is not enough, nor is the succession key by itself: a device there signs for one that shows the signature of the succession key its own leaf is pinned to (a login with the recovery key, S14). A device already there rejoins freely. What is said in the device group is acted on only from a device in it in the epoch held: a device that committed itself in unadmitted is in an epoch that was refused, where it can still speak. A device of ours that asks for a room, its events or its group's ticket is answered only if it is in the device group: by the room's state it is a member like any device of the user's. | holds | `shared::admitted`, in `member.rs: apply_commit` and before the joiner commits; unit test `shared.rs: a_device_is_let_in_by_a_sibling_there`; `hadron_shared::test_a_device_the_server_added_is_given_nothing`; `shared.rs: on_devices`, `test_an_unadmitted_device_hands_out_no_leaf_key`; `repair.rs: on_sync`, `test_an_unadmitted_device_is_given_no_room` |
| S9 | S7 is judged by the commit's own base epoch and what it carries, with one thing of the judge's: the device list (the signer's key, as for every leaf, G1). No clock. | holds | `shared::admits` |
| S10 | A device a sibling let in joins *that sibling's* device group, whatever account data points at: the say-so names the group, and is taken only from a device this one has itself verified (local trust, not the cross-signature), or one that proved to it that it holds the leaf (S11, S14): that proof counts for the say-so alone, in this session, and gives the device no local trust, so it is not in turn let into a device group of ours for it (an old key of the line proves as much, and a removed device may hold one). Of device groups it holds, a device uses one it is in before one it was merely sent. | holds | `shared.rs: own_admit`, `device_group`; `hadron_shared::test_a_device_the_server_added_is_given_nothing` (a thief's group saved over ours, with a say-so of the thief's) |
| S14 | A device given the recovery key asks the user's devices to let it in before it replaces their leaf, and replaces it only if none does within a time (10s; a local timer, which decides what this device does and never what it accepts). It enters only the device group secret storage names (written with the recovery key, by whoever set recovery up or last recovered with nobody to ask), and only on the answer of a device that shows a leaf of the user's, on the line secret storage names by its first key (written beside the device group's name) and pinned to the succession key it was given, signed for it by that leaf's key (the self-signing key makes a line and can pin it to the user's succession key, but not one that starts at that key); with no line named it asks nobody; it trusts that device from then on. The device that lets it in checks the succession key's signature over the asker's device and device key against the key its own leaf is pinned to. | holds, but for: a server that serves an old copy of secret storage names an old device group, which a device since removed (and still listed by the server) can answer for with the group as it was (as it can for the current one, from the epoch it was last in: it holds an old key of the same line): the new device then sits in a group with it and gets no current key (the rollback class of R8); and the signature has no date, so a device that once came in this way and was removed can ask again until the pin changes (it saw the succession key anyway: R9's remedy) | `shared.rs: recover_with`, `enter_step`, `on_enter`, `on_entered`, `own_admit`; `hadron_shared::test_the_recovery_key_asks_a_device_before_it_replaces_the_leaf` (let in with the leaf untouched; nobody home: replaced, new group named), `test_a_login_takes_no_answer_from_another_line` |
| S11 | A device that recovers with nobody to ask (S14) joins no device group it was shown: it starts one, and names it in secret storage. A device of the user's is let into it only once the user has verified it from the device that recovered (holding a key the recovery replaced lets nobody in); that device in turn takes the say-so only of a device holding the leaf under a line its succession key vouched for (the recovery arm of S1 alone); a device in no device group yet, whose own leaves have no pin, takes it only from a line the succession key it was given vouched for. | holds (local trust is taken as "verified from here", as S10) | `shared.rs: on_return`, `on_returned`, `ensure_device_group`; `hadron_shared::test_a_device_nobody_answers...` (kept out until verified, then let back in), `test_a_stolen_master_key...` (an unverified device is not) |
| S12 | A device hears its device group's messages only from the device group it uses. | holds | `shared.rs: on_devices`; no test of its own |
| S15 | Of two lines of a user's leaf that part at a key both come from, the one the user's homeserver witnessed later (its signature over the link, with a count per user) takes the leaf from the other and wins a fork; a device that was logged out gets no witness after. Judged from the two lines alone: no clock, no current state. | holds where the user's homeserver witnesses (Synapse with the arbiter enabled), but for: on a portable transport nothing witnesses (`TRANSPORTS.md` §4); a move left unwitnessed after three tries outranks nothing; a witness the removed device got while still logged in beats an *unwitnessed* move; the homeserver is trusted not to witness for a device it logged out; keys of a homeserver are fetched once a session, and through our own homeserver (as a notary), which can therefore pass off a witness of its own making as another server's to its own users; a fork is weighed by the committers' own leaves only | `Identity::outranks` in `succeeds`, `Epochs::winner`, `Photon::witnessed`; unit tests `a_line_the_homeserver_witnessed_later_takes_the_leaf`; `hadron_shared::test_a_device_that_left_cannot_move_the_leaf_from_before` (fails about every other run without it); Synapse `test_a_witness_is_signed_counted_per_user_and_needs_a_session` |
| S16 | What a user's devices say to each other outside a leaf is read only by holders of the self-signing key's seed, and heard only from a device the account lists, by that device's signature. | holds; forward secrecy only for answers (sealed to a reply key the asking device made, kept in memory a day); a device without the seed says nothing until it has it | `inbox.rs: seal_to_devices`, `receive_from_device`; `hadron_shared` tests assert no Olm between a user's devices (`olm_to_own_for_testing`) |
| S17 | No guarantee of a room of shared leaves rests on another user's device list: a leaf is bound to the master key the room names its user by, and a KeyPackage is taken for the leaf it carries, whichever device published it. | holds | `Adding::User`, `verify_key_package`, `Wanted::chained`; `test_nobody_is_told_anothers_devices`; Synapse `test_claim_from_any_device` |
| S18 | A client whose user's devices share a leaf takes nothing of photon's that arrived by Olm, sends nothing by it, and tells nobody when its device list changes. So no request is answered on a homeserver's word for whose device sent it: only on a leaf key chained to the master key the room names (sealed), or a device of our own by its signature (S16). | holds | `Photon::olm_off` in `authenticate`, `send_to_devices`, `send_sync`, `stamp`, `check_devices`; unit test `test_nothing_is_olm_where_leaves_are_shared`; every `hadron_shared` test runs with it |
| S19 | What answers a request (state and commit events, a room's state, the way into its group) is sealed to a key the asker made for it within the hour and never wrote down: a device taken later, or after a restart, opens none of it. A message asked for again is sealed to no such key: it goes only as an MLS message of an epoch the asker holds, or not at all (`hadron_shared::test_an_answer_is_sealed_to_a_key_kept_in_memory_only`, `hadron::test_a_split_longer_than_retirement_waits_for_the_next_commit`). A leaf's key signs for at most a week before the leaf moves to a fresh one (made at random, handed on in the device group), and a key the leaf signs with nowhere is dropped after 30 days: a copy of a leaf key somebody took opens the user's inbox, and in axion reads their mailboxes, for a week at most after it was taken. | holds, but for: only the device of the lowest id moves the key, so while it is away the key stays; heads, requests and a joiner's commit (ids and control, no message content) are still sealed to the inbox key; invites and Welcomes to a KeyPackage's key, whose private half sibling devices keep for the package's lifetime (`KNOWN_ISSUES.md`); T7 | as T7 |
| S20 | A member's events are signed by the key the room's state has for their leaf, whatever key the tree has for it: where a fork leaves the tree under a key the member left (the branch their move was on lost), their device still writes, and moves the leaf again. | holds | `Mls::leaf_key_with_identity`; `hadron_shared::test_a_leaf_key_move_undone_by_a_fork_is_made_again` |
| S21 | The recovery key by itself opens no history. A member gives a user's leaf the messages said while a member event of theirs named a leaf of the same line (the same first key, however often its own devices moved it), and none said while it named another line: a leaf that a recovery put in place of another (S11) is given nothing from before its member event. State and commits are given as before. A member event that names no leaf (an invite by someone who knew none) is not held to this. Not of a device a sibling let in (S14, S7): it is on the same line and is given everything, so the rule covers a recovery only where no device of the user's answers. This is what a member serves, by the state it holds when asked, not a judgement of any event (T1): two members may serve differently for a while across a netsplit, and what was said to the old leaf during one (or on another branch of a fork, before the new member event was known there) is not given to the new line either. | holds | `store.rs: events_for`, `membership_at`, `identity::line_in`; `hadron_shared::test_a_device_nobody_answers_replaces_the_leaf_and_hands_it_back_once_verified`, `test_two_users_who_both_replace_their_leaves_find_each_other` |
| S13 | Only the user can change what their leaves are pinned to. | **does not hold** (accepted): any device holding the leaf's current key and the master key can (that is R9). A device not yet removed can pin the line to a key of its own, and the user's recovery key then replaces nothing. A device already removed cannot (its key is behind the line, S2). | `Link::pin`; remedies and their limits are in `THREAT_MODEL.md` §3.6 (a new identity holds; kick and re-invite is weak) |
| S8 | A user's devices never share a sending key: each sends from its own slot of the leaf's ratchet. | holds | `ensure_slot`; `hadron_shared::test_two_devices_take_a_slot_at_once` |

## 4. Who wrote an event

E1 and E3 are proved, for a symbolic model of `RoomDag::authentic`,
`identity::follows`, `verify_shared` and `succeeds`, in
[`formal/event_authorship.spthy`](formal/event_authorship.spthy)
(Tamarin; each lemma on its own, under half a minute). Where a member's
slot names a key of their leaf (by their own member event, or by an
invite that names the leaf as it is), an event accepted as theirs is one
their devices wrote, unless a thief holds that key, a later key of the
leaf's, a key a recovery made, or the succession key. The self-signing
key, the master key and a key the leaf moved on from sign nothing there.
Where the slot names no leaf (before their first member event; after a
kick or a ban, which carry none; an invite that names none) the
self-signing key and the master key each sign for the user: E7 as
accepted. An invite that names the leaf falsely (with no pin) is to the
master key a place that names none. The model leaves out the auth rules
(whether a kicked member may write at all), state resolution, E8 and the
witness rule.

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
| Self-signing key | yes, static | Signs a device, which gets it nothing (S7); opens our device group as saved (below) and can write events there, which hand out no key. Signs events in the device group, and a first member event where the invite names no leaf (E7). | holds for the leaf key; first contact accepted (E7) |
| Master key | yes, static (cached by the SDK) | Makes a succession key, which replaces nothing (every leaf is pinned, S5, S6) but is taken where a room holds no leaf of the user and their invite names none (G6). It admits no device (S7). | holds, but for first contact (G6) |
| Succession key | **no**: secret storage only, in memory while unlocked | n/a | holds |
| Snapshot key (shared-leaf rooms) | derived from the leaf key, so it rotates when a device leaves | Reads what was saved under the keys it held; nothing saved after the rotation (R5). | holds if a succession key was made |
| Pointer key | derived from the self-signing seed, static | Reads our device group as saved (who our devices are, nothing of any room). | holds for the device group only |
| Past-epoch secrets | until the epoch retires | What was said in epochs not yet retired. An external commit's init secret is not puncturable (`KNOWN_ISSUES.md`). | accepted |

## 6. Recovery

R5 and R6 are modelled in
[`formal/saved_rooms.spthy`](formal/saved_rooms.spthy). R5 is proved: a
saved room is read only with the leaf key it was saved under or the
succession key. R6 is proved: the key a recovering device opens is one
the user's devices wrapped, unless a thief holds the succession key or
a key of the user's leaf. It rests on the wrap's leaf being of the line
secret storage names (as `on_entered` asks, S14). Without that check
(`-DUNLINED`, as the code was) the prover builds a wrap that a
recovering device opens from the self-signing key alone, or the master
key.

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
| M4 | A room its transport carries (`TRANSPORTS.md` §2.4) has no MLS group and none of sections 2, 3, 5 and 6 applies to it: who can read it is who the transport let into its group. Its create event says which kind it is; an event in the clear is taken only for such a room, and only signed by a member key (section 4 holds). A build with such rooms runs no hadron room code for them (no commit, Welcome, reconcile, device group). | holds for two users; removal is not built | `test_two_users_chat_in_a_room_the_transport_carries`; the 55 hadron integration tests for the rooms with MLS |
| M2 | Boson (fermion and photon without hadron) is unaffected by hadron's features. | holds | the `fermion` integration tests and `photon` unit tests, run with every change |
| M3 | A build reads and writes, by name on the server, only what a build of its own ciphersuite wrote: KeyPackages, saved rooms, the saved device group, the snapshot key, admissions, and the succession, device group and leaf line secrets. One account used with two ciphersuites is two separate sets of each. And it holds no group of another ciphersuite than its own, whoever hands it one (a ticket, a Welcome, a sibling's rows): the join is refused before any commit is sent. | holds; the refusal by reading (a build makes groups of one ciphersuite, so no test can hand it another) | `fermion/mod.rs: suite_name!`, `Mls::right_suite` (`track`, `track_sibling`, `hadron.rs: external_commit_with`); `keys::tests::test_names_follow_the_ciphersuite` |
