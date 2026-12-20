# Axion: invariants

What axion (`DESIGN.md`) guarantees about what a homeserver is given, and
what checks each guarantee. It adds to hadron's guarantees
(`docs/hadron/INVARIANTS.md`) and must break none of them: in particular
nothing here may judge an event by a clock or by when it arrived
(hadron's §1). It does not say what an adversary can still do
(`THREAT_MODEL.md`) or what is open (`KNOWN_ISSUES.md`). Ids are stable:
code comments cite them.

All of this holds only where the homeserver has axion and the member a
mailbox; otherwise traffic goes to-device as hadron sends it.

| # | Invariant | Status | Enforced / checked |
|---|---|---|---|
| U1 | No request that makes, renews, writes to or reads a mailbox or locker carries an access token. | holds | `axion` tests (the rig records which requests were authenticated) |
| U2 | A token spent cannot be matched to the account it was issued to. | holds | blinding (`axion::tests`); the server's key is per week, so a token says which week |
| U3 | A mailbox is read only by a holder of the leaf's key. | holds | the read key is derived from it; Synapse `test_axion` |
| U4 | Losing a mailbox loses no message for good. | holds, by repair | the server keeps thirty days; anything older or dropped is asked for again as any missed event is |
| U6 | A mailbox the server has let go is replaced, not waited on. | holds | `test_leases_are_renewed_and_a_lapsed_mailbox_is_replaced` |
| U5 | A message is never refused for where it arrived (mailbox or to-device). | holds | both paths end in the same receive functions |
| U7 | An invite, its Welcome, the claim of the invitee's KeyPackage and a query for another user's keys carry no access token. | holds, where the server takes them; else as the account, logged | `test_members_with_mailboxes_are_written_to_there` |
| U8 | An invited user is sent nothing of the room by name but the invite and the Welcome: the rest goes to the mailbox their KeyPackage was published with, until their own member event names another. | holds where their server has mailboxes | `mailboxes_in` (an invite's mailbox), `reception_mailbox`; test `test_an_invitee_follows_what_the_room_does_while_invited` |
| U9 | What arrives from nobody is believed for the signature inside it only. | holds | `receive_sealed_content`: the leaf key, chained to the master key |
| U10 | An upload, and a fetch of an encrypted file, carry no access token: an upload is for a token, a fetch is vouched for by our mailbox in the file's room (a token where no room is known). | holds up to 16 MiB, where the server takes it; else as the account, logged (a fetch in a room reached by mailbox only is refused instead). Not: unencrypted files, thumbnails | `put_file`, `get_file`; tests `test_a_big_payload_is_a_file_nobody_uploaded`, `test_an_attachment_is_fetched_by_the_rooms_mailbox`; Synapse `test_a_file_is_kept_and_fetched_for_a_token` |
| U11 | In a room marked reached by mailbox only, no message, invite or KeyPackage claim is sent or asked by name: it is refused instead. | holds, but for key queries and uploads | `axion_only`; test `test_a_room_reached_by_mailbox_only_refuses_what_would_name_a_user` |
| U12 | A push says nothing of a room or a user to the gateway, and nothing of a device to the homeserver: the server holds handles only the gateway can open, no two alike; the gateway is given handles and no mailbox. | holds; the server sees how many of a member's devices take push, and the gateway which tokens are woken together | `seal_handle`, `set_pusher`; unit test `test_a_handle_is_what_the_gateway_opens`; `test_an_event_wakes_the_mailboxes_it_is_written_to`; Synapse `test_a_write_that_asks_wakes_the_mailboxes_devices`; Sygnal `tests/test_axion.py` |
| U13 | Where the homeserver is set to, a user's devices (how many, their ids and keys, when one comes or goes) are told to nobody but that user: not to another user, nor to another server. | holds, with `axion_hide_devices`; the user's own homeserver still holds them | Synapse `test_devices_are_told_to_their_owner_only`, `test_claim_from_any_device`; `test_nobody_is_told_anothers_devices` |
| U14 | A mailbox is read only with the key its owner's leaf signs with, for at most a week after that key was copied by somebody (the leaf moves weekly, hadron S19), plus what stragglers write to the old mailbox in the 30 days before it is deleted. A lease is renewed, and a mailbox deleted, only by its key. | holds, but for: only the device of the lowest id moves the leaf; a device that holds the current key reads, as it must | `axion.rs: retire_mailboxes`, `renew_a_lease`; Synapse `renew_mailbox`; `axion::test_a_mailbox_the_leaf_left_is_deleted_and_a_server_cannot_turn_mailboxes_off`; Synapse `test_what_lapses_is_dropped` |
| U15 | Where a KeyPackage says its owner is written to is signed by the package's own leaf key, and taken on no other word: not a server's, not a device's. A package of a shared leaf names no device. | holds | `keys.rs: sign_as_leaf`, `verify_key_package`; `axion::test_a_mailbox_a_server_put_on_a_key_package_is_not_taken` |
| U16 | A token carries nothing the server chose: its period is the week by the client's clock. A server that once had mailboxes cannot turn them off for a session by refusing its token key. | holds, but for: a key made for one account (the key is not pinned across sessions or devices); a server that fails single requests still gets the fallback by account outside rooms reached by mailbox only (U11) | `axion.rs: period_is_now`, `unlinkable`; unit test `test_a_token_period_is_the_week_and_no_number_of_the_servers`; the U14 test |
| U17 | A push by a handle is a wake and no more: the gateway drops whatever else the caller put in the notification. | holds | Sygnal `http.py`; `tests.test_axion.test_a_sealed_device_is_pushed_to` |
| U18 | The lockers of a user's saved rooms and their list are found and written by the key the leaf signs with now: a device left on an older key can neither read what is saved after nor write over it. | holds | `axion::test_saved_rooms_move_with_the_leafs_key` |
