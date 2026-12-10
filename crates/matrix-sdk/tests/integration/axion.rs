//! Axion (`docs/axion/DESIGN.md`): hadron rooms in which the homeserver
//! holds nothing that links a user to a room. Room traffic goes to
//! anonymous mailboxes, saved rooms to anonymous lockers, and both are paid
//! for with blind-signed tokens.
//!
//! The homeserver is mocked by [`mount`], which implements the axion
//! endpoints without most of the checks a real server makes. It records
//! which requests carried an access token, so that tests can assert the
//! property the client is responsible for: only the request for tokens
//! identifies the user.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};

use matrix_sdk::test_utils::mocks::MatrixMockServer;
use matrix_sdk_test::async_test;
use num_bigint::BigUint;
use serde_json::{Value, json};
use wiremock::{Mock, Request, ResponseTemplate, matchers::path_regex};

use crate::{
    fermion::{group, relay},
    hadron::{bodies, set_up, settle},
    hadron_shared::{Queue, say, second_device, shared_pair},
};

/// The primes of the mock server's RSA key for blind-signing tokens, in
/// hex.
const P: &[u8] = b"c02d78aad7f9cc82fe1954dcf2d66662b79866d65179f129e11962ed41004494942802ff7f6b431c922aa37008354ba026b5a6afe746e3c118aa273e73f4460e82d4c4fe6c437def7649a5b8ad28e1818d0beabec3072daab2797197b539545d67c4725dc3df0e7d224533d5c273295efd295add732b1b3a5da23c82dba2078d";
const Q: &[u8] = b"c3f3064ec393de266c621864774f5ded9975fc03d3845636893f0ebea964c4f213833e47a15eabe8b08c37550d83ea648dc132ccabafed5d167c6beaedc279096817179e80500f303177dbb7cdddf1a9f32b534d986da3c8341017d27da786728856b268e2fae4edd6f2bb1c07e41df8086190055e0bd5bc33cd2cb879a6e1d7";

/// The token period the mock server reports: the current week.
fn week() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
        / (7 * 86400)
}

/// The state of the mock axion server.
#[derive(Default)]
struct Mailboxes {
    /// The entries of each mailbox, by mailbox id.
    pub boxes: BTreeMap<String, Vec<String>>,
    /// The value of each locker, by locker id.
    pub lockers: BTreeMap<String, String>,
    /// The push handle registered for each (mailbox, slot).
    pub wakes: BTreeMap<(String, String), String>,
    /// The mailboxes written to by a send that asked for them to be woken.
    pub woken: Vec<String>,
    /// The files uploaded, each paid for with a token.
    pub files: Vec<Vec<u8>>,
    /// The mailboxes that were named to authorise a file download.
    pub vouched: Vec<String>,
    /// The nonces of the tokens spent so far.
    pub spent: BTreeSet<String>,
    /// How many tokens were issued.
    pub issued: usize,
    /// The mailboxes deleted at their owner's request.
    pub deleted: Vec<String>,
    /// Refuse to serve the token key, as a server without mailboxes does.
    pub refuse_key: bool,
    /// The operations that were requested with an access token.
    pub named: Vec<String>,
    /// Every operation requested.
    pub asked: Vec<String>,
}

fn unbase64(value: &Value) -> Vec<u8> {
    serde_json::from_value::<ruma::serde::Base64>(value.clone()).unwrap().into_inner()
}

fn base64(bytes: Vec<u8>) -> Value {
    serde_json::to_value(ruma::serde::Base64::<ruma::serde::base64::Standard>::new(bytes)).unwrap()
}

/// Mount the axion endpoints on `server`: tokens, mailboxes, lockers and
/// media, plus anonymous invites, which are queued in `queue`. The crypto
/// mocks already answer axion's anonymous key queries and claims.
async fn mount(
    server: &MatrixMockServer,
    queue: &Arc<Mutex<matrix_sdk::test_utils::mocks::encryption::PendingToDeviceMessages>>,
) -> Arc<Mutex<Mailboxes>> {
    server.capture_axion_invites(queue.clone()).await;
    let state: Arc<Mutex<Mailboxes>> = Default::default();
    let (p, q) = (BigUint::parse_bytes(P, 16).unwrap(), BigUint::parse_bytes(Q, 16).unwrap());
    let n = &p * &q;
    let e = BigUint::from(65537u32);
    let one = BigUint::from(1u8);
    let d = e.modinv(&((&p - &one) * (&q - &one))).unwrap();
    let held = state.clone();
    Mock::given(path_regex("/org.matrix.experimental.axion.v1/(tokens|tokens_key|mailboxes_[a-z]+|lockers_[a-z]+|media(/[^/]+/[^/]+)?)$"))
        .respond_with(move |request: &Request| {
            let authorization =
                request.headers.get("authorization").and_then(|value| value.to_str().ok());
            // For media the request body is the file itself, and the
            // parameters other endpoints take in the body are in the
            // `Authorization` header.
            let media = request.url.path().contains("axion.v1/media");
            let what = match (media, request.method.as_str()) {
                (true, "POST") => "media_put",
                (true, _) => "media_get",
                _ => request.url.path().rsplit('/').next().unwrap(),
            }
            .to_owned();
            let body: Value = match media {
                true => authorization
                    .and_then(|value| value.strip_prefix("Axion "))
                    .map(|auth| serde_json::from_slice(&unbase64(&json!(auth))).unwrap())
                    .unwrap_or_default(),
                false => serde_json::from_slice(&request.body).unwrap(),
            };
            let media_id = request.url.path().rsplit('/').next().unwrap().to_owned();
            let mut state = held.lock().unwrap();
            state.asked.push(what.clone());
            if authorization.is_some_and(|value| value.starts_with("Bearer ")) {
                state.named.push(what.clone());
            }
            // Spend the token in the request, if it has one that we signed
            // and that has not been spent before.
            let spend = |state: &mut Mailboxes| {
                let token = &body["token"];
                if token.is_null() {
                    return false;
                }
                let signature = BigUint::from_bytes_be(&unbase64(&token["signature"]));
                // Raised to the public exponent, a signature made with
                // our key ends in the PSS trailer byte.
                let ours = signature.modpow(&e, &n).to_bytes_be().last() == Some(&0xbc);
                ours && state.spent.insert(token["nonce"].as_str().unwrap().to_owned())
            };
            let answer = match what.as_str() {
                "tokens_key" if state.refuse_key => {
                    return ResponseTemplate::new(403).set_body_json(json!({"errcode": "M_FORBIDDEN", "error": "no"}));
                }
                "mailboxes_delete" => {
                    assert!(body["signature"].is_string());
                    let id = body["mailbox_id"].as_str().unwrap().to_owned();
                    state.boxes.remove(&id);
                    state.deleted.push(id);
                    json!({})
                }
                "tokens_key" => json!({
                    "period": week(),
                    "n": base64(n.to_bytes_be()),
                    "e": base64(e.to_bytes_be()),
                }),
                "tokens" => {
                    let signed: Vec<Value> = body["blinded"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|b| base64(BigUint::from_bytes_be(&unbase64(b)).modpow(&d, &n).to_bytes_be()))
                        .collect();
                    state.issued += signed.len();
                    json!({ "period": week(), "signed": signed })
                }
                "mailboxes_create" => {
                    if !spend(&mut state) {
                        return ResponseTemplate::new(401).set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN", "error": "token"}));
                    }
                    let id = format!("box{}", state.asked.len());
                    state.boxes.insert(id.clone(), Vec::new());
                    json!({ "mailbox_id": id, "server": "example.org" })
                }
                "mailboxes_renew" | "lockers_renew" => {
                    assert!(body["signature"].is_string(), "a lease renewed by a token alone");
                    if !spend(&mut state) {
                        return ResponseTemplate::new(401).set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN", "error": "token"}));
                    }
                    json!({})
                }
                "mailboxes_wake" => {
                    let id = body["mailbox_id"].as_str().unwrap().to_owned();
                    assert!(state.boxes.contains_key(&id));
                    let slot = (id, body["slot"].as_str().unwrap().to_owned());
                    match body["handle"].as_str() {
                        Some(handle) => state.wakes.insert(slot, handle.to_owned()),
                        None => state.wakes.remove(&slot),
                    };
                    json!({})
                }
                "mailboxes_send" => {
                    assert!(state.boxes.contains_key(body["from"].as_str().unwrap()));
                    if body["wake"] == true {
                        for pair in body["mailboxes"].as_array().unwrap() {
                            state.woken.push(pair[0].as_str().unwrap().to_owned());
                        }
                    }
                    for pair in body["mailboxes"].as_array().unwrap() {
                        if let Some(entries) = state.boxes.get_mut(pair[0].as_str().unwrap()) {
                            entries.push(body["content"].as_str().unwrap().to_owned());
                        }
                    }
                    json!({})
                }
                "mailboxes_fetch" => {
                    let mut entries = serde_json::Map::new();
                    let mut at = serde_json::Map::new();
                    let mut gone = Vec::new();
                    for wanted in body["mailboxes"].as_array().unwrap() {
                        let id = wanted["mailbox_id"].as_str().unwrap();
                        let Some(held) = state.boxes.get(id) else {
                            gone.push(id.to_owned());
                            continue;
                        };
                        let Some(after) = wanted["after"].as_u64() else {
                            at.insert(id.to_owned(), held.len().into());
                            continue;
                        };
                        let new: Vec<Value> = held
                            .iter()
                            .enumerate()
                            .skip(after as usize)
                            .map(|(i, entry)| json!([i + 1, entry]))
                            .collect();
                        if !new.is_empty() {
                            entries.insert(id.to_owned(), new.into());
                        }
                    }
                    json!({ "entries": entries, "gone": gone, "at": at })
                }
                "lockers_put" => {
                    let id = body["locker_id"].as_str().unwrap().to_owned();
                    if !state.lockers.contains_key(&id) && !spend(&mut state) {
                        return ResponseTemplate::new(401).set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN", "error": "token"}));
                    }
                    state.lockers.insert(id, body["value"].as_str().unwrap().to_owned());
                    json!({})
                }
                "media_get" if body["from"].is_string() => {
                    assert!(state.boxes.contains_key(body["from"].as_str().unwrap()));
                    state.vouched.push(body["from"].as_str().unwrap().to_owned());
                    let index: usize = media_id.parse().unwrap();
                    return ResponseTemplate::new(200).set_body_bytes(state.files[index].clone());
                }
                "media_put" | "media_get" => {
                    if !spend(&mut state) {
                        return ResponseTemplate::new(401).set_body_json(json!({"errcode": "M_UNKNOWN_TOKEN", "error": "token"}));
                    }
                    match what.as_str() {
                        "media_put" => {
                            state.files.push(request.body.clone());
                            json!({ "content_uri": format!("mxc://example.org/{}", state.files.len() - 1) })
                        }
                        _ => {
                            let index: usize = media_id.parse().unwrap();
                            return ResponseTemplate::new(200).set_body_bytes(state.files[index].clone());
                        }
                    }
                }
                "lockers_get" => {
                    let found: serde_json::Map<String, Value> = body["locker_ids"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|id| {
                            let id = id.as_str().unwrap();
                            Some((id.to_owned(), state.lockers.get(id)?.clone().into()))
                        })
                        .collect();
                    json!({ "lockers": found })
                }
                _ => return ResponseTemplate::new(404).set_body_json(json!({"errcode": "M_UNRECOGNIZED", "error": "no"})),
            };
            ResponseTemplate::new(200).set_body_json(answer)
        })
        .mount(server.server())
        .await;
    state
}

/// How many queued to-device events are not Olm-encrypted. Room traffic
/// sent to users rather than to mailboxes would show up here.
fn in_the_clear(queue: &Queue) -> usize {
    let sent = queue.lock().unwrap();
    sent.values()
        .flat_map(|devices| devices.values())
        .flatten()
        .filter(|event| event.get_field::<String>("type").unwrap().unwrap() != "m.room.encrypted")
        .count()
}

/// How many events are queued for `user` from an identified sender, that
/// is, not delivered through the anonymous invite endpoint.
fn by_name(queue: &Queue, user: &matrix_sdk::Client) -> usize {
    let sent = queue.lock().unwrap();
    sent.get(user.user_id().unwrap())
        .into_iter()
        .flat_map(|devices| devices.values())
        .flatten()
        .filter(|event| {
            !event.get_field::<String>("sender").unwrap().unwrap().starts_with("@_axion:")
        })
        .count()
}

/// Room traffic is written to the members' mailboxes and never addressed to
/// a user. Invites are delivered without a sender, key queries and claims
/// are made without an access token and for one user at a time, and only
/// the request for tokens identifies the client.
#[async_test]
async fn test_members_with_mailboxes_are_written_to_there() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }

    // Alice makes a mailbox with the room and names it in her member event.
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let hers = alice.photon().mailbox_for_testing(&room_id).await.unwrap();
    // Bob names no mailbox until he accepts. His invite and Welcome have to
    // go to his devices, since they are addressed to him as a user, but
    // they arrive without a sender, and no account queried his keys or
    // claimed his KeyPackage.
    let before = server.server().received_requests().await.unwrap().len();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    {
        let sent = queue.lock().unwrap();
        let senders: BTreeSet<String> = sent
            .values()
            .flat_map(|devices| devices.values())
            .flatten()
            .map(|event| event.get_field::<String>("sender").unwrap().unwrap())
            .collect();
        assert_eq!(senders, ["@_axion:example.org".to_owned()].into());
    }
    let asked: Vec<String> = server.server().received_requests().await.unwrap()[before..]
        .iter()
        .map(|request| request.url.path().rsplit('/').take(2).collect::<Vec<_>>().join("/"))
        .collect();
    for what in ["query/org.matrix.experimental.axion.v1", "claim/org.matrix.experimental.axion.v1"]
    {
        assert!(asked.iter().any(|a| a == what), "{asked:?}");
    }
    assert!(!asked.iter().any(|a| a == "query/keys" || a == "claim/keys"), "{asked:?}");
    relay(&server, &queue, &bob).await;
    // What the room sends before he accepts goes to the mailbox that his
    // KeyPackage was published with, which the invite event names.
    say(&alice, &room_id, "before he answered").await;
    assert_eq!(in_the_clear(&queue), 0);
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let his = bob.photon().mailbox_for_testing(&room_id).await.unwrap();
    assert_ne!(hers.id, his.id);
    assert_eq!(alice.photon().mailbox_for_testing(&room_id).await, Some(hers.clone()));
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);

    // From here on none of the room's traffic is addressed to a user.
    let before = rig.lock().unwrap().boxes[&his.id].len();
    say(&alice, &room_id, "by mailbox").await;
    say(&bob, &room_id, "and back").await;
    assert_eq!(in_the_clear(&queue), 0);
    assert!(rig.lock().unwrap().boxes[&his.id].len() > before);
    settle(&server, &queue, &[&alice, &bob]).await;
    for client in [&alice, &bob] {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["and back", "before he answered", "by mailbox"]);
        assert_eq!(client.photon().refusals_for_testing(), 0);
    }

    // Only the requests for tokens carried an access token.
    let rig = rig.lock().unwrap();
    assert!(rig.issued > 0);
    assert!(rig.asked.iter().any(|what| what == "mailboxes_send"));
    assert!(rig.asked.iter().any(|what| what == "mailboxes_fetch"));
    assert!(rig.named.iter().all(|what| what == "tokens"), "{:?}", rig.named);
    drop(rig);

    // Each key query asked about one user only, so no query shows the
    // server which users are in a room together.
    let queries: Vec<Vec<String>> = server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().ends_with("axion.v1/query"))
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            body["device_keys"].as_object().unwrap().keys().cloned().collect()
        })
        .collect();
    assert!(!queries.is_empty());
    assert!(queries.iter().all(|users| users.len() == 1), "{queries:?}");
}

/// An invited user, whose leaf is in the tree from the invite on, receives
/// what the room does before they accept (here another user is invited and
/// kicked), through the mailbox their KeyPackage named. They are therefore
/// up to date when they join.
#[async_test]
async fn test_an_invitee_follows_what_the_room_does_while_invited() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let _rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    carl.photon().set_shared_leaf_for_testing();
    carl.photon().make_succession_key().await.unwrap();
    carl.photon().top_up_key_packages().await.unwrap();
    let all = [&alice, &bob, &carl];
    for client in all {
        client.photon().stop_mailbox_loop_for_testing();
    }
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let room = alice.get_room(&room_id).unwrap();
    room.invite_user_by_id(carl.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &carl).await;
    // While carl is invited, bob is invited and kicked. That reaches carl
    // through the mailbox his KeyPackage was published with, which alice's
    // invite names: nothing is addressed to him as a user.
    room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    assert_eq!(by_name(&queue, &carl), 0);
    settle(&server, &queue, &all).await;
    room.kick_user(bob.user_id().unwrap(), None).await.unwrap();
    assert_eq!(by_name(&queue, &carl), 0);
    settle(&server, &queue, &all).await;
    say(&alice, &room_id, "after bob").await;
    assert_eq!(by_name(&queue, &carl), 0);
    settle(&server, &queue, &all).await;
    let invited_with = carl.photon().mailbox_for_testing(&room_id).await.unwrap();
    carl.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &carl]).await;
    assert_eq!(group(&carl, &room_id).await, group(&alice, &room_id).await);
    assert_eq!(bodies(&carl, &room_id).await, ["after bob"]);
    assert_eq!(carl.photon().refusals_for_testing(), 0);
    // Once joined, his member event names a new mailbox.
    assert_ne!(carl.photon().mailbox_for_testing(&room_id).await, Some(invited_with));
    say(&carl, &room_id, "from carl").await;
    settle(&server, &queue, &[&alice, &carl]).await;
    assert_eq!(bodies(&alice, &room_id).await, ["after bob", "from carl"]);
}

/// A user's second device reads the same mailbox as the first and creates
/// none of its own, and restores the user's rooms from lockers.
#[async_test]
async fn test_a_second_device_reads_the_mailbox_the_first_made() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let his = bob.photon().mailbox_for_testing(&room_id).await.unwrap();
    bob.photon().save_snapshots().await.unwrap();

    // The mailbox's key is derived from the leaf's key, which bob's devices
    // share, so the second device reads the same mailbox and creates none.
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    bob2.photon().stop_mailbox_loop_for_testing();
    bob2.photon().restore_rooms().await.unwrap();
    let all = [&alice, &bob, &bob2];
    settle(&server, &queue, &all).await;
    let made = rig.lock().unwrap().boxes.len();
    say(&alice, &room_id, "to both").await;
    assert_eq!(in_the_clear(&queue), 0);
    settle(&server, &queue, &all).await;
    assert_eq!(bodies(&bob, &room_id).await, ["to both"]);
    assert_eq!(bodies(&bob2, &room_id).await, ["to both"]);
    assert_eq!(bob2.photon().mailbox_for_testing(&room_id).await, Some(his));
    assert_eq!(rig.lock().unwrap().boxes.len(), made);
    // Bob's saved rooms, which the second device restored from, were in
    // lockers, which are not tied to an account.
    assert!(!rig.lock().unwrap().lockers.is_empty());
}

/// The lockers a user's rooms are saved in are derived from the leaf's
/// key, and change when it does. A device that kept the old key (a removed
/// device, say) can neither find nor overwrite what is saved afterwards,
/// and nobody reads what it writes to the old lockers.
#[async_test]
async fn test_saved_rooms_move_with_the_leafs_key() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    // (The other tests save rooms under a fixed test key.)
    bob.photon().clear_snapshot_key_for_testing();
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().save_snapshots().await.unwrap();
    let old: BTreeSet<String> =
        bob.photon().keyed_locker_ids_for_testing().await.into_iter().collect();
    // At least the list of rooms and the room itself.
    assert!(old.len() >= 2, "{old:?}");
    assert!(old.iter().all(|id| rig.lock().unwrap().lockers.contains_key(id)));

    let his = bob.photon().mailbox_for_testing(&room_id).await;
    bob.photon().rekey_leaves_for_testing().await.unwrap();
    // Wait until his mailbox has changed with the key. (A device that
    // restored the room from a save made before that would learn of the
    // new mailbox through repair.)
    for _ in 0..50 {
        settle(&server, &queue, &[&alice, &bob]).await;
        // (A resync does this too: it sends his member event again.)
        bob.photon().reconcile(&room_id).await.unwrap();
        if bob.photon().mailbox_for_testing(&room_id).await != his {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_ne!(bob.photon().mailbox_for_testing(&room_id).await, his);
    bob.photon().save_snapshots().await.unwrap();
    let new: BTreeSet<String> =
        bob.photon().keyed_locker_ids_for_testing().await.into_iter().collect();
    // The list and the room again, in different lockers.
    assert!(new.difference(&old).count() >= 2, "{old:?} {new:?}");
    assert!(new.iter().all(|id| rig.lock().unwrap().lockers.contains_key(id)));

    // A device that kept the old key overwrites every locker it can
    // find.
    for id in &old {
        rig.lock()
            .unwrap()
            .lockers
            .insert(id.clone(), r#"{"nonce":"AAAA","ciphertext":"AAAA"}"#.into());
    }
    // A device bob adds later restores the room all the same.
    let bob2 = second_device(&server, &bob, vec![&alice]).await;
    bob2.photon().stop_mailbox_loop_for_testing();
    bob2.photon().clear_snapshot_key_for_testing();
    // First it restores the device group, where it is given the leaf's
    // key; then the other rooms.
    bob2.photon().restore_rooms().await.unwrap();
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    bob2.photon().restore_rooms().await.unwrap();
    assert!(bob2.get_room(&room_id).is_some());
    crate::hadron_shared::agree(&server, &queue, &[&alice, &bob, &bob2], &room_id).await;
    say(&alice, &room_id, "to both").await;
    settle(&server, &queue, &[&alice, &bob, &bob2]).await;
    assert_eq!(bodies(&bob2, &room_id).await, ["to both"]);
    // The leases of the old lockers are not renewed any more.
    bob.photon().renew_leases_for_testing().await.unwrap();
    let kept: BTreeSet<String> =
        bob.photon().keyed_locker_ids_for_testing().await.into_iter().collect();
    assert!(kept.is_disjoint(&old));
}

/// Leases on mailboxes and lockers are renewed one request each, without an
/// access token. When the server has dropped a member's mailbox, the member
/// creates another and is written to there.
#[async_test]
async fn test_leases_are_renewed_and_a_lapsed_mailbox_is_replaced() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().save_snapshots().await.unwrap();
    let his = bob.photon().mailbox_for_testing(&room_id).await.unwrap();

    // Each lease is renewed by a request of its own, paid for with a
    // token and carrying no access token.
    let count = |what: &str| rig.lock().unwrap().asked.iter().filter(|a| *a == what).count();
    let held = bob.photon().renew_leases_for_testing().await.unwrap();
    assert!(count("mailboxes_renew") >= 1 && count("lockers_renew") >= 1);
    assert_eq!(count("mailboxes_renew") + count("lockers_renew"), held);
    assert!(!rig.lock().unwrap().named.iter().any(|a| a.ends_with("_renew")));

    // The server drops his mailbox. He creates a new one, names it in his
    // member event, and is written to there.
    rig.lock().unwrap().boxes.remove(&his.id);
    bob.photon().fetch_mailboxes_for_testing().await.unwrap();
    bob.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let new = bob.photon().mailbox_for_testing(&room_id).await.unwrap();
    assert_ne!(new.id, his.id);
    say(&alice, &room_id, "to the new one").await;
    assert_eq!(in_the_clear(&queue), 0);
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&bob, &room_id).await, ["to the new one"]);
}

/// When a user's leaf moves to a new key, their member event names a new
/// mailbox, and the old mailbox (which the old key can read) is deleted
/// once the old key is. Separately, a server that offered mailboxes and
/// then claims to have none is not believed, so it cannot make a client
/// fall back to addressing users.
#[async_test]
async fn test_a_mailbox_the_leaf_left_is_deleted_and_a_server_cannot_turn_mailboxes_off() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    relay(&server, &queue, &bob).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let his = bob.photon().mailbox_for_testing(&room_id).await.unwrap();

    // The server now refuses to serve its token key, as one without
    // mailboxes would. The client remembers that it had them.
    rig.lock().unwrap().refuse_key = true;
    bob.photon().forget_mailboxes_known_for_testing();
    assert!(bob.photon().has_mailboxes_for_testing().await);
    rig.lock().unwrap().refuse_key = false;

    bob.photon().rekey_leaves_for_testing().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.photon().reconcile_now_for_testing(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let new = bob.photon().mailbox_for_testing(&room_id).await.unwrap();
    assert_ne!(new.id, his.id);
    // The old mailbox is kept for as long as the old key is.
    bob.photon().fetch_mailboxes_for_testing().await.unwrap();
    assert!(rig.lock().unwrap().deleted.is_empty());
    bob.photon().set_leaf_key_ages_ms(u64::MAX, 0);
    bob.photon().fetch_mailboxes_for_testing().await.unwrap();
    assert!(rig.lock().unwrap().deleted.contains(&his.id));
    assert!(!rig.lock().unwrap().deleted.contains(&new.id));
    say(&alice, &room_id, "to the new one").await;
    assert_eq!(in_the_clear(&queue), 0);
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(bodies(&bob, &room_id).await, ["to the new one"]);
}

/// The mailbox a KeyPackage names for its owner is signed by the package's
/// leaf. If the server substitutes a mailbox of its own, the inviter
/// refuses to use the package.
#[async_test]
async fn test_a_mailbox_a_server_put_on_a_key_package_is_not_taken() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let _rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    let room_id = alice.photon().create_room(Some("shared")).await.unwrap();
    let theirs =
        json!({ "id": "theirs", "server": "evil.example", "key": "AAAA", "nonce": "AAAA" });
    server.serve_key_packages_with("io.element.axion.mailbox", theirs);
    let invited = alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await;
    assert!(invited.is_err(), "invited by a package whose mailbox its leaf did not sign");
}

/// A payload too large to send inline (a Welcome or a commit) is uploaded
/// and downloaded anonymously through axion's media endpoints. No request
/// reaches the ordinary media repository, and none carries an access
/// token.
#[async_test]
async fn test_a_big_payload_is_a_file_nobody_uploaded() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    alice.photon().set_inline_limit_for_testing(64);
    let room_id = alice.photon().create_room(Some("big")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert_eq!(group(&bob, &room_id).await, group(&alice, &room_id).await);
    assert_eq!(bob.photon().refusals_for_testing(), 0);
    {
        let rig = rig.lock().unwrap();
        assert!(!rig.files.is_empty());
        assert!(rig.asked.iter().any(|what| what == "media_get"));
        assert!(rig.named.iter().all(|what| what == "tokens"), "{:?}", rig.named);
    }
    let media: Vec<String> = server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.url.path().to_owned())
        .filter(|path| path.contains("/media/") && !path.contains("axion.v1"))
        .collect();
    assert!(media.is_empty(), "{media:?}");
}

/// A room created as reachable by mailbox only works like any other when
/// every member has a mailbox. A user who has none cannot be invited at
/// all, rather than being addressed as a user, and a client without
/// mailboxes cannot create such a room.
#[async_test]
async fn test_a_room_reached_by_mailbox_only_refuses_what_would_name_a_user() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let _rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    let carl = server.set_up_carl_for_encryption(&alice, &bob).await;
    set_up(&carl).await;
    carl.photon().set_shared_leaf_for_testing();
    // Carl's homeserver has no mailboxes: his KeyPackages name none.
    carl.photon().set_no_mailboxes_for_testing();
    carl.photon().make_succession_key().await.unwrap();
    carl.photon().top_up_key_packages().await.unwrap();
    for client in [&alice, &bob, &carl] {
        client.photon().stop_mailbox_loop_for_testing();
    }

    let room_id = alice.photon().create_axion_only_room(Some("only")).await.unwrap();
    let room = alice.get_room(&room_id).unwrap();
    room.invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    say(&alice, &room_id, "by mailbox").await;
    say(&bob, &room_id, "and back").await;
    assert_eq!(in_the_clear(&queue), 0);
    settle(&server, &queue, &[&alice, &bob]).await;
    for client in [&alice, &bob] {
        let mut seen = bodies(client, &room_id).await;
        seen.sort();
        assert_eq!(seen, ["and back", "by mailbox"]);
    }

    // Carl could only be reached by addressing him as a user, so no
    // invite is sent.
    let before = queue.lock().unwrap().get(carl.user_id().unwrap()).map_or(0, |d| d.len());
    let refused = room.invite_user_by_id(carl.user_id().unwrap()).await;
    assert!(refused.is_err());
    assert_eq!(queue.lock().unwrap().get(carl.user_id().unwrap()).map_or(0, |d| d.len()), before);
    // In a room without that restriction he can be invited.
    let open = alice.photon().create_room(Some("open")).await.unwrap();
    alice.get_room(&open).unwrap().invite_user_by_id(carl.user_id().unwrap()).await.unwrap();

    // And a client with no mailbox does not make such a room.
    assert!(carl.photon().create_axion_only_room(Some("no")).await.is_err());
}

/// An attachment is uploaded anonymously, and downloaded by naming the
/// downloader's mailbox in the room it was sent to as authorisation. The
/// media repository receives no request that carries an access token.
#[async_test]
async fn test_an_attachment_is_fetched_by_the_rooms_mailbox() {
    use matrix_sdk::{
        media::{MediaFormat, MediaRequestParameters},
        ruma::events::room::{
            MediaSource,
            message::{FileMessageEventContent, MessageType, RoomMessageEventContent},
        },
    };
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    let room_id = alice.photon().create_axion_only_room(Some("files")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    let picture = b"not really a picture".to_vec();
    let file = alice.upload_encrypted_file(&mut picture.as_slice()).await.unwrap();
    let content = RoomMessageEventContent::new(MessageType::File(
        FileMessageEventContent::encrypted("picture".to_owned(), file.clone()),
    ));
    alice.get_room(&room_id).unwrap().send(content).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    let request = MediaRequestParameters {
        source: MediaSource::Encrypted(Box::new(file)),
        format: MediaFormat::File,
    };
    let fetched = bob.media().get_media_content(&request, false).await.unwrap();
    assert_eq!(fetched, picture);
    let his = bob.photon().mailbox_for_testing(&room_id).await.unwrap();
    {
        let rig = rig.lock().unwrap();
        assert_eq!(rig.vouched, [his.id]);
        assert!(rig.named.iter().all(|what| what == "tokens"), "{:?}", rig.named);
    }
    let media: Vec<String> = server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| request.url.path().to_owned())
        .filter(|path| {
            path.contains("/media/") && !path.contains("axion.v1") && !path.ends_with("/config")
        })
        .collect();
    assert!(media.is_empty(), "{media:?}");
}

/// A device that wants push notifications registers an opaque handle for
/// each of its mailboxes, which does not reveal its push token. Sending a
/// room event asks the server to wake the mailboxes it is written to;
/// other traffic, such as a commit, does not.
#[async_test]
async fn test_an_event_wakes_the_mailboxes_it_is_written_to() {
    use matrix_sdk::photon::axion::Pusher;
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let rig = mount(&server, &queue).await;
    let (alice, bob) = shared_pair(&server, &queue).await;
    for client in [&alice, &bob] {
        client.photon().stop_mailbox_loop_for_testing();
    }
    let room_id = alice.photon().create_axion_only_room(Some("push")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    let his = bob.photon().mailbox_for_testing(&room_id).await.unwrap().id;
    let hers = alice.photon().mailbox_for_testing(&room_id).await.unwrap().id;

    let pusher = Pusher {
        gateway: "https://push.example.org/_matrix/push/v1/notify".to_owned(),
        gateway_key: "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8=".to_owned(),
        app_id: "io.element.test".to_owned(),
        pushkey: "bobs-push-token".to_owned(),
        data: None,
    };
    bob.photon().set_pusher(Some(pusher.clone())).await.unwrap();
    let handles = |id: &str| -> Vec<String> {
        let rig = rig.lock().unwrap();
        rig.wakes.iter().filter(|((mailbox, _), _)| mailbox == id).map(|(_, h)| h.clone()).collect()
    };
    // Every mailbox bob reads has a handle, including those his
    // KeyPackages were published with. No two handles are alike, and none
    // contains his push token.
    let all: Vec<String> = rig.lock().unwrap().wakes.values().cloned().collect();
    assert_eq!(handles(&his).len(), 1);
    assert!(all.len() > 1);
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
    assert!(all.iter().all(|handle| !handle.contains("bobs-push-token")));
    assert!(handles(&hers).is_empty());
    // Setting the same pusher again sends nothing.
    let asked = rig.lock().unwrap().asked.len();
    bob.photon().set_pusher(Some(pusher)).await.unwrap();
    assert_eq!(rig.lock().unwrap().asked.len(), asked);

    // A commit does not wake a mailbox; a room event does.
    settle(&server, &queue, &[&alice, &bob]).await;
    rig.lock().unwrap().woken.clear();
    alice.photon().rotate_leaf(&room_id).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    assert!(!rig.lock().unwrap().woken.contains(&his), "{:?}", rig.lock().unwrap().woken);
    say(&alice, &room_id, "wake up").await;
    assert!(rig.lock().unwrap().woken.contains(&his));

    // Removing the pusher removes every handle.
    bob.photon().set_pusher(None).await.unwrap();
    assert!(rig.lock().unwrap().wakes.is_empty());
}
