//! Hadron's route seam, beside a Matrix homeserver: what a [`Route`]
//! carries between two devices the server is not asked for. The route here
//! hands things over in memory; `matrix-sdk-portable-iroh` is a real one.

use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use matrix_sdk::{
    Client, WeakClient, async_trait,
    photon::{
        delivery::Delivery,
        portable::{Directory, route::Route},
    },
    test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_test::async_test;
use ruma::{
    DeviceId, OneTimeKeyAlgorithm, OwnedUserId, UserId,
    api::client::to_device::send_event_to_device, events::room::message::RoomMessageEventContent,
    serde::Raw, to_device::DeviceIdOrAllDevices,
};
use serde_json::{Value, json};

use crate::{
    hadron::{bodies, pair, settle},
    hadron_shared::{Queue, say},
};

/// Every client with a route, by its address (its user id).
type Hub = Arc<Mutex<HashMap<String, WeakClient>>>;

/// A route that reaches the one device of every user who announced
/// themselves, through the [`Hub`].
#[derive(Debug)]
struct InMemory {
    me: OwnedUserId,
    hub: Hub,
    known: Mutex<Vec<OwnedUserId>>,
    sent: AtomicU64,
}

impl InMemory {
    async fn connect(client: &Client, hub: &Hub) {
        let me = client.user_id().unwrap().to_owned();
        hub.lock().unwrap().insert(me.to_string(), client.downgrade());
        let route =
            Self { me, hub: hub.clone(), known: Default::default(), sent: Default::default() };
        client.photon().connect_route(Arc::new(route)).await.unwrap();
    }

    fn peer(&self, user: &UserId) -> Option<Client> {
        self.known.lock().unwrap().iter().any(|known| known == user).then_some(())?;
        self.hub.lock().unwrap().get(user.as_str())?.get()
    }
}

#[async_trait]
impl Route for InMemory {
    fn address(&self) -> String {
        self.me.to_string()
    }

    fn learn(&self, user: &UserId, _device: &DeviceId, address: &str, _signed: bool) -> bool {
        if address == user.as_str() {
            self.known.lock().unwrap().push(user.to_owned());
        }
        address == user.as_str()
    }

    async fn send(&self, request: &mut send_event_to_device::v3::Request) {
        let event_type = request.event_type.to_string();
        if event_type == "m.room.encrypted" {
            return;
        }
        let mut reached = Vec::new();
        for (user, targets) in &request.messages {
            // Ours alone: there is no other device of ours to tell.
            let own = self.hub.lock().unwrap().get(self.me.as_str()).and_then(WeakClient::get);
            if *user == self.me && own.is_some_and(|own| own.photon().own_device_count() == 1) {
                reached.push(user.clone());
                continue;
            }
            let Some(peer) = self.peer(user) else { continue };
            for (target, content) in targets {
                let content: Value = serde_json::from_str(content.json().get()).unwrap();
                let event = json!({ "type": event_type, "sender": self.me, "content": content });
                let event = Raw::from_json(serde_json::value::to_raw_value(&event).unwrap());
                // The only device they have, whichever way it was named.
                assert!(
                    matches!(target, DeviceIdOrAllDevices::AllDevices)
                        || peer.photon().own_device_count() == 1
                );
                let peer = peer.clone();
                // Not awaited: two devices answering each other must not
                // wait on each other.
                tokio::spawn(async move { peer.photon().route_receive(event).await });
                self.sent.fetch_add(1, Ordering::Relaxed);
            }
            reached.push(user.clone());
        }
        for user in reached {
            request.messages.remove(&user);
        }
    }

    async fn query(&self, user: &UserId) -> Option<Directory> {
        self.peer(user)?.photon().own_keys().await
    }

    async fn claim(
        &self,
        user: &UserId,
        device: &str,
        algorithm: &OneTimeKeyAlgorithm,
    ) -> Option<(String, Value)> {
        self.peer(user)?.photon().fresh_key(device, algorithm).await
    }

    async fn close(&self) {
        self.known.lock().unwrap().clear();
    }

    fn counts(&self) -> (u64, u64) {
        (self.sent.load(Ordering::Relaxed), 0)
    }
}

/// How many requests the server has had whose path ends in `suffix`.
async fn asked(server: &MatrixMockServer, suffix: &str) -> usize {
    let requests = server.server().received_requests().await.unwrap();
    requests.iter().filter(|request| request.url.path().ends_with(suffix)).count()
}

async fn poll(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    for _ in 0..300 {
        if condition().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Once alice and bob have told each other where they are, a message
/// reaches bob with no sync of his having brought it, nothing of it is
/// left with the server, and alice asks bob's device (not the server) for
/// his keys and for a KeyPackage to invite him with.
#[async_test]
async fn test_a_route_carries_messages_queries_and_claims_beside_a_homeserver() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let hub: Hub = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    InMemory::connect(&alice, &hub).await;
    InMemory::connect(&bob, &hub).await;
    let room_id = alice.photon().create_room(Some("beside a homeserver")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    // Until each has heard from the other in the room, the server carries
    // everything (here: the test relays it).
    let mut n = 0;
    poll("a message to go by the route", async || {
        n += 1;
        let before = alice.photon().route_counts().0;
        say(&alice, &room_id, &format!("warming up {n}")).await;
        say(&bob, &room_id, &format!("warming up too {n}")).await;
        settle(&server, &queue, &[&alice, &bob]).await;
        alice.photon().route_counts().0 > before
    })
    .await;
    settle(&server, &queue, &[&alice, &bob]).await;

    let content = RoomMessageEventContent::text_plain("direct to bob");
    let sent = alice.get_room(&room_id).unwrap().send(content).await.unwrap().response.event_id;
    let delivery = alice.photon().delivery(&sent).unwrap();
    let to_bob = BTreeSet::from([bob.user_id().unwrap().to_owned()]);
    assert_eq!(delivery, Delivery { direct: to_bob, ..Default::default() });
    // Nobody relays.
    poll("bob to read alice", async || {
        bodies(&bob, &room_id).await.last().is_some_and(|body| body == "direct to bob")
    })
    .await;
    let left: Vec<_> = queue
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(user, devices)| {
            devices.iter().flat_map(move |(device, events)| {
                events.iter().map(move |event| {
                    let kind = event.get_field::<String>("type").unwrap().unwrap();
                    format!("{user} {device} {kind}")
                })
            })
        })
        .collect();
    assert_eq!(left, Vec::<String>::new(), "the server was sent a copy");

    // Bob's keys, from bob.
    let (queries, claims) =
        (asked(&server, "/keys/query").await, asked(&server, "/keys/claim").await);
    assert!(queries > 0 && claims > 0, "the server was asked while there was no route");
    let bob_id = bob.user_id().unwrap();
    let identity = alice.encryption().request_user_identity(bob_id).await.unwrap();
    assert!(identity.is_some(), "bob's device did not give his identity");
    let devices = alice.encryption().get_user_devices(bob_id).await.unwrap();
    assert_eq!(devices.devices().count(), 1);
    assert!(devices.devices().all(|device| device.is_cross_signed_by_owner()));
    assert_eq!(asked(&server, "/keys/query").await, queries, "the server was asked for bob's keys");

    // A KeyPackage of bob's, from bob: a second room.
    let second = alice.photon().create_room(Some("another")).await.unwrap();
    alice.get_room(&second).unwrap().invite_user_by_id(bob_id).await.unwrap();
    poll("bob's invite", async || bob.get_room(&second).is_some()).await;
    poll("bob to join", async || bob.get_room(&second).unwrap().join().await.is_ok()).await;
    say(&alice, &second, "in the second room").await;
    poll("bob to read alice", async || bodies(&bob, &second).await == ["in the second room"]).await;
    assert_eq!(asked(&server, "/keys/claim").await, claims, "the server was asked for a package");
    for client in [&alice, &bob] {
        assert_eq!(client.photon().refusals_for_testing(), 0);
        client.photon().disconnect_route().await;
    }
}

/// With a route beside it, a server that does not answer does not fail a
/// send: the message is in the room once, said to be sent, and reaches
/// whoever only the server reaches (bob here, who has no route) when the
/// server is back and alice next announces her heads. Alice can say
/// throughout where it has got to: nowhere, then to the server for bob.
#[async_test]
async fn test_a_send_the_server_does_not_take_is_sent_and_repaired() {
    let server = MatrixMockServer::new().await;
    let queue: Queue = Default::default();
    let hub: Hub = Default::default();
    let (alice, bob) = pair(&server, &queue).await;
    InMemory::connect(&alice, &hub).await;
    let room_id = alice.photon().create_room(Some("server out")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;
    bob.get_room(&room_id).unwrap().join().await.unwrap();
    settle(&server, &queue, &[&alice, &bob]).await;

    let down = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let is_down = down.clone();
    wiremock::Mock::given(wiremock::matchers::method("PUT"))
        .and(wiremock::matchers::path_regex("/sendToDevice/"))
        .and(move |_: &wiremock::Request| is_down.load(Ordering::Relaxed))
        .respond_with(wiremock::ResponseTemplate::new(503))
        .with_priority(1)
        .mount(server.server())
        .await;
    let content = RoomMessageEventContent::text_plain("while the server is out");
    let sent = alice.get_room(&room_id).unwrap().send(content).await.unwrap().response.event_id;
    assert_eq!(bodies(&alice, &room_id).await, ["while the server is out"]);
    assert!(bodies(&bob, &room_id).await.is_empty());
    let bob_id = bob.user_id().unwrap().to_owned();
    let only = |user: &OwnedUserId| BTreeSet::from([user.clone()]);
    let delivery = alice.photon().delivery(&sent).unwrap();
    assert_eq!(delivery, Delivery { pending: only(&bob_id), ..Default::default() });
    let version = alice.photon().delivery_version();

    down.store(false, Ordering::Relaxed);
    alice.photon().resync().await.unwrap();
    // (What bob asks alice for, and her answer, are sent from tasks.)
    poll("bob to be given the message", async || {
        settle(&server, &queue, &[&alice, &bob]).await;
        bodies(&bob, &room_id).await == ["while the server is out"]
    })
    .await;
    let delivery = alice.photon().delivery(&sent).unwrap();
    assert_eq!(delivery, Delivery { server: only(&bob_id), ..Default::default() });
    assert!(alice.photon().delivery_version() > version);
    alice.photon().disconnect_route().await;
}
