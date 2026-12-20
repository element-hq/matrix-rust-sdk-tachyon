// Copyright 2024 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Helpers to mock a server that supports the main crypto API and have a client
//! automatically connected to that server, for the purpose of integration
//! tests.
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, Mutex, atomic::Ordering},
};

use matrix_sdk_base::crypto::types::events::room::encrypted::EncryptedToDeviceEvent;
use matrix_sdk_test::test_json;
use ruma::{
    CrossSigningKeyId, DeviceId, MilliSecondsSinceUnixEpoch, OneTimeKeyAlgorithm, OwnedDeviceId,
    OwnedOneTimeKeyId, OwnedUserId, UserId,
    api::client::{
        keys::upload_signatures::v3::SignedKeys, to_device::send_event_to_device::v3::Messages,
    },
    encryption::{CrossSigningKey, DeviceKeys, OneTimeKey},
    events::AnyToDeviceEvent,
    owned_device_id, owned_user_id,
    serde::Raw,
    to_device::DeviceIdOrAllDevices,
};
use serde_json::json;
use tracing::Instrument;
use wiremock::{
    Mock, MockGuard, Request, ResponseTemplate,
    matchers::{method, path_regex},
};

use crate::{
    Client,
    test_utils::{
        client::MockClientBuilder,
        mocks::{Keys, MatrixMockServer},
    },
};

/// Stores pending to-device messages for each user and device. To be used with
/// [`MatrixMockServer::capture_put_to_device_traffic`].
pub type PendingToDeviceMessages =
    BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, Vec<Raw<AnyToDeviceEvent>>>>;

/// Extends the `MatrixMockServer` with useful methods to help mocking matrix
/// crypto API and perform integration test with encryption.
///
/// It implements mock endpoints for the `keys/upload`, will store the uploaded
/// devices and serves them back for incoming `keys/query`. It is also storing
/// and claiming one-time-keys, allowing to set up working olm sessions.
///
/// Adds some helpers like `exhaust_one_time_keys` that allows to simulate a
/// client running out of otks. More can be added if needed later.
///
/// It works like this:
///
/// - Start by creating the mock server like this [`MatrixMockServer::new`].
/// - Then mock the crypto API endpoints
///   [`MatrixMockServer::mock_crypto_endpoints_preset`].
/// - Create your test client using
///   [`MatrixMockServer::client_builder_for_crypto_end_to_end`], this is
///   important as it will set up an access token that will allow to know what
///   client is doing what request.
///
/// The [`MatrixMockServer::set_up_alice_and_bob_for_encryption`] will set up
/// two olm machines aware of each other and ready to communicate.
impl MatrixMockServer {
    /// Creates a new [`MockClientBuilder`] configured to use this server and
    /// suitable for usage of the crypto API end points. Will create a specific
    /// access token and some mapping to the associated user_id.
    pub fn client_builder_for_crypto_end_to_end(
        &self,
        user_id: &UserId,
        device_id: &DeviceId,
    ) -> MockClientBuilder {
        // Create an access token and store the token to user_id mapping
        let next = self.token_counter.fetch_add(1, Ordering::Relaxed);
        let access_token = format!("TOKEN_{next}");

        {
            let mut mappings = self.token_to_user_id_map.lock().unwrap();
            let auth_string = format!("Bearer {access_token}");
            mappings.insert(auth_string, user_id.to_owned());
        }

        MockClientBuilder::new(Some(&self.server.uri())).logged_in_with_token(
            access_token,
            user_id.to_owned(),
            device_id.to_owned(),
        )
    }

    /// How many one-time keys the server holds for that device, which is
    /// what a real server would report in a sync response.
    pub fn one_time_key_count(&self, user_id: &UserId, device_id: &DeviceId) -> u64 {
        let keys = self.keys.lock().unwrap();
        keys.one_time_keys
            .get(user_id)
            .and_then(|devices| devices.get(device_id))
            .map_or(0, |keys| keys.len() as u64)
    }

    /// From now on, serve that device's last one-time key to every claim
    /// instead of running out, as a server does with a fallback key. Only
    /// for a device that will never decrypt again: a live device can use a
    /// one-time key once.
    pub fn never_exhaust_one_time_keys(&self, user_id: OwnedUserId, device_id: OwnedDeviceId) {
        self.keys.lock().unwrap().never_exhausted.insert((user_id, device_id));
    }

    /// From now on `/keys/query` returns device keys only for the user
    /// making the request; for other users it returns their cross-signing
    /// keys alone.
    pub fn serve_devices_to_their_owner_only(&self) {
        self.keys.lock().unwrap().devices_to_owner_only = true;
    }

    /// From now on a KeyPackage is claimed from a named device only, as
    /// on a homeserver that does not know of shared leaves.
    pub fn claim_key_packages_by_device_only(&self) {
        self.keys.lock().unwrap().claims_by_device_only = true;
    }

    /// From now on every KeyPackage served by a claim has `field` set to
    /// `value`, to imitate a server that tampers with what was published.
    pub fn serve_key_packages_with(&self, field: &str, value: serde_json::Value) {
        self.keys.lock().unwrap().key_package_meddling = Some((field.to_owned(), value));
    }

    /// Makes the server forget about all the one-time-keys for that device.
    pub fn exhaust_one_time_keys(&self, user_id: OwnedUserId, device_id: OwnedDeviceId) {
        let mut keys = self.keys.lock().unwrap();
        let known_otks = &mut keys.one_time_keys;
        known_otks.entry(user_id).or_default().entry(device_id).or_default().clear();
    }

    /// Ensure that the given clients are aware of each others public
    /// identities.
    pub async fn exchange_e2ee_identities(&self, alice: &Client, bob: &Client) {
        let alice_user_id = alice.user_id().expect("Alice should have a user ID configured");
        let bob_user_id = bob.user_id().expect("Bob should have a user ID configured");

        let alice_span = tracing::info_span!("alice", user_id=%alice_user_id);
        let bob_span = tracing::info_span!("bob", user_id=%bob_user_id);

        // Have Alice track Bob, so she queries his keys later.
        alice.update_tracked_users_for_testing([bob_user_id]).instrument(alice_span.clone()).await;

        // let bob be aware of Alice keys in order to be able to decrypt custom
        // to-device (the device keys check are deferred for `m.room.key` so
        // this is not needed for sending room messages for example).
        bob.update_tracked_users_for_testing([alice_user_id]).instrument(bob_span.clone()).await;

        // Have Alice and Bob upload their signed device keys.
        self.mock_sync().ok_and_run(alice, |_x| {}).instrument(alice_span.clone()).await;
        self.mock_sync().ok_and_run(bob, |_x| {}).instrument(bob_span).await;

        // Run a sync so we do send outgoing requests, including the /keys/query
        // for getting bob's identity.
        self.mock_sync().ok_and_run(alice, |_x| {}).instrument(alice_span).await;
    }

    /// Utility to properly setup two clients. These two clients will know about
    /// each others (alice will have downloaded bob device keys).
    pub async fn set_up_alice_and_bob_for_encryption(&self) -> (Client, Client) {
        let alice_user_id = owned_user_id!("@alice:example.org");
        let alice_device_id = owned_device_id!("4L1C3");

        let alice = self
            .client_builder_for_crypto_end_to_end(&alice_user_id, &alice_device_id)
            .build()
            .await;

        let bob_user_id = owned_user_id!("@bob:example.org");
        let bob_device_id = owned_device_id!("B0B0B0B0B");
        let bob =
            self.client_builder_for_crypto_end_to_end(&bob_user_id, &bob_device_id).build().await;

        self.exchange_e2ee_identities(&alice, &bob).await;

        (alice, bob)
    }

    /// Creates a third client for e2e tests.
    pub async fn set_up_carl_for_encryption(&self, alice: &Client, bob: &Client) -> Client {
        let carl_user_id = owned_user_id!("@carlg:example.org");
        let carl_device_id = owned_device_id!("CARL_DEVICE");

        let carl =
            self.client_builder_for_crypto_end_to_end(&carl_user_id, &carl_device_id).build().await;

        // Let carl upload it's device keys.
        self.mock_sync().ok_and_run(&carl, |_| {}).await;

        // Have Alice track Carl, so she queries his keys later.
        alice.update_tracked_users_for_testing([carl.user_id().unwrap()]).await;

        // Have Bob track Carl, so she queries his keys later.
        bob.update_tracked_users_for_testing([carl.user_id().unwrap()]).await;

        // Have Alice and Bob upload their signed device keys, and download
        // Carl's keys.
        {
            self.mock_sync().ok_and_run(alice, |_| {}).await;
            self.mock_sync().ok_and_run(bob, |_| {}).await;
        }

        // Let carl be aware of Alice and Bob keys.
        carl.update_tracked_users_for_testing([alice.user_id().unwrap(), bob.user_id().unwrap()])
            .await;

        // A last sync for carl to get the keys.
        self.mock_sync().ok_and_run(alice, |_| {}).await;

        carl
    }

    /// Creates a new device and returns a new client for it. The new and old
    /// clients will be aware of each other.
    ///
    /// # Arguments
    ///
    /// - `existing_client` - The original client for which a new device will be
    ///   created
    /// - `device_id` - The device ID to use for the new client
    /// - `clients_to_update` - A vector of client references that should be
    ///   notified about the new device. These clients will receive a device
    ///   list change notification during their next sync.
    ///
    /// # Returns
    ///
    /// Returns the newly created client instance configured for the new device.
    pub async fn set_up_new_device_for_encryption(
        &self,
        existing_client: &Client,
        device_id: &DeviceId,
        clients_to_update: Vec<&Client>,
    ) -> Client {
        let user_id = existing_client.user_id().unwrap().to_owned();
        let new_device_id = device_id.to_owned();

        let new_client =
            self.client_builder_for_crypto_end_to_end(&user_id, &new_device_id).build().await;

        // sync the keys
        self.mock_sync().ok_and_run(&new_client, |_| {}).await;

        // Notify existing device of a change
        self.mock_sync()
            .ok_and_run(existing_client, |builder| {
                builder.add_change_device(&user_id);
            })
            .await;

        for client_to_update in clients_to_update {
            self.mock_sync()
                .ok_and_run(client_to_update, |builder| {
                    builder.add_change_device(&user_id);
                })
                .await;
        }

        new_client
    }

    /// Delete one of `user`'s devices from the server, as a logout does,
    /// and sync the device list change to `clients_to_update`.
    pub async fn delete_device(
        &self,
        user: &UserId,
        device_id: &DeviceId,
        clients_to_update: Vec<&Client>,
    ) {
        if let Some(devices) = self.keys.lock().unwrap().device.get_mut(user) {
            devices.remove(device_id.as_str());
        }
        for client in clients_to_update {
            self.mock_sync()
                .ok_and_run(client, |builder| {
                    builder.add_change_device(user);
                })
                .await;
        }
    }

    /// Serve no device keys for `user` from now on, as when their server
    /// cannot be reached over federation. Clients that have already
    /// queried them keep what they hold.
    pub fn hide_device_keys(&self, user: &UserId) {
        self.keys.lock().unwrap().device.remove(user);
    }

    /// Mock up the various crypto API so that it can serve back keys when
    /// needed
    pub async fn mock_crypto_endpoints_preset(&self) {
        let keys = &self.keys;
        let token_map = &self.token_to_user_id_map;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*(/keys/|axion\.v1/)query"))
            .respond_with(mock_keys_query(keys.clone(), token_map.clone()))
            .mount(&self.server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*/keys/upload"))
            .respond_with(mock_keys_upload(keys.clone(), token_map.clone()))
            .mount(&self.server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*/keys/device_signing/upload"))
            .respond_with(mock_keys_device_signing_upload(keys.clone()))
            .mount(&self.server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*/keys/signatures/upload"))
            .respond_with(mock_keys_signature_upload(keys.clone()))
            .mount(&self.server)
            .await;

        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*(/keys/|axion\.v1/)claim"))
            .respond_with(mock_keys_claimed_request(keys.clone()))
            .mount(&self.server)
            .await;
    }

    /// Creates a response handler for mocking encrypted to-device message
    /// requests.
    ///
    /// This function creates a response handler that captures encrypted
    /// to-device messages sent via the `/sendToDevice` endpoint.
    ///
    /// # Arguments
    ///
    /// - `sender` - The user ID of the message sender
    ///
    /// # Returns
    ///
    /// Returns a tuple containing:
    ///
    /// - A `MockGuard` the end-point mock is scoped to this guard
    /// - A `Future` that resolves to a `Raw<EncryptedToDeviceEvent>>`
    ///   containing the captured encrypted to-device message.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use ruma::{ device_id,  user_id, serde::Raw};
    /// # use serde_json::json;
    ///
    /// # use matrix_sdk_test::async_test;
    /// # use matrix_sdk::test_utils::mocks::MatrixMockServer;
    /// #
    /// #[async_test]
    /// async fn test_mock_capture_put_to_device() {
    ///     let server = MatrixMockServer::new().await;
    ///     server.mock_crypto_endpoints_preset().await;
    ///
    ///     let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    ///     let bob_user_id = bob.user_id().unwrap();
    ///     let bob_device_id = bob.device_id().unwrap();
    ///
    ///     // From the point of view of Alice, Bob now has a device.
    ///     let alice_bob_device = alice
    ///         .encryption()
    ///         .get_device(bob_user_id, bob_device_id)
    ///         .await
    ///         .unwrap()
    ///         .expect("alice sees bob's device");
    ///
    ///     let content_raw = Raw::new(&json!({ /*...*/ })).unwrap().cast();
    ///
    ///     // Set up the mock to capture encrypted to-device messages
    ///     let (guard, captured) =
    ///         server.mock_capture_put_to_device(alice.user_id().unwrap()).await;
    ///
    ///     alice
    ///         .encryption()
    ///         .encrypt_and_send_raw_to_device(
    ///             vec![&alice_bob_device],
    ///             "call.keys",
    ///             content_raw,
    ///         )
    ///         .await
    ///         .unwrap();
    ///
    ///     // this is the captured event as sent by alice!
    ///     let sent_event = captured.await;
    ///     drop(guard);
    /// }
    /// ```
    pub async fn mock_capture_put_to_device(
        &self,
        sender_user_id: &UserId,
    ) -> (MockGuard, impl Future<Output = Raw<EncryptedToDeviceEvent>> + use<>) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Arc::new(Mutex::new(Some(tx)));

        let sender = sender_user_id.to_owned();
        let guard = Mock::given(method("PUT"))
            .and(path_regex(r"^/_matrix/client/.*/sendToDevice/m.room.encrypted/.*"))
            .respond_with(move |req: &Request| {
                #[derive(Debug, serde::Deserialize)]
                struct Parameters {
                    messages: Messages,
                }

                let params: Parameters = req.body_json().unwrap();

                let (_, device_to_content) = params.messages.first_key_value().unwrap();
                let content = device_to_content.first_key_value().unwrap().1;

                let event = json!({
                    "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
                    "sender": sender,
                    "type": "m.room.encrypted",
                    "content": content,
                });
                let event: Raw<EncryptedToDeviceEvent> = serde_json::from_value(event).unwrap();

                if let Ok(mut guard) = tx.lock()
                    && let Some(tx) = guard.take()
                {
                    let _ = tx.send(event);
                }

                ResponseTemplate::new(200).set_body_json(&*test_json::EMPTY)
            })
            // Should be called once
            .expect(1)
            .named("send_to_device")
            .mount_as_scoped(self.server())
            .await;

        let future =
            async move { rx.await.expect("Failed to receive captured value - sender was dropped") };

        (guard, future)
    }

    /// Captures a to-device message when it is sent to the mock server and then
    /// injects it into the recipient's sync response.
    ///
    /// This is a utility function that combines capturing an encrypted
    /// to-device message and delivering it to the recipient through a sync
    /// response. It's useful for testing end-to-end encryption scenarios where
    /// you need to verify message delivery and processing.
    ///
    /// # Arguments
    ///
    /// - `sender_user_id` - The user ID of the message sender
    /// - `recipient` - The client that will receive the message through sync
    ///
    /// # Returns
    ///
    /// Returns a `Future` that will resolve when the captured event has been
    /// fed back down the recipient sync.
    pub async fn mock_capture_put_to_device_then_sync_back<'a>(
        &'a self,
        sender_user_id: &UserId,
        recipient: &'a Client,
    ) -> impl Future<Output = Raw<EncryptedToDeviceEvent>> + 'a {
        let (guard, sent_event) = self.mock_capture_put_to_device(sender_user_id).await;

        async {
            let sent_event = sent_event.await;
            drop(guard);
            self.mock_sync()
                .ok_and_run(recipient, |sync_builder| {
                    sync_builder.add_to_device_event(sent_event.deserialize_as().unwrap());
                })
                .await;

            sent_event
        }
    }

    /// Utility to capture all the `/toDevice` upload traffic and store it in a
    /// queue to be later used with
    /// [`MatrixMockServer::sync_back_pending_to_device_messages`].
    ///
    /// The sender of the captured messages is determined from the access
    /// token, so the clients need to be created using
    /// [`MatrixMockServer::client_builder_for_crypto_end_to_end`].
    pub async fn capture_put_to_device_traffic(
        &self,
        to_device_queue: Arc<Mutex<PendingToDeviceMessages>>,
    ) -> MockGuard {
        self.capture_put_to_device_traffic_from(&[], to_device_queue).await
    }

    /// [`Self::capture_put_to_device_traffic`] for several senders at once.
    /// The sender of each message is the user its access token belongs to,
    /// and requests from users not in `senders` are accepted and dropped.
    /// With a single sender, every request is attributed to that sender
    /// whatever its access token; with none, every user's are captured.
    pub async fn capture_put_to_device_traffic_from(
        &self,
        senders: &[&UserId],
        to_device_queue: Arc<Mutex<PendingToDeviceMessages>>,
    ) -> MockGuard {
        self.capture_put_to_device_traffic_counting(senders, to_device_queue, Default::default())
            .await
    }

    /// Mock axion's `invite` endpoint (`docs/axion/DESIGN.md` §6), which
    /// delivers a to-device event to every device of a user without naming
    /// who sent it. The events are queued in `to_device_queue`, as
    /// [`Self::capture_put_to_device_traffic`] queues what users send.
    #[cfg(feature = "experimental-photon")]
    pub async fn capture_axion_invites(
        &self,
        to_device_queue: Arc<Mutex<PendingToDeviceMessages>>,
    ) {
        let keys = self.keys.clone();
        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*axion\.v1/invite$"))
            .respond_with(move |req: &Request| {
                let body: serde_json::Value = req.body_json().unwrap();
                let user: OwnedUserId = serde_json::from_value(body["user_id"].clone()).unwrap();
                let event = json!({
                    "sender": "@_axion:example.org",
                    "type": body["type"],
                    "content": body["content"],
                });
                let devices: Vec<OwnedDeviceId> = keys
                    .lock()
                    .unwrap()
                    .device
                    .get(&user)
                    .map(|devices| devices.keys().map(|d| d.as_str().into()).collect())
                    .unwrap_or_default();
                let mut queue = to_device_queue.lock().unwrap();
                for device in devices {
                    queue
                        .entry(user.clone())
                        .or_default()
                        .entry(device)
                        .or_default()
                        .push(Raw::new(&event).unwrap().cast_unchecked());
                }
                ResponseTemplate::new(200).set_body_json(json!({}))
            })
            .mount(&self.server)
            .await;
    }

    /// [`Self::capture_put_to_device_traffic_from`], which also counts the
    /// requests and request body bytes per event type in `uploads`. That
    /// is what senders put on the wire, whereas the queue holds what each
    /// recipient receives. Also accepts photon's shared to-device body,
    /// which carries the content once with a set of recipients, given as a
    /// delta on an earlier set named by its hash.
    pub async fn capture_put_to_device_traffic_counting(
        &self,
        senders: &[&UserId],
        to_device_queue: Arc<Mutex<PendingToDeviceMessages>>,
        uploads: Arc<Mutex<BTreeMap<String, (usize, usize)>>>,
    ) -> MockGuard {
        #[cfg(feature = "experimental-photon")]
        let sets: Mutex<
            std::collections::HashMap<
                String,
                std::collections::BTreeSet<crate::photon::transport::Recipient>,
            >,
        > = Default::default();
        let senders: Vec<OwnedUserId> = senders.iter().map(|&s| s.to_owned()).collect();
        let token_map = self.token_to_user_id_map.clone();
        let keys = self.keys.clone();

        Mock::given(method("PUT"))
            .and(path_regex(r"^/_matrix/client/.*/sendToDevice/([^/]+)/.*"))
            .respond_with(move |req: &Request| {
                #[derive(Debug, serde::Deserialize)]
                struct Parameters {
                    messages: Messages,
                }

                // The path does not say who sent the request.
                let sender = if senders.len() == 1 {
                    senders[0].clone()
                } else {
                    let by_token = req
                        .headers
                        .get("authorization")
                        .and_then(|auth| auth.to_str().ok())
                        .and_then(|auth| token_map.lock().unwrap().get(auth).cloned());
                    match by_token {
                        Some(sender) if senders.is_empty() || senders.contains(&sender) => sender,
                        _ => return ResponseTemplate::new(200).set_body_json(&*test_json::EMPTY),
                    }
                };
                // Access the captured groups from the path
                let event_type = req
                    .url
                    .path_segments()
                    .and_then(|segments| segments.rev().nth(1))
                    .expect("Event type should be captured in the path");
                {
                    let mut uploads = uploads.lock().unwrap();
                    let entry = uploads.entry(event_type.to_owned()).or_default();
                    entry.0 += 1;
                    entry.1 += req.body.len();
                }

                #[cfg(feature = "experimental-photon")]
                {
                    use crate::photon::transport::{recipient_set_hash, shared_to_device};
                    #[derive(serde::Deserialize)]
                    struct Shared {
                        content: serde_json::Value,
                        recipients: shared_to_device::Recipients,
                    }
                    if let Ok(shared) = req.body_json::<Shared>() {
                        let mut sets = sets.lock().unwrap();
                        let mut set = match &shared.recipients.base {
                            None => Default::default(),
                            Some(base) => match sets.get(base) {
                                Some(set) => set.clone(),
                                None => {
                                    return ResponseTemplate::new(400).set_body_json(json!({
                                        "errcode": "M_UNKNOWN", "error": "unknown recipient set",
                                    }));
                                }
                            },
                        };
                        for gone in &shared.recipients.remove {
                            set.remove(gone);
                        }
                        set.extend(shared.recipients.add);
                        let event = json!({
                            "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
                            "sender": sender,
                            "type": event_type.to_owned(),
                            "content": shared.content,
                        });
                        let mut to_device_queue = to_device_queue.lock().unwrap();
                        for (user_id, device_id) in &set {
                            // `*` is every device the user has uploaded
                            // keys for.
                            let device_ids: Vec<OwnedDeviceId> = match device_id.as_str() {
                                "*" => keys
                                    .lock()
                                    .unwrap()
                                    .device
                                    .get(user_id)
                                    .map(|devices| {
                                        devices.keys().map(|d| d.as_str().into()).collect()
                                    })
                                    .unwrap_or_default(),
                                _ => vec![device_id.clone()],
                            };
                            for device_id in device_ids {
                                to_device_queue
                                    .entry(user_id.clone())
                                    .or_default()
                                    .entry(device_id)
                                    .or_default()
                                    .push(serde_json::from_value(event.clone()).unwrap());
                            }
                        }
                        sets.insert(recipient_set_hash(&set), set);
                        return ResponseTemplate::new(200).set_body_json(&*test_json::EMPTY);
                    }
                }
                let params: Parameters = req.body_json().unwrap();
                let messages = params.messages;

                let mut to_device_queue = to_device_queue.lock().unwrap();
                for (user_id, device_map) in messages.iter() {
                    for (device_id, content) in device_map.iter() {
                        // `*` is every device the user has uploaded keys
                        // for, including the sending device, as on a real
                        // server.
                        let device_ids: Vec<OwnedDeviceId> = match device_id {
                            DeviceIdOrAllDevices::DeviceId(device_id) => vec![device_id.clone()],
                            DeviceIdOrAllDevices::AllDevices => keys
                                .lock()
                                .unwrap()
                                .device
                                .get(user_id)
                                .map(|devices| devices.keys().map(|d| d.as_str().into()).collect())
                                .unwrap_or_default(),
                        };
                        let event = json!({
                            "origin_server_ts": MilliSecondsSinceUnixEpoch::now(),
                            "sender": sender,
                            "type": event_type.to_owned(),
                            "content": content,
                        });
                        for device_id in device_ids {
                            to_device_queue
                                .entry(user_id.to_owned())
                                .or_default()
                                .entry(device_id)
                                .or_default()
                                .push(serde_json::from_value(event.clone()).unwrap());
                        }
                    }
                }

                ResponseTemplate::new(200).set_body_json(&*test_json::EMPTY)
            })
            .mount_as_scoped(self.server())
            .await
    }

    /// Sync the pending to-device messages for this client.
    ///
    /// The synced messages are removed from the queue.
    ///
    /// To be used in connection with
    /// [`MatrixMockServer::capture_put_to_device_traffic`] that is capturing
    /// the traffic.
    pub async fn sync_back_pending_to_device_messages(
        &self,
        to_device_queue: Arc<Mutex<PendingToDeviceMessages>>,
        recipient: &Client,
    ) {
        let messages_to_sync = {
            let mut to_device_queue = to_device_queue.lock().unwrap();
            let pending_messages = to_device_queue
                .get_mut(recipient.user_id().unwrap())
                .and_then(|treemap| treemap.remove(recipient.device_id().unwrap()));

            pending_messages.unwrap_or_default()
        };

        for message in messages_to_sync {
            self.mock_sync()
                .ok_and_run(recipient, |sync_builder| {
                    sync_builder.add_to_device_event(message.deserialize_as().unwrap());
                })
                .await;
        }
    }
}

/// Intercepts a `/keys/query` request and mock its results as returned by an
/// actual homeserver.
///
/// Supports filtering by user id, or no filters at all.
fn mock_keys_query(
    keys: Arc<Mutex<Keys>>,
    token_to_user_id_map: Arc<Mutex<BTreeMap<String, OwnedUserId>>>,
) -> impl Fn(&Request) -> ResponseTemplate {
    move |req| {
        #[derive(Debug, serde::Deserialize)]
        struct Parameters {
            device_keys: BTreeMap<OwnedUserId, Vec<OwnedDeviceId>>,
        }

        let params: Parameters = req.body_json().unwrap();

        let keys = keys.lock().unwrap();
        let mut device_keys = keys.device.clone();
        if !params.device_keys.is_empty() {
            device_keys.retain(|user, key_map| {
                if let Some(devices) = params.device_keys.get(user) {
                    if !devices.is_empty() {
                        key_map.retain(|key_id, _json| {
                            devices.iter().any(|device_id| &device_id.to_string() == key_id)
                        });
                    }
                    true
                } else {
                    false
                }
            })
        }

        if keys.devices_to_owner_only {
            let asker = req
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|token| token.to_str().ok())
                .and_then(|token| token_to_user_id_map.lock().unwrap().get(token).cloned());
            device_keys.retain(|user, _| Some(user) == asker.as_ref());
        }

        // Return cross-signing keys only for the users asked about, as a
        // server does: a client checks the signatures of every identity in
        // the response.
        let asked = |user: &OwnedUserId| {
            params.device_keys.is_empty() || params.device_keys.contains_key(user)
        };
        let mut master_keys = keys.master.clone();
        master_keys.retain(|user, _| asked(user));
        let mut self_signing_keys = keys.self_signing.clone();
        self_signing_keys.retain(|user, _| asked(user));
        let mut user_signing_keys = keys.user_signing.clone();
        user_signing_keys.retain(|user, _| asked(user));

        ResponseTemplate::new(200).set_body_json(json!({
            "device_keys": device_keys,
            "master_keys": master_keys,
            "self_signing_keys": self_signing_keys,
            "user_signing_keys": user_signing_keys,
        }))
    }
}

/// Intercepts a `/keys/upload` query and mocks the behavior it would have on a
/// real homeserver.
///
/// Inserts all the `DeviceKeys` into `Keys::device_keys`, or if already present
/// in this mapping, only merge the signatures.
fn mock_keys_upload(
    keys: Arc<Mutex<Keys>>,
    token_to_user_id_map: Arc<Mutex<BTreeMap<String, OwnedUserId>>>,
) -> impl Fn(&Request) -> ResponseTemplate {
    move |req: &Request| {
        #[derive(Debug, serde::Deserialize)]
        struct Parameters {
            device_keys: Option<Raw<DeviceKeys>>,
            one_time_keys: Option<BTreeMap<OwnedOneTimeKeyId, Raw<OneTimeKey>>>,
        }
        let bearer_token = req
            .headers
            .get(http::header::AUTHORIZATION)
            .and_then(|header| header.to_str().ok())
            .expect("This call should be authenticated");

        let params: Parameters = req.body_json().unwrap();

        let tokens = token_to_user_id_map.lock().unwrap();
        // Get the user
        let user_id = tokens.get(bearer_token)
            .expect("Expect this token to be known, ensure you use `MatrixKeysServer::client_builder_for_crypto_end_to_end`")
            .to_owned();

        if let Some(new_device_keys) = params.device_keys {
            let new_device_keys = new_device_keys.deserialize().unwrap();

            let key_id = new_device_keys.device_id.to_string();
            // if known_devices.contains(&key_id) {
            let mut keys = keys.lock().unwrap();
            let devices = keys.device.entry(new_device_keys.user_id.clone()).or_default();

            // Either merge signatures if an entry is already present, or insert
            // a new one.
            if let Some(device_keys) = devices.get_mut(&key_id) {
                let mut existing = device_keys.deserialize().unwrap();

                // Merge signatures.
                for (uid, sigs) in existing.signatures.iter_mut() {
                    if let Some(new_sigs) = new_device_keys.signatures.get(uid) {
                        sigs.extend(new_sigs.clone());
                    }
                }
                for (uid, sigs) in new_device_keys.signatures.iter() {
                    if !existing.signatures.contains_key(uid) {
                        existing.signatures.insert(uid.clone(), sigs.clone());
                    }
                }

                *device_keys = Raw::new(&existing).unwrap();
            } else {
                devices.insert(key_id, Raw::new(&new_device_keys).unwrap());
            }
        }

        let mut keys = keys.lock().unwrap();

        if let Some(otks) = params.one_time_keys {
            // We need a trick to find out what userId|device this OTK is for.
            // This is not part of the payload, a real server uses the access
            // token(?) Let's look at the signatures to find out
            for (key_id, raw_otk) in otks {
                let otk = raw_otk.deserialize().unwrap();
                match otk {
                    OneTimeKey::SignedKey(signed_key) => {
                        let device_id = signed_key
                            .signatures
                            .first_key_value()
                            .unwrap()
                            .1
                            .keys()
                            .next()
                            .unwrap()
                            .key_name()
                            .to_owned();

                        keys.one_time_keys
                            .entry(user_id.clone())
                            .or_default()
                            .entry(device_id)
                            .or_default()
                            .insert(key_id, raw_otk);
                    }
                    OneTimeKey::Key(_) => {
                        // Ignore this old algorithm,
                    }
                    _ => {}
                }
            }
        }

        // Count the keys, not the devices that hold them: told that one
        // key is left, a client uploads a fresh batch on every sync.
        let otk_count: usize = keys
            .one_time_keys
            .get(&user_id)
            .map(|devices| devices.values().map(|keys| keys.len()).sum())
            .unwrap_or(0);
        ResponseTemplate::new(200).set_body_json(json!({
            "one_time_key_counts": {
                "signed_curve25519": otk_count,
            }
        }))
    }
}

/// Mocks a `/keys/device_signing/upload` request for bootstrapping
/// cross-signing.
///
/// Assumes (and asserts) all keys are updated at the same time.
///
/// Saves all the different cross-signing keys into their respective fields of
/// `Keys`.
fn mock_keys_device_signing_upload(
    keys: Arc<Mutex<Keys>>,
) -> impl Fn(&Request) -> ResponseTemplate {
    move |req: &Request| {
        // Accept all cross-signing setups by default.
        #[derive(Debug, serde::Deserialize)]
        struct Parameters {
            master_key: Option<Raw<CrossSigningKey>>,
            self_signing_key: Option<Raw<CrossSigningKey>>,
            user_signing_key: Option<Raw<CrossSigningKey>>,
        }

        let params: Parameters = req.body_json().unwrap();
        assert!(params.master_key.is_some());
        assert!(params.self_signing_key.is_some());
        assert!(params.user_signing_key.is_some());

        let mut keys = keys.lock().unwrap();

        if let Some(key) = params.master_key {
            let deserialized = key.deserialize().unwrap();
            let user_id = deserialized.user_id;
            keys.master.insert(user_id, key);
        }

        if let Some(key) = params.self_signing_key {
            let deserialized = key.deserialize().unwrap();
            let user_id = deserialized.user_id;
            keys.self_signing.insert(user_id, key);
        }

        if let Some(key) = params.user_signing_key {
            let deserialized = key.deserialize().unwrap();
            let user_id = deserialized.user_id;
            keys.user_signing.insert(user_id, key);
        }

        ResponseTemplate::new(200).set_body_json(json!({}))
    }
}

/// Mocks a `/keys/signatures/upload` request.
///
/// Supports merging signatures for master keys or devices keys.
fn mock_keys_signature_upload(keys: Arc<Mutex<Keys>>) -> impl Fn(&Request) -> ResponseTemplate {
    move |req: &Request| {
        #[derive(Debug, serde::Deserialize)]
        #[serde(transparent)]
        struct Parameters(BTreeMap<OwnedUserId, SignedKeys>);

        let params: Parameters = req.body_json().unwrap();

        let mut keys = keys.lock().unwrap();

        for (user, signed_keys) in params.0 {
            for (key_id, raw_key) in signed_keys.iter() {
                // Try to find a field in keys.master. A key id that does
                // not parse as a key name is not a cross-signing key.
                if let Some(existing_master_key) = keys.master.get_mut(&user)
                    && let Ok(key_name) = key_id.try_into()
                {
                    let mut existing = existing_master_key.deserialize().unwrap();

                    let target =
                        CrossSigningKeyId::from_parts(ruma::SigningKeyAlgorithm::Ed25519, key_name);

                    if existing.keys.contains_key(&target) {
                        let param: CrossSigningKey = serde_json::from_str(raw_key.get()).unwrap();

                        for (uid, sigs) in existing.signatures.iter_mut() {
                            if let Some(new_sigs) = param.signatures.get(uid) {
                                sigs.extend(new_sigs.clone());
                            }
                        }
                        for (uid, sigs) in param.signatures.iter() {
                            if !existing.signatures.contains_key(uid) {
                                existing.signatures.insert(uid.clone(), sigs.clone());
                            }
                        }

                        // Update in map.
                        *existing_master_key = Raw::new(&existing).unwrap();
                        continue;
                    }
                }

                // Otherwise, try to find a field in keys.device. Either merge
                // signatures if an entry is already present, or insert a new
                // entry.
                let known_devices = keys.device.entry(user.clone()).or_default();
                let device_keys = known_devices
                    .get_mut(key_id)
                    .expect("trying to add a signature for a missing key");

                let param: DeviceKeys = serde_json::from_str(raw_key.get()).unwrap();

                let mut existing: DeviceKeys = device_keys.deserialize().unwrap();

                for (uid, sigs) in existing.signatures.iter_mut() {
                    if let Some(new_sigs) = param.signatures.get(uid) {
                        sigs.extend(new_sigs.clone());
                    }
                }
                for (uid, sigs) in param.signatures.iter() {
                    if !existing.signatures.contains_key(uid) {
                        existing.signatures.insert(uid.clone(), sigs.clone());
                    }
                }

                *device_keys = Raw::new(&existing).unwrap();
            }
        }

        ResponseTemplate::new(200).set_body_json(json!({
            "failures": {}
        }))
    }
}

fn mock_keys_claimed_request(keys: Arc<Mutex<Keys>>) -> impl Fn(&Request) -> ResponseTemplate {
    move |req: &Request| {
        // Accept all cross-signing setups by default.
        #[derive(Debug, serde::Deserialize)]
        struct Parameters {
            one_time_keys: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, OneTimeKeyAlgorithm>>,
        }

        let params: Parameters = req.body_json().unwrap();

        let mut keys = keys.lock().unwrap();
        let Keys { one_time_keys: known_otks, never_exhausted, .. } = &mut *keys;

        let mut found_one_time_keys: BTreeMap<
            OwnedUserId,
            BTreeMap<OwnedDeviceId, BTreeMap<OwnedOneTimeKeyId, Raw<OneTimeKey>>>,
        > = BTreeMap::new();

        for (user, requested_one_time_keys) in params.one_time_keys {
            for device_id in requested_one_time_keys.keys() {
                let device_id = device_id.clone();
                let held = known_otks
                    .entry(user.clone())
                    .or_default()
                    .entry(device_id.clone())
                    .or_default();
                let found_key = if held.len() == 1
                    && never_exhausted.contains(&(user.clone(), device_id.clone()))
                {
                    held.first_key_value().map(|(id, key)| (id.clone(), key.clone()))
                } else {
                    held.pop_first()
                };
                if let Some((id, raw_otk)) = found_key {
                    found_one_time_keys
                        .entry(user.clone())
                        .or_default()
                        .entry(device_id)
                        .or_default()
                        .insert(id, raw_otk);
                }
            }
        }

        ResponseTemplate::new(200).set_body_json(json!({
            "one_time_keys" : found_one_time_keys
        }))
    }
}

/// The state of the arbiter mocked by
/// [`MatrixMockServer::mock_fermion_arbiter`], and the switches a test uses
/// to make it misbehave.
#[cfg(feature = "experimental-fermion")]
#[derive(Clone, Default)]
pub struct MockArbiter {
    /// Users whose requests to the arbiter fail, as if they were partitioned
    /// from it.
    pub cut: Arc<Mutex<Vec<OwnedUserId>>>,
    /// The arbiter's signing keys, oldest first. The last one signs.
    pub keys: Arc<Mutex<Vec<Arc<vodozemac::Ed25519Keypair>>>>,
    /// Whether `/_matrix/key/v2/query` returns no keys, as Synapse's does
    /// when asked for its own server name. `/_matrix/key/v2/server` serves
    /// the keys either way.
    pub no_notary: Arc<std::sync::atomic::AtomicBool>,
    /// Whether every response listing the latest rulings includes a ruling
    /// on a new commit that nobody made, as an arbiter trying to stall
    /// committers would.
    pub phantoms: Arc<std::sync::atomic::AtomicBool>,
    /// Names of commits the arbiter refuses to rule on: a report of one
    /// gets a response without a ruling.
    pub censored: Arc<Mutex<Vec<String>>>,
    /// How many of the next reads of the log return nothing, as if each
    /// read just missed a commit logged after it. A committer that reads so
    /// builds its commit behind the tip.
    pub stale_reads: Arc<std::sync::atomic::AtomicUsize>,
    /// The log of each room, by room id.
    pub rooms: Arc<Mutex<BTreeMap<String, MockLog>>>,
    /// Access tokens of sessions the homeserver has logged out, for which
    /// hadron's `/witness` endpoint signs nothing.
    pub logged_out: Arc<Mutex<Vec<String>>>,
    /// How many statements `/witness` has signed.
    pub witnessed: Arc<std::sync::atomic::AtomicU64>,
}

/// A mock arbiter's log for one room: its rulings in order, and for a
/// sequenced room the encrypted commit of each entry, keyed by the ruling's
/// `canonical`.
#[cfg(feature = "experimental-fermion")]
pub type MockLog = (Vec<serde_json::Value>, BTreeMap<String, String>);

#[cfg(feature = "experimental-fermion")]
impl MockArbiter {
    /// Rotate the arbiter's signing key. Rulings are signed by the new key
    /// from now on, and the key endpoints list the old one under
    /// `old_verify_keys`.
    pub fn rotate_key(&self) {
        self.keys.lock().unwrap().push(Arc::new(vodozemac::Ed25519Keypair::new()));
    }

    /// Sign `object` as `server` with the arbiter's current key. Tests use
    /// it to have the arbiter sign what an honest one would not, such as a
    /// second ruling with an index it has already used.
    pub fn sign(&self, server: &str, mut object: serde_json::Value) -> serde_json::Value {
        let keys = self.keys.lock().unwrap();
        let keypair = keys.last().unwrap();
        let canonical =
            ruma::canonical_json::to_canonical_value(object.clone()).unwrap().to_string();
        let signature = keypair.sign(canonical.as_bytes()).to_base64();
        object["signatures"] =
            json!({ server: { format!("ed25519:mock{}", keys.len()): signature } });
        object
    }

    /// Append an entry that is not a commit to a sequenced room's log, as
    /// an abusive member could: the arbiter cannot read entries, so it
    /// names and rules on these bytes like any other.
    pub fn log_garbage(&self, server: &str, room_id: &str) {
        let blob = b"not a commit".to_vec();
        let name = crate::photon::fermion::commit_name(&blob);
        let mut rooms = self.rooms.lock().unwrap();
        let (rulings, commits) = rooms.entry(room_id.to_owned()).or_default();
        let mut object = json!({
            "room_id": room_id,
            "index": rulings.len(),
            "canonical": name,
            "base": rulings.last().map(|r| r["canonical"].clone()).unwrap_or(json!(room_id)),
            "ts": 1,
        });
        if let Some(last) = rulings.last() {
            let canonical = ruma::canonical_json::to_canonical_value(last.clone()).unwrap();
            object["prev"] =
                json!(crate::photon::fermion::commit_name(canonical.to_string().as_bytes()));
        }
        let ruling = self.sign(server, object);
        rulings.push(ruling);
        commits
            .insert(name, ruma::serde::Base64::<ruma::serde::base64::Standard>::new(blob).encode());
    }
}

#[cfg(feature = "experimental-fermion")]
impl MatrixMockServer {
    /// Mock the fermion arbiter (`docs/boson/DESIGN.md` §3). It keeps a log
    /// per room and answers every commit reported to it with a signed
    /// ruling (the same ruling again if the commit is reported twice). It
    /// also serves its signing keys at `/_matrix/key/v2/server` and
    /// `/_matrix/key/v2/query`, under whatever server name it is asked for,
    /// and hadron's `/witness` endpoint. Returns its state and the switches
    /// that make it misbehave.
    pub async fn mock_fermion_arbiter(&self) -> MockArbiter {
        let handle = MockArbiter::default();
        let rooms = handle.rooms.clone();
        handle.rotate_key();
        let cut = handle.cut.clone();
        let token_map = self.token_to_user_id_map.clone();
        let keys = handle.keys.clone();
        let sign = {
            let handle = handle.clone();
            move |server: &str, object: serde_json::Value| handle.sign(server, object)
        };
        let fermion =
            r"^/_matrix/client/unstable/org\.matrix\.experimental\.fermion\.v1/rooms/[^/]+";

        // Hadron's `/witness`: the homeserver signs a statement made by a
        // session that is logged in, with a running count (kept per server
        // here, per user on a real homeserver).
        let (witness_sign, witness_tokens) = (sign.clone(), token_map.clone());
        let (logged_out, witnessed) = (handle.logged_out.clone(), handle.witnessed.clone());
        Mock::given(method("POST"))
            .and(path_regex(
                r"^/_matrix/client/unstable/org\.matrix\.experimental\.hadron\.v1/witness$",
            ))
            .respond_with(move |request: &Request| {
                let auth = request.headers.get("authorization").unwrap().to_str().unwrap();
                let user = witness_tokens.lock().unwrap().get(auth).cloned();
                let out = logged_out.lock().unwrap().iter().any(|token| auth.ends_with(token));
                let (Some(user), false) = (user, out) else {
                    return ResponseTemplate::new(401)
                        .set_body_json(json!({ "errcode": "M_UNKNOWN_TOKEN", "error": "out" }));
                };
                let body: serde_json::Value = request.body_json().unwrap();
                let witness = witness_sign(
                    user.server_name().as_str(),
                    json!({
                        "user_id": user,
                        "statement": body["statement"],
                        "index": witnessed.fetch_add(1, Ordering::Relaxed),
                    }),
                );
                ResponseTemplate::new(200).set_body_json(json!({ "witness": witness }))
            })
            .mount(&self.server)
            .await;

        let submit_rooms = rooms.clone();
        let submit_sign = sign.clone();
        let censored = handle.censored.clone();
        Mock::given(method("POST"))
            .and(path_regex(format!("{fermion}/commits$")))
            .respond_with(move |request: &Request| {
                #[derive(serde::Deserialize)]
                struct Body {
                    arbiter: String,
                    base: String,
                    epoch: String,
                    #[serde(default)]
                    vanilla_mls: bool,
                    #[serde(default)]
                    commit: Option<String>,
                }
                let auth = request.headers.get("authorization").unwrap().to_str().unwrap();
                if let Some(user) = token_map.lock().unwrap().get(auth)
                    && cut.lock().unwrap().contains(user)
                {
                    return ResponseTemplate::new(502);
                }
                let room_id = request.url.path().split('/').nth_back(1).unwrap().to_owned();
                let body: Body = request.body_json().unwrap();
                if censored.lock().unwrap().contains(&body.epoch) {
                    return ResponseTemplate::new(200).set_body_json(json!({}));
                }
                let mut rooms = submit_rooms.lock().unwrap();
                let (rulings, commits) = rooms.entry(room_id.clone()).or_default();
                if let Some(again) = rulings.iter().find(|r| r["canonical"] == body.epoch) {
                    return ResponseTemplate::new(200).set_body_json(json!({ "ruling": again }));
                }
                // In a sequenced room the arbiter keeps the encrypted
                // commit itself: it must be present and named by its hash,
                // and its base must be an entry the log holds (the room id
                // for the first commit).
                if body.vanilla_mls {
                    let Some(commit) = &body.commit else {
                        return ResponseTemplate::new(400);
                    };
                    let bytes = ruma::serde::Base64::<ruma::serde::base64::Standard>::parse(commit)
                        .unwrap()
                        .into_inner();
                    if crate::photon::fermion::commit_name(&bytes) != body.epoch {
                        return ResponseTemplate::new(400);
                    }
                    if body.base != room_id && !rulings.iter().any(|r| r["canonical"] == body.base)
                    {
                        let tip = rulings.last().map(|r| r["canonical"].clone());
                        return ResponseTemplate::new(200).set_body_json(json!({ "tip": tip }));
                    }
                    commits.insert(body.epoch.clone(), commit.clone());
                }
                let mut object = json!({
                    "room_id": room_id,
                    "index": rulings.len(),
                    "canonical": body.epoch,
                    "base": body.base,
                    "ts": 1,
                });
                if let Some(last) = rulings.last() {
                    let canonical = ruma::canonical_json::to_canonical_value(last.clone()).unwrap();
                    object["prev"] = json!(crate::photon::fermion::commit_name(
                        canonical.to_string().as_bytes()
                    ));
                }
                let ruling = submit_sign(&body.arbiter, object);
                rulings.push(ruling);
                ResponseTemplate::new(200).set_body_json(json!({ "ruling": rulings.last() }))
            })
            .mount(&self.server)
            .await;

        let latest_rooms = rooms.clone();
        let latest_cut = handle.cut.clone();
        let latest_tokens = self.token_to_user_id_map.clone();
        let phantoms = handle.phantoms.clone();
        let stale_reads = handle.stale_reads.clone();
        let phantom_sign = sign.clone();
        let phantom_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Mock::given(method("GET"))
            .and(path_regex(format!("{fermion}/commits$")))
            .respond_with(move |request: &Request| {
                let auth = request.headers.get("authorization").unwrap().to_str().unwrap();
                if let Some(user) = latest_tokens.lock().unwrap().get(auth)
                    && latest_cut.lock().unwrap().contains(user)
                {
                    return ResponseTemplate::new(502);
                }
                let room_id = request.url.path().split('/').nth_back(1).unwrap().to_owned();
                if stale_reads
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                    .is_ok()
                {
                    return ResponseTemplate::new(200)
                        .set_body_json(json!({ "rulings": [], "commits": {} }));
                }
                let since: Option<i64> = request
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "since")
                    .and_then(|(_, v)| v.parse().ok());
                let rooms = latest_rooms.lock().unwrap();
                let (all, commits) = rooms.get(&room_id).cloned().unwrap_or_default();
                let mut rulings: Vec<serde_json::Value> = match since {
                    Some(since) => all
                        .into_iter()
                        .filter(|r| r["index"].as_i64().unwrap() > since)
                        .take(64)
                        .collect(),
                    None => all[all.len().saturating_sub(8)..].to_vec(),
                };
                let commits: BTreeMap<&String, &String> = commits
                    .iter()
                    .filter(|(name, _)| rulings.iter().any(|r| r["canonical"] == name.as_str()))
                    .collect();
                if phantoms.load(Ordering::Relaxed) {
                    let n = phantom_count.fetch_add(1, Ordering::Relaxed);
                    let server = request.url.query_pairs().find(|(k, _)| k == "arbiter").unwrap().1.into_owned();
                    rulings.push(phantom_sign(
                        &server,
                        json!({ "room_id": room_id, "index": 1000 + n, "canonical": format!("phantom{n}"), "ts": 1 }),
                    ));
                }
                ResponseTemplate::new(200)
                    .set_body_json(json!({ "rulings": rulings, "commits": commits }))
            })
            .mount(&self.server)
            .await;

        let key_object = {
            let keys = keys.clone();
            move |server: &str| {
                let (current, old) = {
                    let keys = keys.lock().unwrap();
                    let n = keys.len();
                    let current = json!({ format!("ed25519:mock{n}"): { "key": keys[n - 1].public_key().to_base64() } });
                    let old: serde_json::Map<String, serde_json::Value> = keys[..n - 1]
                        .iter()
                        .enumerate()
                        .map(|(i, k)| {
                            (
                                format!("ed25519:mock{}", i + 1),
                                json!({ "key": k.public_key().to_base64(), "expired_ts": 1 }),
                            )
                        })
                        .collect();
                    (current, old)
                };
                sign(
                    server,
                    json!({
                        "server_name": server,
                        "verify_keys": current,
                        "old_verify_keys": old,
                        "valid_until_ts": 4_102_444_800_000u64,
                    }),
                )
            }
        };
        let no_notary = handle.no_notary.clone();
        let query_key_object = key_object.clone();
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/key/v2/query/[^/]+$"))
            .respond_with(move |request: &Request| {
                let server = request.url.path().rsplit('/').next().unwrap();
                let keys: Vec<_> = (!no_notary.load(Ordering::Relaxed))
                    .then(|| query_key_object(server))
                    .into_iter()
                    .collect();
                ResponseTemplate::new(200).set_body_json(json!({ "server_keys": keys }))
            })
            .mount(&self.server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/_matrix/key/v2/server$"))
            .respond_with(move |_: &Request| {
                ResponseTemplate::new(200).set_body_json(key_object("example.org"))
            })
            .mount(&self.server)
            .await;
        handle
    }

    /// Mock `/keys/upload` and `/keys/claim` for requests that mention
    /// [`crate::photon::fermion::keys::KEY_PACKAGE_ALGORITHM`]: MLS
    /// KeyPackages are uploaded and claimed as one-time keys under their own
    /// algorithm, and are kept apart from the Olm keys here (the generic
    /// mocks would serve a KeyPackage to an Olm claim). Mount this before
    /// [`MatrixMockServer::mock_crypto_endpoints_preset`], so that it takes
    /// the requests that name the algorithm.
    pub async fn mock_fermion_key_packages(&self) {
        use strass::assert_let;

        use crate::photon::fermion::keys::KEY_PACKAGE_ALGORITHM;

        type Published =
            BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, Vec<(String, Raw<OneTimeKey>)>>>;
        #[derive(Default)]
        struct Store {
            one_time: Published,
            fallback: Published,
            /// The access token each one-time package was uploaded with:
            /// a device is told how many of its own are left, as on a
            /// real homeserver.
            uploader: BTreeMap<String, String>,
        }
        struct Mentions;
        impl wiremock::Match for Mentions {
            fn matches(&self, request: &Request) -> bool {
                std::str::from_utf8(&request.body).is_ok_and(|b| b.contains(KEY_PACKAGE_ALGORITHM))
            }
        }
        // An upload of nothing is how the packages on the server are
        // counted (`Photon::top_up_key_packages`); Olm never sends one.
        struct MentionsOrEmpty;
        impl wiremock::Match for MentionsOrEmpty {
            fn matches(&self, request: &Request) -> bool {
                Mentions.matches(request) || request.body == b"{}"
            }
        }
        let store: Arc<Mutex<Store>> = Default::default();

        let meddling = self.keys.clone();
        let uploads = store.clone();
        let token_map = self.token_to_user_id_map.clone();
        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*/keys/upload"))
            .and(MentionsOrEmpty)
            .respond_with(move |request: &Request| {
                #[derive(serde::Deserialize)]
                struct Parameters {
                    #[serde(default)]
                    one_time_keys: BTreeMap<String, Raw<OneTimeKey>>,
                    #[serde(default)]
                    fallback_keys: BTreeMap<String, Raw<OneTimeKey>>,
                }
                let auth = request.headers.get("authorization").unwrap().to_str().unwrap();
                let user_id = token_map.lock().unwrap().get(auth).unwrap().clone();
                let params: Parameters = request.body_json().unwrap();
                let device_of = |raw: &Raw<OneTimeKey>| -> OwnedDeviceId {
                    assert_let!(Ok(OneTimeKey::SignedKey(key)) = raw.deserialize());
                    key.signatures[&user_id].keys().next().unwrap().key_name().to_owned()
                };
                let mut store = uploads.lock().unwrap();
                for (id, raw) in params.one_time_keys {
                    let device = device_of(&raw);
                    store.uploader.insert(id.clone(), auth.to_owned());
                    store
                        .one_time
                        .entry(user_id.clone())
                        .or_default()
                        .entry(device)
                        .or_default()
                        .push((id, raw));
                }
                for (id, raw) in params.fallback_keys {
                    let device = device_of(&raw);
                    *store
                        .fallback
                        .entry(user_id.clone())
                        .or_default()
                        .entry(device)
                        .or_default() = vec![(id, raw)];
                }
                let count = store.one_time.get(&user_id).map_or(0, |devices| {
                    let ids = devices.values().flatten().map(|(id, _)| id);
                    ids.filter(|id| store.uploader.get(*id).is_some_and(|by| by == auth)).count()
                });
                ResponseTemplate::new(200)
                    .set_body_json(json!({"one_time_key_counts": {KEY_PACKAGE_ALGORITHM: count}}))
            })
            .mount(&self.server)
            .await;

        let claims = store;
        Mock::given(method("POST"))
            .and(path_regex(r"^/_matrix/client/.*(/keys/|axion\.v1/)claim"))
            .and(Mentions)
            .respond_with(move |request: &Request| {
                #[derive(serde::Deserialize)]
                struct Parameters {
                    one_time_keys: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, String>>,
                }
                let params: Parameters = request.body_json().unwrap();
                let mut store = claims.lock().unwrap();
                let mut found = json!({});
                for (user, devices) in params.one_time_keys {
                    for device in devices.keys() {
                        // `*` claims from whichever of the user's devices
                        // has a KeyPackage.
                        let stock = meddling.lock().unwrap().claims_by_device_only;
                        let of = |held: &BTreeMap<OwnedDeviceId, Vec<_>>| match device.as_str() {
                            "*" if stock => None,
                            // (Uploads are filed here by the name that
                            // signed them, which for a shared leaf's is
                            // `*`: a real server files them under the
                            // device that uploaded.)
                            _ if stock && !held.contains_key(device) => Some("*".into()),
                            "*" => held
                                .iter()
                                .find(|(_, keys)| !keys.is_empty())
                                .map(|(d, _)| d.clone()),
                            _ => Some(device.clone()),
                        };
                        let one_time = store.one_time.get_mut(&user).and_then(|held| {
                            let from = of(held)?;
                            held.get_mut(&from)?.pop()
                        });
                        let key = one_time.or_else(|| {
                            let held = store.fallback.get(&user)?;
                            held.get(&of(held)?)?.first().cloned()
                        });
                        if let Some((id, raw)) = key {
                            let mut served = raw.deserialize_as::<serde_json::Value>().unwrap();
                            if let Some((field, value)) =
                                &meddling.lock().unwrap().key_package_meddling
                            {
                                served[field.as_str()] = value.clone();
                            }
                            found[user.as_str()][device.as_str()][id] = served;
                        }
                    }
                }
                ResponseTemplate::new(200).set_body_json(json!({"one_time_keys": found}))
            })
            .mount(&self.server)
            .await;
    }
}
