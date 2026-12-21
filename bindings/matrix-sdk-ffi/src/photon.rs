//! Photon: client-side rooms over encrypted to-device messages.

use crate::{client::Client, error::ClientError, room::Room};

#[matrix_sdk_ffi_macros::export]
impl Client {
    /// Start handling photon traffic. Call once after login and before
    /// syncing, so invites and events arriving over to-device are seen.
    ///
    /// With `require_cross_signed_devices`, also sets up cross-signing if the
    /// account has none yet (which needs no interactive auth for a first
    /// upload), since photon then only talks to cross-signed devices.
    ///
    /// Returns once the handlers are in place. What needs the server
    /// (cross-signing, publishing KeyPackages) goes on in the background,
    /// so a slow or absent network does not hold the app's start up; a
    /// failure is logged, and [`Self::photon_resync`] publishes again.
    pub async fn photon_enable(
        &self,
        require_cross_signed_devices: bool,
    ) -> Result<(), ClientError> {
        // (`photon()` registers the handlers.)
        self.inner.photon().set_require_cross_signed_devices(require_cross_signed_devices);
        let client = self.inner.clone();
        crate::runtime::get_runtime_handle().spawn(async move {
            if require_cross_signed_devices {
                // A login bootstraps cross-signing in a task of its own: two
                // at once upload two identities, and the loser's private keys
                // are dropped (no master key, so no succession key, so no
                // rooms).
                client.encryption().wait_for_e2ee_initialization_tasks().await;
                if let Err(error) =
                    client.encryption().bootstrap_cross_signing_if_needed(None).await
                {
                    tracing::warn!(?error, "photon: could not set cross-signing up");
                    return;
                }
            }
            // Fermion: publish MLS KeyPackages, so this device can be added
            // to rooms' MLS groups.
            #[cfg(feature = "experimental-fermion")]
            if let Err(error) = client.photon().top_up_key_packages().await {
                tracing::warn!(?error, "photon: could not publish key packages");
            }
        });
        Ok(())
    }

    /// Where an event this device sent in a photon room has got to, by
    /// user. `None` for any other event.
    pub fn photon_delivery(&self, event_id: String) -> Option<PhotonDelivery> {
        let delivery = self.inner.photon().delivery(&ruma::EventId::parse(event_id).ok()?)?;
        let ids = |users: std::collections::BTreeSet<ruma::OwnedUserId>| {
            users.iter().map(ToString::to_string).collect()
        };
        Some(PhotonDelivery {
            direct: ids(delivery.direct),
            server: ids(delivery.server),
            relayed: ids(delivery.relayed),
            pending: ids(delivery.pending),
        })
    }

    /// A number that changes whenever a [`Self::photon_delivery`] does.
    pub fn photon_delivery_version(&self) -> u64 {
        self.inner.photon().delivery_version()
    }

    /// Whether rooms created from now on name an arbiter (the default).
    pub fn photon_set_arbiter_rooms(&self, arbiter: bool) {
        self.inner.photon().set_arbiter_rooms(arbiter);
    }

    /// Create a photon room and return its id. Invite, join, send and kick
    /// then work through the ordinary room APIs.
    pub async fn photon_create_room(&self, name: Option<String>) -> Result<String, ClientError> {
        self.photon_create_room_with(name, false).await
    }

    /// [`Self::photon_create_room`], sequenced for vanilla MLS if
    /// `vanilla_mls` (no forks; membership frozen without the arbiter).
    pub async fn photon_create_room_with(
        &self,
        name: Option<String>,
        vanilla_mls: bool,
    ) -> Result<String, ClientError> {
        let room_id = self
            .inner
            .photon()
            .create_room_with(name.as_deref(), vanilla_mls)
            .await
            .map_err(matrix_sdk::Error::from)?;
        Ok(room_id.to_string())
    }

    /// [`Self::photon_create_room`], for a room only ever reached by
    /// mailbox (axion): nothing of it is sent to a user by name, and who
    /// cannot be reached otherwise is not invited.
    pub async fn photon_create_axion_only_room(
        &self,
        name: Option<String>,
    ) -> Result<String, ClientError> {
        let room_id = self
            .inner
            .photon()
            .create_axion_only_room(name.as_deref())
            .await
            .map_err(matrix_sdk::Error::from)?;
        Ok(room_id.to_string())
    }

    /// Axion: have this device woken when a message is written to one of
    /// its mailboxes, by way of a push gateway that takes sealed devices
    /// (`gateway`: its `…/_matrix/push/v1/notify`; `gateway_key`: what its
    /// `…/_matrix/push/v1/axion_key` gives). `app_id`, `pushkey` and
    /// `data` (JSON) are a Matrix pusher's. No `pushkey`: no longer. A no-op
    /// without axion.
    pub async fn photon_set_pusher(
        &self,
        gateway: String,
        gateway_key: String,
        app_id: String,
        pushkey: Option<String>,
        data: Option<String>,
    ) -> Result<(), ClientError> {
        #[cfg(feature = "experimental-axion")]
        {
            let data = data.map(|data| serde_json::from_str(&data)).transpose()?;
            let pusher = pushkey.map(|pushkey| matrix_sdk::photon::axion::Pusher {
                gateway,
                gateway_key,
                app_id,
                pushkey,
                data,
            });
            self.inner.photon().set_pusher(pusher).await.map_err(matrix_sdk::Error::from)?;
        }
        #[cfg(not(feature = "experimental-axion"))]
        let _ = (gateway, gateway_key, app_id, pushkey, data);
        Ok(())
    }

    /// Does nothing: with hadron a user's devices always share one MLS
    /// leaf. (Set recovery up, `Encryption::enable_recovery`, before
    /// creating or joining a room: a user's leaf goes into no room
    /// without a succession key.)
    // Shortcut: kept so that applications that call it still build;
    // remove with their call.
    pub fn photon_share_leaf(&self) {}

    /// Announce our extremities of every photon room to its members, so
    /// peers that are behind (or new devices) fetch what they lack. Call once
    /// syncing has started, then every minute or so.
    pub async fn photon_resync(&self) -> Result<(), ClientError> {
        self.inner.photon().resync().await.map_err(matrix_sdk::Error::from)?;
        Ok(())
    }

    /// Hadron: take up the rooms the user's account data holds that this
    /// device does not (their state, and a place in their MLS groups by an
    /// external commit), returning how many. Needs the user's cross-signing
    /// keys, so call it after recovery or verification; nobody else has to
    /// be online. The first [`Self::photon_resync`] with the keys does it
    /// too. A no-op without hadron.
    pub async fn photon_restore_rooms(&self) -> Result<u32, ClientError> {
        #[cfg(feature = "experimental-hadron")]
        {
            let count =
                self.inner.photon().restore_rooms().await.map_err(matrix_sdk::Error::from)?;
            Ok(count as u32)
        }
        #[cfg(not(feature = "experimental-hadron"))]
        Ok(0)
    }

    /// Debugging: the room whose MLS group holds this user's devices (its
    /// tree is drawn with [`Self::photon_export_mls`]). `None` before the
    /// device has one, and in a build without hadron.
    pub async fn photon_device_group(&self) -> Option<String> {
        #[cfg(feature = "experimental-hadron")]
        {
            self.inner.photon().export_device_group().await.map(|id| id.to_string())
        }
        #[cfg(not(feature = "experimental-hadron"))]
        None
    }

    /// Debugging: a photon room's whole DAG and resolved current state, as
    /// JSON, for replaying offline.
    pub async fn photon_export_room(&self, room_id: String) -> Result<String, ClientError> {
        let room_id = ruma::RoomId::parse(room_id)?;
        let export =
            self.inner.photon().export_room(&room_id).await.map_err(matrix_sdk::Error::from)?;
        Ok(export.to_string())
    }

    /// Debugging: a photon room's MLS group as this device holds it (epoch,
    /// held DMLS epochs, ratchet tree leaves), as JSON; `None` without a
    /// group. Always `None` in a build without fermion.
    pub async fn photon_export_mls(&self, room_id: String) -> Result<Option<String>, ClientError> {
        let room_id = ruma::RoomId::parse(room_id)?;
        #[cfg(feature = "experimental-fermion")]
        {
            let export =
                self.inner.photon().export_mls(&room_id).await.map_err(matrix_sdk::Error::from)?;
            Ok(export.map(|e| e.to_string()))
        }
        #[cfg(not(feature = "experimental-fermion"))]
        {
            let _ = room_id;
            Ok(None)
        }
    }
}

// The export macro registers a method whatever its own cfg says, so methods
// that only some builds have live in blocks gated as a whole.
#[cfg(feature = "experimental-portable")]
#[matrix_sdk_ffi_macros::export]
impl Client {
    /// Carry this client's hadron traffic over XMPP instead of a
    /// homeserver: `ws_url` is the XMPP server's WebSocket, `jid` is
    /// `local@domain` and the restored session's user id must be
    /// `@local:domain`. Call before `photon_enable`.
    pub async fn photon_connect_xmpp(
        &self,
        ws_url: String,
        jid: String,
        password: String,
    ) -> Result<(), ClientError> {
        matrix_sdk_portable_xmpp::connect(&self.inner, ws_url, jid, password).await?;
        Ok(())
    }

    /// Carry this client's hadron traffic over atproto instead of a
    /// homeserver: `pds` is the account's PDS, `plc` the PLC directory,
    /// `access_jwt` a full-access session token of the PDS. The restored
    /// session's user id must be `@<id>:plc.atproto.invalid` for
    /// `did:plc:<id>`. `bridge` is the DID of a bridge to users of other
    /// networks, if any; `notify` the URL of a notify relay, without which
    /// the inbox is polled. Call before `photon_enable`.
    pub async fn photon_connect_atproto(
        &self,
        pds: String,
        plc: String,
        did: String,
        access_jwt: String,
        bridge: Option<String>,
        notify: Option<String>,
    ) -> Result<(), ClientError> {
        use matrix_sdk_portable_atproto::{AtprotoConfig, connect};
        connect(&self.inner, AtprotoConfig { pds, plc, did, access_jwt, bridge, notify }).await?;
        Ok(())
    }

    /// Carry this client's hadron traffic over ActivityPub instead of a
    /// homeserver: `server` is the account's Mastodon server (with the
    /// portable patch), `acct` its handle (`alice@example.social`), `token`
    /// an OAuth token of that server with the `read` and `write` scopes.
    /// The restored session's user id must be
    /// `@alice=example.social:activitypub.invalid`. `bridge` is the handle
    /// of a bridge to users of other networks, if any. Call before
    /// `photon_enable`.
    pub async fn photon_connect_activitypub(
        &self,
        server: String,
        acct: String,
        token: String,
        bridge: Option<String>,
    ) -> Result<(), ClientError> {
        use matrix_sdk_portable_activitypub::{ActivityPubConfig, connect};
        connect(&self.inner, ActivityPubConfig { server, acct, token, bridge }).await?;
        Ok(())
    }

    /// Hand the atproto transport the session's refreshed access token.
    pub fn photon_set_atproto_token(&self, access_jwt: String) {
        if let Some(transport) = matrix_sdk_portable_atproto::of(&self.inner) {
            transport.set_token(access_jwt);
        }
    }

    /// Publish the account's cross-signing identity from this device too,
    /// once the recovery key has given it to this device.
    pub async fn photon_atproto_publish_identity(&self) -> Result<(), ClientError> {
        if let Some(transport) = matrix_sdk_portable_atproto::of(&self.inner) {
            transport.publish_identity().await.map_err(matrix_sdk::Error::from)?;
        }
        if let Some(transport) = matrix_sdk_portable_activitypub::of(&self.inner) {
            transport.publish_identity().await.map_err(matrix_sdk::Error::from)?;
        }
        Ok(())
    }

    /// Whether the account has an identity this device has yet to be given:
    /// `photon_recover` before `photon_enable`, which would replace it with
    /// a new one. For an account with no homeserver (a portable transport),
    /// where recovery has no key backup to set up beside it.
    pub async fn photon_needs_recovery(&self) -> Result<bool, ClientError> {
        let encryption = self.inner.encryption();
        Ok(!encryption.cross_signing_status().await.is_some_and(|s| s.is_complete())
            && encryption.secret_storage().is_enabled().await?)
    }

    /// Put this device's identity and succession key in the account's
    /// secret storage under a new recovery key, publish KeyPackages (a user
    /// has no leaf without a succession key), and return the key: what
    /// another device of the account gives `photon_recover`.
    pub async fn photon_create_recovery_key(&self) -> Result<String, ClientError> {
        // `photon_enable` makes the identity in the background, and a secret
        // store made before it holds nothing.
        let encryption = self.inner.encryption();
        for _ in 0..300 {
            if encryption.cross_signing_status().await.is_some_and(|s| s.is_complete()) {
                break;
            }
            matrix_sdk_common::sleep::sleep(std::time::Duration::from_millis(100)).await;
        }
        let store = self.inner.encryption().secret_storage().create_secret_store().await;
        let store = store.map_err(|e| ClientError::from_str(e, None))?;
        self.inner.photon().store_succession_key(&store).await;
        self.inner.photon().top_up_key_packages().await.map_err(matrix_sdk::Error::from)?;
        Ok(store.secret_storage_key())
    }

    /// Take on the account's identity with its recovery key, and its rooms
    /// with it.
    pub async fn photon_recover(&self, recovery_key: String) -> Result<(), ClientError> {
        let secrets = self.inner.encryption().secret_storage();
        let store = secrets.open_secret_store(&recovery_key).await;
        let store = store.map_err(|e| ClientError::from_str(e, None))?;
        store.import_secrets().await.map_err(|e| ClientError::from_str(e, None))?;
        self.photon_atproto_publish_identity().await?;
        self.inner.photon().recover_with(&store, false).await;
        Ok(())
    }
}

// (No folder transport here: the bindings are generated from a native build
// and would name a function the wasm build lacks.)

#[cfg(all(feature = "experimental-iroh", not(target_family = "wasm")))]
#[matrix_sdk_ffi_macros::export]
impl Client {
    /// Open a direct route (iroh) for this client's hadron traffic, beside
    /// its homeserver or transport, and tell the members of its rooms where
    /// to reach it: they learn this device's IP address. Devices that know
    /// each other find each other on the local network; with `relay`, n0's
    /// public relays and address lookup are used too. Returns our endpoint
    /// id. Call after `photon_enable`.
    pub async fn photon_connect_direct(&self, relay: bool) -> Result<String, ClientError> {
        Ok(matrix_sdk_portable_iroh::connect(&self.inner, relay).await?)
    }

    /// Turn being discoverable on the local network on or off (it starts
    /// off), as on Bluetooth: while on, this device advertises its user id
    /// there, answers and takes messages from any device there, and can
    /// invite the users in `photon_direct_nearby` with no server. Nothing
    /// proves an advert. False if there is no direct route.
    pub fn photon_set_direct_discoverable(&self, on: bool) -> bool {
        matrix_sdk_portable_iroh::set_discoverable(&self.inner, on)
    }

    /// The user ids advertised on the local network, while we are
    /// discoverable too.
    pub fn photon_direct_nearby(&self) -> Vec<String> {
        matrix_sdk_portable_iroh::nearby(&self.inner).iter().map(ToString::to_string).collect()
    }

    /// The users a device of whom answered or sent directly in the last
    /// few minutes.
    pub fn photon_direct_reachable(&self) -> Vec<String> {
        self.inner.photon().route_reachable().iter().map(ToString::to_string).collect()
    }

    /// Whether the event first reached this device directly, not by the
    /// server.
    pub fn photon_arrived_direct(&self, event_id: String) -> bool {
        ruma::EventId::parse(event_id)
            .is_ok_and(|event_id| self.inner.photon().arrived_by_route(&event_id))
    }

    /// Close the direct route: everything goes by the server again.
    pub async fn photon_disconnect_direct(&self) {
        self.inner.photon().disconnect_route().await;
    }
}

#[matrix_sdk_ffi_macros::export]
impl Room {
    /// Whether this is a photon room: held by its members' devices, not by
    /// a homeserver.
    pub fn is_photon(&self) -> bool {
        self.inner.is_photon()
    }

    /// The key agreement this build's MLS groups use, for telling the user
    /// how a photon room is encrypted; `None` for any other room, and in a
    /// build without fermion.
    pub fn photon_key_agreement(&self) -> Option<String> {
        (self.inner.is_photon() && cfg!(feature = "experimental-fermion")).then(|| {
            if cfg!(feature = "experimental-hadron-pq") { "X-Wing" } else { "X25519" }.to_owned()
        })
    }
}

/// Who an event of ours has reached: each user it is for is in one of the
/// four.
#[derive(uniffi::Record)]
pub struct PhotonDelivery {
    /// A device of theirs took it from this one directly.
    pub direct: Vec<String>,
    /// Our homeserver took a copy for them.
    pub server: Vec<String>,
    /// They hold it, given by another member.
    pub relayed: Vec<String>,
    /// Nothing has taken it for them yet.
    pub pending: Vec<String>,
}

// The export macro registers a method whatever its own cfg says, so the
// fermion-only ones live in a block gated as a whole.
#[cfg(feature = "experimental-fermion")]
#[matrix_sdk_ffi_macros::export]
impl Client {
    /// Fermion: rotate our leaf, a commit changing no membership. Lets a
    /// harness make members commit concurrently, so the room forks and the
    /// arbiter's rulings are exercised.
    pub async fn photon_rotate_leaf(&self, room_id: String) -> Result<(), ClientError> {
        let room_id = ruma::RoomId::parse(&room_id)?;
        self.inner.photon().rotate_leaf(&room_id).await.map_err(matrix_sdk::Error::from)?;
        Ok(())
    }
}
