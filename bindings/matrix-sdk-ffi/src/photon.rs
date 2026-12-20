//! Photon: client-side rooms over encrypted to-device messages.

use crate::{client::Client, error::ClientError};

#[matrix_sdk_ffi_macros::export]
impl Client {
    /// Start handling photon traffic. Call once after login and before
    /// syncing, so invites and events arriving over to-device are seen.
    ///
    /// With `require_cross_signed_devices`, also sets up cross-signing if the
    /// account has none yet (which needs no interactive auth for a first
    /// upload), since photon then only talks to cross-signed devices.
    pub async fn photon_enable(
        &self,
        require_cross_signed_devices: bool,
    ) -> Result<(), ClientError> {
        self.inner.photon().set_require_cross_signed_devices(require_cross_signed_devices);
        if require_cross_signed_devices {
            self.inner.encryption().bootstrap_cross_signing_if_needed(None).await?;
        }
        // Fermion: publish MLS KeyPackages, so this device can be added to
        // rooms' MLS groups.
        #[cfg(feature = "experimental-fermion")]
        self.inner.photon().top_up_key_packages().await.map_err(matrix_sdk::Error::from)?;
        Ok(())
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

    /// Hadron: one MLS leaf per user, shared by their devices. Call before
    /// [`Self::photon_enable`], then set recovery up
    /// (`Encryption::enable_recovery`) before creating or joining a room:
    /// a user's leaf goes into no room without a succession key. A no-op
    /// without hadron.
    pub fn photon_share_leaf(&self) {
        #[cfg(feature = "experimental-hadron")]
        self.inner.photon().share_leaf();
    }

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
