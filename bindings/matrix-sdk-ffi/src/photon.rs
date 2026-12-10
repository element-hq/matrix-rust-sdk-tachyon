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
        Ok(())
    }

    /// Create a photon room and return its id. Invite, join, send and kick
    /// then work through the ordinary room APIs.
    pub async fn photon_create_room(&self, name: Option<String>) -> Result<String, ClientError> {
        let room_id = self
            .inner
            .photon()
            .create_room(name.as_deref())
            .await
            .map_err(matrix_sdk::Error::from)?;
        Ok(room_id.to_string())
    }

    /// Announce our extremities of every photon room to its members, so
    /// peers that are behind (or new devices) fetch what they lack. Call once
    /// syncing has started, then every minute or so.
    pub async fn photon_resync(&self) -> Result<(), ClientError> {
        self.inner.photon().resync().await.map_err(matrix_sdk::Error::from)?;
        Ok(())
    }

    /// Debugging: a photon room's whole DAG and resolved current state, as
    /// JSON, for replaying offline.
    pub async fn photon_export_room(&self, room_id: String) -> Result<String, ClientError> {
        let room_id = ruma::RoomId::parse(room_id)?;
        let export =
            self.inner.photon().export_room(&room_id).await.map_err(matrix_sdk::Error::from)?;
        Ok(export.to_string())
    }
}
