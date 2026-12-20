//! Hadron with one leaf per user (`docs/hadron/VIRTUAL_CLIENTS.md` §3.7):
//! control traffic sealed to a user, instead of Olm-encrypted to each of
//! their devices.

use openmls_traits::signatures::Signer as _;
use ruma::{RoomId, UserId};

use super::mls_err;
use crate::photon::{Photon, Result};

impl Photon {
    /// The signer of our events in a room where a user's devices share a
    /// leaf (`room_id` is `None` for a room about to be made): a key
    /// derived from the key our leaf signs with there, with a delegation
    /// that key signed. `None` where leaves are not shared.
    pub(crate) async fn leaf_signer(
        &self,
        room_id: Option<&RoomId>,
        member: &UserId,
    ) -> Result<Option<crate::photon::identity::Signer>> {
        use sha2::Digest as _;
        match room_id {
            Some(room_id) if !self.shared_in(room_id).await => return Ok(None),
            None if !self.shared_leaf() => return Ok(None),
            _ => {}
        }
        self.with_loaded(|mls| {
            let group = room_id.and_then(|room_id| mls.groups.get(room_id));
            let (key, identity) = mls.leaf_key_with_identity(group);
            // Shortcut: derived from the key pair as it serialises, as in
            // `inbox_pair`.
            let secret: [u8; 32] = sha2::Sha256::new()
                .chain_update(b"photon.signing_key")
                .chain_update(rmp_serde::to_vec(key).map_err(mls_err)?)
                .finalize()
                .into();
            let public = vodozemac::Ed25519SecretKey::from_slice(&secret).public_key().to_base64();
            let signed = crate::photon::identity::signing_message(member, &public);
            let signature = key.sign(signed.as_bytes()).map_err(|e| mls_err(format!("{e:?}")))?;
            let signature =
                vodozemac::Ed25519Signature::from_slice(&signature).map_err(mls_err)?.to_base64();
            let delegation = crate::photon::identity::Delegation {
                key: public,
                self_signing_key: serde_json::Value::Null,
                signature,
                leaf: Some(String::from_utf8(identity.to_vec()).map_err(mls_err)?),
            };
            Ok(Some(crate::photon::identity::Signer::with(&secret, delegation)))
        })
        .await
    }
}
