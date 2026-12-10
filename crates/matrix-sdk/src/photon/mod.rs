//! Photon: client-side Matrix rooms over to-device messages.
//!
//! Rooms exist only on the participating clients. Each client keeps the room
//! DAG, authorises and resolves state itself (neutrino's v12 rules plus the
//! MSC4242 state-DAG links), fans events out as encrypted to-device messages
//! to the cross-signed devices of the room's users, and injects what it
//! receives into the normal sync pipeline so the room list and timeline work
//! unchanged.
//!
//! Events are Megolm-encrypted, and control messages (invites, repair)
//! Olm-encrypted.
//!
//! See `docs/photon/DESIGN.md` for the design.

pub mod dag;
pub mod event;
pub mod identity;
pub mod neutrino;
mod time;

use ruma::OwnedRoomId;

use self::{dag::DagError, event::PduError};

/// Errors from the photon layer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The event failed the auth rules on our own copy of the room.
    #[error("not authorised: {0}")]
    NotAuthorized(String),
    /// We don't have this room.
    #[error("unknown photon room {0}")]
    UnknownRoom(OwnedRoomId),
    /// The DAG refused the event.
    #[error(transparent)]
    Dag(#[from] DagError),
    /// Malformed event.
    #[error(transparent)]
    Pdu(#[from] PduError),
    /// A store or network error.
    #[error(transparent)]
    Sdk(#[from] crate::Error),
    /// A store error.
    #[error(transparent)]
    Store(#[from] matrix_sdk_base::StoreError),
    /// JSON.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Loading a room's DAG made no progress.
    #[error("loading the DAG made no progress")]
    Stuck,
}

type Result<T, E = Error> = std::result::Result<T, E>;

impl From<Error> for crate::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Sdk(error) => error,
            Error::Store(error) => error.into(),
            other => crate::Error::UnknownError(Box::new(other)),
        }
    }
}
