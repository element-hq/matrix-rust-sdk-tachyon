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
mod store;
mod time;

use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
};

use ruma::{OwnedRoomId, RoomId};
use tokio::sync::Mutex;

use self::{
    dag::{DagError, RoomDag},
    event::PduError,
};
use crate::Client;

/// Per-client photon state, hung off `ClientInner`.
#[derive(Default)]
pub(crate) struct PhotonState {
    /// Loaded room DAG working sets.
    dags: Mutex<HashMap<OwnedRoomId, RoomDag>>,
    /// Only talk to devices cross-signed by their owner (and require our own
    /// cross-signing). Off in tests.
    require_cross_signed: AtomicBool,
}

impl PhotonState {
    pub(crate) fn new() -> Self {
        Self { require_cross_signed: AtomicBool::new(true), ..Default::default() }
    }
}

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

/// The photon handle of a [`Client`].
#[derive(Clone, Debug)]
pub struct Photon {
    client: Client,
}

impl Client {
    /// Photon: client-side rooms over to-device messages.
    pub fn photon(&self) -> Photon {
        Photon { client: self.clone() }
    }
}

impl Photon {
    fn state(&self) -> &PhotonState {
        &self.client.inner.photon
    }

    /// Whether to only use devices cross-signed by their owner (default:
    /// yes).
    pub fn set_require_cross_signed_devices(&self, require: bool) {
        self.state().require_cross_signed.store(require, Ordering::Relaxed);
    }

    fn require_cross_signed(&self) -> bool {
        self.state().require_cross_signed.load(Ordering::Relaxed)
    }

    /// Test access to a room's DAG.
    #[cfg(any(test, feature = "testing"))]
    pub async fn with_dag_for_testing<R>(
        &self,
        room_id: &RoomId,
        mut f: impl FnMut(&mut RoomDag) -> R,
    ) -> R {
        self.with_dag(room_id, |dag| Ok(f(dag))).await.unwrap().expect("room exists")
    }
}
