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

pub mod event;
pub mod identity;
pub mod neutrino;
mod time;
