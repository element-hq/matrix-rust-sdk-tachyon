//! Hadron without axion (the `experimental-axion` feature is off): the
//! same interface as `axion.rs`, with no mailboxes, lockers or tokens.
//! What axion would do without naming an account is done as the account,
//! and what hadron saves is kept in account data.

use std::collections::BTreeSet;

use ruma::{
    OwnedUserId, RoomId, UserId,
    events::{AnyGlobalAccountDataEventContent, GlobalAccountDataEventType},
    serde::Raw,
};
use serde_json::Value;

use crate::photon::{Photon, Result, transport::Recipient};

/// The member event content field naming the member's mailbox.
pub(crate) const MAILBOX: &str = "io.element.axion.mailbox";

/// The create event's mark for a room only ever reached by mailbox.
pub(crate) const ONLY: &str = "io.element.axion.only";

/// The error for what a room reached by mailbox only refuses to do,
/// because it would name a user to a server.
pub(crate) fn not_by_name(why: &str) -> crate::photon::Error {
    super::fermion::mls_err(format!("this room is reached by mailbox only: {why}")).into()
}

/// Whether `sender` stands for no sender: never, without axion.
pub(crate) fn is_nobody(_sender: &UserId) -> bool {
    false
}

/// Where a wake-up for this device goes (axion: unused without it).
#[derive(Clone, Debug, PartialEq)]
pub struct Pusher {
    /// The gateway's `…/_matrix/push/v1/notify`.
    pub gateway: String,
    /// The gateway's X25519 key (base64).
    pub gateway_key: String,
    /// The app the gateway pushes to.
    pub app_id: String,
    /// This device's token with the push provider.
    pub pushkey: String,
    /// What else the gateway is to be given for this device.
    pub data: Option<Value>,
}

impl Photon {
    /// Axion's wake-ups: nothing without it.
    pub async fn set_pusher(&self, _pusher: Option<Pusher>) -> Result<()> {
        Ok(())
    }

    /// There are no mailboxes to fetch.
    pub(crate) fn start_mailbox_loop(&self) {}

    /// Test access: there are no mailboxes to read.
    #[cfg(any(test, feature = "testing"))]
    pub async fn fetch_mailboxes_for_testing(&self) -> Result<usize> {
        Ok(0)
    }

    // The stubs below each report that nothing was done without naming our
    // account; the caller then does it as the account.

    pub(crate) async fn query_keys_as_nobody(&self, _users: &[OwnedUserId]) -> Result<bool> {
        Ok(false)
    }

    pub(crate) async fn note_files(&self, _room_id: &RoomId, _pdus: &[crate::photon::event::Pdu]) {}

    pub(crate) async fn put_file(&self, _bytes: &[u8]) -> Option<ruma::OwnedMxcUri> {
        None
    }

    pub(crate) async fn get_file(&self, _uri: &ruma::MxcUri) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    pub(crate) async fn keys_held(&self, _user: &UserId) -> bool {
        false
    }

    pub(crate) async fn ask_as_nobody(&self, _what: &str, _body: Value) -> Option<Value> {
        None
    }

    pub(crate) async fn reception_mailbox(&self, _lifetime_s: u64) -> Option<Value> {
        None
    }

    pub(crate) async fn with_mailbox(&self, _room_id: Option<&RoomId>, _content: &mut Value) {}

    pub(crate) async fn mailbox_is_stale(&self, _room_id: &RoomId) -> Result<bool> {
        Ok(false)
    }

    pub(crate) async fn deliver(
        &self,
        _room_id: &RoomId,
        recipients: BTreeSet<Recipient>,
        _event_type: &str,
        _content: &Raw<Value>,
        _wake: bool,
    ) -> Result<BTreeSet<Recipient>> {
        Ok(recipients)
    }

    // What hadron saves is kept in account data.

    pub(crate) async fn saved_get(
        &self,
        name: GlobalAccountDataEventType,
    ) -> Result<Option<Raw<AnyGlobalAccountDataEventContent>>> {
        Ok(self.client.account().fetch_account_data(name).await?)
    }

    pub(crate) async fn saved_get_under(
        &self,
        name: GlobalAccountDataEventType,
        _under: Option<&[u8]>,
    ) -> Result<Option<Raw<AnyGlobalAccountDataEventContent>>> {
        self.saved_get(name).await
    }

    pub(crate) async fn saved_put_under(
        &self,
        name: GlobalAccountDataEventType,
        _under: Option<&[u8]>,
        content: Raw<AnyGlobalAccountDataEventContent>,
    ) -> Result<()> {
        self.saved_put(name, content).await
    }

    pub(crate) async fn saved_put(
        &self,
        name: GlobalAccountDataEventType,
        content: Raw<AnyGlobalAccountDataEventContent>,
    ) -> Result<()> {
        self.client.account().set_account_data_raw(name, content).await?;
        Ok(())
    }
}
