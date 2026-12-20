//! Hadron without axion (the `experimental-axion` feature is off): the
//! same interface as `axion.rs`, with no mailboxes, lockers or tokens.
//! What axion would do without naming an account is done as the account,
//! and what hadron saves is kept in account data.

use std::collections::BTreeSet;

use ruma::{RoomId, serde::Raw};
use serde_json::Value;

use crate::photon::{Photon, Result, transport::Recipient};

/// The member event content field naming the member's mailbox.
pub(crate) const MAILBOX: &str = "io.element.axion.mailbox";

impl Photon {
    /// There are no mailboxes to fetch.
    pub(crate) fn start_mailbox_loop(&self) {}

    /// Test access: there are no mailboxes to read.
    #[cfg(any(test, feature = "testing"))]
    pub async fn fetch_mailboxes_for_testing(&self) -> Result<usize> {
        Ok(0)
    }

    // The stubs below each report that nothing was done without naming our
    // account; the caller then does it as the account.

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
}
