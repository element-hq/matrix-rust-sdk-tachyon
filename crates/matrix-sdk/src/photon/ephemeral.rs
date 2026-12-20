//! Typing notices and read receipts, encrypted to the joined members'
//! devices like room events but never part of the DAG.

use std::time::Duration;

use matrix_sdk_base::RoomState;
use matrix_sdk_common::{executor::spawn, sleep::sleep};
use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedEventId, RoomId, UserId,
    api::client::receipt::create_receipt::v3::ReceiptType as SendReceiptType,
    events::{
        StaticEventContent as _,
        receipt::{ReceiptThread, ReceiptType},
        room::member::MembershipState,
    },
    serde::Raw,
    time::Instant,
};
use serde_json::json;

use super::{
    Ingested, Photon, Result, members,
    transport::{Edu, PhotonEphemeralContent},
};

impl Photon {
    /// Tell the joined members we started or stopped typing.
    pub async fn send_typing(
        &self,
        room_id: &RoomId,
        typing: bool,
        timeout: Duration,
    ) -> Result<()> {
        if !self.is_joined(room_id) {
            return Ok(());
        }
        let timeout_ms = timeout.as_millis().try_into().unwrap_or(u64::MAX);
        self.send_edu(room_id, Edu::Typing { typing, timeout_ms }).await
    }

    /// Set our receipt: shown locally, and a public `m.read` is also sent to
    /// the joined members. The fully-read marker is ignored (it lives in
    /// server-side room account data, which photon rooms don't have).
    pub async fn send_receipt(
        &self,
        room_id: &RoomId,
        receipt_type: SendReceiptType,
        thread: ReceiptThread,
        event_id: OwnedEventId,
    ) -> Result<()> {
        let receipt_type = match receipt_type {
            SendReceiptType::Read => ReceiptType::Read,
            SendReceiptType::ReadPrivate => ReceiptType::ReadPrivate,
            _ => return Ok(()),
        };
        if !self.is_joined(room_id) {
            return Ok(());
        }
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let thread_id = thread.as_str().map(ToOwned::to_owned);
        let ts = MilliSecondsSinceUnixEpoch::now();
        let receipt = receipt_event(&event_id, &receipt_type, &me, ts, thread_id.as_deref())?;
        self.client.photon_inject_ephemeral(room_id, None, Some(receipt)).await?;
        if receipt_type == ReceiptType::Read {
            self.send_edu(room_id, Edu::Receipt { receipt_type, event_id, thread_id, ts }).await?;
        }
        Ok(())
    }

    /// Ephemeral data only makes sense in a joined room; injecting it into
    /// an invited one would flip it to joined without a join event.
    fn is_joined(&self, room_id: &RoomId) -> bool {
        self.client.get_room(room_id).is_some_and(|r| r.state() == RoomState::Joined)
    }

    async fn send_edu(&self, room_id: &RoomId, edu: Edu) -> Result<()> {
        // A device that only listens in a shared leaf has no ratchet to
        // send from until it commits, and a typing notice or a receipt is
        // not worth a commit: it says nothing until the user sends.
        #[cfg(feature = "experimental-fermion")]
        if self.listening(room_id).await? {
            return Ok(());
        }
        let Some(users) =
            self.with_dag(room_id, |dag| members(dag, &[MembershipState::Join])).await?
        else {
            return Err(super::Error::UnknownRoom(room_id.to_owned()));
        };
        let plaintext =
            Raw::new(&PhotonEphemeralContent { edu }).map_err(crate::Error::from)?.cast_unchecked();
        self.fan_out_payload(&users, room_id, PhotonEphemeralContent::TYPE, plaintext, false).await
    }

    /// An authenticated typing notice or receipt arrived.
    pub(crate) async fn receive_ephemeral(
        &self,
        room_id: &RoomId,
        sender: &UserId,
        edu: Edu,
    ) -> Result<Ingested> {
        if !self.is_joined(room_id) {
            return Ok(Ingested::Ignored("not joined".into()));
        }
        let joined = self.with_dag(room_id, |dag| members(dag, &[MembershipState::Join])).await?;
        if !joined.is_some_and(|users| users.iter().any(|u| u == sender)) {
            return Ok(Ingested::Dropped("sender not joined".into()));
        }
        match edu {
            Edu::Typing { typing, timeout_ms } => {
                let timeout = Duration::from_millis(timeout_ms.min(120_000));
                {
                    let mut all = self.state().typing.lock().await;
                    let room = all.entry(room_id.to_owned()).or_default();
                    if typing {
                        room.insert(sender.to_owned(), Instant::now() + timeout);
                    } else {
                        room.remove(sender);
                    }
                }
                self.inject_typing(room_id).await?;
                if typing {
                    let photon = self.clone();
                    let room_id = room_id.to_owned();
                    spawn(async move {
                        sleep(timeout).await;
                        let _ = photon.inject_typing(&room_id).await;
                    });
                }
            }
            Edu::Receipt { receipt_type, event_id, thread_id, ts } => {
                if receipt_type != ReceiptType::Read {
                    return Ok(Ingested::Dropped("only public receipts are shared".into()));
                }
                let receipt =
                    receipt_event(&event_id, &receipt_type, sender, ts, thread_id.as_deref())?;
                self.client.photon_inject_ephemeral(room_id, None, Some(receipt)).await?;
            }
        }
        Ok(Ingested::Accepted)
    }

    /// Show who is typing now, dropping expired entries.
    async fn inject_typing(&self, room_id: &RoomId) -> Result<()> {
        let user_ids: Vec<_> = {
            let mut all = self.state().typing.lock().await;
            let room = all.entry(room_id.to_owned()).or_default();
            let now = Instant::now();
            room.retain(|_, until| *until > now);
            room.keys().cloned().collect()
        };
        let typing = Raw::new(&json!({"type": "m.typing", "content": {"user_ids": user_ids}}))
            .map_err(crate::Error::from)?
            .cast_unchecked();
        self.client.photon_inject_ephemeral(room_id, Some(typing), None).await?;
        Ok(())
    }
}

fn receipt_event<T>(
    event_id: &OwnedEventId,
    receipt_type: &ReceiptType,
    user: &UserId,
    ts: MilliSecondsSinceUnixEpoch,
    thread_id: Option<&str>,
) -> Result<Raw<T>> {
    let mut receipt = json!({"ts": ts});
    if let Some(thread_id) = thread_id {
        receipt["thread_id"] = thread_id.into();
    }
    let content = json!({event_id.as_str(): {receipt_type.as_str(): {user.as_str(): receipt}}});
    Ok(Raw::new(&json!({"type": "m.receipt", "content": content}))
        .map_err(crate::Error::from)?
        .cast_unchecked())
}
