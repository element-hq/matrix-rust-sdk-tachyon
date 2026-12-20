//! What the portable transports' tests share: clients whose only server is
//! a folder, and a few ways to look at a room.

use std::{path::Path, time::Duration};

use matrix_sdk::{
    Client, RoomState, SessionMeta, SessionTokens,
    authentication::matrix::MatrixSession,
    config::RequestConfig,
    ruma::{
        DeviceId, OwnedRoomId, RoomId, UserId, events::room::message::RoomMessageEventContent,
    },
    store::RoomLoadSettings,
};

/// The server name of the folder's users.
pub const DOMAIN: &str = "fs.localhost";

/// A client whose only server is the folder: a session is restored against
/// an unreachable homeserver URL, and the transport answers everything
/// hadron needs.
pub async fn folder_client(local: &str, root: &Path) -> Client {
    let client = Client::builder()
        .homeserver_url("http://127.0.0.1:9")
        .request_config(RequestConfig::new().disable_retry())
        .build()
        .await
        .unwrap();
    let session = MatrixSession {
        meta: SessionMeta {
            user_id: UserId::parse(format!("@{local}:{DOMAIN}")).unwrap(),
            device_id: DeviceId::new(),
        },
        tokens: SessionTokens { access_token: "fs".to_owned(), refresh_token: None },
    };
    client.matrix_auth().restore_session(session, RoomLoadSettings::default()).await.unwrap();
    client.photon().set_commit_delay_ms(0);
    crate::connect(&client, root.to_path_buf()).await.unwrap();
    client
}

/// A user's first device: it makes their cross-signing identity, sets
/// recovery up (a user has no leaf without a succession key) and publishes
/// KeyPackages. Returns the recovery key.
pub async fn first_device(local: &str, root: &Path) -> (Client, String) {
    let client = folder_client(local, root).await;
    client.encryption().bootstrap_cross_signing(None).await.unwrap();
    let store = client.encryption().secret_storage().create_secret_store().await.unwrap();
    client.photon().store_succession_key(&store).await;
    client.photon().top_up_key_packages().await.unwrap();
    (client, store.secret_storage_key())
}

/// Poll `condition` until it holds, for up to a minute (or
/// `PORTABLE_WAIT_SECS`, for a transport as slow as a mixnet).
pub async fn wait_for(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    let secs = std::env::var("PORTABLE_WAIT_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    while !condition().await {
        assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Alice invites bob to a new room and he joins.
pub async fn room_of(alice: &Client, bob: &Client) -> OwnedRoomId {
    let room_id = alice.photon().create_room(Some("portable")).await.unwrap();
    alice.get_room(&room_id).unwrap().invite_user_by_id(bob.user_id().unwrap()).await.unwrap();
    wait_for("bob's invite", async || {
        bob.get_room(&room_id).is_some_and(|r| r.state() == RoomState::Invited)
    })
    .await;
    // The invite and the Welcome arrive apart; the second may be a scan
    // behind.
    let room = bob.get_room(&room_id).unwrap();
    wait_for("bob's welcome", async || room.join().await.is_ok()).await;
    wait_for("both in the group", async || {
        in_group(alice, &room_id).await && in_group(bob, &room_id).await
    })
    .await;
    room_id
}

/// Send a text message to the room.
pub async fn say(client: &Client, room_id: &RoomId, text: &str) {
    let content = RoomMessageEventContent::text_plain(text);
    client.get_room(room_id).unwrap().send(content).await.unwrap();
}

/// The bodies of the room's messages as `client` orders them.
pub async fn bodies(client: &Client, room_id: &OwnedRoomId) -> Vec<String> {
    client
        .photon()
        .with_dag_for_testing(room_id, |dag| {
            dag.linearize()
                .unwrap()
                .iter()
                .filter(|p| p.wire.event_type == "m.room.message")
                .filter_map(|p| {
                    let value: serde_json::Value =
                        serde_json::from_str(p.wire.content.get()).ok()?;
                    value["body"].as_str().map(ToOwned::to_owned)
                })
                .collect()
        })
        .await
}

/// Whether `client` is an active member of the room's group.
pub async fn in_group(client: &Client, room_id: &OwnedRoomId) -> bool {
    client.photon().with_group_for_testing(room_id, |g| g.is_active()).await.unwrap_or(false)
}
