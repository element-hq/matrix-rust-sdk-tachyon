//! Hadron over a shared directory: a folder that two machines see (Dropbox,
//! Syncthing, a network share, or one disk) stands in for the homeserver.
//! Pure store and forward with nothing listening: readers poll.
//!
//! The layout under the root, with `@alice:fs.localhost` living in
//! `users/alice@fs.localhost` (colons are bad file names):
//!
//! | Homeserver endpoint | File |
//! |---|---|
//! | `/keys/upload` device keys, `/keys/signatures/upload`, cross-signing keys | `devices/<DEVICE>/directory.json`: one item per device, merged by readers |
//! | `/keys/upload` fallback key | `devices/<DEVICE>/fallback.json`: a key pool holding the fallback keys |
//! | `/keys/upload` one-time keys | `devices/<DEVICE>/otk/<n>.json`, one key per file; a claimer takes one by renaming it (atomic on one filesystem), so one-time keys really are one-time here |
//! | `/keys/query` | read every device's `directory.json` of the user |
//! | `/keys/claim` | take a one-time key file, else the fallback key; a claim for device `*` (a KeyPackage of the user's one leaf) takes from whichever device has one |
//! | account data | `account_data/<type>.json` in the user's folder; a device re-reads it when it needs it |
//! | `/sendToDevice` | `inbox/<ts>-<id>.json` in the recipient's folder, naming the target device(s) |
//! | `/sync` to-device | every file in our inbox newer than the one we last read; device-list changes from the mtimes of everyone's `directory.json` |
//!
//! Files stay where they are (the inbox is the archive).
//! Nothing authenticates a writer: Olm, MLS and the DAG's signature checks are
//! what bind a message to its sender.

#![recursion_limit = "256"]

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use matrix_sdk_common::{executor::spawn, sleep::sleep, timeout::timeout};
use ruma::{
    OneTimeKeyAlgorithm, OwnedDeviceId, OwnedOneTimeKeyId, OwnedUserId, TransactionId, UInt,
    UserId,
    api::client::{
        config::{get_global_account_data, set_global_account_data},
        keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
        to_device::send_event_to_device,
    },
    to_device::DeviceIdOrAllDevices,
};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, warn};

use async_trait::async_trait;
use matrix_sdk::{
    Client, WeakClient,
    photon::portable::{Answer, Batch, Directory, KeyPool, Letter, Transport, TransportError, now_ms},
};

#[cfg(feature = "testing")]
pub mod testing;

/// How often the inbox and the directories are read when nothing woke us:
/// the watcher does the waking, this is the safety net (a synced folder may
/// change under a watcher that misses it).
pub const POLL: Duration = Duration::from_secs(10);
/// Without a watcher (wasm), the poll is all there is.
const POLL_UNWATCHED: Duration = Duration::from_secs(1);
/// After a wake, let a burst of files land before the one scan.
const SETTLE: Duration = Duration::from_millis(50);
/// How long a key read waits for a folder that is still empty: a bridge
/// fills in a homeserver user's folder on its next poll, and a synced folder
/// may be a moment behind.
const WAIT: Duration = Duration::from_secs(5);

/// `f()` until it gives something, for up to [`WAIT`].
async fn eventually<T>(mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = ruma::time::Instant::now() + WAIT;
    loop {
        if let Some(found) = f() {
            return Some(found);
        }
        if ruma::time::Instant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(250)).await;
    }
}

/// The filesystem transport of a [`Client`].
pub struct FsTransport {
    root: PathBuf,
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,
    client: WeakClient,
    /// Our own directory item (what `directory.json` holds).
    directory: Mutex<Directory>,
    inbound: mpsc::UnboundedSender<Batch>,
    stopped: AtomicBool,
}

impl std::fmt::Debug for FsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsTransport")
            .field("root", &self.root)
            .field("user", &self.user_id)
            .finish()
    }
}

/// Carry `client`'s hadron traffic through the directory `root`, shared
/// with everyone else in its rooms. Returns once our keys are on disk and
/// the crypto queue has been flushed; polls in the background.
pub async fn connect(client: &Client, root: PathBuf) -> matrix_sdk::Result<Arc<FsTransport>> {
    let user_id = client.user_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let device_id = client.device_id().ok_or(matrix_sdk::Error::AuthenticationRequired)?.to_owned();
    let (inbound, inbound_rx) = mpsc::unbounded_channel();
    let transport = Arc::new(FsTransport {
        root,
        user_id,
        device_id,
        client: client.downgrade(),
        directory: Mutex::new(Directory::default()),
        inbound,
        stopped: AtomicBool::new(false),
    });
    // Our item from the last run, if any.
    if let Some(directory) = read_json::<Directory>(&transport.directory_file()) {
        *transport.directory.lock().await = directory;
    }
    fs::create_dir_all(transport.otk_dir()).map_err(io_error)?;
    fs::create_dir_all(transport.inbox(&transport.user_id)).map_err(io_error)?;
    spawn(transport.clone().pump(inbound_rx));
    transport.publish_directory().await;
    client.photon().connect_portable(transport.clone()).await?;
    spawn(transport.clone().run());
    Ok(transport)
}

fn io_error(e: io::Error) -> matrix_sdk::Error {
    TransportError(format!("fs: {e}")).into()
}

/// `users/alice@fs.localhost` for `@alice:fs.localhost`.
pub fn user_dir(root: &Path, user: &UserId) -> PathBuf {
    root.join("users").join(format!("{}@{}", user.localpart(), user.server_name()))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

/// Write the whole file, then rename it into place: a reader (or a folder
/// syncer) never sees half a file.
pub fn write_json(path: &Path, value: &impl serde::Serialize) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", TransactionId::new()));
    fs::write(&tmp, serde_json::to_vec(value)?)?;
    fs::rename(tmp, path)
}

/// Drop a letter in `inbox`; the name sorts by time.
pub fn post(inbox: &Path, letter: &Letter) -> io::Result<()> {
    let ts = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default();
    write_json(&inbox.join(format!("{ts:013}-{}.json", TransactionId::new())), letter)
}

/// The names of `dir`'s `.json` files, sorted, skipping temporaries and
/// anything hidden.
pub fn json_names(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
        .collect();
    names.sort();
    names
}

/// One one-time key, as its file holds it.
#[derive(serde::Serialize, serde::Deserialize)]
struct OneTimeKey {
    id: OwnedOneTimeKeyId,
    key: Value,
}

/// Take one one-time key of `algorithm` from `otk`: rename the file to a
/// private name first (the atomic step), then read and remove it. Two
/// claimers racing for the same file leave one of them with the next one.
// ponytail: atomic within one filesystem only; two replicas of a synced
// folder can both win, and the loser's Olm session then fails to decrypt
// at the recipient (which recovers by unwedging). Fine for a demo.
pub fn take_one_time_key(
    otk: &Path,
    algorithm: &OneTimeKeyAlgorithm,
) -> Option<(String, Value)> {
    for name in json_names(otk) {
        let claimed = otk.join(format!(".claim-{}-{name}", TransactionId::new()));
        if fs::rename(otk.join(&name), &claimed).is_err() {
            continue;
        }
        let key = read_json::<OneTimeKey>(&claimed);
        let _ = fs::remove_file(&claimed);
        match key {
            Some(k) if k.id.algorithm() == *algorithm => return Some((k.id.to_string(), k.key)),
            Some(k) => debug!(id = %k.id, "fs: took a one-time key of another algorithm; dropped"),
            None => {}
        }
    }
    None
}

/// Every device's directory item of `user`, merged.
pub fn read_directory(root: &Path, user: &UserId) -> Directory {
    let devices = user_dir(root, user).join("devices");
    let mut directory = Directory::default();
    for entry in fs::read_dir(&devices).into_iter().flatten().flatten() {
        if let Some(item) = read_json::<Directory>(&entry.path().join("directory.json")) {
            directory.merge(item);
        }
    }
    directory
}

/// What `/keys/claim` gets for `device` of `user`: a one-time key, else the
/// fallback key.
pub fn claim(
    root: &Path,
    user: &UserId,
    device: &str,
    algorithm: &OneTimeKeyAlgorithm,
) -> Option<(String, Value)> {
    let devices = user_dir(root, user).join("devices");
    // `*`: any device's will do, since they all publish for the one leaf.
    let dirs: Vec<PathBuf> = match device {
        "*" => fs::read_dir(&devices).into_iter().flatten().flatten().map(|e| e.path()).collect(),
        device => vec![devices.join(device)],
    };
    dirs.iter().find_map(|dir| take_one_time_key(&dir.join("otk"), algorithm)).or_else(|| {
        dirs.iter().find_map(|dir| {
            let pool = read_json::<KeyPool>(&dir.join("fallback.json"))?;
            pool.claim(algorithm).map(|(id, key)| (id.to_string(), key.clone()))
        })
    })
}

impl FsTransport {
    fn device_dir(&self) -> PathBuf {
        user_dir(&self.root, &self.user_id).join("devices").join(self.device_id.as_str())
    }

    fn directory_file(&self) -> PathBuf {
        self.device_dir().join("directory.json")
    }

    fn otk_dir(&self) -> PathBuf {
        self.device_dir().join("otk")
    }

    fn inbox(&self, user: &UserId) -> PathBuf {
        user_dir(&self.root, user).join("inbox")
    }

    async fn publish_directory(&self) {
        let directory = self.directory.lock().await.clone();
        if let Err(e) = write_json(&self.directory_file(), &directory) {
            warn!(error = %e, "fs: directory not written");
        }
    }

    /// Our own device list changed (a homeserver's next sync would say so).
    fn note_own_change(&self) {
        let _ =
            self.inbound.send(Batch { changed: vec![self.user_id.clone()], ..Default::default() });
    }

    fn counts(&self) -> std::collections::BTreeMap<OneTimeKeyAlgorithm, UInt> {
        let otk = self.otk_dir();
        let mut counts = std::collections::BTreeMap::new();
        for name in json_names(&otk) {
            if let Some(k) = read_json::<OneTimeKey>(&otk.join(name)) {
                *counts.entry(k.id.algorithm()).or_insert(UInt::MIN) += UInt::from(1u32);
            }
        }
        counts
    }

    fn fallback_algorithms(&self) -> Vec<OneTimeKeyAlgorithm> {
        read_json::<KeyPool>(&self.device_dir().join("fallback.json"))
            .map(|p| p.fallback_algorithms())
            .unwrap_or_default()
    }

    fn account_data_file(&self, event_type: &str) -> PathBuf {
        // A type is a dotted name, but nothing stops one holding a slash.
        let name = event_type.replace(['/', '\\'], "_");
        user_dir(&self.root, &self.user_id).join("account_data").join(format!("{name}.json"))
    }

    // ---- polling -------------------------------------------------------

    /// Read the inbox and the directories whenever the folder changes (and
    /// every [`POLL`] regardless) for as long as the client lives.
    async fn run(self: Arc<Self>) {
        // A device with no position starts at the end: history before it
        // existed is not for it.
        let mut cursor = json_names(&self.inbox(&self.user_id)).pop();
        let mut mtimes = self.directory_mtimes();
        let (wake, mut woken) = mpsc::unbounded_channel::<()>();
        let (_watcher, poll) = match watch(&self.root, wake) {
            Some(watcher) => (Some(watcher), POLL),
            None => (None, POLL_UNWATCHED),
        };
        loop {
            // A wake, or the fallback poll; then let the burst settle and
            // take it as one.
            let _ = timeout(woken.recv(), poll).await;
            sleep(SETTLE).await;
            while woken.try_recv().is_ok() {}
            if self.client.get().is_none() || self.stopped.load(Ordering::SeqCst) {
                return;
            }
            let mut batch = Batch::default();
            for name in json_names(&self.inbox(&self.user_id)) {
                if cursor.as_deref().is_some_and(|c| name.as_str() <= c) {
                    continue;
                }
                cursor = Some(name.clone());
                let Some(letter) = read_json::<Letter>(&self.inbox(&self.user_id).join(&name))
                else {
                    continue;
                };
                if letter.is_for(self.device_id.as_str())
                    && let Some(event) = letter.event()
                {
                    batch.events.push(event);
                }
            }
            let now = self.directory_mtimes();
            for (path, mtime) in &now {
                if mtimes.get(path) != Some(mtime)
                    && let Some(user) = self.owner_of(path)
                    && !batch.changed.contains(&user)
                {
                    batch.changed.push(user);
                }
            }
            mtimes = now;
            if !batch.is_empty() {
                let _ = self.inbound.send(batch);
            }
        }
    }

    /// Every `directory.json` under `users/`, but ours, by modification time.
    fn directory_mtimes(&self) -> HashMap<PathBuf, SystemTime> {
        let mut out = HashMap::new();
        let mine = self.directory_file();
        for user in fs::read_dir(self.root.join("users")).into_iter().flatten().flatten() {
            for device in fs::read_dir(user.path().join("devices")).into_iter().flatten().flatten()
            {
                let path = device.path().join("directory.json");
                if path != mine
                    && let Ok(meta) = fs::metadata(&path)
                    && let Ok(mtime) = meta.modified()
                {
                    out.insert(path, mtime);
                }
            }
        }
        out
    }

    /// `users/alice@fs.localhost/devices/D/directory.json` is
    /// `@alice:fs.localhost`'s.
    fn owner_of(&self, path: &Path) -> Option<OwnedUserId> {
        let folder = path.parent()?.parent()?.parent()?.file_name()?.to_str()?;
        let (local, domain) = folder.split_once('@')?;
        UserId::parse(format!("@{local}:{domain}")).ok()
    }

    /// Process inbound batches in order, off the polling loop.
    async fn pump(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Batch>) {
        while let Some(batch) = rx.recv().await {
            let Some(client) = self.client.get() else { return };
            if let Err(error) = client
                .photon()
                .portable_receive(
                    batch.events,
                    batch.changed,
                    self.counts(),
                    self.fallback_algorithms(),
                )
                .await
            {
                warn!(?error, "fs: processing inbound traffic failed");
            }
        }
    }
}

#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
impl Transport for FsTransport {
    async fn keys_upload(&self, r: &upload_keys::v3::Request) -> Answer {
        if let Some(device_keys) = &r.device_keys {
            let value = serde_json::to_value(device_keys).map_err(|e| TransportError(e.to_string()))?;
            self.directory.lock().await.device_keys.insert(self.device_id.clone(), value);
            self.publish_directory().await;
        }
        let otk = self.otk_dir();
        for (id, key) in &r.one_time_keys {
            let key = serde_json::to_value(key).map_err(|e| TransportError(e.to_string()))?;
            let file = otk.join(format!("{}.json", TransactionId::new()));
            write_json(&file, &OneTimeKey { id: id.clone(), key })
                .map_err(|e| TransportError(e.to_string()))?;
        }
        if !r.fallback_keys.is_empty() {
            let path = self.device_dir().join("fallback.json");
            let mut pool = read_json::<KeyPool>(&path).unwrap_or_default();
            for (id, key) in &r.fallback_keys {
                let key = serde_json::to_value(key).map_err(|e| TransportError(e.to_string()))?;
                pool.fallback_keys.retain(|k, _| k.algorithm() != id.algorithm());
                pool.fallback_keys.insert(id.clone(), key);
            }
            write_json(&path, &pool).map_err(|e| TransportError(e.to_string()))?;
        }
        Ok(json!({ "one_time_key_counts": self.counts() }))
    }

    async fn upload_signing_keys(&self, r: &upload_signing_keys::v3::Request) -> Answer {
        self.directory.lock().await.set_cross_signing(r, now_ms());
        self.publish_directory().await;
        self.note_own_change();
        Ok(json!({}))
    }

    async fn upload_signatures(&self, r: &upload_signatures::v3::Request) -> Answer {
        let signed = serde_json::to_value(&r.signed_keys).map_err(|e| TransportError(e.to_string()))?;
        self.directory.lock().await.absorb_signatures(&self.user_id, &signed);
        self.publish_directory().await;
        self.note_own_change();
        Ok(json!({ "failures": {} }))
    }

    async fn keys_query(&self, r: &get_keys::v3::Request) -> Answer {
        let mut device_keys = Map::new();
        let mut master = Map::new();
        let mut self_signing = Map::new();
        let mut user_signing = Map::new();
        for (user, wanted) in &r.device_keys {
            // The folder's existence is how a bridge learns we want this
            // user's keys (it fills the folder in for users of its domain).
            let _ = fs::create_dir_all(user_dir(&self.root, user));
            let mut directory = if *user == self.user_id {
                read_directory(&self.root, user)
            } else {
                eventually(|| {
                    let directory = read_directory(&self.root, user);
                    (!directory.device_keys.is_empty()).then_some(directory)
                })
                .await
                .unwrap_or_default()
            };
            // Ours last: an upload made while the read was in flight (the
            // cross-signing bootstrap, say) must show in the answer.
            if *user == self.user_id {
                directory.merge(self.directory.lock().await.clone());
            }
            let devices: Map<String, Value> = directory
                .device_keys
                .into_iter()
                .filter(|(d, _)| wanted.is_empty() || wanted.contains(d))
                .map(|(d, v)| (d.to_string(), v))
                .collect();
            device_keys.insert(user.to_string(), Value::Object(devices));
            if let Some(v) = directory.master_key {
                master.insert(user.to_string(), v);
            }
            if let Some(v) = directory.self_signing_key {
                self_signing.insert(user.to_string(), v);
            }
            if let Some(v) = directory.user_signing_key {
                user_signing.insert(user.to_string(), v);
            }
        }
        Ok(json!({
            "device_keys": device_keys,
            "master_keys": master,
            "self_signing_keys": self_signing,
            "user_signing_keys": user_signing,
            "failures": {},
        }))
    }

    async fn keys_claim(&self, r: &claim_keys::v3::Request) -> Answer {
        let mut claimed = Map::new();
        for (user, devices) in &r.one_time_keys {
            let mut per_device = Map::new();
            for (device, algorithm) in devices {
                match eventually(|| claim(&self.root, user, device.as_str(), algorithm)).await {
                    Some((id, key)) => {
                        per_device.insert(device.to_string(), json!({ id: key }));
                    }
                    None => debug!(%user, %device, %algorithm, "fs: no key to claim"),
                }
            }
            claimed.insert(user.to_string(), Value::Object(per_device));
        }
        Ok(json!({ "one_time_keys": claimed, "failures": {} }))
    }

    async fn send_to_device(&self, r: &send_event_to_device::v3::Request) -> Answer {
        let event_type = r.event_type.to_string();
        for (user, devices) in &r.messages {
            // One letter per distinct content, naming every device it is for.
            let mut groups: Vec<(Vec<String>, Value)> = Vec::new();
            for (target, content) in devices {
                let json: Value = serde_json::from_str(content.json().get())
                    .map_err(|e| TransportError(e.to_string()))?;
                let name = match target {
                    DeviceIdOrAllDevices::DeviceId(d) => d.to_string(),
                    DeviceIdOrAllDevices::AllDevices => "*".to_owned(),
                };
                match groups.iter_mut().find(|(_, j)| *j == json) {
                    Some((names, _)) => names.push(name),
                    None => groups.push((vec![name], json)),
                }
            }
            for (names, content) in groups {
                let letter = Letter {
                    sender: self.user_id.clone(),
                    event_type: event_type.clone(),
                    device: names.join(","),
                    content,
                };
                post(&self.inbox(user), &letter).map_err(|e| TransportError(format!("fs: {e}")))?;
            }
        }
        Ok(json!({}))
    }

    async fn account_data_set(&self, r: &set_global_account_data::v3::Request) -> Answer {
        let content: Value = serde_json::from_str(r.data.json().get())
            .map_err(|e| TransportError(e.to_string()))?;
        write_json(&self.account_data_file(&r.event_type.to_string()), &content)
            .map_err(|e| TransportError(format!("fs: {e}")))?;
        Ok(json!({}))
    }

    async fn account_data_get(
        &self,
        r: &get_global_account_data::v3::Request,
    ) -> Result<Option<Value>, TransportError> {
        Ok(read_json(&self.account_data_file(&r.event_type.to_string())))
    }

    fn disconnect(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }
}

/// Watch `root` recursively, sending on `wake` for every change. `None`
/// where there is no watcher (wasm) or it cannot be started.
#[cfg(not(target_family = "wasm"))]
fn watch(root: &Path, wake: mpsc::UnboundedSender<()>) -> Option<impl Sized> {
    use notify::{RecursiveMode, Watcher};
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        if event.is_ok() {
            let _ = wake.send(());
        }
    })
    .inspect_err(|e| warn!(error = %e, "fs: no watcher, polling"))
    .ok()?;
    watcher
        .watch(root, RecursiveMode::Recursive)
        .inspect_err(|e| warn!(error = %e, "fs: watch failed, polling"))
        .ok()?;
    Some(watcher)
}

#[cfg(target_family = "wasm")]
fn watch(_root: &Path, _wake: mpsc::UnboundedSender<()>) -> Option<()> {
    None
}
