//! MLS KeyPackages published as Matrix one-time keys.
//!
//! A device publishes fresh KeyPackages under the one-time key algorithm
//! [`KEY_PACKAGE_ALGORITHM`], plus one last-resort package as its fallback
//! key, each signed with the device's ed25519 key in the shape of a
//! `signed_curve25519` key (`{"key", "signatures", "fallback"}`), so servers
//! and clients that handle one-time keys generically need no changes. A
//! member about to add the device claims one with `/keys/claim` and checks
//! the signature against the device's key from `/keys/query`: the server
//! can't substitute a package of its own, and the package's credential must
//! name the device. With one leaf per user (hadron), a package is signed
//! by the shared leaf's key instead, and its leaf must chain to the user's
//! master key.

use std::{collections::BTreeMap, sync::atomic::Ordering};

use matrix_sdk_base::crypto::vodozemac::Ed25519Signature;
use openmls::prelude::{
    tls_codec::{Deserialize as _, Serialize as _},
    *,
};
use ruma::{
    DeviceKeyAlgorithm, DeviceKeyId, OneTimeKeyAlgorithm, OneTimeKeyId, OwnedDeviceKeyId,
    OwnedUserId, UInt,
    api::client::keys::{claim_keys, upload_keys},
    canonical_json::to_canonical_value,
    encryption::OneTimeKey,
    serde::{Base64, Raw},
};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use super::{CIPHERSUITE, mls_err as mls, verify_identity};
use crate::photon::{Photon, Result};

/// The one-time key algorithm KeyPackages are published under.
pub const KEY_PACKAGE_ALGORITHM: &str =
    super::suite_name!("org.matrix.experimental.fermion.v1.key_package", "");

/// Account data: the MLS ciphersuites (by their numbers) the account's
/// devices hold hadron rooms in. A build speaks one, and what an account
/// keeps under one is of no use to a build of another
/// ([`super::suite_name`]), so a client reads this to tell its user that
/// their rooms are in a ciphersuite it does not have, rather than show
/// none. Each device with a pinned leaf adds its own
/// ([`Photon::top_up_key_packages`]); none is ever taken out.
const SUITES_TYPE: &str = "org.matrix.experimental.hadron.suites";

#[derive(Default, Deserialize, Serialize)]
struct Suites {
    suites: Vec<u16>,
}

/// How many packages to keep on the server.
pub(super) const WANTED: u64 = 10;

/// The packages' lifetimes: a year for the fallback, twelve weeks (OpenMLS's
/// default) for a one-time one. A bundle's private keys are deleted when
/// its lifetime ends, or, for a fallback, a grace period after the next
/// fallback is uploaded (see [`super::TrackedKeyPackage`]).
const FALLBACK_LIFETIME_SECS: u64 = 60 * 60 * 24 * 365;
const ONE_TIME_LIFETIME_SECS: u64 = 60 * 60 * 24 * 7 * 12;

/// A published KeyPackage: a signed one-time key whose `key` is the
/// TLS-serialised package.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublishedKeyPackage {
    /// The KeyPackage.
    pub key: Base64,
    /// Device signatures over the canonical JSON of the other fields.
    pub signatures: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceKeyId, String>>,
    /// Whether this is the last-resort package.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fallback: bool,
    /// Where whoever claims this package may write to its owner
    /// (`docs/axion/DESIGN.md` §6), if their server has mailboxes.
    #[serde(rename = "io.element.axion.mailbox", default, skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<serde_json::Value>,
}

impl PublishedKeyPackage {
    fn signable(&self) -> Result<String> {
        let mut object = serde_json::json!({ "key": self.key });
        if self.fallback {
            object["fallback"] = true.into();
        }
        if let Some(mailbox) = &self.mailbox {
            object[crate::photon::axion::MAILBOX] = mailbox.clone();
        }
        Ok(to_canonical_value(object).map_err(mls)?.to_string())
    }
}

fn lifetime_of(fallback: bool) -> u64 {
    if fallback { FALLBACK_LIFETIME_SECS } else { ONE_TIME_LIFETIME_SECS }
}

impl Photon {
    /// The number of the MLS ciphersuite this build holds hadron rooms in
    /// (1: X25519; 0x4D: X-Wing).
    pub const SUITE: u16 = CIPHERSUITE as u16;

    /// The MLS ciphersuites the account's devices hold hadron rooms in,
    /// as the account says ([`SUITES_TYPE`]). Empty: it does not say (no
    /// device of it has hadron rooms, or none that says). Where this is
    /// not empty and [`Self::SUITE`] is not in it, the account's rooms are
    /// not ones this build can be let into.
    pub async fn account_suites(&self) -> Result<Vec<u16>> {
        let raw = self.saved_get(SUITES_TYPE.into()).await?;
        let said = raw.and_then(|raw| raw.deserialize_as_unchecked::<Suites>().ok());
        Ok(said.unwrap_or_default().suites)
    }

    /// Have the account say our ciphersuite, once our leaf is pinned (we
    /// hold rooms, or can).
    // Shortcut: read, then written: two devices of different ciphersuites
    // that say theirs at once leave one unsaid until its next launch.
    async fn say_suite(&self) -> Result<()> {
        let said = &self.state().fermion.suite_said;
        if said.load(Ordering::Relaxed)
            || !self.with_loaded(|mls| Ok(mls.pin_key().is_some())).await?
        {
            return Ok(());
        }
        let mut suites = self.account_suites().await?;
        if !suites.contains(&Self::SUITE) {
            suites.push(Self::SUITE);
            let content = Raw::new(&Suites { suites }).map_err(crate::Error::from)?;
            self.saved_put(SUITES_TYPE.into(), content.cast_unchecked()).await?;
        }
        said.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Keep [`WANTED`] KeyPackages on the server, and a fallback one.
    /// Call once syncing works and every so often: there is no cheaper
    /// count than an empty upload's response.
    // Shortcut: the fallback is re-uploaded every time packages run low;
    // read the sync key counts instead if that gets noisy.
    pub async fn top_up_key_packages(&self) -> Result<()> {
        if let Err(error) = self.say_suite().await {
            warn!(?error, "hadron: could not say our ciphersuite in account data");
        }
        let count = self.upload_key_packages(0).await?;
        // The server holds more of our packages than we hold bundles of
        // (our store was lost, or a replacement after a change of our
        // leaf's key never finished): an invite sealed to one of those is
        // opened by nobody, and nothing tells the inviter. Take them all
        // off and publish afresh.
        // ponytail: counted, not compared, so packages a sibling device
        // gave us the bundles of can hide ours being stale; the server
        // lists no package ids to compare.
        let ours = self
            .with_loaded(|mls| Ok(mls.key_packages.iter().filter(|p| !p.fallback).count() as u64))
            .await?;
        if count > ours {
            info!(
                on_the_server = count,
                ours, "hadron: the server has key packages we cannot open; replacing them"
            );
            return self.republish().await;
        }
        if count * 2 < WANTED {
            self.upload_key_packages(WANTED - count).await?;
        }
        Ok(())
    }

    /// Our leaf's key changed (see `Mls::retire_key_packages`): take our
    /// own one-time packages off the server, the only way to (claiming
    /// them), and publish new ones under the new key, whose fallback
    /// replaces the old.
    // Shortcut: a claim each, [`WANTED`] requests; in the background, and
    // a package it misses makes a Welcome nobody opens after the grace
    // period (the invitee then adds itself).
    pub(crate) fn republish_key_packages(&self) {
        let this = self.clone();
        matrix_sdk_common::executor::spawn(async move {
            if let Err(error) = this.republish().await {
                warn!(?error, "hadron: could not replace our key packages");
            }
        });
    }

    pub(crate) async fn republish(&self) -> Result<()> {
        let user = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let device = self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?;
        let algorithm = OneTimeKeyAlgorithm::from(KEY_PACKAGE_ALGORITHM);
        for _ in 0..2 * WANTED {
            let wanted = [(user.to_owned(), [(device.to_owned(), algorithm.clone())].into())];
            let response = self
                .client
                .send(claim_keys::v3::Request::new(wanted.into()))
                .await
                .map_err(crate::Error::from)?;
            let claimed = response
                .one_time_keys
                .get(user)
                .and_then(|devices| devices.get(device))
                .and_then(|keys| keys.values().next())
                .and_then(|raw| raw.deserialize_as_unchecked::<PublishedKeyPackage>().ok());
            // The fallback comes when the one-time ones are gone.
            if claimed.is_none_or(|package| package.fallback) {
                break;
            }
        }
        self.upload_key_packages(WANTED).await?;
        Ok(())
    }

    /// Make `count` fresh one-time KeyPackages (and, with `fallback`, a
    /// last-resort one), signed and ready to be handed out: each with its
    /// key id and whether it is the last-resort one. None while our shared
    /// leaf has no succession key (`require_pin`): such a leaf is accepted
    /// in no room.
    pub(crate) async fn make_key_packages(
        &self,
        count: u64,
        fallback: bool,
    ) -> Result<Vec<(ruma::OwnedOneTimeKeyId, Raw<OneTimeKey>, bool)>> {
        let mut made = Vec::new();
        if self.require_pin().await.is_err() {
            return Ok(made);
        }
        let grace_ms = self.key_package_grace_ms();
        let shared = self.shared_leaf();
        let (packages, bundles) = self
            .with_loaded(|state| {
                let (provider, signer, credential) =
                    (&state.provider, &state.signer, state.credential());
                let mut packages = Vec::new();
                let mut bundles = Vec::new();
                for fallback in (0..count).map(|_| false).chain(fallback.then_some(true)) {
                    let mut builder = KeyPackage::builder()
                        .key_package_lifetime(Lifetime::new(lifetime_of(fallback)))
                        .leaf_node_capabilities(super::capabilities(fallback));
                    if fallback {
                        builder = builder.mark_as_last_resort();
                    }
                    let bundle = builder
                        .build(CIPHERSUITE, provider, signer, credential.clone())
                        .map_err(mls)?;
                    let package = bundle.key_package();
                    let id = package.hash_ref(provider.crypto()).map_err(mls)?;
                    let bytes = package.tls_serialize_detached().map_err(mls)?;
                    packages.push((id, bytes, fallback));
                    if shared {
                        bundles.push((bundle, lifetime_of(fallback)));
                    }
                }
                // One leaf per user: our other devices get the private
                // halves, with the key the leaves sign with.
                let bundles = match shared {
                    true => Some(
                        rmp_serde::to_vec(&(bundles, state.current_leaf_key()?)).map_err(mls)?,
                    ),
                    false => None,
                };
                for (id, _, fallback) in &packages {
                    state.track_key_package(
                        id.clone(),
                        *fallback,
                        lifetime_of(*fallback) * 1000,
                        grace_ms,
                    );
                }
                Ok((packages, bundles))
            })
            .await?;
        if let Some(bundles) = bundles
            && let Err(error) = self.share_key_packages(&bundles).await
        {
            warn!(?error, "hadron: could not give our devices our key packages");
        }
        for (id, bytes, fallback) in packages {
            let mut published = PublishedKeyPackage {
                key: Base64::new(bytes),
                signatures: BTreeMap::new(),
                fallback,
                mailbox: self.reception_mailbox(lifetime_of(fallback)).await,
            };
            // One leaf per user: the leaf's own key signs, so the
            // package says nothing of the device that published it
            // and whoever is shown the leaf can check the rest.
            published.signatures = match self.shared_leaf() {
                true => self.sign_as_leaf(&published.signable()?).await?,
                false => self.sign(&published.signable()?).await?,
            };
            let name: String = id.as_slice().iter().map(|b| format!("{b:02x}")).collect();
            let key_id = OneTimeKeyId::from_parts(
                OneTimeKeyAlgorithm::from(KEY_PACKAGE_ALGORITHM),
                name.as_str().into(),
            );
            let key = Raw::from_json(serde_json::value::to_raw_value(&published)?);
            made.push((key_id, key, fallback));
        }
        Ok(made)
    }

    /// Publish `count` fresh KeyPackages (and, if any, a fresh fallback).
    /// Returns how many one-time ones the server now holds.
    pub(crate) async fn upload_key_packages(&self, count: u64) -> Result<u64> {
        let mut request = upload_keys::v3::Request::new();
        if count > 0 {
            for (key_id, key, fallback) in self.make_key_packages(count, true).await? {
                let keys =
                    if fallback { &mut request.fallback_keys } else { &mut request.one_time_keys };
                keys.insert(key_id, key);
            }
        }
        let response = self.client.send(request).await.map_err(crate::Error::from)?;
        let held = response
            .one_time_key_counts
            .get(&OneTimeKeyAlgorithm::from(KEY_PACKAGE_ALGORITHM))
            .copied()
            .unwrap_or(UInt::MIN)
            .into();
        debug!(uploaded = count, held, "fermion: key packages on the server");
        Ok(held)
    }

    /// Test access: lose the bundles of every KeyPackage we published, as
    /// a device whose store was deleted has.
    #[cfg(any(test, feature = "testing"))]
    pub async fn forget_key_packages_for_testing(&self) {
        self.with_loaded(|mls| Ok(mls.retire_key_packages(0))).await.unwrap();
        self.with_loaded(|mls| Ok(assert!(mls.key_packages.is_empty()))).await.unwrap();
    }

    /// Sign `message` with the key we make shared leaves with, as
    /// `{user: {"ed25519:*": sig}}`.
    async fn sign_as_leaf(
        &self,
        message: &str,
    ) -> Result<BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceKeyId, String>>> {
        use openmls_traits::signatures::Signer as _;
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let signature = self
            .with_loaded(|held| {
                held.signer.sign(message.as_bytes()).map_err(|e| mls(format!("{e:?}")))
            })
            .await?;
        let key_id = DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, super::SHARED.into());
        Ok([(
            me,
            [(key_id, Base64::<ruma::serde::base64::Standard>::new(signature).encode())].into(),
        )]
        .into())
    }

    /// Sign `message` with our device key, as `{user: {"ed25519:DEVICE":
    /// sig}}`.
    pub(crate) async fn sign(
        &self,
        message: &str,
    ) -> Result<BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceKeyId, String>>> {
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(crate::Error::NoOlmMachine)?;
        let signatures = olm.sign(message).await.map_err(crate::Error::from)?;
        // Only the device's own signature: the master key's is of no use to
        // a verifier that only has the device list.
        let device_key_id = DeviceKeyId::from_parts(
            DeviceKeyAlgorithm::Ed25519,
            self.client.device_id().ok_or(crate::Error::AuthenticationRequired)?,
        );
        let mut map: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceKeyId, String>> =
            serde_json::from_value(serde_json::to_value(&signatures)?)?;
        for signatures in map.values_mut() {
            signatures.retain(|key_id, _| *key_id == device_key_id);
        }
        Ok(map)
    }

    /// Claim and verify a KeyPackage of each of `devices`. Devices that have
    /// none on the server, or whose package fails to verify, are left out
    /// (and logged); the caller tries again another time.
    pub(crate) async fn claim_key_packages(
        &self,
        devices: &[super::Adding],
    ) -> Result<Vec<(super::Adding, KeyPackage)>> {
        let claimed = self.claim_published(devices, false).await?;
        Ok(claimed.into_iter().map(|(device, package, _)| (device, package)).collect())
    }

    /// [`Self::claim_key_packages`], with the mailbox each package was
    /// published with.
    pub(crate) async fn claim_published(
        &self,
        devices: &[super::Adding],
        as_nobody_only: bool,
    ) -> Result<Vec<(super::Adding, KeyPackage, Option<serde_json::Value>)>> {
        if devices.is_empty() {
            return Ok(Vec::new());
        }
        let mut wanted: BTreeMap<OwnedUserId, BTreeMap<_, _>> = BTreeMap::new();
        for device in devices {
            wanted.entry(device.user_id().to_owned()).or_default().insert(
                device.device_id().to_owned(),
                OneTimeKeyAlgorithm::from(KEY_PACKAGE_ALGORITHM),
            );
        }
        // As nobody where the server lets us: a claim by our account says
        // who we are about to invite.
        let body = serde_json::json!({ "one_time_keys": wanted });
        let one_time_keys: BTreeMap<OwnedUserId, claim_keys::v3::OneTimeKeys> =
            match self.ask_as_nobody("claim", body).await {
                Some(mut answer) => serde_json::from_value(answer["one_time_keys"].take())?,
                None if as_nobody_only => {
                    return Err(crate::photon::axion::not_by_name(
                        "the server would not give a KeyPackage to nobody",
                    ));
                }
                None => {
                    self.client
                        .send(claim_keys::v3::Request::new(wanted))
                        .await
                        .map_err(crate::Error::from)?
                        .one_time_keys
                }
            };
        let mut claimed = Vec::new();
        for device in devices {
            let found = one_time_keys
                .get(device.user_id())
                .and_then(|devices| devices.get(device.device_id()))
                .and_then(|keys| keys.values().next())
                .cloned();
            let found = match found {
                None if device.device().is_none() && !as_nobody_only => {
                    self.claim_from_a_device(device).await?
                }
                found => found,
            };
            let Some(raw) = &found else {
                warn!(user = %device.user_id(), device = %device.device_id(), "fermion: no key package to claim");
                continue;
            };
            match self.verify_key_package(device, raw).await {
                Ok((package, mailbox)) => claimed.push((device.clone(), package, mailbox)),
                Err(error) => {
                    warn!(user = %device.user_id(), device = %device.device_id(), ?error, "fermion: claimed key package refused");
                }
            }
        }
        Ok(claimed)
    }

    /// One leaf per user, on a homeserver that does not answer a claim
    /// for device `*`: each of the user's devices published the leaf's
    /// packages under its own name, so ask each of them. Only cross-signed
    /// devices: the package is checked against the master key either way.
    ///
    /// A session nobody uses any more may still be listed, with packages
    /// of a line the user's leaf has left (they recovered since, with
    /// nobody to ask): an invite sealed to one of those is opened by
    /// nobody. So every device is asked and the package of the latest
    /// recovery is taken, and of those the one made last: a device in use
    /// keeps its packages fresh, and a line's later key has later ones.
    // ponytail: a guess between lines of one recovery (a user whose
    // devices never joined one device group); nothing an inviter is shown
    // says which line they read. A device
    /// may also publish packages we cannot use (an older build on another
    /// ciphersuite, say): the last refused package is returned only if
    /// none will do.
    async fn claim_from_a_device(&self, adding: &super::Adding) -> Result<Option<Raw<OneTimeKey>>> {
        let user = adding.user_id();
        let mut refused = None;
        let mut best: Option<((u64, u64), Raw<OneTimeKey>)> = None;
        let devices = self.client.encryption().get_user_devices(user).await?;
        debug!(%user, listed = devices.devices().count(), "hadron: claiming a key package from a device by name");
        for device in devices.devices().filter(|d| d.is_cross_signed_by_owner()) {
            let wanted = BTreeMap::from([(
                user.to_owned(),
                BTreeMap::from([(
                    device.device_id().to_owned(),
                    OneTimeKeyAlgorithm::from(KEY_PACKAGE_ALGORITHM),
                )]),
            )]);
            let mut answer = self
                .client
                .send(claim_keys::v3::Request::new(wanted))
                .await
                .map_err(crate::Error::from)?
                .one_time_keys;
            let found = answer
                .remove(user)
                .and_then(|mut devices| devices.remove(device.device_id()))
                .and_then(|keys| keys.into_values().next());
            if let Some(found) = found {
                match self.verify_key_package(adding, &found).await {
                    Ok((package, _)) => {
                        let leaf = package.leaf_node().credential().serialized_content();
                        let rank = (super::rank_of(leaf).0, package.life_time().not_before());
                        debug!(device = %device.device_id(), ?rank, "hadron: a device's key package");
                        if best.as_ref().is_none_or(|(held, _)| rank > *held) {
                            best = Some((rank, found));
                        }
                    }
                    Err(_) => refused = Some(found),
                }
            }
        }
        Ok(best.map(|(_, found)| found).or(refused))
    }

    /// Check a claimed package is signed by `device` and that its leaf's
    /// identity names the device and carries its signature over the leaf's
    /// MLS key (what every receiver of the Add will check too).
    async fn verify_key_package(
        &self,
        adding: &super::Adding,
        raw: &Raw<OneTimeKey>,
    ) -> Result<(KeyPackage, Option<serde_json::Value>)> {
        let published: PublishedKeyPackage = raw.deserialize_as_unchecked()?;
        // A user's (one leaf per user): whichever device published it is
        // not ours to know, and the package's own signature, by a leaf
        // bound to their master key, is what vouches for it.
        if let Some(device) = adding.device() {
            let key_id = DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, device.device_id());
            let signature = published
                .signatures
                .get(device.user_id())
                .and_then(|s| s.get(&key_id))
                .ok_or_else(|| mls("no device signature"))?;
            let signature = Ed25519Signature::from_base64(signature).map_err(mls)?;
            device
                .ed25519_key()
                .ok_or_else(|| mls("device has no ed25519 key"))?
                .verify(published.signable()?.as_bytes(), &signature)
                .map_err(mls)?;
        }
        let package = self
            .with_mls(|provider, _, _| {
                KeyPackageIn::tls_deserialize_exact(published.key.as_bytes())
                    .map_err(mls)?
                    .validate(provider.crypto(), ProtocolVersion::Mls10)
                    .map_err(mls)
            })
            .await?;
        if package.ciphersuite() != CIPHERSUITE {
            return Err(mls("unsupported ciphersuite"));
        }
        let leaf = package.leaf_node();
        let key = leaf.signature_key().as_slice();
        // What comes with a shared leaf's package (where to write to its
        // owner, whether it is the last resort) is the leaf's to say.
        if adding.device().is_none() {
            let key_id = DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, super::SHARED.into());
            let signature = published
                .signatures
                .get(adding.user_id())
                .and_then(|s| s.get(&key_id))
                .and_then(|s| Base64::<ruma::serde::base64::Standard>::parse(s).ok())
                .ok_or_else(|| mls("no signature by the leaf"))?;
            let signed = published.signable()?;
            self.with_mls(|provider, _, _| {
                provider
                    .crypto()
                    .verify_signature(
                        CIPHERSUITE.signature_algorithm(),
                        signed.as_bytes(),
                        key,
                        signature.as_bytes(),
                    )
                    .map_err(|_| mls("what comes with the package is not signed by its leaf"))
            })
            .await?;
        }
        // One leaf per user: bound to the user's master key, not the device.
        let (named, device_id) = match adding.device() {
            Some(device) if !self.shared_leaf() => {
                let ed25519 =
                    device.ed25519_key().ok_or_else(|| mls("device has no ed25519 key"))?;
                (verify_identity(leaf.credential(), key, &ed25519), device.device_id())
            }
            _ => {
                let master = self
                    .master_key(adding.user_id())
                    .await?
                    .ok_or_else(|| mls("no master key to bind the leaf to"))?;
                (super::verify_shared(leaf.credential(), key, &master), super::SHARED.into())
            }
        };
        if named.as_ref().map(|(u, d)| (u.as_ref(), d.as_ref()))
            != Some((adding.user_id(), device_id))
        {
            return Err(mls("key package leaf is not bound to the device"));
        }
        Ok((package, published.mailbox))
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    // Some of these are for a leaf per device, which hadron has not.
    #![cfg_attr(feature = "experimental-hadron", allow(unused_imports, dead_code))]

    use std::sync::{Arc, Mutex};

    use matrix_sdk_test::async_test;
    use serde_json::json;
    use wiremock::{
        Mock, ResponseTemplate,
        matchers::{method, path_regex},
    };

    /// What an account keeps on its server by name is named for the
    /// ciphersuite, so no build is handed another's.
    #[test]
    fn test_names_follow_the_ciphersuite() {
        let pq = cfg!(feature = "experimental-hadron-pq");
        for name in [
            super::KEY_PACKAGE_ALGORITHM,
            crate::photon::Photon::SUCCESSION_SECRET,
            crate::photon::Photon::DEVICES_SECRET,
            crate::photon::Photon::LEAF_SECRET,
        ] {
            assert_eq!(name.contains(".xwing"), pq, "{name}");
        }
    }

    use super::*;
    use crate::test_utils::{
        client::mock_matrix_session, logged_in_client_with_server, no_retry_test_client_with_server,
    };

    // A leaf per device and Olm: what photon and fermion do without hadron.
    #[cfg(not(feature = "experimental-hadron"))]
    #[async_test]
    async fn test_packages_are_signed_by_the_device_and_claimed_only_when_valid() {
        // Bob publishes: the upload carries WANTED signed packages and a
        // last-resort fallback.
        let (bob, bob_server) = no_retry_test_client_with_server().await;
        let mut session = mock_matrix_session();
        session.meta.user_id = ruma::owned_user_id!("@bob:localhost");
        session.meta.device_id = ruma::owned_device_id!("BOBDEVICE");
        bob.matrix_auth()
            .restore_session(session, crate::store::RoomLoadSettings::default())
            .await
            .unwrap();
        let uploads: Arc<Mutex<Vec<serde_json::Value>>> = Default::default();
        let seen = uploads.clone();
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/upload"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = request.body_json().unwrap();
                let count = body["one_time_keys"].as_object().map_or(0, |o| o.len());
                let held = seen.lock().unwrap().iter().fold(count, |n, b: &serde_json::Value| {
                    n + b["one_time_keys"].as_object().map_or(0, |o| o.len())
                });
                seen.lock().unwrap().push(body);
                ResponseTemplate::new(200)
                    .set_body_json(json!({"one_time_key_counts": {KEY_PACKAGE_ALGORITHM: held}}))
            })
            .mount(&bob_server)
            .await;
        bob.photon().top_up_key_packages().await.unwrap();
        bob.photon().top_up_key_packages().await.unwrap();
        let uploads = uploads.lock().unwrap().clone();
        // An empty count query, the top-up, then only a count query.
        assert_eq!(uploads.len(), 3);
        let otks = uploads[1]["one_time_keys"].as_object().unwrap();
        assert_eq!(otks.len(), WANTED as usize);
        assert!(otks.keys().all(|k| k.starts_with(&format!("{KEY_PACKAGE_ALGORITHM}:"))));
        let fallbacks = uploads[1]["fallback_keys"].as_object().unwrap();
        assert_eq!(fallbacks.len(), 1);
        assert_eq!(fallbacks.values().next().unwrap()["fallback"], json!(true));
        assert!(uploads[2].get("one_time_keys").is_none_or(|o| o.as_object().unwrap().is_empty()));
        let (key_id, package) = otks.iter().next().unwrap();
        let bob_id = bob.user_id().unwrap();
        let signed_by: Vec<_> =
            package["signatures"][bob_id.as_str()].as_object().unwrap().keys().cloned().collect();
        assert_eq!(signed_by, [format!("ed25519:{}", bob.device_id().unwrap())]);

        // Every published bundle is tracked; a new fallback starts the old
        // one's grace period, and with none it goes at once, one-time
        // packages and the new fallback staying.
        let tracked = bob.photon().key_packages_for_testing().await;
        assert_eq!(tracked.len(), WANTED as usize + 1);
        let old_fallback = tracked.iter().find(|p| p.fallback).unwrap().id.clone();
        assert!(bob.photon().key_package_held_for_testing(&old_fallback).await);
        bob.photon().set_key_package_grace_ms(0);
        bob.photon().upload_key_packages(1).await.unwrap();
        let tracked = bob.photon().key_packages_for_testing().await;
        assert_eq!(tracked.len(), WANTED as usize + 2);
        assert!(!bob.photon().key_package_held_for_testing(&old_fallback).await);
        for package in &tracked {
            assert!(bob.photon().key_package_held_for_testing(&package.id).await);
        }

        // Alice learns bob's device from the server, then claims.
        let (alice, alice_server) = logged_in_client_with_server().await;
        alice.photon().set_require_cross_signed_devices(false);
        let device_keys = bob.encryption().get_own_device().await.unwrap().unwrap();
        let device_keys = serde_json::to_value(device_keys.as_device_keys()).unwrap();
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "device_keys": {bob_id: {bob.device_id().unwrap(): device_keys}}
            })))
            .mount(&alice_server)
            .await;
        let served: Arc<Mutex<serde_json::Value>> = Arc::new(Mutex::new(package.clone()));
        let serving = served.clone();
        let (bob_id, bob_device, key_id) =
            (bob_id.to_owned(), bob.device_id().unwrap().to_owned(), key_id.clone());
        Mock::given(method("POST"))
            .and(path_regex("/_matrix/client/.*/keys/claim"))
            .respond_with(move |_: &wiremock::Request| {
                ResponseTemplate::new(200).set_body_json(json!({
                    "one_time_keys": {&bob_id: {&bob_device: {&key_id: serving.lock().unwrap().clone()}}}
                }))
            })
            .mount(&alice_server)
            .await;
        let devices = alice.photon().devices(&[bob.user_id().unwrap().to_owned()]).await.unwrap();
        let devices: Vec<_> =
            devices.into_iter().map(crate::photon::fermion::Adding::Device).collect();
        assert_eq!(devices.len(), 1);
        let claimed = alice.photon().claim_key_packages(&devices).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(
            super::super::device_of(claimed[0].1.leaf_node().credential()),
            Some((bob.user_id().unwrap().to_owned(), bob.device_id().unwrap().to_owned()))
        );

        // A package the server swapped for one of its own is refused: the
        // signature no longer matches bob's device key.
        let (mallory, _) = logged_in_client_with_server().await;
        let forged = mallory
            .photon()
            .with_mls(|provider, signer, _| {
                let credential = CredentialWithKey {
                    credential: BasicCredential::new(super::super::identity(
                        bob.user_id().unwrap(),
                        bob.device_id().unwrap(),
                        signer.public(),
                        BTreeMap::new(),
                        None,
                    ))
                    .into(),
                    signature_key: signer.public().into(),
                };
                let bundle = KeyPackage::builder()
                    .leaf_node_capabilities(crate::photon::fermion::capabilities(false))
                    .build(CIPHERSUITE, provider, signer, credential)
                    .map_err(mls)?;
                bundle.key_package().tls_serialize_detached().map_err(mls)
            })
            .await
            .unwrap();
        let mut swapped = package.clone();
        swapped["key"] = json!(Base64::<ruma::serde::base64::Standard>::new(forged.clone()));
        *served.lock().unwrap() = swapped;
        assert!(alice.photon().claim_key_packages(&devices).await.unwrap().is_empty());

        // Even re-signed as a one-time key by bob's device, the package is
        // refused: its leaf's identity carries no signature of bob's over
        // mallory's MLS key.
        let mut resigned = PublishedKeyPackage {
            key: Base64::new(forged),
            signatures: BTreeMap::new(),
            fallback: false,
            mailbox: None,
        };
        resigned.signatures = bob.photon().sign(&resigned.signable().unwrap()).await.unwrap();
        *served.lock().unwrap() = serde_json::to_value(&resigned).unwrap();
        assert!(alice.photon().claim_key_packages(&devices).await.unwrap().is_empty());

        // A change of the leaf's key cuts every package before it short
        // (the grace period here is nothing).
        assert!(!bob.photon().key_packages_for_testing().await.is_empty());
        bob.photon().with_loaded(|mls| Ok(mls.retire_key_packages(0))).await.unwrap();
        assert!(bob.photon().key_packages_for_testing().await.is_empty());
    }
}
