//! Member keys (a reduced form of MSC4430): a room member is identified by
//! a key, not by an address.
//!
//! Inside the DAG every `sender`, member `state_key` and power-level entry
//! is a *member id*. For a user with a cross-signing identity it is
//! `@<unpadded urlsafe base64 master key>:key.invalid` (ruma requires a
//! domain, and `.invalid` is reserved by RFC 2606; the MSC's form has no
//! domain). A user without a cross-signing identity is identified by their
//! mxid, so member keys extend the id space rather than replace it.
//!
//! Addresses are kept in member event content as `locators`. They are used
//! only at the edges: to find a member's devices and route to-device
//! messages to them (the *crypto user* is the user id under which the crypto
//! layer tracks devices), and to give the base store and the UI a readable
//! id ([`aliases`]). An mxid-shaped member id is its own locator.
//!
//! A member's events are signed by a *signing key* which the member's own
//! member event delegates ([`Delegation`]). The creator's delegation is
//! also in the create event, since no member event precedes that. The
//! chain is: the master key (which the member id encodes) signs the
//! self-signing key, which signs the signing key. The master key never
//! signs an event, and a device can only write if it holds the
//! self-signing key. With `experimental-fermion`, where a user's devices
//! share one MLS leaf, the delegation is instead made by the leaf's key
//! (`docs/hadron/VIRTUAL_CLIENTS.md`).

use std::{collections::BTreeMap, sync::Arc};

use ruma::{OwnedUserId, UserId, events::room::member::MembershipState};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tracing::debug;
use vodozemac::{Ed25519PublicKey, Ed25519SecretKey, Ed25519Signature};

use super::{Result, dag::RoomDag, event::Pdu};

/// The domain of a member id. Reserved by RFC 2606: never a server.
pub const MEMBER_KEY_DOMAIN: &str = "key.invalid";

/// Member content: the account the member key belongs to.
pub const ACCOUNT_KEY: &str = "account_key";
/// Member content: where the member can be reached.
pub const LOCATORS: &str = "locators";

/// Member and create content: the sender's [`Delegation`].
pub const SIGNING: &str = "signing";
/// Invite content: the identity (JSON) of the invited user's shared MLS
/// leaf, as the inviter knows it from another room they share. The user's
/// first leaf in this room, and the delegation in their first member event,
/// must be this leaf or one that may succeed it
/// (`docs/hadron/INVARIANTS.md` G6, E7).
pub const INVITED_LEAF: &str = "io.element.hadron.leaf";

/// The shared leaf that a member event names for its member: the leaf in
/// the delegation of a member event the member wrote themselves, or the
/// leaf an invite of them names ([`INVITED_LEAF`]). Any other member event
/// names none; in particular a kick or ban that copies the member's
/// delegation does not.
pub fn leaf_in(pdu: &Pdu) -> Option<String> {
    if pdu.wire.state_key.as_deref() == Some(pdu.wire.sender.as_str()) {
        return delegating_leaf(pdu.wire.content.get());
    }
    let content: Value = serde_json::from_str(pdu.wire.content.get()).ok()?;
    (content.get("membership")?.as_str()? == "invite")
        .then(|| Some(content.get(INVITED_LEAF)?.as_str()?.to_owned()))?
}

/// The line of the shared leaf that a member event names ([`leaf_in`]), by
/// its first key.
pub(crate) fn line_in(pdu: &Pdu) -> Option<String> {
    #[cfg(feature = "experimental-fermion")]
    {
        leaf_in(pdu).and_then(|leaf| super::fermion::line_of(&leaf))
    }
    #[cfg(not(feature = "experimental-fermion"))]
    {
        let _ = pdu;
        None
    }
}

/// Whether `invite` may replace `prior`, the member event currently in its
/// slot. If `prior` names a leaf, an invite must name that leaf or one that
/// may succeed it, so that a second invite cannot name the user by a leaf
/// they have moved on from. A member event that is not an invite always
/// passes.
pub fn invite_keeps(prior: &Pdu, invite: &Pdu) -> bool {
    let is_invite = serde_json::from_str::<Value>(invite.wire.content.get())
        .is_ok_and(|content| content["membership"] == "invite");
    if !is_invite {
        return true;
    }
    match (leaf_in(prior), leaf_in(invite)) {
        (None, _) => true,
        (Some(_), None) => false,
        #[cfg(feature = "experimental-fermion")]
        (Some(old), Some(new)) => super::fermion::leaf_follows(&old, &new),
        #[cfg(not(feature = "experimental-fermion"))]
        (Some(_), Some(_)) => false,
    }
}

/// The leaf that `member`'s member event in the current state names (see
/// [`leaf_in`]).
pub fn named_leaf(dag: &mut RoomDag, member: &UserId) -> Result<Option<String>> {
    let state = dag.current_state()?;
    let Some(id) = state.get(&("m.room.member".to_owned(), member.to_string())) else {
        return Ok(None);
    };
    Ok(dag.get(id)?.and_then(|pdu| leaf_in(&pdu)))
}

/// The leaves named by the member events of `state` (see [`leaf_in`]),
/// keyed by the crypto users each member is reachable as. A user has
/// several entries if several members claim its address.
pub fn named_leaves_in(
    dag: &mut RoomDag,
    state: &super::dag::StateMap,
) -> Result<BTreeMap<OwnedUserId, Vec<String>>> {
    let ids: Vec<_> = state
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.room.member")
        .map(|(_, id)| id.clone())
        .collect();
    let mut named: BTreeMap<OwnedUserId, Vec<String>> = BTreeMap::new();
    for pdu in dag.get_all(ids.iter())? {
        let (Some(leaf), Some(member)) = (
            leaf_in(&pdu),
            pdu.wire.state_key.as_deref().and_then(|key| OwnedUserId::try_from(key).ok()),
        ) else {
            continue;
        };
        let users =
            if is_member_key(&member) { locators_in(pdu.wire.content.get()) } else { vec![member] };
        for user in users {
            named.entry(user).or_default().push(leaf.clone());
        }
    }
    Ok(named)
}

/// A member's signing key, and the chain from their member id to it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Delegation {
    /// The signing key (unpadded base64 ed25519).
    pub key: String,
    /// The member's cross-signing self-signing key as published, with the
    /// master key's signature over it. The member id encodes the master
    /// key. `null` when `leaf` is set.
    pub self_signing_key: Value,
    /// The signature over `label|member|key`, made by the self-signing key
    /// or, when `leaf` is set, by the leaf's key.
    pub signature: String,
    /// Set where the member's devices share an MLS leaf: that leaf's
    /// identity (JSON), which takes the place of `self_signing_key` in the
    /// chain. Because the leaf's key makes `signature`, the member's
    /// signing key changes whenever the leaf's key does, and a device that
    /// was logged out cannot go on writing as the member
    /// (`docs/hadron/INVARIANTS.md` E3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf: Option<String>,
}

/// The message that is signed to delegate `key` as `member`'s signing key.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn signing_message(member: &UserId, key: &str) -> String {
    format!("{SIGNING_LABEL}|{member}|{key}")
}

/// The shared leaf (its identity, JSON) by which `content` (member or
/// create content) delegates a signing key, if it delegates by a leaf.
fn delegating_leaf(content: &str) -> Option<String> {
    let content: Value = serde_json::from_str(content).ok()?;
    serde_json::from_value::<Delegation>(content.get(SIGNING)?.clone()).ok()?.leaf
}

/// Whether a member whose current delegation is in `old` may next use the
/// delegation in `new`. Both are content that delegates: member or create
/// content, or the [`Delegation`] an event carries, wrapped as content. If
/// `old` delegates by the self-signing key, anything may follow. If `old`
/// delegates by a shared leaf, or is an invite naming one, `new` must
/// delegate by that leaf or one that may succeed it. This does not check
/// that either delegation chains to the member (see [`delegated_key`]).
pub fn follows(old: &str, new: &str) -> bool {
    // An invite delegates nothing, but may name the leaf the inviter knew
    // the user by. The delegation the user joins with must follow from it.
    let invited = || {
        let content: Value = serde_json::from_str(old).ok()?;
        Some(content.get(INVITED_LEAF)?.as_str()?.to_owned())
    };
    match (delegating_leaf(old).or_else(invited), delegating_leaf(new)) {
        (None, _) => true,
        (Some(_), None) => false,
        #[cfg(feature = "experimental-fermion")]
        (Some(old), Some(new)) => super::fermion::leaf_follows(&old, &new),
        #[cfg(not(feature = "experimental-fermion"))]
        (Some(_), Some(_)) => false,
    }
}

/// Whether the member's shared leaf moved on between member content `old`
/// and `new`: both delegate by a shared leaf, and `new`'s leaf may succeed
/// `old`'s but not the reverse.
pub fn moved_on(old: &str, new: &str) -> bool {
    #[cfg(feature = "experimental-fermion")]
    {
        matches!((delegating_leaf(old), delegating_leaf(new)), (Some(old), Some(new))
            if super::fermion::leaf_follows(&old, &new) && !super::fermion::leaf_follows(&new, &old))
    }
    #[cfg(not(feature = "experimental-fermion"))]
    {
        let _ = (old, new);
        false
    }
}

const SIGNING_LABEL: &str = "photon.signing_key";
/// The label under which the key of a user's shared MLS leaf is certified
/// (`docs/hadron/VIRTUAL_CLIENTS.md`).
#[cfg(feature = "experimental-fermion")]
const LEAF_LABEL: &str = "hadron.leaf_key";

/// A key derived from the self-signing key's seed (base64) and `label`,
/// with the self-signing key's delegation of it to `user`.
fn derive(
    label: &str,
    user: &UserId,
    seed: &str,
    self_signing_key: Value,
) -> Option<([u8; 32], Delegation)> {
    let self_signing = Ed25519SecretKey::from_base64(seed).ok()?;
    let derived: [u8; 32] = Sha256::new()
        .chain_update(label.as_bytes())
        .chain_update(*self_signing.to_bytes())
        .finalize()
        .into();
    let public = Ed25519SecretKey::from_slice(&derived).public_key().to_base64();
    Some((derived, certify(label, user, &self_signing, self_signing_key, public)))
}

/// A delegation of the key `public` to `user` under `label`, signed by
/// `self_signing`.
fn certify(
    label: &str,
    user: &UserId,
    self_signing: &Ed25519SecretKey,
    self_signing_key: Value,
    public: String,
) -> Delegation {
    let signature = self_signing.sign(format!("{label}|{user}|{public}").as_bytes()).to_base64();
    Delegation { key: public, self_signing_key, signature, leaf: None }
}

/// The key that `delegation` gives `user` under `label`, if the chain from
/// `master` verifies: `master` signed the self-signing key in the
/// delegation, and that key signed `label|user|key`.
fn chained(
    label: &str,
    user: &UserId,
    master: &Ed25519PublicKey,
    delegation: Delegation,
) -> Option<Ed25519PublicKey> {
    let Value::Object(mut ssk) = delegation.self_signing_key else { return None };
    let signatures = ssk.remove("signatures")?;
    ssk.remove("unsigned");
    if !ssk.get("usage")?.as_array()?.iter().any(|u| u == "self_signing") {
        return None;
    }
    let self_signing =
        Ed25519PublicKey::from_base64(ssk.get("keys")?.as_object()?.values().next()?.as_str()?)
            .ok()?;
    let signed =
        ruma::CanonicalJsonValue::Object(ruma::canonical_json::try_from_json_map(ssk).ok()?)
            .to_string();
    signatures
        .as_object()?
        .values()
        .filter_map(Value::as_object)
        .flat_map(|by_key| by_key.values())
        .filter_map(|s| Ed25519Signature::from_base64(s.as_str()?).ok())
        .any(|s| master.verify(signed.as_bytes(), &s).is_ok())
        .then_some(())?;

    let signature = Ed25519Signature::from_base64(&delegation.signature).ok()?;
    let message = format!("{label}|{user}|{}", delegation.key);
    self_signing.verify(message.as_bytes(), &signature).ok()?;
    Ed25519PublicKey::from_base64(&delegation.key).ok()
}

/// The certificate binding `key`, the key of `user`'s shared MLS leaf, to
/// their master key: the self-signing key's signature over it, made from
/// the self-signing seed (base64) by a device that holds it. `recovery`
/// identifies the line of leaf keys that `key` starts: the time (in
/// milliseconds) a recovery started it, or 0 for the user's original line.
/// The self-signing key certifies only the original line; a line that
/// replaces another is certified by the succession key
/// ([`succession_cert`]).
#[cfg(feature = "experimental-fermion")]
pub(crate) fn leaf_cert(
    user: &UserId,
    seed: &str,
    self_signing_key: Value,
    key: &Ed25519PublicKey,
    recovery: u64,
) -> Option<Delegation> {
    let self_signing = Ed25519SecretKey::from_base64(seed).ok()?;
    let label = format!("{LEAF_LABEL}|{recovery}");
    Some(certify(&label, user, &self_signing, self_signing_key, key.to_base64()))
}

/// The label under which the key of a device's own MLS leaf is certified.
#[cfg(feature = "experimental-fermion")]
const DEVICE_LEAF_LABEL: &str = "hadron.device_leaf";

/// The certificate binding `key`, the key of the MLS leaf of `user`'s
/// `device`, to their master key, as [`leaf_cert`] does a shared leaf's.
/// With it a leaf is checked against the master key a room names its user
/// by, whatever identity a homeserver serves for them.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn device_leaf_cert(
    user: &UserId,
    device: &ruma::DeviceId,
    seed: &str,
    self_signing_key: Value,
    key: &Ed25519PublicKey,
) -> Option<Delegation> {
    let self_signing = Ed25519SecretKey::from_base64(seed).ok()?;
    let label = format!("{DEVICE_LEAF_LABEL}|{device}");
    Some(certify(&label, user, &self_signing, self_signing_key, key.to_base64()))
}

/// The leaf key [`device_leaf_cert`] certifies for `user`'s `device`, if
/// the chain from `master` verifies.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn device_leaf_key_of(
    user: &UserId,
    device: &ruma::DeviceId,
    master: &Ed25519PublicKey,
    delegation: Delegation,
) -> Option<Ed25519PublicKey> {
    chained(&format!("{DEVICE_LEAF_LABEL}|{device}"), user, master, delegation)
}

#[cfg(feature = "experimental-fermion")]
const SUCCESSION_LABEL: &str = "hadron.succession_key";

/// The public form of a user's *succession key*: the only key that may
/// certify a new line of leaf keys to replace the line their shared leaf
/// is on (`docs/hadron/VIRTUAL_CLIENTS.md` §4). Its private half is kept
/// in secret storage and on no device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessionKey {
    /// The key (unpadded base64 ed25519).
    pub key: String,
    /// The user's master key's signature over `label|user|key|seal`.
    pub signature: String,
    /// An HPKE public key (base64) whose private key is derived from the
    /// succession key's seed. The user's devices encrypt the key of their
    /// saved rooms to it, so that a new login holding the succession key
    /// can open them when no other device is reachable.
    #[serde(default)]
    pub seal: String,
}

/// A succession key as secret storage holds it.
#[cfg(feature = "experimental-fermion")]
#[derive(Serialize, Deserialize)]
struct SuccessionSecret {
    seed: String,
    signature: String,
    seal: String,
}

/// Create a succession key for `user` and return it in the form kept in
/// secret storage. The key is signed with the master key, from its seed
/// (base64). `seal_of` derives the HPKE public key ([`SuccessionKey::seal`])
/// from the new key's seed.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn new_succession_secret(
    user: &UserId,
    master_seed: &str,
    seal_of: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Option<String> {
    let master = Ed25519SecretKey::from_base64(master_seed).ok()?;
    let key = Ed25519SecretKey::new();
    let public = key.public_key().to_base64();
    let seal =
        ruma::serde::Base64::<ruma::serde::base64::Standard>::new(seal_of(&*key.to_bytes())?)
            .encode();
    let signed = format!("{SUCCESSION_LABEL}|{user}|{public}|{seal}");
    let signature = master.sign(signed.as_bytes()).to_base64();
    serde_json::to_string(&SuccessionSecret { seed: key.to_base64(), signature, seal }).ok()
}

/// The seed of the succession key in `secret`. The private key for
/// [`SuccessionKey::seal`] is derived from it.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn succession_seed(secret: &str) -> Option<Vec<u8>> {
    let secret: SuccessionSecret = serde_json::from_str(secret).ok()?;
    Some(Ed25519SecretKey::from_base64(&secret.seed).ok()?.to_bytes().to_vec())
}

/// The certificate, signed by the succession key in `secret` (from secret
/// storage), for `key` as the first key of `user`'s line of leaf keys that
/// began at `recovery`, together with the succession key's public form.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn succession_cert(
    user: &UserId,
    secret: &str,
    key: &Ed25519PublicKey,
    recovery: u64,
) -> Option<(Delegation, SuccessionKey)> {
    let secret: SuccessionSecret = serde_json::from_str(secret).ok()?;
    let signer = Ed25519SecretKey::from_base64(&secret.seed).ok()?;
    let by = SuccessionKey {
        key: signer.public_key().to_base64(),
        signature: secret.signature,
        seal: secret.seal,
    };
    let label = format!("{LEAF_LABEL}|{recovery}");
    Some((certify(&label, user, &signer, Value::Null, key.to_base64()), by))
}

/// The succession key's signature (base64) over `message`.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn succession_sign(secret: &str, message: &str) -> Option<String> {
    let secret: SuccessionSecret = serde_json::from_str(secret).ok()?;
    let signer = Ed25519SecretKey::from_base64(&secret.seed).ok()?;
    Some(signer.sign(message.as_bytes()).to_base64())
}

/// The public form of the succession key in `secret`.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn succession_public(secret: &str) -> Option<SuccessionKey> {
    let secret: SuccessionSecret = serde_json::from_str(secret).ok()?;
    let key = Ed25519SecretKey::from_base64(&secret.seed).ok()?.public_key().to_base64();
    Some(SuccessionKey { key, signature: secret.signature, seal: secret.seal })
}

/// The message a shared leaf's key signs to hand the leaf on to the key
/// `next`: [`leaf_link`], extended with `pin` if given. A pinned link also
/// names the succession key, which from then on is the only key that may
/// replace the line.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn leaf_link_pinning(
    user: &UserId,
    recovery: u64,
    generation: u32,
    next: &str,
    pin: Option<&SuccessionKey>,
) -> String {
    let link = leaf_link(user, recovery, generation, next);
    match pin {
        Some(pin) => format!("{link}|pin|{}|{}", pin.key, pin.seal),
        None => link,
    }
}

/// The succession key `by` as a public key, if `master` signed it as
/// `user`'s.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn succession_key_of(
    user: &UserId,
    master: &Ed25519PublicKey,
    by: &SuccessionKey,
) -> Option<Ed25519PublicKey> {
    let signed = format!("{SUCCESSION_LABEL}|{user}|{}|{}", by.key, by.seal);
    verifies(master, &signed, &by.signature).then_some(())?;
    Ed25519PublicKey::from_base64(&by.key).ok()
}

/// The leaf key that `delegation` certifies as the first key of `user`'s
/// line that began at `recovery`, if it is signed by their succession key
/// `by` and `master` signed that.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn succeeded_key_of(
    user: &UserId,
    master: &Ed25519PublicKey,
    delegation: &Delegation,
    by: &SuccessionKey,
    recovery: u64,
) -> Option<Ed25519PublicKey> {
    let signer = succession_key_of(user, master, by)?;
    let signed = format!("{LEAF_LABEL}|{recovery}|{user}|{}", delegation.key);
    verifies(&signer, &signed, &delegation.signature).then_some(())?;
    Ed25519PublicKey::from_base64(&delegation.key).ok()
}

/// The message a shared leaf's key signs to hand the leaf on to the key
/// `next`, which is the `generation`th key after the first key of the line
/// that began at `recovery`.
#[cfg(feature = "experimental-fermion")]
pub(crate) fn leaf_link(user: &UserId, recovery: u64, generation: u32, next: &str) -> String {
    format!("hadron.leaf_link|{user}|{recovery}|{generation}|{next}")
}

/// The leaf key that `delegation` certifies as the first key of `user`'s
/// line that began at `recovery`, if the chain from `master` through the
/// self-signing key verifies (see [`leaf_cert`]).
#[cfg(feature = "experimental-fermion")]
pub(crate) fn leaf_key_of(
    user: &UserId,
    master: &Ed25519PublicKey,
    delegation: Delegation,
    recovery: u64,
) -> Option<Ed25519PublicKey> {
    chained(&format!("{LEAF_LABEL}|{recovery}"), user, master, delegation)
}

/// The signing key that `content` (the member's own member event, or the
/// create event of a room they made) delegates to `member`, if the chain
/// from the master key in the member id verifies. `None` for an mxid.
pub fn delegated_key(member: &UserId, content: &str) -> Option<Ed25519PublicKey> {
    let master = key_of_member(member)?;
    let content: Value = serde_json::from_str(content).ok()?;
    let delegation: Delegation = serde_json::from_value(content.get(SIGNING)?.clone()).ok()?;
    if let Some(leaf) = &delegation.leaf {
        #[cfg(feature = "experimental-fermion")]
        return super::fermion::leaf_delegated(member, &master, leaf, &delegation);
        // A delegation by a shared leaf cannot be verified without fermion.
        #[cfg(not(feature = "experimental-fermion"))]
        {
            let _ = leaf;
            return None;
        }
    }

    chained(SIGNING_LABEL, member, &master, delegation)
}

/// Whether `signature` (base64) is `key`'s over `message`.
pub fn verifies(key: &Ed25519PublicKey, message: &str, signature: &str) -> bool {
    Ed25519Signature::from_base64(signature)
        .is_ok_and(|s| key.verify(message.as_bytes(), &s).is_ok())
}

/// Our signing key and the delegation that goes with it.
#[allow(missing_debug_implementations)]
pub struct Signer {
    key: Ed25519SecretKey,
    delegation: Delegation,
}

impl Signer {
    /// From the self-signing key's seed (base64) and its published form.
    /// The signing key is derived from the seed, so every device of the
    /// user that holds the seed signs with the same key.
    // Shortcut: one signing key per account; a salt in the delegation
    // (per room, or to rotate) changes nothing for verifiers.
    pub fn new(member: &UserId, seed: &str, self_signing_key: Value) -> Option<Self> {
        let (derived, delegation) = derive(SIGNING_LABEL, member, seed, self_signing_key)?;
        Some(Self { key: Ed25519SecretKey::from_slice(&derived), delegation })
    }

    /// From a signing key (its 32 secret bytes) and a delegation already
    /// made for it.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) fn with(key: &[u8; 32], delegation: Delegation) -> Self {
        Self { key: Ed25519SecretKey::from_slice(key), delegation }
    }

    /// Our delegation. An event other than our member event carries it
    /// when our member event delegates a different key (see
    /// `PduWire::sealed_carrying`).
    pub(crate) fn delegation(&self) -> &Delegation {
        &self.delegation
    }

    /// Sign `message`, as base64.
    pub fn sign(&self, message: &str) -> String {
        self.key.sign(message.as_bytes()).to_base64()
    }

    /// `content` with our delegation added under [`SIGNING`].
    pub fn delegate(
        &self,
        content: &serde_json::value::RawValue,
    ) -> serde_json::Result<Box<serde_json::value::RawValue>> {
        let mut content: Map<String, Value> = serde_json::from_str(content.get())?;
        content.insert(SIGNING.into(), serde_json::to_value(&self.delegation)?);
        serde_json::value::to_raw_value(&content)
    }
}

/// Where a member can be reached, in one host's address space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locator {
    /// The address space: `matrix`, `xmpp`, ...
    pub scheme: String,
    /// The address in that scheme.
    pub id: String,
}

impl Locator {
    /// An mxid.
    pub fn matrix(user: &UserId) -> Self {
        Self { scheme: "matrix".into(), id: user.to_string() }
    }

    /// The JID of a Matrix-shaped id, as the XMPP transport maps it.
    pub fn xmpp(user: &UserId) -> Self {
        Self { scheme: "xmpp".into(), id: format!("{}@{}", user.localpart(), user.server_name()) }
    }

    /// The user id under which the crypto layer tracks this address's
    /// devices, if the scheme is one we know.
    pub fn crypto_user(&self) -> Option<OwnedUserId> {
        match self.scheme.as_str() {
            "matrix" => OwnedUserId::try_from(self.id.as_str()).ok(),
            "xmpp" => {
                let (local, domain) = self.id.split_once('@')?;
                OwnedUserId::try_from(format!("@{local}:{domain}")).ok()
            }
            _ => None,
        }
    }
}

/// The member id of a cross-signing master key (unpadded standard base64,
/// as the key is published).
pub fn member_id_for_key(master_key_b64: &str) -> OwnedUserId {
    let urlsafe: String = master_key_b64
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    OwnedUserId::try_from(format!("@{urlsafe}:{MEMBER_KEY_DOMAIN}"))
        .expect("base64url is a valid historical localpart")
}

/// The master key a member id stands for, if it is a member key.
pub fn key_of_member(member: &UserId) -> Option<Ed25519PublicKey> {
    let standard = member.localpart().replace('-', "+").replace('_', "/");
    is_member_key(member).then(|| Ed25519PublicKey::from_base64(&standard).ok()).flatten()
}

/// Whether an id is a member key rather than an address.
pub fn is_member_key(user: &UserId) -> bool {
    user.server_name().as_str() == MEMBER_KEY_DOMAIN
}

/// The crypto users a member event's content says its member is reachable
/// as; empty when the content names none.
pub fn locators_in(content: &str) -> Vec<OwnedUserId> {
    let Ok(value) = serde_json::from_str::<Value>(content) else { return Vec::new() };
    let Some(locators) = value.get(LOCATORS).and_then(Value::as_array) else { return Vec::new() };
    locators
        .iter()
        .filter_map(|l| serde_json::from_value::<Locator>(l.clone()).ok())
        .filter_map(|l| l.crypto_user())
        .collect()
}

/// The crypto users of `member` in the room: its locators, or itself when
/// it is an address. Empty for a member key the room's state does not know.
pub fn locators_of(dag: &mut RoomDag, member: &UserId) -> Result<Vec<OwnedUserId>> {
    if !is_member_key(member) {
        return Ok(vec![member.to_owned()]);
    }
    let state = dag.current_state()?;
    let Some(id) = state.get(&("m.room.member".to_owned(), member.to_string())) else {
        return Ok(Vec::new());
    };
    let Some(pdu) = dag.get(id)? else { return Ok(Vec::new()) };
    Ok(locators_in(pdu.wire.content.get()))
}

/// The identity fields (`account_key`, `locators`) of `member`'s current
/// member event, to copy into the member event that replaces it. A kick or
/// ban written by someone else must still carry the member's locators, or
/// nobody could alias or reach the member afterwards.
pub fn identity_fields(dag: &mut RoomDag, member: &UserId) -> Result<Map<String, Value>> {
    let mut fields = Map::new();
    if !is_member_key(member) {
        return Ok(fields);
    }
    let state = dag.current_state()?;
    let Some(id) = state.get(&("m.room.member".to_owned(), member.to_string())) else {
        return Ok(fields);
    };
    let Some(pdu) = dag.get(id)? else { return Ok(fields) };
    let content: Value = serde_json::from_str(pdu.wire.content.get())?;
    for key in [ACCOUNT_KEY, LOCATORS] {
        if let Some(value) = content.get(key) {
            fields.insert(key.to_owned(), value.clone());
        }
    }
    Ok(fields)
}

/// Whether `user` is one of `member`'s addresses in the room.
pub fn reaches(dag: &mut RoomDag, member: &UserId, user: &UserId) -> Result<bool> {
    Ok(member == user || locators_of(dag, member)?.iter().any(|u| u == user))
}

/// The member id the room knows an address by: a member whose state key is
/// the address, or whose locators include it.
pub fn member_of(dag: &mut RoomDag, user: &UserId) -> Result<Option<OwnedUserId>> {
    let state = dag.current_state()?;
    if state.contains_key(&("m.room.member".to_owned(), user.to_string())) {
        return Ok(Some(user.to_owned()));
    }
    for (member, locators) in member_locators(dag)?.iter() {
        if locators.iter().any(|u| u == user) {
            return Ok(Some(member.clone()));
        }
    }
    Ok(None)
}

/// Each member id of a room with its crypto users (see
/// [`member_locators`]).
pub type MemberLocators = Vec<(OwnedUserId, Vec<OwnedUserId>)>;

/// Every member in the current state (whatever its membership) with its
/// crypto users. Cached on the DAG per state.
pub fn member_locators(dag: &mut RoomDag) -> Result<Arc<MemberLocators>> {
    let state = dag.current_state()?;
    if let Some((of, locators)) = &dag.locators
        && Arc::ptr_eq(of, &state)
    {
        return Ok(locators.clone());
    }
    let ids: Vec<_> = state
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.room.member")
        .map(|(_, id)| id.clone())
        .collect();
    let mut out = Vec::new();
    for pdu in dag.get_all(ids.iter())? {
        let Some(state_key) = &pdu.wire.state_key else { continue };
        let Ok(member) = OwnedUserId::try_from(state_key.as_str()) else { continue };
        let locators = if is_member_key(&member) {
            locators_in(pdu.wire.content.get())
        } else {
            vec![member.clone()]
        };
        out.push((member, locators));
    }
    let out = Arc::new(out);
    dag.locators = Some((state, out.clone()));
    Ok(out)
}

/// Members with one of `memberships`, as crypto users, deduplicated.
pub fn member_users(
    dag: &mut RoomDag,
    memberships: &[MembershipState],
) -> Result<Vec<OwnedUserId>> {
    let state = dag.current_state()?;
    member_users_in(dag, &state, memberships)
}

/// [`member_users`], in `state` instead of the current one.
pub fn member_users_in(
    dag: &mut RoomDag,
    state: &super::dag::StateMap,
    memberships: &[MembershipState],
) -> Result<Vec<OwnedUserId>> {
    let ids: Vec<_> = state
        .iter()
        .filter(|((event_type, _), _)| event_type == "m.room.member")
        .map(|(_, id)| id.clone())
        .collect();
    let mut users: Vec<OwnedUserId> = Vec::new();
    for pdu in dag.get_all(ids.iter())? {
        let Some(state_key) = &pdu.wire.state_key else { continue };
        let Ok(member) = OwnedUserId::try_from(state_key.as_str()) else { continue };
        let content: Value = serde_json::from_str(pdu.wire.content.get())?;
        let membership = content
            .get("membership")
            .and_then(Value::as_str)
            .map(MembershipState::from)
            .unwrap_or(MembershipState::Leave);
        if !memberships.contains(&membership) {
            continue;
        }
        let locators =
            if is_member_key(&member) { locators_in(pdu.wire.content.get()) } else { vec![member] };
        if locators.is_empty() {
            debug!(?state_key, "photon: member key with no locators");
        }
        for user in locators {
            if !users.contains(&user) {
                users.push(user);
            }
        }
    }
    users.sort();
    Ok(users)
}

/// The alias under which the base store and the UI see each member key:
/// its first locator. Mxid-shaped member ids need no alias and have no
/// entry.
///
/// An address is the alias of one member only. A user who reset their
/// identity is in the room under two keys (the old one, which left or
/// was removed, and the new one): aliased alike, their two member events
/// took the same state key, and the room showed whichever was applied
/// last (a user who had just joined saw themselves removed). The member
/// most in the room has the address ([`one_per_address`]); the others are
/// shown by their member ids.
// ponytail: by membership alone, so a member who claims another's address
// and is joined is shown under it while the other is not; the locators are
// checked against cross-signing where devices are found, not here. Prefer
// the key the crypto store holds for the address if this is to be relied on.
pub fn aliases(dag: &mut RoomDag) -> Result<BTreeMap<String, String>> {
    let state = dag.current_state()?;
    let mut claims = Vec::new();
    for (member, locators) in member_locators(dag)?.iter().filter(|(m, _)| is_member_key(m)) {
        let Some(alias) = locators.first() else { continue };
        let membership = match state.get(&("m.room.member".to_owned(), member.to_string())) {
            Some(id) => dag.get(id)?.and_then(|pdu| super::membership_of(&pdu.wire.content)),
            None => None,
        };
        claims.push((member.to_string(), alias.to_string(), membership));
    }
    Ok(one_per_address(claims))
}

/// Of the members (id, alias, membership) that claim one alias, the one
/// most in the room: joined, else invited, else the rest; the lowest id of
/// equals.
fn one_per_address(
    mut claims: Vec<(String, String, Option<MembershipState>)>,
) -> BTreeMap<String, String> {
    let rank = |membership: &Option<MembershipState>| match membership {
        Some(MembershipState::Join) => 0,
        Some(MembershipState::Invite) => 1,
        _ => 2,
    };
    claims.sort_by(|a, b| (rank(&a.2), &a.0).cmp(&(rank(&b.2), &b.0)));
    let mut taken = std::collections::BTreeSet::new();
    claims
        .into_iter()
        .filter(|(_, alias, _)| taken.insert(alias.clone()))
        .map(|(member, alias, _)| (member, alias))
        .collect()
}

/// The `unsigned` field that holds the original values of the fields
/// [`alias_event`] changed. The event cache keeps the aliased form of an
/// event, and the DAG store rebuilds the original event (and so its id)
/// from this.
pub const CANONICAL: &str = "photon_canonical";

/// Rewrite one event's member ids to their aliases, in place: `sender`, a
/// member event's `state_key`, and the `users` of power levels. The
/// originals of whatever changed go under `unsigned.photon_canonical`.
pub fn alias_event(event: &mut Value, aliases: &BTreeMap<String, String>) {
    if aliases.is_empty() {
        return;
    }
    let Some(object) = event.as_object_mut() else { return };
    let mut canonical = Map::new();
    let swap = |v: &mut Value| -> Option<Value> {
        let alias = v.as_str().and_then(|s| aliases.get(s))?;
        Some(std::mem::replace(v, Value::String(alias.clone())))
    };
    if let Some(original) = object.get_mut("sender").and_then(swap) {
        canonical.insert("sender".into(), original);
    }
    let event_type = object.get("type").and_then(Value::as_str).unwrap_or_default().to_owned();
    if event_type == "m.room.member"
        && let Some(original) = object.get_mut("state_key").and_then(swap)
    {
        canonical.insert("state_key".into(), original);
    }
    if event_type == "m.room.power_levels"
        && let Some(content) = object.get("content")
        && content
            .get("users")
            .and_then(Value::as_object)
            .is_some_and(|u| u.keys().any(|k| aliases.contains_key(k)))
    {
        canonical.insert("content".into(), content.clone());
        let users = object["content"]["users"].as_object_mut().expect("checked");
        let renamed: Map<String, Value> = std::mem::take(users)
            .into_iter()
            .map(|(k, v)| (aliases.get(&k).cloned().unwrap_or(k), v))
            .collect();
        *users = renamed;
    }
    if !canonical.is_empty() {
        let unsigned = object.entry("unsigned").or_insert_with(|| Value::Object(Map::new()));
        if let Some(unsigned) = unsigned.as_object_mut() {
            unsigned.insert(CANONICAL.into(), Value::Object(canonical));
        }
    }
}

/// Whether power-levels `content` lists any of `members` in `users`.
pub fn levels_name<'a>(content: &str, mut members: impl Iterator<Item = &'a str>) -> bool {
    let Ok(content) = serde_json::from_str::<Value>(content) else { return false };
    let Some(users) = content.get("users").and_then(Value::as_object) else { return false };
    members.any(|member| users.contains_key(member))
}

/// The original values of the fields of an aliased event, see
/// [`CANONICAL`]. A field is `None` if [`alias_event`] left it unchanged.
#[derive(Debug, Default, Deserialize)]
pub struct Canonical {
    /// The original `sender`.
    pub sender: Option<OwnedUserId>,
    /// The original `state_key` of a member event.
    pub state_key: Option<String>,
    /// The original `content` of a power-levels event.
    pub content: Option<Box<serde_json::value::RawValue>>,
}

/// Member content for `membership`, with `account_key` and `locators` if
/// given.
pub fn member_content(
    membership: MembershipState,
    account_key: Option<&str>,
    locators: &[Locator],
) -> Value {
    let mut content = Map::new();
    content.insert("membership".into(), Value::String(membership.to_string()));
    if let Some(key) = account_key {
        content.insert(ACCOUNT_KEY.into(), Value::String(key.to_owned()));
    }
    if !locators.is_empty() {
        content.insert(LOCATORS.into(), serde_json::to_value(locators).expect("serializes"));
    }
    Value::Object(content)
}

#[cfg(test)]
pub(crate) mod tests {
    use ruma::user_id;
    use serde_json::json;

    use super::*;

    #[test]
    fn test_an_address_is_the_alias_of_the_member_most_in_the_room() {
        use ruma::events::room::member::MembershipState::{Invite, Join, Leave};
        let claims = |old, new| {
            vec![
                ("@old:key.invalid".to_owned(), "@a:x".to_owned(), old),
                ("@new:key.invalid".to_owned(), "@a:x".to_owned(), new),
                ("@b:key.invalid".to_owned(), "@b:x".to_owned(), Some(Leave)),
            ]
        };
        let aliases = super::one_per_address(claims(Some(Leave), Some(Join)));
        assert_eq!(aliases.get("@new:key.invalid").map(String::as_str), Some("@a:x"));
        assert!(!aliases.contains_key("@old:key.invalid"));
        // Alone at its address, a member who left keeps it.
        assert_eq!(aliases.get("@b:key.invalid").map(String::as_str), Some("@b:x"));
        let aliases = super::one_per_address(claims(Some(Invite), Some(Leave)));
        assert!(
            aliases.contains_key("@old:key.invalid") && !aliases.contains_key("@new:key.invalid")
        );
    }

    #[test]
    fn member_id_is_urlsafe_and_reserved() {
        let id = member_id_for_key("l8Hft5qXKn1vfHrg3p4+W8gELQVo8N13JkluMfmn2sQ=");
        assert_eq!(id.as_str(), "@l8Hft5qXKn1vfHrg3p4-W8gELQVo8N13JkluMfmn2sQ:key.invalid");
        assert!(is_member_key(&id));
        assert!(!is_member_key(user_id!("@alice:example.org")));
    }

    #[test]
    fn locators_map_to_crypto_users() {
        assert_eq!(
            Locator::xmpp(user_id!("@alice:xmpp.localhost")),
            Locator { scheme: "xmpp".into(), id: "alice@xmpp.localhost".into() }
        );
        let content = json!({
            "membership": "join",
            "locators": [
                {"scheme": "xmpp", "id": "alice@xmpp.localhost"},
                {"scheme": "matrix", "id": "@alice:example.org"},
                {"scheme": "mailto", "id": "alice@example.org"}
            ]
        });
        assert_eq!(
            locators_in(&content.to_string()),
            vec![
                user_id!("@alice:xmpp.localhost").to_owned(),
                user_id!("@alice:example.org").to_owned()
            ]
        );
    }

    #[test]
    fn alias_event_rewrites_ids() {
        let key = "@abc:key.invalid";
        let aliases = BTreeMap::from([(key.to_owned(), "@alice:example.org".to_owned())]);
        let mut member =
            json!({"type": "m.room.member", "sender": key, "state_key": key, "content": {}});
        alias_event(&mut member, &aliases);
        assert_eq!(member["sender"], "@alice:example.org");
        assert_eq!(member["state_key"], "@alice:example.org");
        assert_eq!(member["unsigned"][CANONICAL]["sender"], key);
        assert_eq!(member["unsigned"][CANONICAL]["state_key"], key);
        let mut levels = json!({"type": "m.room.power_levels", "sender": key, "state_key": "", "content": {"users": {key: 100}}});
        alias_event(&mut levels, &aliases);
        assert_eq!(levels["state_key"], "");
        assert_eq!(levels["content"]["users"]["@alice:example.org"], 100);
        assert_eq!(levels["unsigned"][CANONICAL]["content"]["users"][key], 100);
        let mut plain =
            json!({"type": "m.room.message", "sender": "@bob:example.org", "content": {}});
        alias_event(&mut plain, &aliases);
        assert!(plain.get("unsigned").is_none());
    }

    #[test]
    fn levels_name_the_members_they_list() {
        let levels = r#"{"users": {"@abc:key.invalid": 50}}"#;
        assert!(levels_name(levels, ["@x:key.invalid", "@abc:key.invalid"].into_iter()));
        assert!(!levels_name(levels, ["@x:key.invalid"].into_iter()));
        assert!(!levels_name("{}", ["@abc:key.invalid"].into_iter()));
    }

    /// A member id (master key) with a signer for it, as a device holding
    /// the self-signing key would build.
    pub(crate) fn signer(seed: u8) -> (OwnedUserId, Signer) {
        let master = Ed25519SecretKey::from_slice(&[seed; 32]);
        let self_signing = Ed25519SecretKey::from_slice(&[seed.wrapping_add(1); 32]);
        let ssk_public = self_signing.public_key().to_base64();
        let mut published = json!({
            "user_id": "@alice:example.org",
            "usage": ["self_signing"],
            "keys": {format!("ed25519:{ssk_public}"): ssk_public},
        });
        let Value::Object(object) = published.clone() else { unreachable!() };
        let canonical = ruma::CanonicalJsonValue::Object(
            ruma::canonical_json::try_from_json_map(object).unwrap(),
        );
        let signature = master.sign(canonical.to_string().as_bytes()).to_base64();
        published["signatures"] = json!({"@alice:example.org": {"ed25519:m": signature}});
        let member = member_id_for_key(&master.public_key().to_base64());
        let signer = Signer::new(&member, &self_signing.to_base64(), published).unwrap();
        (member, signer)
    }

    /// The member of [`signer`] with a shared leaf whose key has been
    /// handed on `generation` + 1 times from its certified first key (the
    /// first hand-on pins the succession key): the signer that a device
    /// holding the resulting leaf key builds.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) fn leaf_signer(seed: u8, generation: u8) -> (OwnedUserId, Signer) {
        let (member, by_seed) = signer(seed);
        let user = ruma::user_id!("@alice:example.org");
        let self_signing = Ed25519SecretKey::from_slice(&[seed.wrapping_add(1); 32]);
        let leaf = |n: u8| Ed25519SecretKey::from_slice(&[seed.wrapping_add(100 + n); 32]);
        let published = by_seed.delegation.self_signing_key.clone();
        let root = leaf(0).public_key();
        let cert = leaf_cert(user, &self_signing.to_base64(), published, &root, 0).unwrap();
        // A shared leaf always has a succession key: the first link of its
        // chain pins one.
        let pin = {
            let key = Ed25519SecretKey::from_slice(&[seed.wrapping_add(50); 32]).public_key();
            let key = key.to_base64();
            let signed = format!("{SUCCESSION_LABEL}|{user}|{key}|");
            let master = Ed25519SecretKey::from_slice(&[seed; 32]);
            let signature = master.sign(signed.as_bytes()).to_base64();
            SuccessionKey { key, signature, seal: String::new() }
        };
        let generation = generation + 1;
        let chain: Vec<Value> = (1..=generation)
            .map(|n| {
                let next = leaf(n).public_key().to_base64();
                let pin = (n == 1).then_some(&pin);
                let signed = leaf_link_pinning(user, 0, n.into(), &next, pin);
                let signature = leaf(n - 1).sign(signed.as_bytes()).to_base64();
                json!({"key": next, "signature": signature, "pin": pin})
            })
            .collect();
        let key = leaf(generation);
        let identity = json!({
            "user_id": user,
            "device_id": "*",
            "key": key.public_key().to_base64(),
            "cert": cert,
            "generation": generation,
            "recovery": 0,
            "chain": chain,
        });
        let secret = [seed.wrapping_add(200 + generation); 32];
        let public = Ed25519SecretKey::from_slice(&secret).public_key().to_base64();
        let delegation = Delegation {
            signature: key.sign(signing_message(&member, &public).as_bytes()).to_base64(),
            key: public,
            self_signing_key: Value::Null,
            leaf: Some(identity.to_string()),
        };
        (member, Signer::with(&secret, delegation))
    }

    #[test]
    fn a_delegation_chains_to_the_member_id_only() {
        let (mallory, _) = signer(7);
        let (alice, signer) = signer(1);
        let content = serde_json::value::to_raw_value(&json!({"membership": "join"})).unwrap();
        let content = signer.delegate(&content).unwrap();
        let key = delegated_key(&alice, content.get()).expect("chain holds");
        assert!(verifies(&key, "$event", &signer.sign("$event")));
        assert!(!verifies(&key, "$other", &signer.sign("$event")));
        // Alice's delegation delegates nothing to another member id.
        assert!(delegated_key(&mallory, content.get()).is_none());
        // Nor is a different signing key accepted under her chain.
        let mut swapped: Value = serde_json::from_str(content.get()).unwrap();
        swapped[SIGNING]["key"] = Ed25519SecretKey::new().public_key().to_base64().into();
        assert!(delegated_key(&alice, &swapped.to_string()).is_none());
        assert!(delegated_key(&alice, r#"{"membership":"join"}"#).is_none());
    }
}

impl super::Photon {
    /// The base64 of our cross-signing master key, if we have an identity.
    pub(crate) async fn account_key(&self) -> Result<Option<String>> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let identity =
            self.client.encryption().get_user_identity(me).await.map_err(crate::Error::from)?;
        Ok(identity.and_then(|i| i.master_key().get_first_key().map(|k| k.to_base64())))
    }

    /// The signer for `sender`'s events in `room_id` (`None` for a room
    /// about to be created). Returns `None` if `sender` is an mxid, whose
    /// events are not signed.
    pub(crate) async fn signer(
        &self,
        room_id: Option<&ruma::RoomId>,
        sender: &UserId,
    ) -> Result<Option<Signer>> {
        if !is_member_key(sender) {
            return Ok(None);
        }
        // Where our devices share a leaf, the leaf's key delegates the
        // signing key.
        // (A room its transport carries has no leaf.)
        let carried = match room_id {
            Some(room_id) => self.carried(room_id).await,
            None => false,
        };
        #[cfg(feature = "experimental-fermion")]
        if !carried && let Some(signer) = self.leaf_signer(room_id, sender).await? {
            return Ok(Some(signer));
        }
        let _ = (room_id, carried);
        self.self_signing_signer(sender).await
    }

    /// The signer for `sender`'s events whose delegation is made by the
    /// self-signing key. Fails if this device does not hold that key.
    pub(crate) async fn self_signing_signer(&self, sender: &UserId) -> Result<Option<Signer>> {
        if !is_member_key(sender) {
            return Ok(None);
        }
        self.self_signing()
            .await?
            .and_then(|(seed, published)| Signer::new(sender, &seed, published))
            .map(Some)
            .ok_or_else(|| {
                super::Error::NotAuthorized(
                    "this device does not hold the self-signing key: verify or recover it".into(),
                )
            })
    }

    /// Our self-signing key, if this device holds it: its seed (base64)
    /// and its published form.
    pub(crate) async fn self_signing(&self) -> Result<Option<(String, Value)>> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        let olm = self.client.olm_machine().await;
        let olm = olm.as_ref().ok_or(crate::Error::AuthenticationRequired)?;
        let seed = olm
            .export_cross_signing_keys()
            .await
            .map_err(crate::Error::from)?
            .and_then(|keys| keys.self_signing_key.clone());
        let published = olm
            .get_identity(me, None)
            .await
            .map_err(crate::Error::from)?
            .and_then(|i| i.own())
            .map(|own| serde_json::to_value(own.self_signing_key().as_ref()))
            .transpose()?;
        Ok(seed.zip(published))
    }

    /// `user`'s cross-signing master key, if we know their identity.
    pub(crate) async fn master_key(&self, user: &UserId) -> Result<Option<Ed25519PublicKey>> {
        let identity =
            self.client.encryption().get_user_identity(user).await.map_err(crate::Error::from)?;
        Ok(identity.and_then(|i| i.master_key().get_first_key()))
    }

    /// The master key that `user`'s leaf in `room_id` must chain to: the
    /// one encoded in the member id whose locators include `user` in the
    /// room's state, rather than whatever their homeserver currently
    /// serves for the address. The homeserver's answer is used only where
    /// the room's state does not settle it: if no member key claims the
    /// address (the user joined without an identity, or we do not hold the
    /// room yet) it is taken as it is, and if several claim it, it is
    /// accepted only if it is one of them.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn master_in(
        &self,
        room_id: &ruma::RoomId,
        user: &UserId,
    ) -> Result<Option<Ed25519PublicKey>> {
        let keys = self.masters_named(room_id, user).await?;
        if let [key] = keys[..] {
            return Ok(Some(key));
        }
        let served = self.master_key(user).await?;
        Ok(served.filter(|key| keys.is_empty() || keys.contains(key)))
    }

    /// The master keys of the members whose locators include `user` in the
    /// room's state: nothing of a homeserver's.
    #[cfg(feature = "experimental-fermion")]
    pub(crate) async fn masters_named(
        &self,
        room_id: &ruma::RoomId,
        user: &UserId,
    ) -> Result<Vec<Ed25519PublicKey>> {
        Ok(self
            .with_dag(room_id, |dag| {
                Ok(member_locators(dag)?
                    .iter()
                    .filter(|(_, locators)| locators.iter().any(|u| u == user))
                    .filter_map(|(member, _)| key_of_member(member))
                    .collect::<Vec<_>>())
            })
            .await?
            .unwrap_or_default())
    }

    /// Our member id: that of our master key, or our mxid if we have no
    /// cross-signing identity.
    pub async fn member_id(&self) -> Result<OwnedUserId> {
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?;
        Ok(match self.account_key().await? {
            Some(key) => member_id_for_key(&key),
            None => me.to_owned(),
        })
    }

    /// The id we are a member of the room under: whichever of our member id
    /// and our mxid has a member event (the member id first), else our
    /// member id. An invite addressed to our mxid (by someone who could
    /// not see our identity) is therefore joined under that mxid.
    pub(crate) async fn my_member_in(&self, room_id: &ruma::RoomId) -> Result<OwnedUserId> {
        let member = self.member_id().await?;
        let me = self.client.user_id().ok_or(crate::Error::AuthenticationRequired)?.to_owned();
        let known = self
            .with_dag(room_id, |dag| {
                let state = dag.current_state()?;
                Ok([&member, &me]
                    .into_iter()
                    .find(|id| state.contains_key(&("m.room.member".to_owned(), id.to_string())))
                    .cloned())
            })
            .await?
            .flatten();
        Ok(known.unwrap_or(member))
    }

    /// Another user's member id: that of their master key if we can fetch
    /// their identity, else their mxid.
    pub(crate) async fn member_id_for(&self, user: &UserId) -> Result<OwnedUserId> {
        if is_member_key(user) {
            return Ok(user.to_owned());
        }
        #[cfg(feature = "experimental-fermion")]
        let held = self.keys_held(user).await;
        #[cfg(not(feature = "experimental-fermion"))]
        let held = false;
        if !held {
            self.query_keys(&[user.to_owned()], false).await?;
        }
        Ok(match self.master_key(user).await? {
            Some(key) => member_id_for_key(&key.to_base64()),
            None => user.to_owned(),
        })
    }

    /// The member id the room knows an address by, else the address.
    pub(crate) async fn member_in(
        &self,
        room_id: &ruma::RoomId,
        user: &UserId,
    ) -> Result<OwnedUserId> {
        Ok(self
            .with_dag(room_id, |dag| member_of(dag, user))
            .await?
            .flatten()
            .unwrap_or_else(|| user.to_owned()))
    }

    /// Where we can be reached: our mxid, since to-device messages are the
    /// only transport this crate implements.
    pub(crate) fn my_locators(&self) -> Vec<Locator> {
        self.client.user_id().map(Locator::matrix).into_iter().collect()
    }

    /// Our own member content for `membership`.
    pub(crate) async fn my_member_content(&self, membership: MembershipState) -> Result<Value> {
        let key = self.account_key().await?;
        #[allow(unused_mut)]
        let mut content = member_content(membership, key.as_deref(), &self.my_locators());
        #[cfg(feature = "experimental-portable")]
        if let Some(transport) = self.portable()
            && let Some(name) = transport.display_name().await
        {
            content["displayname"] = name.into();
        }
        Ok(content)
    }
}
