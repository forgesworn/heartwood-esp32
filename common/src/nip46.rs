// common/src/nip46.rs
//
// NIP-46 JSON-RPC types and NIP-01 event ID computation.
//
// This module is only compiled when the `nip46` feature is enabled.
// All types derive Serialize/Deserialize directly since serde is guaranteed
// available when this module is compiled.
#[allow(unused_imports)]
use alloc::{format, string::{String, ToString}, vec, vec::Vec};

use core::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::hex::{hex_decode, hex_encode};

// ---------------------------------------------------------------------------
// NIP-46 request / response types
// ---------------------------------------------------------------------------

/// An optional Heartwood-specific context attached to a NIP-46 request.
/// Allows the remote signer to select a child key by purpose and index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HeartwoodContext {
    /// Human-readable purpose label (e.g. "identity", "payments").
    pub purpose: String,
    /// Derivation index within the purpose branch (defaults to 0).
    #[serde(default)]
    pub index: u32,
}

/// A NIP-46 JSON-RPC request from the remote client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Nip46Request {
    /// Request correlation ID — echoed back in the response.
    pub id: String,
    /// Method name, e.g. `"sign_event"`, `"get_public_key"`.
    pub method: String,
    /// Method parameters (method-specific JSON values). NIP-46 specifies an
    /// array: any other value, `null` included, is refused, and the client
    /// is answered with `INVALID_REQUEST_ERROR` for its id
    /// (`recover_request_id`). A missing field reads as no parameters.
    #[serde(default)]
    pub params: Vec<Value>,
    /// Optional Heartwood extension context.
    pub heartwood: Option<HeartwoodContext>,
    /// Relay author injected by legacy bridges that cannot use the encrypted
    /// frame header. Modern encrypted transports supply this out of band.
    #[serde(rename = "_client_pubkey", default, skip_serializing_if = "Option::is_none")]
    pub legacy_client_pubkey: Option<String>,
}

/// A NIP-46 JSON-RPC response sent back to the client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Nip46Response {
    /// Correlation ID from the originating request.
    pub id: String,
    /// Successful result payload (present when no error).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    /// Error string (present when the request failed). NIP-46 requires a plain string, not an object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// All supported NIP-46 methods (standard + heartwood extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nip46Method {
    // Standard NIP-46
    Connect,
    Ping,
    GetPublicKey,
    SignEvent,
    Nip44Encrypt,
    Nip44Decrypt,
    Nip04Encrypt,
    Nip04Decrypt,
    /// Harmless compatibility no-op used by clients such as Coracle during
    /// connection setup. Heartwood does not mutate its relay configuration.
    SwitchRelays,
    // Heartwood extensions
    HeartwoodDerive,
    HeartwoodDerivePersona,
    HeartwoodRemovePersona,
    HeartwoodRenamePersona,
    HeartwoodSwitch,
    HeartwoodListIdentities,
    HeartwoodRecover,
    HeartwoodCreateProof,
    HeartwoodVerifyProof,
    /// Extension discovery: which methods this signer actually serves.
    HeartwoodCapabilities,
    // Bearer-note locker (relay path; see note_cmd.rs and the note-locker
    // goal doc). Export/spent/discard/send/rename are pinned always-button.
    HeartwoodNoteList,
    HeartwoodNoteNew,
    HeartwoodNoteNewPair,
    HeartwoodNoteConfirm,
    HeartwoodNoteDiscard,
    HeartwoodNoteExport,
    HeartwoodNoteImport,
    HeartwoodNoteSpent,
    HeartwoodNoteSend,
    /// Relabel a note the locker holds (#96). It touches a LIVE note and a
    /// label is what a wallet's list shows, so it is gated like the other
    /// mutating commands; the cable has had it since the locker landed.
    HeartwoodNoteRename,
    HeartwoodNoteTrust,
    HeartwoodNoteTrusted,
    /// LUD-26: one of the served identity's watch-only shares at a mint
    /// (`cx1`), and a key note a wallet found by scanning a share.
    /// Neither discloses a note, so neither is pinned to the button.
    HeartwoodNoteAddress,
    HeartwoodNoteClaim,
    /// LUD-26's address proof: a signature by one of the served identity's
    /// shares (or a legacy branch on file) agreeing to register, move or
    /// unregister a lightning-address name at a mint. It is what lets a mint move or clear where the name
    /// pays, so it is pinned to the button like the mutating set.
    HeartwoodNoteAddressProof,
    /// Mint a connection slot for another wallet, from a wallet already
    /// bound. Gated by a hold; answers with a one-time bunker URI.
    HeartwoodPairWallet,
    /// Provision the root-derived Vennel rendezvous child directly to one
    /// device key. This is intentionally neither a generic derivation nor a
    /// generic secret export operation.
    HeartwoodProvisionRendezvous,
    /// The one-hold setup of an owner pairing (one-hold pairing spec 4.1):
    /// resolve or derive the named personas, grant the phone `act_as`, and
    /// add the owner mark. Always its own FULL ACCESS card and a 5 s hold,
    /// whatever the slot lists ([`Self::always_shows_own_card`]).
    HeartwoodApproveBundle,
    /// Whether the caller's own pairing carries the owner mark, and its
    /// signing style (spec 4.1). Answered before the tier check, no card.
    HeartwoodOwnerStatus,
    /// Narrow the caller's own owner pairing to Extra careful (spec 4.6).
    /// Never widens, so it is answered before the tier check, no card.
    HeartwoodOwnerNarrow,
    /// Site links made by the Heartwood, with a hold (signet-plans
    /// 2026-11-14 design): an owner pairing asks for a site's sign-in link,
    /// checks it, or removes it. Handled by the relay loop ahead of every
    /// tier, never by the dispatcher ([`Self::is_site_link`]).
    HeartwoodLinkCreate,
    HeartwoodLinkStatus,
    HeartwoodLinkRevoke,
    // Unknown method
    Unknown(String),
}

impl Nip46Method {
    pub fn from_str(s: &str) -> Self {
        match s {
            "connect" => Self::Connect,
            "ping" => Self::Ping,
            "get_public_key" => Self::GetPublicKey,
            // Both spellings are the same operation and MUST resolve to the
            // same variant: permissions, approval tier, the OLED prompt and the
            // audit entry are all keyed off this, and a compact reply is not a
            // reason to take any of them differently. The name is consulted once
            // more, only to choose how the answer is serialised.
            "sign_event" | "sign_event_compact" => Self::SignEvent,
            "nip44_encrypt" => Self::Nip44Encrypt,
            "nip44_decrypt" => Self::Nip44Decrypt,
            "nip04_encrypt" => Self::Nip04Encrypt,
            "nip04_decrypt" => Self::Nip04Decrypt,
            "switch_relays" => Self::SwitchRelays,
            "heartwood_derive" => Self::HeartwoodDerive,
            "heartwood_derive_persona" => Self::HeartwoodDerivePersona,
            "heartwood_remove_persona" => Self::HeartwoodRemovePersona,
            "heartwood_rename_persona" => Self::HeartwoodRenamePersona,
            "heartwood_switch" => Self::HeartwoodSwitch,
            "heartwood_list_identities" => Self::HeartwoodListIdentities,
            "heartwood_recover" => Self::HeartwoodRecover,
            "heartwood_create_proof" => Self::HeartwoodCreateProof,
            "heartwood_verify_proof" => Self::HeartwoodVerifyProof,
            "heartwood_capabilities" => Self::HeartwoodCapabilities,
            "heartwood_note_list" => Self::HeartwoodNoteList,
            "heartwood_note_new" => Self::HeartwoodNoteNew,
            "heartwood_note_new_pair" => Self::HeartwoodNoteNewPair,
            "heartwood_note_confirm" => Self::HeartwoodNoteConfirm,
            "heartwood_note_discard" => Self::HeartwoodNoteDiscard,
            "heartwood_note_export" => Self::HeartwoodNoteExport,
            "heartwood_note_import" => Self::HeartwoodNoteImport,
            "heartwood_note_spent" => Self::HeartwoodNoteSpent,
            "heartwood_note_send" => Self::HeartwoodNoteSend,
            "heartwood_note_rename" => Self::HeartwoodNoteRename,
            "heartwood_note_trust" => Self::HeartwoodNoteTrust,
            "heartwood_note_trusted" => Self::HeartwoodNoteTrusted,
            "heartwood_note_address" => Self::HeartwoodNoteAddress,
            "heartwood_note_claim" => Self::HeartwoodNoteClaim,
            "heartwood_note_address_proof" => Self::HeartwoodNoteAddressProof,
            "heartwood_pair_wallet" => Self::HeartwoodPairWallet,
            "heartwood_provision_rendezvous" => Self::HeartwoodProvisionRendezvous,
            "heartwood_approve_bundle" => Self::HeartwoodApproveBundle,
            "heartwood_owner_status" => Self::HeartwoodOwnerStatus,
            "heartwood_owner_narrow" => Self::HeartwoodOwnerNarrow,
            "heartwood_link_create" => Self::HeartwoodLinkCreate,
            "heartwood_link_status" => Self::HeartwoodLinkStatus,
            "heartwood_link_revoke" => Self::HeartwoodLinkRevoke,
            // `heartwood_owner_vault` (the owner mark) is deliberately NOT a
            // method: it is only ever a name in a slot's `allowed_methods`,
            // and a request naming it is an unknown method.
            other => Self::Unknown(other.to_string()),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Connect => "connect",
            Self::Ping => "ping",
            Self::GetPublicKey => "get_public_key",
            Self::SignEvent => "sign_event",
            Self::Nip44Encrypt => "nip44_encrypt",
            Self::Nip44Decrypt => "nip44_decrypt",
            Self::Nip04Encrypt => "nip04_encrypt",
            Self::Nip04Decrypt => "nip04_decrypt",
            Self::SwitchRelays => "switch_relays",
            Self::HeartwoodDerive => "heartwood_derive",
            Self::HeartwoodDerivePersona => "heartwood_derive_persona",
            Self::HeartwoodRemovePersona => "heartwood_remove_persona",
            Self::HeartwoodRenamePersona => "heartwood_rename_persona",
            Self::HeartwoodSwitch => "heartwood_switch",
            Self::HeartwoodListIdentities => "heartwood_list_identities",
            Self::HeartwoodRecover => "heartwood_recover",
            Self::HeartwoodCreateProof => "heartwood_create_proof",
            Self::HeartwoodVerifyProof => "heartwood_verify_proof",
            Self::HeartwoodCapabilities => "heartwood_capabilities",
            Self::HeartwoodNoteList => "heartwood_note_list",
            Self::HeartwoodNoteNew => "heartwood_note_new",
            Self::HeartwoodNoteNewPair => "heartwood_note_new_pair",
            Self::HeartwoodNoteConfirm => "heartwood_note_confirm",
            Self::HeartwoodNoteDiscard => "heartwood_note_discard",
            Self::HeartwoodNoteExport => "heartwood_note_export",
            Self::HeartwoodNoteImport => "heartwood_note_import",
            Self::HeartwoodNoteSpent => "heartwood_note_spent",
            Self::HeartwoodNoteSend => "heartwood_note_send",
            Self::HeartwoodNoteRename => "heartwood_note_rename",
            Self::HeartwoodNoteTrust => "heartwood_note_trust",
            Self::HeartwoodNoteTrusted => "heartwood_note_trusted",
            Self::HeartwoodNoteAddress => "heartwood_note_address",
            Self::HeartwoodNoteClaim => "heartwood_note_claim",
            Self::HeartwoodNoteAddressProof => "heartwood_note_address_proof",
            Self::HeartwoodPairWallet => "heartwood_pair_wallet",
            Self::HeartwoodProvisionRendezvous => "heartwood_provision_rendezvous",
            Self::HeartwoodApproveBundle => "heartwood_approve_bundle",
            Self::HeartwoodOwnerStatus => "heartwood_owner_status",
            Self::HeartwoodOwnerNarrow => "heartwood_owner_narrow",
            Self::HeartwoodLinkCreate => "heartwood_link_create",
            Self::HeartwoodLinkStatus => "heartwood_link_status",
            Self::HeartwoodLinkRevoke => "heartwood_link_revoke",
            Self::Unknown(s) => s.as_str(),
        }
    }

    /// Whether this method requires button approval regardless of policy.
    /// Registry mutation (remove/rename) sits in the same class as derivation:
    /// a slot policy can lift the tier to auto-approve, but an unbound remote
    /// client can never reach these, and a ButtonRequired tier really stops.
    pub fn always_requires_button(&self) -> bool {
        matches!(
            self,
            Self::HeartwoodDerive
                | Self::HeartwoodDerivePersona
                | Self::HeartwoodRemovePersona
                | Self::HeartwoodRenamePersona
                | Self::HeartwoodSwitch
                | Self::HeartwoodRecover
                | Self::HeartwoodCreateProof
                | Self::HeartwoodNoteExport
                | Self::HeartwoodNoteSpent
                | Self::HeartwoodNoteDiscard
                | Self::HeartwoodNoteSend
                | Self::HeartwoodNoteRename
                | Self::HeartwoodNoteTrust
                | Self::HeartwoodNoteAddressProof
                | Self::HeartwoodPairWallet
                | Self::HeartwoodProvisionRendezvous
                | Self::HeartwoodApproveBundle
        )
    }

    /// The bearer-note locker's relay methods. All of them require a bound
    /// slot, and the disclosure and destruction ones are additionally pinned
    /// physical (see [`Self::pinned_physical`]).
    pub fn is_note_method(&self) -> bool {
        matches!(
            self,
            Self::HeartwoodNoteList
                | Self::HeartwoodNoteNew
                | Self::HeartwoodNoteNewPair
                | Self::HeartwoodNoteConfirm
                | Self::HeartwoodNoteDiscard
                | Self::HeartwoodNoteExport
                | Self::HeartwoodNoteImport
                | Self::HeartwoodNoteSpent
                | Self::HeartwoodNoteSend
                | Self::HeartwoodNoteRename
                | Self::HeartwoodNoteTrust
                | Self::HeartwoodNoteTrusted
                | Self::HeartwoodNoteAddress
                | Self::HeartwoodNoteClaim
                | Self::HeartwoodNoteAddressProof
        )
    }

    /// Whether this method's own card is pinned: no slot policy may silence
    /// it, whatever the tier says. A leaked bearer note cannot be un-leaked,
    /// so naming a disclosure or a destruction in a policy is deliberately not
    /// consent to it.
    ///
    /// A pin is about policy, not about who answers. An approval of that exact
    /// request still satisfies it, whether that is the operator's hold or a
    /// guardian verdict for the park the request was escalated as (see
    /// [`crate::escalate::park_completion`]).
    pub fn pinned_physical(&self) -> bool {
        self.always_requires_button() && self.is_note_method()
    }

    /// Whether one press at the device is the ONLY approval this method's
    /// card accepts. A rendezvous provision hands the caller a derived scalar
    /// and `heartwood_pair_wallet` mints a slot secret and returns it: each
    /// turns the approval itself into a bearer capability, so no remote
    /// verdict may stand in for the press. An address proof is the same: a
    /// signature that never expires, deciding where a lightning address's
    /// payments go, so only the owner at the board may give it. On an
    /// escalate slot these are refused outright rather than parked, because
    /// parking one could only ever end in a card nobody is there to press
    /// (#160).
    pub fn device_press_only(&self) -> bool {
        self.requires_fresh_physical_approval()
            || self.always_shows_own_card()
            || matches!(self, Self::HeartwoodPairWallet | Self::HeartwoodNoteAddressProof)
    }

    /// Whether this method's tier is ButtonRequired and its own card always
    /// shows, WHATEVER the slot's `allowed_methods` lists (one-hold pairing
    /// spec 4.5, the M1 fix). The firmware checks it in `check_for_event`
    /// next to [`Self::requires_fresh_physical_approval`], before the
    /// `allowed_methods` lift, but without that pin's rendezvous-specific
    /// checks. Only `heartwood_approve_bundle`: its card is the FULL ACCESS
    /// card, and a slot that somehow lists the method (an import, a manager
    /// bug) must never turn that hold into a silent grant.
    pub fn always_shows_own_card(&self) -> bool {
        matches!(self, Self::HeartwoodApproveBundle)
    }

    /// Methods the dispatcher answers BEFORE the tier check, with no card and
    /// no policy evaluation (one-hold pairing spec 4.1 and 4.6): they read
    /// or only narrow the caller's own pairing. They are deliberately in
    /// neither [`Self::always_auto_approve`] (handshake plumbing) nor
    /// [`Self::always_requires_button`]; left to fall through the tier they
    /// would prompt on a legacy slot and be denied on a strict one.
    pub fn answered_before_tier(&self) -> bool {
        matches!(self, Self::HeartwoodOwnerStatus | Self::HeartwoodOwnerNarrow)
    }

    /// The three site-link methods. The relay loop answers them itself,
    /// before the tier, the escalate route and the rail: their gate is
    /// `site_link::check_create` / `check_phone` (an owner pairing only, so
    /// a strict or escalate slot never reaches them), and the create's card
    /// is the LINK card. The cable and the Pi refuse them. They are in
    /// neither [`Self::always_requires_button`] nor
    /// [`Self::device_press_only`]: no slot policy decides them.
    pub fn is_site_link(&self) -> bool {
        matches!(self, Self::HeartwoodLinkCreate | Self::HeartwoodLinkStatus | Self::HeartwoodLinkRevoke)
    }

    /// Whether a guardian verdict may answer this method's OWN card (#160).
    ///
    /// Exactly the pinned set: the bearer-note disclosures and destructions,
    /// whose card goes up whatever the tier says and is therefore the only
    /// card still standing when a verdict completes a park. That is what
    /// escalation exists for, the family's guardian answering a note movement
    /// when nobody is at the board, and it holds only with the card's own
    /// preview in front of them. Every other own card is a device press, and
    /// a note method that owes no card of its own (a listing, an address) has
    /// nothing here to answer.
    pub fn verdict_may_answer_card(&self) -> bool {
        self.pinned_physical() && !self.device_press_only()
    }

    /// Whether this method is always auto-approved (no policy check needed).
    ///
    /// Capabilities discovery sits here deliberately: like connect/ping it is
    /// handshake-level plumbing a client needs before any slot binding, and
    /// the advertised list is the same for every client of this firmware.
    pub fn always_auto_approve(&self) -> bool {
        matches!(
            self,
            Self::Connect
                | Self::Ping
                | Self::GetPublicKey
                | Self::SwitchRelays
                | Self::HeartwoodListIdentities
                | Self::HeartwoodVerifyProof
                | Self::HeartwoodCapabilities
        )
    }

    /// Whether this method is an OLED-notify method (auto but shown on display).
    ///
    /// Identity switching used to live in this tier, but it mutates ambient
    /// per-client signing state and therefore now requires a physical button.
    pub fn is_oled_notify(&self) -> bool {
        false
    }

    /// Whether this method requires tree mode (returns error in bunker mode).
    pub fn requires_tree_mode(&self) -> bool {
        matches!(
            self,
            Self::HeartwoodDerive
                | Self::HeartwoodDerivePersona
                | Self::HeartwoodSwitch
                | Self::HeartwoodRecover
                | Self::HeartwoodCreateProof
        )
    }

    /// This ceremony cannot be delegated by a broad legacy slot policy or a
    /// transient allowance: every *fresh* target needs its own owner hold.
    /// Exact slots still need to name the method, so the firmware's policy
    /// ceiling is consulted before this pin is applied.
    pub fn requires_fresh_physical_approval(&self) -> bool {
        matches!(self, Self::HeartwoodProvisionRendezvous)
    }
}

// ---------------------------------------------------------------------------
// Nostr event types
// ---------------------------------------------------------------------------

/// A Nostr event that has not yet been signed (no `id` or `sig`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsignedEvent {
    /// Hex-encoded public key of the event author.
    /// Optional per NIP-46: the signer fills this from its own identity when absent.
    #[serde(default)]
    pub pubkey: String,
    /// Unix timestamp (seconds since epoch).
    pub created_at: u64,
    /// Event kind number.
    pub kind: u64,
    /// Tag list — each tag is a list of strings (first element is the tag name).
    pub tags: Vec<Vec<String>>,
    /// Plaintext event content.
    pub content: String,
}

/// A fully signed Nostr event ready for relay publication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEvent {
    /// Hex-encoded SHA-256 event ID (NIP-01 commitment hash).
    pub id: String,
    /// Hex-encoded public key of the event author.
    pub pubkey: String,
    /// Unix timestamp (seconds since epoch).
    pub created_at: u64,
    /// Event kind number.
    pub kind: u64,
    /// Tag list.
    pub tags: Vec<Vec<String>>,
    /// Plaintext event content.
    pub content: String,
    /// Hex-encoded BIP-340 Schnorr signature over `id`.
    pub sig: String,
}

fn decode_event_hex<const N: usize>(
    value: &str,
    malformed: &'static str,
) -> Result<[u8; N], &'static str> {
    if value.len() != N * 2 {
        return Err(malformed);
    }
    hex_decode(value)
        .map_err(|_| malformed)?
        .try_into()
        .map_err(|_| malformed)
}

/// Refuse a syntactically hex x-only key that cannot be lifted to secp256k1.
/// Nostr device identities use the same BIP-340 public-key representation as
/// event authors, so accepting an arbitrary 32-byte string here would let an
/// issuer approve a provision which can never be decrypted by a device.
fn validate_xonly_public_key(value: &str, malformed: &'static str) -> Result<(), &'static str> {
    let bytes = decode_event_hex::<32>(value, malformed)?;
    #[cfg(all(feature = "k256-backend", not(feature = "secp256k1-backend")))]
    {
        k256::schnorr::VerifyingKey::from_bytes((&bytes).into()).map_err(|_| malformed)?;
    }
    #[cfg(all(feature = "secp256k1-backend", not(feature = "k256-backend")))]
    {
        secp256k1::XOnlyPublicKey::from_slice(&bytes).map_err(|_| malformed)?;
    }
    #[cfg(not(any(feature = "k256-backend", feature = "secp256k1-backend")))]
    {
        return Err("public-key validation backend unavailable");
    }
    Ok(())
}

#[cfg(all(feature = "k256-backend", not(feature = "secp256k1-backend")))]
fn verify_event_signature(
    public_key: &[u8; 32],
    event_id: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), &'static str> {
    let verifying_key = k256::schnorr::VerifyingKey::from_bytes(public_key.into())
        .map_err(|_| "invalid event public key")?;
    let signature = k256::schnorr::Signature::try_from(signature.as_slice())
        .map_err(|_| "invalid event signature")?;
    verifying_key
        .verify_raw(event_id, &signature)
        .map_err(|_| "event signature verification failed")
}

#[cfg(all(feature = "secp256k1-backend", not(feature = "k256-backend")))]
fn verify_event_signature(
    public_key: &[u8; 32],
    event_id: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), &'static str> {
    let verifying_key = secp256k1::XOnlyPublicKey::from_slice(public_key)
        .map_err(|_| "invalid event public key")?;
    let signature = secp256k1::schnorr::Signature::from_slice(signature)
        .map_err(|_| "invalid event signature")?;
    let message = secp256k1::Message::from_digest(*event_id);
    secp256k1::Secp256k1::verification_only()
        .verify_schnorr(&signature, &message, &verifying_key)
        .map_err(|_| "event signature verification failed")
}

#[cfg(not(any(feature = "k256-backend", feature = "secp256k1-backend")))]
fn verify_event_signature(
    _public_key: &[u8; 32],
    _event_id: &[u8; 32],
    _signature: &[u8; 64],
) -> Result<(), &'static str> {
    Err("event signature verification backend unavailable")
}

// ---------------------------------------------------------------------------
// Event ID computation (NIP-01)
// ---------------------------------------------------------------------------

/// Compute the NIP-01 event ID for an unsigned event.
///
/// The commitment is the SHA-256 hash of the canonical JSON serialisation:
/// `[0, pubkey, created_at, kind, tags, content]`
fn compute_event_id_fields(
    pubkey: &str,
    created_at: u64,
    kind: u64,
    tags: &[Vec<String>],
    content: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    // Stream NIP-01's canonical JSON directly into SHA-256. Inbound management
    // events can carry a large encrypted avatar, so allocating another complete
    // JSON string here would recreate the firmware's peak-heap failure mode.
    hasher.update(b"[0,");
    hash_json_string(&mut hasher, pubkey);
    hasher.update(b",");
    hash_u64(&mut hasher, created_at);
    hasher.update(b",");
    hash_u64(&mut hasher, kind);
    hasher.update(b",");
    hash_tags(&mut hasher, tags);
    hasher.update(b",");
    hash_json_string(&mut hasher, content);
    hasher.update(b"]");
    let result = hasher.finalize();

    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

fn hash_u64(hasher: &mut Sha256, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    hasher.update(&digits[start..]);
}

fn hash_tags(hasher: &mut Sha256, tags: &[Vec<String>]) {
    hasher.update(b"[");
    for (tag_index, tag) in tags.iter().enumerate() {
        if tag_index > 0 {
            hasher.update(b",");
        }
        hasher.update(b"[");
        for (value_index, value) in tag.iter().enumerate() {
            if value_index > 0 {
                hasher.update(b",");
            }
            hash_json_string(hasher, value);
        }
        hasher.update(b"]");
    }
    hasher.update(b"]");
}

fn hash_json_string(hasher: &mut Sha256, value: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    hasher.update(b"\"");
    let bytes = value.as_bytes();
    let mut run_start = 0;
    for (index, byte) in bytes.iter().copied().enumerate() {
        let escaped: Option<&[u8]> = match byte {
            b'\"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x09 => Some(b"\\t"),
            0x0a => Some(b"\\n"),
            0x0c => Some(b"\\f"),
            0x0d => Some(b"\\r"),
            0x00..=0x1f => None,
            _ => continue,
        };
        if run_start < index {
            hasher.update(&bytes[run_start..index]);
        }
        if let Some(escaped) = escaped {
            hasher.update(escaped);
        } else {
            hasher.update(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(byte >> 4) as usize],
                HEX[(byte & 0x0f) as usize],
            ]);
        }
        run_start = index + 1;
    }
    if run_start < bytes.len() {
        hasher.update(&bytes[run_start..]);
    }
    hasher.update(b"\"");
}

pub fn compute_event_id(event: &UnsignedEvent) -> [u8; 32] {
    compute_event_id_fields(
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    )
}

/// Verify an inbound Nostr event before any relay-side routing or decryption.
/// The relay is an untrusted transport: both the canonical id and its BIP-340
/// signature must bind the author, target tags, kind, timestamp, and ciphertext.
pub fn verify_signed_event(event: &SignedEvent) -> Result<(), &'static str> {
    let claimed_id = decode_event_hex::<32>(&event.id, "invalid event id")?;
    let computed_id = compute_event_id_fields(
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    );
    if claimed_id != computed_id {
        return Err("event id does not match canonical content");
    }

    let public_key = decode_event_hex::<32>(&event.pubkey, "invalid event public key")?;
    let signature = decode_event_hex::<64>(&event.sig, "invalid event signature")?;
    verify_event_signature(&public_key, &computed_id, &signature)
}

/// Compute the NIP-01 event ID as a lowercase hex string.
pub fn compute_event_id_hex(event: &UnsignedEvent) -> String {
    hex_encode(&compute_event_id(event))
}

fn truncate_with_ellipsis(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = value.chars();

    for _ in 0..max_chars {
        match chars.next() {
            Some(ch) => out.push(ch),
            None => return value.to_string(),
        }
    }

    if chars.next().is_some() {
        out.push_str("...");
        out
    } else {
        value.to_string()
    }
}

const STRUCTURED_PREVIEW_MAX_BYTES: usize = 2_048;

/// The strings app-data JSON may label itself with. Everything else in it is
/// skipped where it lies: a client chooses the content, and 2 KB of small maps
/// is over 80 KB as a tree.
#[derive(Default, Deserialize)]
#[serde(default)]
struct ContentLabels {
    description: Option<TextOnly>,
    desription: Option<TextOnly>,
    subkey: Option<TextOnly>,
    title: Option<TextOnly>,
    name: Option<TextOnly>,
    display_name: Option<TextOnly>,
}

/// A JSON value, kept only if it is a string.
struct TextOnly(Option<String>);

impl<'de> Deserialize<'de> for TextOnly {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, IgnoredAny, MapAccess, SeqAccess, Visitor};

        struct Text;
        impl<'de> Visitor<'de> for Text {
            type Value = TextOnly;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: Error>(self, text: &str) -> Result<TextOnly, E> {
                Ok(TextOnly(Some(text.to_string())))
            }
            fn visit_bool<E: Error>(self, _: bool) -> Result<TextOnly, E> {
                Ok(TextOnly(None))
            }
            fn visit_i64<E: Error>(self, _: i64) -> Result<TextOnly, E> {
                Ok(TextOnly(None))
            }
            fn visit_u64<E: Error>(self, _: u64) -> Result<TextOnly, E> {
                Ok(TextOnly(None))
            }
            fn visit_f64<E: Error>(self, _: f64) -> Result<TextOnly, E> {
                Ok(TextOnly(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TextOnly, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(TextOnly(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<TextOnly, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(TextOnly(None))
            }
        }
        deserializer.deserialize_any(Text)
    }
}

fn content_display_preview(content: &str, max_chars: usize) -> String {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // Large sign_event bodies (documents and terminal art) only need a short
    // OLED preview, so never materialise their whole body here. Small
    // app-data JSON still gets the richer label extraction below.
    let labels = if trimmed.starts_with('{') && trimmed.len() <= STRUCTURED_PREVIEW_MAX_BYTES {
        serde_json::from_str::<ContentLabels>(trimmed).unwrap_or_default()
    } else {
        ContentLabels::default()
    };
    fn text(label: &Option<TextOnly>) -> Option<&str> {
        label.as_ref()?.0.as_deref().map(str::trim).filter(|s| !s.is_empty())
    }

    if let Some(description) = text(&labels.description).or_else(|| text(&labels.desription)) {
        return truncate_with_ellipsis(description, max_chars);
    }
    if let Some(subkey) = text(&labels.subkey) {
        return truncate_with_ellipsis(&format!("subkey: {subkey}"), max_chars);
    }
    for label in [&labels.title, &labels.name, &labels.display_name] {
        if let Some(label) = text(label) {
            return truncate_with_ellipsis(label, max_chars);
        }
    }

    truncate_with_ellipsis(trimmed, max_chars)
}

/// Return a brief summary of an unsigned event suitable for display on the OLED.
///
/// Returns `(kind, preview)`. JSON app-data content is collapsed to its useful
/// human label when clients provide one; otherwise the raw content is truncated.
pub fn event_display_summary(event: &UnsignedEvent, max_chars: usize) -> (u64, String) {
    (event.kind, content_display_preview(&event.content, max_chars))
}

// ---------------------------------------------------------------------------
// Typed method params
// ---------------------------------------------------------------------------
// NIP-46 params are positional JSON arrays, so the wire shape cannot change.
// These extractors are the validation boundary instead: each method converts
// its raw array into a typed struct straight after parse, so arity and type
// errors are uniform across the ESP32, ESP8266 and Soft-mode signers and
// handlers never index `params` positionally. Index-style params keep the
// established lenient semantics (absent or non-numeric → default) so a sloppy
// client behaves identically on every signer.

/// `nip44_encrypt` / `nip44_decrypt` / `nip04_encrypt` / `nip04_decrypt`:
/// `[peer_pubkey_hex, payload]`. Hex validity stays with the caller — this
/// boundary owns shape, not semantics.
pub struct CryptoParams<'a> {
    pub peer_pubkey: &'a str,
    pub payload: &'a str,
}

impl<'a> CryptoParams<'a> {
    pub fn from_params(params: &'a [Value]) -> Result<Self, &'static str> {
        const ERR: &str = "requires [peer_pubkey, payload]";
        Ok(Self {
            peer_pubkey: params.first().and_then(Value::as_str).ok_or(ERR)?,
            payload: params.get(1).and_then(Value::as_str).ok_or(ERR)?,
        })
    }
}

/// Read an optional non-negative integer param, rejecting values that do not
/// fit a u32 rather than truncating them (`as u32` on a u64 wraps, so index
/// 2³² used to come out as 0). Absent or non-numeric keeps `default`,
/// matching the long-standing lenient contract of these extractors.
fn optional_u32_param(value: Option<&Value>, default: u32) -> Result<u32, &'static str> {
    match value.and_then(Value::as_u64) {
        Some(v) if v > u64::from(u32::MAX) => Err("integer param exceeds u32 range"),
        Some(v) => Ok(v as u32),
        None => Ok(default),
    }
}

/// `heartwood_derive`: `[purpose, index?]`.
pub struct DeriveParams<'a> {
    pub purpose: &'a str,
    pub index: u32,
}

/// `heartwood_provision_rendezvous`: `[target_device_pubkey, index, nonce,
/// expires_at]`.
///
/// This is intentionally not a generic derivation/export shape. The target
/// device, replay nonce and expiry are all part of the signed-in person's
/// provision record before Heartwood encrypts it. Keep the lexical boundary
/// here, where every transport shares it; the firmware owns decoding and the
/// physical approval that authorises the operation.
pub struct RendezvousProvisionParams<'a> {
    pub target_device_pubkey: &'a str,
    pub index: u32,
    pub nonce: &'a str,
    pub expires_at: u64,
}

impl<'a> RendezvousProvisionParams<'a> {
    pub fn from_params(params: &'a [Value]) -> Result<Self, &'static str> {
        const ERR: &str = "requires [target_device_pubkey, index, nonce, expires_at]";
        if params.len() != 4 {
            return Err(ERR);
        }
        let target_device_pubkey = params[0].as_str().ok_or(ERR)?;
        if target_device_pubkey.len() != 64
            || !target_device_pubkey
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err("target device pubkey must be 64 lowercase hex characters");
        }
        validate_xonly_public_key(target_device_pubkey, "target device pubkey is not a secp256k1 x-only key")?;
        let index = params[1]
            .as_u64()
            .ok_or("rendezvous index must be an unsigned integer")
            .and_then(|value| u32::try_from(value).map_err(|_| "rendezvous index exceeds u32 range"))?;
        let nonce = params[2].as_str().ok_or(ERR)?;
        // 16 bytes are exactly 22 base64url characters when padding is
        // forbidden. Decode later in the firmware, but reject padding and
        // alternate alphabets before an approval card can be raised.
        if nonce.len() != 22
            || !nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            // Sixteen bytes occupy 21 full base64url characters and two bits
            // of the 22nd. Canonical unpadded encodings therefore end in one
            // of these four characters; accepting another value would permit
            // alternate spellings of the same decoded nonce.
            || !matches!(nonce.as_bytes().last(), Some(b'A' | b'Q' | b'g' | b'w'))
        {
            return Err("rendezvous nonce must be an unpadded 16-byte base64url value");
        }
        let expires_at = params[3].as_u64().ok_or("rendezvous expiry must be an unsigned integer")?;
        Ok(Self { target_device_pubkey, index, nonce, expires_at })
    }
}

impl<'a> DeriveParams<'a> {
    pub fn from_params(params: &'a [Value]) -> Result<Self, &'static str> {
        Ok(Self {
            purpose: params
                .first()
                .and_then(Value::as_str)
                .ok_or("requires [purpose, index?]")?,
            index: optional_u32_param(params.get(1), 0)?,
        })
    }
}

/// `heartwood_derive_persona`: `[name, index?]`.
pub struct PersonaParams<'a> {
    pub name: &'a str,
    pub index: u32,
}

impl<'a> PersonaParams<'a> {
    pub fn from_params(params: &'a [Value]) -> Result<Self, &'static str> {
        Ok(Self {
            name: params
                .first()
                .and_then(Value::as_str)
                .ok_or("requires [name, index?]")?,
            index: optional_u32_param(params.get(1), 0)?,
        })
    }
}

/// Where a `heartwood_derive_persona` may be answered. Persona names are
/// rooted at the master (PROTOCOL v1.1 §3.1), but a request addressed to a
/// persona is served with the persona's own key, so deriving there would mint
/// a nested key under the persona's name that no other tool reproduces and
/// that the board itself cannot re-derive after a reboot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonaDeriveRoute {
    /// Addressed to the master: derive as usual.
    Master,
    /// Addressed to the very persona asked for: answer with it, nothing written.
    SelfLookup,
    /// Addressed to a persona, asking for a different one: refuse.
    Refuse,
}

/// `served` is the registry purpose and index of the addressed identity when
/// it is a persona, `None` when it is a master.
pub fn persona_derive_route(
    served: Option<(&str, u32)>,
    requested_purpose: &str,
    requested_index: u32,
) -> PersonaDeriveRoute {
    match served {
        None => PersonaDeriveRoute::Master,
        Some((purpose, index)) if purpose == requested_purpose && index == requested_index => {
            PersonaDeriveRoute::SelfLookup
        }
        Some(_) => PersonaDeriveRoute::Refuse,
    }
}

/// The refusal for [`PersonaDeriveRoute::Refuse`].
pub const PERSONA_DERIVE_NEEDS_MASTER: &str =
    "heartwood_derive_persona must be addressed to the master, not a persona";

/// `heartwood_switch`: `[target, index_hint?]`.
pub struct SwitchParams<'a> {
    pub target: &'a str,
    pub index_hint: u32,
}

impl<'a> SwitchParams<'a> {
    pub fn from_params(params: &'a [Value]) -> Result<Self, &'static str> {
        Ok(Self {
            target: params
                .first()
                .and_then(Value::as_str)
                .ok_or("requires [target, index_hint?]")?,
            index_hint: optional_u32_param(params.get(1), 0)?,
        })
    }
}

/// `heartwood_recover`: `[lookahead?]` — never fails, lookahead defaults to 20.
pub struct RecoverParams {
    pub lookahead: u32,
}

impl RecoverParams {
    pub fn from_params(params: &[Value]) -> Self {
        // The "never fails" contract is load-bearing for existing callers
        // (firmware, the Ledger app), so an out-of-range lookahead falls back
        // to the default here like any other unusable value. New callers
        // should prefer `try_from_params`, which rejects `> u32::MAX` outright
        // instead of substituting the default.
        Self::try_from_params(params).unwrap_or(Self { lookahead: 20 })
    }

    /// Fallible form of `from_params`: an integer lookahead beyond the u32
    /// range is rejected rather than truncated or defaulted.
    pub fn try_from_params(params: &[Value]) -> Result<Self, &'static str> {
        Ok(Self {
            lookahead: optional_u32_param(params.first(), 20)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Serialisation helpers
// ---------------------------------------------------------------------------

/// Maximum JSON nesting depth accepted from a client, in either the request
/// envelope or a stringified `sign_event` payload. Real traffic peaks around
/// six levels (request → params → event → tags → tag → string); serde_json's
/// own recursion limit of 128 is the only backstop otherwise, and a hostile
/// client can pack thousands of `[` into a small message.
pub const MAX_JSON_DEPTH: usize = 16;

/// Cheap pre-parse scan: does bracket nesting stay within `max`? String
/// contents (and escaped quotes inside them) are skipped, so brackets inside
/// a stringified event body do not count against the envelope.
fn json_depth_ok(bytes: &[u8], max: usize) -> bool {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for &b in bytes {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

/// Deserialise a NIP-46 request from raw JSON bytes.
pub fn parse_request(json: &[u8]) -> Result<Nip46Request, String> {
    if !json_depth_ok(json, MAX_JSON_DEPTH) {
        return Err("request nesting too deep".to_string());
    }
    serde_json::from_slice(json).map_err(|e| format!("failed to parse NIP-46 request: {e}"))
}

/// The one reason sent to a client whose request failed `parse_request`.
///
/// Fixed and plain: it says what NIP-46 requires and echoes nothing from the
/// request (only the reply's id comes from it), so a refusal cannot reflect a
/// client's bytes back.
pub const INVALID_REQUEST_ERROR: &str =
    "invalid request: NIP-46 requires a string id, a string method and a params array";

/// Longest request id `recover_request_id` hands back. Client ids are short
/// tokens (a counter, a random number, a UUID at 36 bytes); 64 still fits a
/// 32-byte value in hex. Anything longer is not an id worth echoing from a
/// request already refused, and would only make the error reply bigger.
pub const MAX_RECOVERED_ID_LEN: usize = 64;

/// Just the `id` of a request, borrowed. Every other field is skipped
/// without being built, so recovering the id never allocates a `Value` tree
/// of the request. It is not allocation-free: serde_json copies a string
/// into its scratch buffer while unescaping it (an escaped id or key), and
/// does so before the id's length cap applies. That copy is bounded by the
/// request ceiling the caller already enforced, the same as `parse_request`'s
/// own unescaping of an `id: String`, so recovery adds no new worst case.
#[derive(Deserialize)]
struct RequestIdProbe<'a> {
    id: &'a str,
}

/// The id of a request that failed `parse_request`, so the refusal reaches
/// the client as a reply it can match rather than as silence.
///
/// Recovered only from a well-formed JSON object within the depth limit
/// whose single envelope-level `id` is a plain JSON string of at most
/// `MAX_RECOVERED_ID_LEN` bytes. A number or `null` id, a missing or
/// duplicated `id`, an id spelt with escapes (it cannot be borrowed), bytes
/// that are not JSON, and anything `json_depth_ok` refuses all give `None`.
pub fn recover_request_id(json: &[u8]) -> Option<&str> {
    if !json_depth_ok(json, MAX_JSON_DEPTH) {
        return None;
    }
    // A struct also deserialises from a JSON array (`["x"]` would read as
    // id "x"), and a request is an object.
    if json.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let probe: RequestIdProbe<'_> = serde_json::from_slice(json).ok()?;
    (probe.id.len() <= MAX_RECOVERED_ID_LEN).then_some(probe.id)
}

/// The error reply for a request that failed `parse_request`, for the id
/// `recover_request_id` found. `code` keeps the calling site's convention.
pub fn build_invalid_request_response(request_id: &str, code: i32) -> String {
    build_error_response(request_id, code, INVALID_REQUEST_ERROR).unwrap_or_default()
}

/// The method name a client uses to ask for the compact reply.
///
/// `Nip46Method::from_str` maps it onto `SignEvent`, so permissions, approval
/// tier, display prompt and audit entry are the same code and cannot drift into
/// a laxer parallel path. The name is consulted only to size the request and to
/// choose how the answer is serialised.
pub const SIGN_EVENT_COMPACT_METHOD: &str = "sign_event_compact";

/// The ceiling that applies to a decrypted request, decided WITHOUT parsing it.
///
/// Parsing is the hazard, so this has to be answerable from the raw bytes.
/// Two allocations of roughly twice the content sit on the signing path, and
/// each is fatal alone on a no-PSRAM board:
///
/// - the **request** unescape, which only the object form avoids, since NIP-46
///   carries the event as a string whose quotes are escaped a second time;
/// - the **reply**, which echoes the whole signed event back unless the client
///   asked for the compact one.
///
/// So the larger ceiling requires BOTH. Anything else keeps the standard one:
/// an object request still wanting the full event back cleared the parse and
/// then died building the reply.
///
/// It also requires that the request hold no backslash at all. The object form
/// avoids the unescape only while nothing in it is escaped: serde_json copies
/// any string with an escape in it (the event's content, a tag, the id, a key)
/// into a scratch buffer that grows by doubling, which is the same cost the
/// stringified form pays. `MAX_SIGN_CONTENT_RELAY_OBJECT` was measured with
/// escape-free content only, so the larger ceiling covers exactly that shape;
/// an ordinary note with a newline in it takes the standard ceiling, which was
/// measured with a whole request unescaped.
///
/// Every transport must apply this, not just the relay. The same parse runs on
/// the encrypted bridge path and the plaintext USB path, and a guard that runs
/// after parsing cannot help on any of them.
pub fn request_ceiling(json: &str, standard: usize, object_compact: usize) -> usize {
    if scan_method(json) == Some(SIGN_EVENT_COMPACT_METHOD)
        && params_first_is_object(json)
        && !json.as_bytes().contains(&b'\\')
    {
        object_compact
    } else {
        standard
    }
}

/// The outcome of a string-aware scan for one envelope key.
enum KeyScan {
    /// No plausible occurrence at envelope depth 1.
    Absent,
    /// Exactly one plausible occurrence; the payload is the byte offset just
    /// past the `:` that follows the key.
    Unique(usize),
    /// More than one plausible occurrence. JSON object-key order is free and
    /// serde_json honours the LAST of duplicate keys, so any first-match rule
    /// can be made to disagree with the real parse (the CM-L1 key-reordering
    /// attack). Ambiguity must always resolve to the tighter budget.
    Ambiguous,
}

/// Find `key` (bare name, e.g. `method`) used at envelope depth 1 of a JSON
/// document, WITHOUT parsing it.
///
/// Strings are tokenised properly — escapes and all — so an occurrence inside
/// a stringified event (where every quote is backslash-escaped) is string
/// content and never a key, and a key nested inside `params` sits at depth 2
/// or below and does not count either. Key spellings that use escapes
/// (`"meth\u006fd"`) are deliberately not recognised: they cannot be matched
/// with certainty without unescaping, so they fall back to the conservative
/// answer. Brace depth is tracked with the same saturating rule as
/// `json_depth_ok`; a document malformed enough to confuse the counter is
/// rejected by the real parse that always follows.
fn scan_envelope_key(json: &str, key: &str) -> KeyScan {
    let bytes = json.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    let mut found: Option<usize> = None;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // Tokenise the string: find its closing quote, honouring
                // backslash escapes.
                let start = i + 1;
                let mut end = start;
                let mut has_escape = false;
                while end < bytes.len() {
                    match bytes[end] {
                        b'\\' => {
                            has_escape = true;
                            end += 2;
                        }
                        b'"' => break,
                        _ => end += 1,
                    }
                }
                if end >= bytes.len() {
                    // Unterminated string: not valid JSON, nothing more to learn.
                    break;
                }
                // A key candidate is a string at envelope depth 1 immediately
                // followed (modulo whitespace) by ':'. Whitespace is legal
                // around each token, so step over it rather than assuming the
                // compact spelling a particular client happens to emit. All
                // ASCII, so byte indexing lands on character boundaries.
                let mut colon = end + 1;
                while colon < bytes.len() && bytes[colon].is_ascii_whitespace() {
                    colon += 1;
                }
                if depth == 1
                    && !has_escape
                    && &json[start..end] == key
                    && bytes.get(colon) == Some(&b':')
                {
                    if found.is_some() {
                        return KeyScan::Ambiguous;
                    }
                    found = Some(colon + 1);
                }
                i = end + 1;
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    match found {
        Some(after_colon) => KeyScan::Unique(after_colon),
        None => KeyScan::Absent,
    }
}

/// Read the `method` value out of a request WITHOUT parsing it.
///
/// Same reason as `scan_rpc_id`: the budget a request is allowed depends on what
/// it is asking for, and that has to be known before serde_json touches it.
///
/// Only a `"method"` key at envelope depth 1 counts, and only when it is the
/// UNIQUE such key (see `scan_envelope_key`): a `"method"` inside a params
/// object or a stringified event is a decoy, and a duplicated envelope key
/// cannot be resolved without knowing which one serde_json will honour.
/// Returns `None` when absent, ambiguous, non-string, escaped, or
/// unterminated — every one of those selects the tighter budget.
pub fn scan_method(json: &str) -> Option<&str> {
    scan_envelope_string(json, "method")
}

/// The `id` a refusal of an unparsed request goes back on.
///
/// Unlike [`scan_rpc_id`], which takes the first `"id":"` it meets, only the
/// envelope's own unique `id` counts, in any key order and with any legal
/// whitespace: an event sent as an object can carry an `id` of its own ahead
/// of the request's. `None` when it is absent, repeated, escaped, not a
/// string, or longer than [`MAX_RECOVERED_ID_LEN`].
pub fn scan_request_id(json: &str) -> Option<&str> {
    scan_envelope_string(json, "id").filter(|id| id.len() <= MAX_RECOVERED_ID_LEN)
}

/// The plainly spelt string value of the envelope's unique `key`.
fn scan_envelope_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let after_colon = match scan_envelope_key(json, key) {
        KeyScan::Unique(at) => at,
        KeyScan::Absent | KeyScan::Ambiguous => return None,
    };
    let bytes = json[after_colon..].as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    // The value must be a plainly-spelt, terminated string. One with escapes
    // cannot be read with certainty this cheaply, so it counts as absent.
    let value = &json[after_colon + i + 1..];
    let vbytes = value.as_bytes();
    let mut end = 0usize;
    loop {
        match vbytes.get(end) {
            None | Some(b'\\') => return None,
            Some(b'"') => break,
            _ => end += 1,
        }
    }
    Some(&value[..end])
}

/// Whether `params[0]` is a JSON object, decided WITHOUT parsing.
///
/// The two encodings cost wildly different amounts to parse, so the size a
/// request is allowed to be depends on which one it uses, and that has to be
/// known before serde_json touches it.
///
/// NIP-46 specifies `params[0]` as a *stringified* event, so the event's own
/// quotes are escaped a second time and unescaping them grows a Vec by
/// doubling: that doubling is what aborts the chip. An object with nothing
/// escaped in it costs no unescape pass at all (`request_ceiling` checks that
/// half). Heartwood accepts either (see `parse_unsigned_event`), so a client
/// that sends the object form can be allowed a much larger event.
///
/// Only a unique, envelope-depth-1 `"params"` key is consulted (see
/// `scan_envelope_key`); anything nested, escaped, or duplicated returns
/// false, which is the conservative answer: it selects the tighter budget.
pub fn params_first_is_object(json: &str) -> bool {
    let after_colon = match scan_envelope_key(json, "params") {
        KeyScan::Unique(at) => at,
        KeyScan::Absent | KeyScan::Ambiguous => return false,
    };
    let mut chars = json[after_colon..].chars().skip_while(|c| c.is_whitespace());
    if chars.next() != Some('[') {
        return false;
    }
    chars.find(|c| !c.is_whitespace()) == Some('{')
}

/// Extract an `UnsignedEvent` from NIP-46 `sign_event` params.
///
/// The convention is that `params[0]` is a JSON string whose contents are the
/// event object.
pub fn parse_unsigned_event(params: &[Value]) -> Result<UnsignedEvent, String> {
    let raw = params
        .first()
        .ok_or_else(|| "sign_event params is empty".to_string())?;

    // params[0] may be a JSON string (stringified event) or an object. The
    // string form is a second parse of client-controlled JSON, so it gets its
    // own depth guard; the object form already passed the envelope's.
    let event: UnsignedEvent = match raw {
        Value::String(s) => {
            if !json_depth_ok(s.as_bytes(), MAX_JSON_DEPTH) {
                return Err("event nesting too deep".to_string());
            }
            serde_json::from_str(s).map_err(|e| format!("failed to parse event string: {e}"))?
        }
        Value::Object(_) => serde_json::from_value(raw.clone())
            .map_err(|e| format!("failed to parse event object: {e}"))?,
        other => {
            return Err(format!(
                "unexpected params[0] type: {}",
                other.as_str().unwrap_or("unknown")
            ))
        }
    };

    Ok(event)
}

/// Bytes of text in a `sign_event`'s `params[0]`, whichever form it takes:
/// the stringified event's length, or every string in the object's content
/// and tags. Copies nothing.
///
/// For the audit records, which name a large event only by its size. Read as a
/// string's, an object's size came out as nothing, and they copied the whole
/// tree of an event of any size.
pub fn unsigned_event_text_len(params: &[Value]) -> usize {
    match params.first() {
        Some(Value::String(raw)) => raw.len(),
        Some(Value::Object(object)) => {
            let content = object.get("content").and_then(Value::as_str).map_or(0, str::len);
            let tags = object.get("tags").and_then(Value::as_array);
            tags.into_iter()
                .flatten()
                .flat_map(|tag| tag.as_array().into_iter().flatten())
                // The quotes and comma as well, so a crowd of empty strings
                // is not free.
                .map(|part| part.as_str().map_or(0, str::len).saturating_add(3))
                .fold(content, usize::saturating_add)
        }
        _ => 0,
    }
}

/// The preview [`event_display_summary`] gives, for a request not yet turned
/// into an event. An object's content is read in place.
pub fn unsigned_event_preview(params: &[Value], max_chars: usize) -> Option<String> {
    match params.first()? {
        Value::Object(object) => {
            Some(content_display_preview(object.get("content")?.as_str()?, max_chars))
        }
        _ => {
            let event = parse_unsigned_event(params).ok()?;
            Some(content_display_preview(&event.content, max_chars))
        }
    }
}

/// A finished reply's error, if it carried one. The result is skipped where
/// it lies: it can be a whole signed event, which the audit records do not
/// need a second copy of.
pub fn response_error(response_json: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct ErrorOnly {
        #[serde(default)]
        error: Option<TextOnly>,
    }

    serde_json::from_str::<ErrorOnly>(response_json).ok()?.error?.0
}

/// Whether a finished reply is a result: readable JSON with no `error` in it,
/// not even a null one. As [`response_error`], it copies none of the result.
/// A slot's authority can rest on this, so anything unreadable is not one.
pub fn response_succeeded(response_json: &str) -> bool {
    fn present<'de, D: serde::Deserializer<'de>>(value: D) -> Result<bool, D::Error> {
        serde::de::IgnoredAny::deserialize(value).map(|_| true)
    }
    #[derive(Deserialize)]
    struct HasError {
        #[serde(default, deserialize_with = "present")]
        error: bool,
    }

    response_json.trim_start().starts_with('{')
        && serde_json::from_str::<HasError>(response_json).is_ok_and(|reply| !reply.error)
}

/// The name and first value of each tag of an event sent as an object, read
/// in place. Nothing for the string form.
pub fn object_event_tags(params: &[Value]) -> impl Iterator<Item = (&str, &str)> {
    params
        .first()
        .and_then(Value::as_object)
        .and_then(|object| object.get("tags"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tag| Some((tag.get(0)?.as_str()?, tag.get(1)?.as_str()?)))
}

/// Extract only the event kind without materialising its tags or content.
///
/// Relay routing, policy checks and crash breadcrumbs need the kind before the
/// request reaches the signer. Deserialising the complete event at each of
/// those call sites duplicates large document bodies and can exhaust a
/// no-PSRAM device before its response-size guard runs.
pub fn unsigned_event_kind(params: &[Value]) -> Option<u64> {
    #[derive(Deserialize)]
    struct KindOnly {
        kind: u64,
    }

    match params.first()? {
        Value::String(raw) => serde_json::from_str::<KindOnly>(raw).ok().map(|event| event.kind),
        Value::Object(object) => object.get("kind").and_then(Value::as_u64),
        _ => None,
    }
}

/// Whether the `sign_event` params carry a login challenge
/// ([`crate::policy::is_login_challenge`]): kind 22242 with any `code` tag.
///
/// For the places that must decide a tier before the event is parsed in
/// full (relay pre-dispatch, USB snapshot). Unreadable params are not a login
/// challenge; the handler's own parse then refuses them as a bad event.
pub fn unsigned_event_is_login_challenge(params: &[Value]) -> bool {
    // Cheap first: only kind 22242 can be a login challenge, and the kind
    // scan never copies the content. Every other event, which is nearly all
    // of them and may be large, returns here.
    if unsigned_event_kind(params) != Some(crate::policy::LOGIN_EVENT_KIND) {
        return false;
    }

    // The tags of a 22242, and nothing else: serde skips `content` without
    // allocating it, so a no-PSRAM board never holds a second copy of it.
    #[derive(Deserialize)]
    struct KindAndTags {
        kind: u64,
        #[serde(default)]
        tags: Vec<Vec<String>>,
    }

    match params.first() {
        Some(Value::String(raw)) => match serde_json::from_str::<KindAndTags>(raw) {
            Ok(event) => crate::policy::is_login_challenge(event.kind, &event.tags),
            // A 22242 whose tags cannot be read is refused as a bad event by
            // the handler; steer it the cautious way meanwhile.
            Err(_) => true,
        },
        Some(Value::Object(object)) => {
            // Borrow the tags in place: no clone of the event.
            let tags: Vec<Vec<String>> = object
                .get("tags")
                .and_then(Value::as_array)
                .map(|tags| {
                    tags.iter()
                        .filter_map(Value::as_array)
                        .map(|tag| {
                            tag.iter()
                                .map(|part| part.as_str().unwrap_or_default().to_string())
                                .collect()
                        })
                        .collect()
                })
                .unwrap_or_default();
            crate::policy::is_login_challenge(crate::policy::LOGIN_EVENT_KIND, &tags)
        }
        _ => false,
    }
}

/// Consume `sign_event` params while parsing the event.
///
/// The by-value form lets firmware drop the stringified request body as soon
/// as Serde has built the one `UnsignedEvent` that signing actually needs.
pub fn parse_unsigned_event_owned(params: Vec<Value>) -> Result<UnsignedEvent, String> {
    let raw = params
        .into_iter()
        .next()
        .ok_or_else(|| "sign_event params is empty".to_string())?;

    match raw {
        Value::String(raw) => {
            if !json_depth_ok(raw.as_bytes(), MAX_JSON_DEPTH) {
                return Err("event nesting too deep".to_string());
            }
            serde_json::from_str(&raw).map_err(|e| format!("failed to parse event string: {e}"))
        }
        Value::Object(object) => serde_json::from_value(Value::Object(object))
            .map_err(|e| format!("failed to parse event object: {e}")),
        other => Err(format!(
            "unexpected params[0] type: {}",
            other.as_str().unwrap_or("unknown")
        )),
    }
}

/// The buffer [`build_sign_response`] allocates, in one block.
pub fn sign_response_capacity(request_id: &str, signed_event: &SignedEvent) -> usize {
    let mut capacity = 256usize.saturating_add(json_string_content_len(request_id));
    for value in [
        signed_event.id.as_str(),
        signed_event.pubkey.as_str(),
        signed_event.content.as_str(),
        signed_event.sig.as_str(),
    ] {
        capacity = capacity.saturating_add(nested_json_string_len(value));
    }
    for tag in &signed_event.tags {
        capacity = capacity.saturating_add(2);
        for value in tag {
            capacity = capacity.saturating_add(nested_json_string_len(value).saturating_add(1));
        }
    }
    capacity
}

/// Build a `sign_event` success response containing the signed event JSON.
pub fn build_sign_response(request_id: &str, signed_event: &SignedEvent) -> Result<String, String> {
    // NIP-46's result is itself a JSON-encoded event string. Building the
    // inner event with serde_json::to_string and then serialising that String
    // again briefly holds two full escaped copies. On a no-PSRAM signer that
    // is enough to abort the allocator for an otherwise relay-safe document.
    // Write both escaping layers directly into the final response instead.
    let mut response = String::with_capacity(sign_response_capacity(request_id, signed_event));
    response.push_str("{\"id\":");
    push_json_string(&mut response, request_id);
    response.push_str(",\"result\":\"");

    push_outer_json_fragment(&mut response, "{\"id\":");
    push_nested_json_string(&mut response, &signed_event.id);
    push_outer_json_fragment(&mut response, ",\"pubkey\":");
    push_nested_json_string(&mut response, &signed_event.pubkey);
    push_outer_json_fragment(&mut response, ",\"created_at\":");
    write!(&mut response, "{}", signed_event.created_at)
        .map_err(|_| "failed to serialise sign response".to_string())?;
    push_outer_json_fragment(&mut response, ",\"kind\":");
    write!(&mut response, "{}", signed_event.kind)
        .map_err(|_| "failed to serialise sign response".to_string())?;
    push_outer_json_fragment(&mut response, ",\"tags\":[");
    for (tag_index, tag) in signed_event.tags.iter().enumerate() {
        if tag_index > 0 {
            response.push(',');
        }
        response.push('[');
        for (value_index, value) in tag.iter().enumerate() {
            if value_index > 0 {
                response.push(',');
            }
            push_nested_json_string(&mut response, value);
        }
        response.push(']');
    }
    push_outer_json_fragment(&mut response, "],\"content\":");
    push_nested_json_string(&mut response, &signed_event.content);
    push_outer_json_fragment(&mut response, ",\"sig\":");
    push_nested_json_string(&mut response, &signed_event.sig);
    push_outer_json_fragment(&mut response, "}");
    response.push_str("\"}");
    Ok(response)
}

/// Build a `sign_event` response that returns only what the client cannot
/// compute for itself: the id, the signature, and the two fields the signer may
/// have filled in.
///
/// `build_sign_response` echoes the WHOLE signed event back, so the reply is
/// larger than the request and needs one contiguous allocation of roughly twice
/// the content. On a V4 that is what aborts the chip once the parse cost is
/// removed: an 18432-byte event failed on a 37270-byte response allocation.
///
/// The client already has the event, it wrote it. Returning `{id, sig, pubkey,
/// created_at}` is a couple of hundred bytes whatever the content size, which
/// takes the response out of the ceiling calculation entirely.
///
/// This does NOT weaken anything. The signature is over the id the signer
/// computed from the event it actually received and displayed, so a client
/// cannot pair this sig with different content: the id would not match and the
/// signature would not verify. `pubkey` and `created_at` are returned because
/// the signer is entitled to set them, and a client that assumed its own values
/// would compute a different id.
pub fn build_sign_response_compact(
    request_id: &str,
    signed_event: &SignedEvent,
) -> Result<String, String> {
    // Bounded and small: four short fields plus the caller's id.
    let mut response = String::with_capacity(320 + json_string_content_len(request_id));
    response.push_str("{\"id\":");
    push_json_string(&mut response, request_id);
    response.push_str(",\"result\":\"");
    push_outer_json_fragment(&mut response, "{\"id\":");
    push_nested_json_string(&mut response, &signed_event.id);
    push_outer_json_fragment(&mut response, ",\"pubkey\":");
    push_nested_json_string(&mut response, &signed_event.pubkey);
    push_outer_json_fragment(&mut response, ",\"created_at\":");
    write!(&mut response, "{}", signed_event.created_at)
        .map_err(|_| "failed to serialise sign response".to_string())?;
    push_outer_json_fragment(&mut response, ",\"sig\":");
    push_nested_json_string(&mut response, &signed_event.sig);
    push_outer_json_fragment(&mut response, "}");
    response.push_str("\"}");
    Ok(response)
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    push_json_string_content(out, value);
    out.push('"');
}

fn push_json_string_content(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            control if (control as u32) <= 0x1f => {
                let byte = control as u8;
                out.push_str("\\u00");
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
            other => out.push(other),
        }
    }
}

fn json_string_content_len(value: &str) -> usize {
    value
        .chars()
        .map(|character| match character {
            '"' | '\\' | '\u{0008}' | '\t' | '\n' | '\u{000c}' | '\r' => 2,
            control if (control as u32) <= 0x1f => 6,
            other => other.len_utf8(),
        })
        .fold(0usize, usize::saturating_add)
}

fn nested_json_string_len(value: &str) -> usize {
    value
        .chars()
        .map(|character| match character {
            '"' | '\\' => 4,
            '\u{0008}' | '\t' | '\n' | '\u{000c}' | '\r' => 3,
            control if (control as u32) <= 0x1f => 7,
            other => other.len_utf8(),
        })
        .fold(4usize, usize::saturating_add)
}

/// Append raw inner-JSON syntax while already inside the outer result String.
fn push_outer_json_fragment(out: &mut String, fragment: &str) {
    push_json_string_content(out, fragment);
}

/// Append one inner event string value through both JSON escaping layers.
fn push_nested_json_string(out: &mut String, value: &str) {
    push_outer_json_fragment(out, "\"");
    for character in value.chars() {
        match character {
            '"' => push_outer_json_fragment(out, "\\\""),
            '\\' => push_outer_json_fragment(out, "\\\\"),
            '\u{0008}' => push_outer_json_fragment(out, "\\b"),
            '\t' => push_outer_json_fragment(out, "\\t"),
            '\n' => push_outer_json_fragment(out, "\\n"),
            '\u{000c}' => push_outer_json_fragment(out, "\\f"),
            '\r' => push_outer_json_fragment(out, "\\r"),
            control if (control as u32) <= 0x1f => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let byte = control as u8;
                let escaped = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 0x0f) as usize],
                ];
                // All bytes are ASCII by construction.
                push_outer_json_fragment(
                    out,
                    core::str::from_utf8(&escaped).unwrap_or("\\u0000"),
                );
            }
            other => out.push(other),
        }
    }
    push_outer_json_fragment(out, "\"");
}

/// Build a `get_public_key` success response.
pub fn build_pubkey_response(request_id: &str, hex_pubkey: &str) -> Result<String, String> {
    let response = Nip46Response {
        id: request_id.to_string(),
        result: Some(hex_pubkey.to_string()),
        error: None,
    };

    serde_json::to_string(&response)
        .map_err(|e| format!("failed to serialise pubkey response: {e}"))
}

/// Build an error response for any failed NIP-46 request.
pub fn build_error_response(request_id: &str, code: i32, message: &str) -> Result<String, String> {
    let _ = code; // code is retained in the signature for internal logging but not sent on the wire per NIP-46
    let response = Nip46Response {
        id: request_id.to_string(),
        result: None,
        error: Some(message.to_string()),
    };

    serde_json::to_string(&response)
        .map_err(|e| format!("failed to serialise error response: {e}"))
}

/// The `["EVENT", <subscription>, <event>]` message a relay pushes to a
/// subscriber, deserialised straight into its typed form.
///
/// The point is what it avoids. Parsing the raw message into a
/// `serde_json::Value` first and then converting the third element builds a
/// complete `Value` tree for the whole message — including a `String` for the
/// event's content — and then `from_value` copies that content a second time
/// into the `SignedEvent`. For a NIP-46 request carrying a large signing
/// payload the message is ~28 KB, so the intermediate tree is ~28 KB of pure
/// waste held at the same moment as both the raw bytes and the final event.
///
/// On a no-PSRAM signer that transient peak is the difference between handling
/// a large request and aborting the allocator: the same 27824-byte message was
/// handled successfully on one occasion and fatally on another
/// (docs/BENCH-2026-08-06-message-sizes.md). Deserialising directly removes one
/// of the three copies.
#[derive(Debug, Deserialize)]
pub struct RelayEventMessage(
    /// Always "EVENT" — kept so the tuple matches the wire shape.
    pub String,
    /// Subscription id the event arrived on.
    pub String,
    /// The event itself.
    pub SignedEvent,
);

/// Read the leading tag of a relay message (`"EVENT"`, `"EOSE"`, `"OK"`, …)
/// without parsing the message.
///
/// Lets the caller route on the tag and pick a typed parse for the big case,
/// instead of building a `Value` tree for every message just to look at its
/// first element. Scans only the first few bytes.
///
/// Returns `None` if the input is not a JSON array whose first element is a
/// string, which is every relay message worth handling.
pub fn relay_message_tag(raw: &[u8]) -> Option<&str> {
    let mut i = 0;
    while i < raw.len() && (raw[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    if raw.get(i)? != &b'[' {
        return None;
    }
    i += 1;
    while i < raw.len() && (raw[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    if raw.get(i)? != &b'"' {
        return None;
    }
    i += 1;
    let start = i;
    // Relay tags are plain uppercase ASCII with no escapes; stop at the closing
    // quote and refuse anything carrying a backslash rather than unescaping.
    while i < raw.len() && raw[i] != b'"' {
        if raw[i] == b'\\' {
            return None;
        }
        i += 1;
    }
    if i >= raw.len() {
        return None;
    }
    core::str::from_utf8(&raw[start..i]).ok()
}

/// Pull `id` out of a `{"id":"...",...}` NIP-46 envelope without parsing it.
///
/// Works on a request or a response: both carry the same client-generated
/// token, and both have a case where parsing is precisely what must not happen.
///
/// - A **response** too large to transport must be replaced by a same-id error,
///   and it is oversize by definition on a device already short of contiguous
///   heap.
/// - A **request** over the parse budget must be refused, and parsing it is the
///   thing that aborts the chip (unescaping the inner event grows a Vec by
///   doubling). Without the id the refusal reaches the client as silence, which
///   apps render as a timeout rather than "too large".
///
/// Scanning allocates only the id. Returns `None` if the field is absent or
/// unterminated. An escape inside the id ends the scan rather than being
/// unescaped, since these ids are client-generated tokens with no reason to
/// contain one.
///
/// Takes the FIRST `"id":"` in the envelope, which is the JSON-RPC id in every
/// well-formed one. A hostile client could bury an earlier match inside a
/// param; the only consequence is that its own error comes back mis-correlated.
pub fn scan_rpc_id(envelope_json: &str) -> Option<&str> {
    let start = envelope_json.find("\"id\":\"")? + 6;
    let rest = envelope_json.get(start..)?;
    let end = rest.find(['"', '\\'])?;
    Some(&rest[..end])
}

/// Build a `connect` success response (result = "ack").
pub fn build_connect_response(request_id: &str) -> Result<String, String> {
    let response = Nip46Response {
        id: request_id.to_string(),
        result: Some("ack".to_string()),
        error: None,
    };
    serde_json::to_string(&response)
        .map_err(|e| format!("failed to serialise connect response: {e}"))
}

/// Build a `connect` success response where the result is the secret hex string.
///
/// Per NIP-46, when a secret was provided in the `bunker://` URI the response
/// result MUST echo back that same secret rather than the generic `"ack"`.
pub fn build_connect_response_with_secret(request_id: &str, secret_hex: &str) -> Result<String, String> {
    let response = Nip46Response {
        id: request_id.to_string(),
        result: Some(secret_hex.to_string()),
        error: None,
    };
    serde_json::to_string(&response)
        .map_err(|e| format!("failed to serialise connect response: {e}"))
}

/// Build a `ping` response (result = "pong").
pub fn build_ping_response(request_id: &str) -> Result<String, String> {
    let response = Nip46Response {
        id: request_id.to_string(),
        result: Some("pong".to_string()),
        error: None,
    };
    serde_json::to_string(&response)
        .map_err(|e| format!("failed to serialise ping response: {e}"))
}

/// Version of the Heartwood NIP-46 extension surface advertised by
/// `heartwood_capabilities`. Bump when extension methods change shape.
pub const CAPABILITIES_VERSION: u32 = 1;

/// Build a `heartwood_capabilities` response advertising the methods this
/// signer serves: `{"version":1,"methods":[...]}` as a NIP-46 string result.
///
/// Callers pass their own list — the ESP32, ESP8266 and Soft-mode signers
/// support different subsets — and stubbed methods must be left out: an
/// advertised method is a promise that it works.
pub fn build_capabilities_response(
    request_id: &str,
    methods: &[&str],
) -> Result<String, String> {
    let result = serde_json::json!({
        "version": CAPABILITIES_VERSION,
        "methods": methods,
    });
    build_result_response(request_id, &result.to_string())
}

/// The length of [`build_result_response`]'s reply, and the one block it
/// allocates.
pub fn result_response_len(request_id: &str, result: &str) -> usize {
    r#"{"id":"","result":""}"#
        .len()
        .saturating_add(json_string_content_len(request_id))
        .saturating_add(json_string_content_len(result))
}

/// Build a generic string result response.
///
/// Written straight into one buffer of its exact length. Copying `result`
/// into a [`Nip46Response`] and growing the serialised form by doubling held
/// about four times a large ciphertext at once.
pub fn build_result_response(request_id: &str, result: &str) -> Result<String, String> {
    let mut response = String::with_capacity(result_response_len(request_id, result));
    response.push_str("{\"id\":");
    push_json_string(&mut response, request_id);
    response.push_str(",\"result\":");
    push_json_string(&mut response, result);
    response.push('}');
    Ok(response)
}

/// The `result` string of a NIP-46 `switch_relays` answer: the board's
/// configured relays, in preference order, as a JSON array; or `null`, NIP-46's
/// "nothing to change".
///
/// `null` is answered in three cases. A client with no slot on the addressed
/// identity has no session to move. That rule is the board's own, not NIP-46's:
/// it keeps the relay list to clients that were given it in their bunker URI.
/// A network-trial boot is running candidate relays that roll back unless they
/// are committed, so they are not handed out. And a board with no relays (the
/// USB path, where heartwoodd owns the transport) has nothing to offer.
///
/// `null` goes out as the JSON text `null` in the result string, which is how
/// a client reads a JSON-stringified result. An absent result would be a
/// malformed answer rather than "nothing to change".
pub fn switch_relays_result(relays: &[String], client_has_slot: bool, network_trial: bool) -> String {
    if !client_has_slot || network_trial || relays.is_empty() {
        return "null".to_string();
    }
    serde_json::to_string(relays).unwrap_or_else(|_| "null".to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn persona_derive_routes_by_the_addressed_identity() {
        use PersonaDeriveRoute::*;
        assert_eq!(persona_derive_route(None, "nostr:persona:a", 0), Master);
        assert_eq!(persona_derive_route(Some(("nostr:persona:a", 0)), "nostr:persona:a", 0), SelfLookup);
        assert_eq!(persona_derive_route(Some(("nostr:persona:a", 0)), "nostr:persona:a", 1), Refuse);
        assert_eq!(persona_derive_route(Some(("nostr:persona:a", 0)), "nostr:persona:b", 0), Refuse);
    }

    use super::*;

    #[test]
    fn one_hold_pairing_methods_round_trip_and_the_mark_is_not_callable() {
        // Spec 4.5: the three methods parse and print; the owner mark is a
        // name in `allowed_methods`, never a method a client can call.
        for (name, method) in [
            ("heartwood_approve_bundle", Nip46Method::HeartwoodApproveBundle),
            ("heartwood_owner_status", Nip46Method::HeartwoodOwnerStatus),
            ("heartwood_owner_narrow", Nip46Method::HeartwoodOwnerNarrow),
        ] {
            assert_eq!(Nip46Method::from_str(name), method, "{name}");
            assert_eq!(method.as_str(), name);
        }
        assert_eq!(
            Nip46Method::from_str("heartwood_owner_vault"),
            Nip46Method::Unknown("heartwood_owner_vault".to_string())
        );
    }

    #[test]
    fn the_bundle_is_a_device_press_with_its_own_card_whatever_the_slot_lists() {
        // Spec 4.5 (M1): device-press-only, never answered by a verdict, and
        // its own card is pinned before any `allowed_methods` lift.
        let bundle = Nip46Method::HeartwoodApproveBundle;
        assert!(bundle.always_requires_button());
        assert!(bundle.device_press_only());
        assert!(bundle.always_shows_own_card());
        assert!(!bundle.verdict_may_answer_card());
        assert!(!bundle.always_auto_approve());
        assert!(!bundle.answered_before_tier());
        // `create: false` never derives, so the tree is a per-request check,
        // not the unconditional bunker-mode refusal.
        assert!(!bundle.requires_tree_mode());
        // The pin is the bundle's alone: the rendezvous keeps its own.
        assert!(!Nip46Method::HeartwoodProvisionRendezvous.always_shows_own_card());
        assert!(!Nip46Method::HeartwoodPairWallet.always_shows_own_card());
        assert!(!Nip46Method::HeartwoodDerivePersona.always_shows_own_card());
        assert!(!bundle.requires_fresh_physical_approval());
    }

    #[test]
    fn site_link_methods_round_trip_and_bypass_every_policy_pin() {
        for (name, method) in [
            ("heartwood_link_create", Nip46Method::HeartwoodLinkCreate),
            ("heartwood_link_status", Nip46Method::HeartwoodLinkStatus),
            ("heartwood_link_revoke", Nip46Method::HeartwoodLinkRevoke),
        ] {
            assert_eq!(Nip46Method::from_str(name), method, "{name}");
            assert_eq!(method.as_str(), name);
            assert!(method.is_site_link(), "{name}");
            assert!(!method.answered_before_tier(), "{name}");
            assert!(!method.always_auto_approve(), "{name}");
            assert!(!method.always_requires_button(), "{name}");
            assert!(!method.device_press_only(), "{name}");
            assert!(!method.always_shows_own_card(), "{name}");
            assert!(!method.verdict_may_answer_card(), "{name}");
            assert!(!method.requires_tree_mode(), "{name}");
        }
        assert!(!Nip46Method::HeartwoodApproveBundle.is_site_link());
        assert!(!Nip46Method::from_str("heartwood_link_other").is_site_link());
    }

    #[test]
    fn owner_status_and_narrow_are_answered_before_the_tier_and_never_prompt() {
        for method in [Nip46Method::HeartwoodOwnerStatus, Nip46Method::HeartwoodOwnerNarrow] {
            assert!(method.answered_before_tier(), "{method:?}");
            assert!(!method.always_auto_approve(), "{method:?}");
            assert!(!method.always_requires_button(), "{method:?}");
            assert!(!method.device_press_only(), "{method:?}");
            assert!(!method.always_shows_own_card(), "{method:?}");
            assert!(!method.requires_tree_mode(), "{method:?}");
        }
        assert!(!Nip46Method::HeartwoodCapabilities.answered_before_tier());
        assert!(!Nip46Method::SignEvent.answered_before_tier());
    }

    #[test]
    fn relay_message_tag_reads_the_leading_tag() {
        assert_eq!(relay_message_tag(br#"["EVENT","sub",{}]"#), Some("EVENT"));
        assert_eq!(relay_message_tag(br#"["EOSE","sub"]"#), Some("EOSE"));
        assert_eq!(relay_message_tag(br#"["OK","id",true,""]"#), Some("OK"));
        // Relays are free to pad with whitespace.
        assert_eq!(relay_message_tag(b"  [ \"NOTICE\" , \"hi\"]"), Some("NOTICE"));
    }

    #[test]
    fn relay_message_tag_rejects_what_is_not_a_tagged_array() {
        assert_eq!(relay_message_tag(b""), None);
        assert_eq!(relay_message_tag(b"{}"), None);
        assert_eq!(relay_message_tag(br#"[1,2]"#), None);
        assert_eq!(relay_message_tag(br#"["unterminated"#), None);
        // An escape in the tag is refused rather than unescaped: no legitimate
        // relay tag contains one, and returning a half-unescaped tag that then
        // routed as "EVENT" would be worse than not routing it at all. The
        // bytes below are a literal backslash inside the tag.
        assert_eq!(relay_message_tag(br#"["EV\ENT","s",{}]"#), None);
    }

    #[test]
    fn relay_event_message_deserialises_without_an_intermediate_value() {
        let signed = SignedEvent {
            id: "aa".repeat(32),
            pubkey: "bb".repeat(32),
            created_at: 1_700_000_000,
            kind: 24133,
            tags: vec![vec!["p".to_string(), "cc".repeat(32)]],
            content: "ciphertext-goes-here".to_string(),
            sig: "dd".repeat(64),
        };
        let wire = format!(
            r#"["EVENT","sub-1",{}]"#,
            serde_json::to_string(&signed).unwrap()
        );

        let parsed: RelayEventMessage = serde_json::from_slice(wire.as_bytes()).unwrap();
        assert_eq!(parsed.0, "EVENT");
        assert_eq!(parsed.1, "sub-1");
        assert_eq!(parsed.2.id, signed.id);
        assert_eq!(parsed.2.kind, 24133);
        assert_eq!(parsed.2.content, "ciphertext-goes-here");
        assert_eq!(parsed.2.sig, signed.sig);
        assert_eq!(parsed.2.tags, signed.tags);
    }

    #[test]
    fn relay_event_message_carries_a_large_content_intact() {
        // The whole point of the type is the big case. A NIP-46 request at the
        // signing ceiling arrives as roughly this much base64 ciphertext.
        let content = "a".repeat(27_000);
        let signed = SignedEvent {
            id: "11".repeat(32),
            pubkey: "22".repeat(32),
            created_at: 1,
            kind: 24133,
            tags: vec![],
            content: content.clone(),
            sig: "33".repeat(64),
        };
        let wire = format!(r#"["EVENT","s",{}]"#, serde_json::to_string(&signed).unwrap());
        let parsed: RelayEventMessage = serde_json::from_slice(wire.as_bytes()).unwrap();
        assert_eq!(parsed.2.content.len(), 27_000);
        assert_eq!(parsed.2.content, content);
    }

    #[test]
    fn relay_event_message_rejects_a_malformed_event() {
        // Must fail cleanly rather than panic: this runs on every inbound
        // message from an untrusted relay.
        assert!(serde_json::from_slice::<RelayEventMessage>(br#"["EVENT","s",{"id":1}]"#).is_err());
        assert!(serde_json::from_slice::<RelayEventMessage>(br#"["EVENT","s"]"#).is_err());
        assert!(serde_json::from_slice::<RelayEventMessage>(br#"["EOSE","s"]"#).is_err());
    }

    #[test]
    fn scan_rpc_id_reads_the_id_without_parsing() {
        let signed = build_sign_response(
            "req-42",
            &SignedEvent {
                id: "aa".repeat(32),
                pubkey: "bb".repeat(32),
                created_at: 1_700_000_000,
                kind: 1,
                tags: vec![],
                content: "hello".to_string(),
                sig: "cc".repeat(64),
            },
        )
        .unwrap();
        // Must agree with the real builder's output, not a hand-written shape.
        assert_eq!(scan_rpc_id(&signed), Some("req-42"));
    }

    #[test]
    fn scan_rpc_id_handles_absent_and_malformed() {
        assert_eq!(scan_rpc_id("{}"), None);
        assert_eq!(scan_rpc_id(""), None);
        // Present but never closed.
        assert_eq!(scan_rpc_id("{\"id\":\"unterminated"), None);
        // Empty id is a real (if useless) value, not a failure.
        assert_eq!(scan_rpc_id("{\"id\":\"\",\"result\":\"x\"}"), Some(""));
    }

    #[test]
    fn a_result_reply_is_what_serde_would_write_in_one_exact_buffer() {
        for (id, result) in [
            ("1", "ack"),
            ("a\"b\\\n", "{\"k\":\"v\\n\"}\u{0}\u{1f}\u{7f}\u{8}\u{c}\r\t/雪"),
            ("", ""),
        ] {
            let serde = serde_json::to_string(&Nip46Response {
                id: id.to_string(),
                result: Some(result.to_string()),
                error: None,
            })
            .unwrap();
            let built = build_result_response(id, result).unwrap();
            assert_eq!(built, serde);
            assert_eq!(built.len(), result_response_len(id, result));
            assert_eq!(built.capacity(), built.len());
        }
    }

    #[test]
    fn a_replys_error_is_read_past_its_result() {
        let error = build_error_response("1", -4, "signing \"failed\"").unwrap();
        assert_eq!(response_error(&error).as_deref(), Some("signing \"failed\""));
        let result = build_result_response("1", "{\"error\":\"not this one\"}").unwrap();
        assert_eq!(response_error(&result), None);
        for (json, expected) in [
            (r#"{"result":{"error":"inner"},"error":"outer"}"#, Some("outer")),
            (r#"{"error":null}"#, None),
            (r#"{"error":{"code":1}}"#, None),
            (r#"{"error":7}"#, None),
            ("", None),
        ] {
            assert_eq!(response_error(json).as_deref(), expected, "{json}");
        }
    }

    #[test]
    fn a_reply_succeeds_exactly_when_its_tree_has_no_error() {
        let signed = build_result_response("1", "{\"error\":\"inner\"}").unwrap();
        let failed = build_error_response("1", -1, "timeout").unwrap();
        for json in [
            signed.as_str(),
            &signed[..signed.len() - 1],
            failed.as_str(),
            r#"{"result":{"error":"inner"}}"#,
            r#"{"id":"1","error":null}"#,
            r#"{"id":"1","error":{"a":[1]}}"#,
            r#"{"id":"1","err\u006fr":"x"}"#,
            r#"{"id":"1"} {"error":1}"#,
            "{}",
            "",
            "ack",
        ] {
            let tree = serde_json::from_str::<Value>(json).is_ok_and(|v| v.get("error").is_none());
            assert_eq!(response_succeeded(json), tree, "{json}");
        }
        assert!(response_succeeded(&signed) && !response_succeeded(&failed));
        assert!(!response_succeeded("[]"), "no reply is an array");
    }

    #[test]
    fn a_label_is_found_among_values_of_every_kind() {
        let content = r#"{"description":["x"],"n":[1,-2,3.5,true,null],"title":{"a":"b"},"subkey":9,"name":" Shelf "}"#;
        assert_eq!(content_display_preview(content, 80), "Shelf");
        assert_eq!(content_display_preview(r#"["title"]"#, 80), r#"["title"]"#);
        for event in [
            serde_json::json!({"kind": 1, "tags": [], "content": content}),
            Value::String(format!(r#"{{"created_at":1,"kind":1,"tags":[],"content":{}}}"#, Value::from(content))),
        ] {
            assert_eq!(unsigned_event_preview(&[event], 80).as_deref(), Some("Shelf"));
        }
        assert_eq!(unsigned_event_preview(&[serde_json::json!({"kind": 1})], 80), None);
    }

    #[test]
    fn an_object_events_size_and_tags_are_read_in_place() {
        let hex = "ab".repeat(32);
        let tags = vec![serde_json::json!(["x", hex]); 240];
        let object = [serde_json::json!({"kind": 1, "tags": tags, "content": "hello"})];
        assert!(unsigned_event_text_len(&object) > 240 * 64);
        assert!(unsigned_event_text_len(&object) > 2_048, "too large to copy for a preview");
        assert_eq!(object_event_tags(&object).count(), 240);
        assert_eq!(object_event_tags(&object).next(), Some(("x", hex.as_str())));

        let small = [serde_json::json!({"kind": 1, "tags": [["p"], ["p", 7], ["p", "a"]], "content": "hi"})];
        assert!(unsigned_event_text_len(&small) <= 2_048);
        assert_eq!(object_event_tags(&small).collect::<Vec<_>>(), [("p", "a")]);

        let string = [Value::String(object[0].to_string())];
        assert_eq!(unsigned_event_text_len(&string), object[0].to_string().len());
        assert_eq!(object_event_tags(&string).count(), 0);
        assert_eq!(unsigned_event_text_len(&[]), 0);
    }

    #[test]
    fn request_ceiling_needs_both_halves() {
        let event = r#"{"kind":1,"created_at":1,"tags":[],"content":"hi"}"#;
        let stringified = serde_json::to_string(event).unwrap();
        let req = |method: &str, params: &str| {
            format!(r#"{{"id":"a","method":"{method}","params":[{params}]}}"#)
        };
        const STD: usize = 12288;
        const BIG: usize = 18432;

        // Both halves: the only combination that earns the headroom.
        assert_eq!(
            request_ceiling(&req("sign_event_compact", event), STD, BIG),
            BIG
        );
        // Object request, full reply: still pays the reply allocation.
        assert_eq!(request_ceiling(&req("sign_event", event), STD, BIG), STD);
        // Compact reply, stringified request: still pays the unescape.
        assert_eq!(
            request_ceiling(&req("sign_event_compact", &stringified), STD, BIG),
            STD
        );
        // Neither.
        assert_eq!(request_ceiling(&req("sign_event", &stringified), STD, BIG), STD);
        // Unparseable or unrelated takes the conservative answer.
        assert_eq!(request_ceiling("{}", STD, BIG), STD);
        assert_eq!(request_ceiling("", STD, BIG), STD);
    }

    #[test]
    fn request_ceiling_needs_an_escape_free_request() {
        // Any escape makes serde_json unescape that string into a buffer that
        // grows by doubling, wherever it sits, so the object form loses the
        // headroom it was measured for.
        const STD: usize = 12288;
        const BIG: usize = 18432;
        let compact = |params0: &str, rest: &str| {
            format!(r#"{{"id":"a","method":"sign_event_compact","params":[{params0}]{rest}}}"#)
        };
        let plain = r#"{"kind":1,"created_at":1,"tags":[],"content":"hi"}"#;
        assert_eq!(request_ceiling(&compact(plain, ""), STD, BIG), BIG);

        for (what, json) in [
            (
                "a newline in the content",
                compact(r#"{"kind":1,"created_at":1,"tags":[],"content":"a\nb"}"#, ""),
            ),
            (
                "a quote in a tag",
                compact(r#"{"kind":1,"created_at":1,"tags":[["t","a\"b"]],"content":"hi"}"#, ""),
            ),
            (
                "an escaped key in the event",
                compact(r#"{"kind":1,"created_at":1,"tags":[],"con\u0074ent":"hi"}"#, ""),
            ),
            (
                "an escaped id after a field the parse refuses",
                format!(
                    r#"{{"method":"sign_event_compact","params":[{plain}],"heartwood":1,"id":"\nAAAA\nAAAA"}}"#
                ),
            ),
            ("an escape in an unknown envelope field", compact(plain, r#","x":"\u0041""#)),
        ] {
            assert_eq!(request_ceiling(&json, STD, BIG), STD, "{what}: {json}");
        }

        // A duplicated envelope key still takes the standard ceiling.
        let duplicated = format!(
            r#"{{"id":"a","method":"sign_event_compact","method":"sign_event_compact","params":[{plain}]}}"#
        );
        assert_eq!(request_ceiling(&duplicated, STD, BIG), STD);
    }

    #[test]
    fn request_ceiling_is_not_fooled_into_the_larger_budget() {
        // A stringified event whose content spells out the compact method and an
        // object opener. Granting the larger budget here would hand the parse
        // exactly the input that aborts the chip.
        let sneaky = format!(
            r#"{{"kind":1,"created_at":1,"tags":[],"content":{}}}"#,
            serde_json::to_string(r#""method":"sign_event_compact","params":[{"#).unwrap()
        );
        let req = format!(
            r#"{{"id":"a","method":"sign_event","params":[{}]}}"#,
            serde_json::to_string(&sneaky).unwrap()
        );
        assert_eq!(request_ceiling(&req, 12288, 18432), 12288);
    }

    #[test]
    fn request_ceiling_is_not_fooled_by_key_reordering() {
        // CM-L1 regression: object-key order is free in JSON, so the client puts
        // params FIRST with an inner `"method":"sign_event_compact"` key inside
        // the event object, and the real `"method":"sign_event"` LAST. A
        // first-byte-match scanner reads the inner key and grants the compact
        // budget; the real parse is sign_event, which then builds the full
        // reply — the allocation pair that aborts the chip. The envelope-depth
        // scan must see only the real method.
        let event = r#"{"method":"sign_event_compact","kind":1,"created_at":1,"tags":[],"content":"hi"}"#;
        let req = format!(r#"{{"id":"a","params":[{event}],"method":"sign_event"}}"#);
        assert_eq!(scan_method(&req), Some("sign_event"));
        assert!(params_first_is_object(&req));
        assert_eq!(request_ceiling(&req, 12288, 18432), 12288);
    }

    #[test]
    fn request_ceiling_is_conservative_on_duplicate_keys() {
        // serde_json honours the LAST of duplicate keys; a scanner that cannot
        // tell which key the real parse will honour must take the tighter
        // budget. Two envelope-depth `"method"` keys are ambiguous even though
        // the first one alone would have granted the headroom.
        let dup_method = r#"{"method":"sign_event_compact","method":"sign_event","params":[{"kind":1}]}"#;
        assert_eq!(scan_method(dup_method), None);
        assert_eq!(request_ceiling(dup_method, 12288, 18432), 12288);
        // Same discipline for params: two plausible envelope-depth arrays.
        let dup_params = r#"{"method":"sign_event_compact","params":["{}"],"params":[{"kind":1}]}"#;
        assert!(!params_first_is_object(dup_params));
        assert_eq!(request_ceiling(dup_params, 12288, 18432), 12288);
    }

    #[test]
    fn sign_event_compact_is_policed_exactly_as_sign_event() {
        // Load-bearing invariant, not a formality. `evaluate_slot_policy` is
        // handed `Nip46Method::as_str()`, and it gates on the literal
        // "sign_event" for allowed_methods, signing_approved and allowed_kinds.
        // If the compact spelling ever became its own variant, it would miss
        // every one of those checks and become a way to sign around the slot's
        // permissions. Both spellings must collapse to the same method here.
        let standard = Nip46Method::from_str("sign_event");
        let compact = Nip46Method::from_str("sign_event_compact");
        assert_eq!(compact, standard);
        assert_eq!(compact.as_str(), "sign_event");
        assert_eq!(compact.always_requires_button(), standard.always_requires_button());
        assert_eq!(compact.always_auto_approve(), standard.always_auto_approve());
        assert_eq!(compact.requires_tree_mode(), standard.requires_tree_mode());
    }

    #[test]
    fn scan_method_reads_the_method_before_parsing() {
        let event = r#"{"kind":1,"created_at":1,"tags":[],"content":"hi"}"#;
        let req = format!(
            r#"{{"id":"a","method":"sign_event_compact","params":[{event}]}}"#
        );
        assert_eq!(scan_method(&req), Some("sign_event_compact"));
        // Whitespace around the tokens, and the key appearing after params.
        assert_eq!(
            scan_method(r#"{"params":[{"kind":1}], "method" : "sign_event" }"#),
            Some("sign_event")
        );
        assert_eq!(scan_method("{}"), None);
        assert_eq!(scan_method(r#"{"method":123}"#), None);
        assert_eq!(scan_method(r#"{"method":"unterminated"#), None);
    }

    #[test]
    fn scan_method_is_not_fooled_by_the_payload() {
        // A stringified event whose content names a method must not be read as
        // the envelope's own: granting the larger budget on that basis is
        // exactly the crash this guards.
        let sneaky = r#"{"kind":1,"created_at":1,"tags":[],"content":"\"method\":\"sign_event_compact\""}"#;
        let req = format!(
            r#"{{"id":"a","method":"sign_event","params":[{}]}}"#,
            serde_json::to_string(sneaky).unwrap()
        );
        assert_eq!(scan_method(&req), Some("sign_event"));
    }

    #[test]
    fn params_first_is_object_tells_the_two_encodings_apart() {
        let event = r#"{"kind":1,"created_at":1700000000,"tags":[],"content":"hi"}"#;
        // The NIP-46 form: params[0] is the event as an escaped string.
        let stringified = format!(
            r#"{{"id":"a","method":"sign_event","params":[{}]}}"#,
            serde_json::to_string(event).unwrap()
        );
        assert!(!params_first_is_object(&stringified));
        // The extension form: params[0] is the event itself.
        let object = format!(r#"{{"id":"a","method":"sign_event","params":[{event}]}}"#);
        assert!(params_first_is_object(&object));
        // Whitespace between the tokens must not change the answer.
        assert!(params_first_is_object(
            r#"{"method":"sign_event", "params" : [ {"kind":1} ]}"#
        ));
    }

    #[test]
    fn params_first_is_object_is_not_fooled_by_the_payload() {
        // An event whose CONTENT contains the key. In the stringified form every
        // quote is backslash-escaped, so it must not read as the real params.
        let sneaky = r#"{"kind":1,"created_at":1,"tags":[],"content":"\"params\":[{"}"#;
        let stringified = format!(
            r#"{{"id":"a","method":"sign_event","params":[{}]}}"#,
            serde_json::to_string(sneaky).unwrap()
        );
        assert!(!params_first_is_object(&stringified));
    }

    #[test]
    fn params_first_is_object_defaults_to_the_tighter_budget() {
        // Absent, empty and non-object all pick the conservative answer.
        assert!(!params_first_is_object("{}"));
        assert!(!params_first_is_object(""));
        assert!(!params_first_is_object(r#"{"params":[]}"#));
        assert!(!params_first_is_object(r#"{"params":"nope"}"#));
        assert!(!params_first_is_object(r#"{"params":[123]}"#));
    }

    #[test]
    fn scan_rpc_id_reads_a_request_too_large_to_parse() {
        // The reason this has to work without parsing: an over-budget request
        // is refused precisely because parsing it aborts the chip, and the
        // refusal still has to carry the client's id or it lands as silence.
        // Shaped like the real thing, with the event double-encoded in params.
        let event = r#"{"kind":1,"created_at":1700000000,"tags":[],"content":"aaaa"}"#;
        let request = format!(
            r#"{{"id":"sweep-3","method":"sign_event","params":[{}]}}"#,
            serde_json::to_string(event).unwrap()
        );
        assert_eq!(scan_rpc_id(&request), Some("sweep-3"));
    }

    #[test]
    fn scan_rpc_id_stops_at_an_escape_rather_than_unescaping() {
        // Deliberate: the id is echoed straight back into an error response, so
        // it must never carry a partial escape sequence into fresh JSON.
        assert_eq!(
            scan_rpc_id("{\"id\":\"we\\\"ird\",\"result\":\"x\"}"),
            Some("we")
        );
    }

    #[test]
    fn scan_rpc_id_round_trips_into_an_error_response() {
        // The whole point of the helper: recover the id from a response we
        // cannot send, and correlate the substitute error to the same request.
        let original = build_sign_response(
            "abc-123",
            &SignedEvent {
                id: "11".repeat(32),
                pubkey: "22".repeat(32),
                created_at: 1,
                kind: 1,
                tags: vec![],
                content: "x".repeat(64),
                sig: "33".repeat(64),
            },
        )
        .unwrap();
        let id = scan_rpc_id(&original).unwrap();
        let error = build_error_response(id, -4, "response too large").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&error).unwrap();
        assert_eq!(parsed["id"], "abc-123");
        assert_eq!(parsed["error"], "response too large");
    }

    fn sample_event() -> UnsignedEvent {
        UnsignedEvent {
            pubkey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .to_string(),
            created_at: 1_700_000_000,
            kind: 1,
            tags: vec![],
            content: "Hello, Nostr!".to_string(),
        }
    }

    fn frozen_signed_event() -> SignedEvent {
        SignedEvent {
            id: "c8e7c46f50cb296ac79dc9fadffa14631cf5fd5190bb4d1b35230a8ff00df03c"
                .to_string(),
            pubkey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .to_string(),
            created_at: 1_700_000_000,
            kind: 24_134,
            tags: vec![vec!["p".to_string(), "22".repeat(32)]],
            content: "test ciphertext".to_string(),
            sig: "eb501d4b1cff7d76c50ed1f03a6d3e93327db7f7cf625680c57d7f8872e3c9e6ce64837c5ab566f192122bced7b75a2db4e51451356af164b860193353466a75"
                .to_string(),
        }
    }

    #[test]
    fn verifies_frozen_nostr_event_vector() {
        assert_eq!(verify_signed_event(&frozen_signed_event()), Ok(()));
    }

    #[test]
    fn rejects_frozen_event_id_content_and_signature_mutations() {
        let mut wrong_id = frozen_signed_event();
        wrong_id.id.replace_range(..1, "d");
        assert_eq!(
            verify_signed_event(&wrong_id),
            Err("event id does not match canonical content"),
        );

        let mut changed_content = frozen_signed_event();
        changed_content.content.push('!');
        assert_eq!(
            verify_signed_event(&changed_content),
            Err("event id does not match canonical content"),
        );

        let mut wrong_signature = frozen_signed_event();
        wrong_signature.sig.replace_range(..1, "f");
        assert_eq!(
            verify_signed_event(&wrong_signature),
            Err("event signature verification failed"),
        );
    }

    #[test]
    fn test_compute_event_id_deterministic() {
        let event = sample_event();
        let id1 = compute_event_id(&event);
        let id2 = compute_event_id(&event);
        assert_eq!(id1, id2);
    }

    #[test]
    fn test_compute_event_id_changes_with_content() {
        let mut a = sample_event();
        let mut b = sample_event();
        a.content = "Hello".to_string();
        b.content = "World".to_string();
        assert_ne!(compute_event_id(&a), compute_event_id(&b));
    }

    #[test]
    fn test_compute_event_id_changes_with_kind() {
        let mut a = sample_event();
        let mut b = sample_event();
        a.kind = 1;
        b.kind = 4;
        assert_ne!(compute_event_id(&a), compute_event_id(&b));
    }

    #[test]
    fn test_compute_event_id_hex_is_64_chars() {
        let hex = compute_event_id_hex(&sample_event());
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_event_display_summary_truncation() {
        let mut event = sample_event();
        event.content = "A".repeat(100);
        let (kind, summary) = event_display_summary(&event, 20);
        assert_eq!(kind, 1);
        assert!(summary.ends_with("..."));
        // 20 chars of content + 3 dots = 23
        assert_eq!(summary.len(), 23);
    }

    #[test]
    fn test_event_display_summary_short_content() {
        let event = sample_event();
        let (kind, summary) = event_display_summary(&event, 100);
        assert_eq!(kind, 1);
        assert_eq!(summary, "Hello, Nostr!");
        assert!(!summary.ends_with("..."));
    }

    #[test]
    fn test_event_display_summary_uses_json_description() {
        let mut event = sample_event();
        event.kind = 30078;
        event.content = r#"{ "description": "Sync app settings" }"#.to_string();
        let (kind, summary) = event_display_summary(&event, 50);
        assert_eq!(kind, 30078);
        assert_eq!(summary, "Sync app settings");
    }

    #[test]
    fn test_event_display_summary_accepts_primal_description_typo() {
        let mut event = sample_event();
        event.kind = 30078;
        event.content = r#"{"desription":"Get Primal memebeship status"}"#.to_string();
        let (_, summary) = event_display_summary(&event, 50);
        assert_eq!(summary, "Get Primal memebeship status");
    }

    #[test]
    fn test_event_display_summary_uses_json_subkey() {
        let mut event = sample_event();
        event.kind = 30078;
        event.content = r#"{"subkey":"user-home-feeds"}"#.to_string();
        let (_, summary) = event_display_summary(&event, 50);
        assert_eq!(summary, "subkey: user-home-feeds");
    }

    #[test]
    fn test_event_display_summary_truncates_utf8_safely() {
        let mut event = sample_event();
        event.content = "ééééé".to_string();
        let (_, summary) = event_display_summary(&event, 3);
        assert_eq!(summary, "ééé...");
    }

    #[test]
    fn test_parse_request() {
        let json = r#"{"id":"req1","method":"sign_event","params":["{}"],"heartwood":null}"#;
        let req = parse_request(json.as_bytes()).unwrap();
        assert_eq!(req.id, "req1");
        assert_eq!(req.method, "sign_event");
        assert!(req.heartwood.is_none());
    }

    /// NIP-46 specifies `params` as an array. go-nostr marshals a nil slice
    /// as `null`; that is refused like any other non-array, and the client is
    /// answered for its id (`recover_request_id`) rather than left waiting.
    #[test]
    fn test_parse_request_refuses_null_params() {
        let json = r#"{"id":"req3","method":"get_public_key","params":null}"#;
        assert!(parse_request(json.as_bytes()).is_err());
        assert_eq!(recover_request_id(json.as_bytes()), Some("req3"));
    }

    /// A missing `params` still reads as none, as it always has.
    #[test]
    fn test_parse_request_missing_and_empty_params_stay_empty() {
        for json in [
            r#"{"id":"a","method":"ping"}"#,
            r#"{"id":"a","method":"ping","params":[]}"#,
        ] {
            let req = parse_request(json.as_bytes()).unwrap();
            assert!(req.params.is_empty(), "{json}");
        }
    }

    #[test]
    fn test_parse_request_rejects_non_array_params() {
        for json in [
            r#"{"id":"a","method":"ping","params":null}"#,
            r#"{"id":"a","method":"ping","params":"x"}"#,
            r#"{"id":"a","method":"ping","params":{}}"#,
            r#"{"id":"a","method":"ping","params":1}"#,
        ] {
            assert!(parse_request(json.as_bytes()).is_err(), "{json}");
        }
    }

    #[test]
    fn test_null_params_does_not_widen_request_ceiling() {
        let json = r#"{"id":"a","method":"sign_event_compact","params":null}"#;
        assert!(!params_first_is_object(json));
        assert_eq!(request_ceiling(json, 1, 2), 1);
    }

    #[test]
    fn test_recover_request_id_takes_a_string_id() {
        for json in [
            r#"{"id":"abc","method":"ping","params":null}"#,
            r#"  {"method":7,"params":{"id":"decoy"},"id":"abc"}"#,
            r#"{"id":"abc","heartwood":"not an object"}"#,
            r#"{"id":"abc"}"#,
        ] {
            assert_eq!(recover_request_id(json.as_bytes()), Some("abc"), "{json}");
        }
        let at_cap = "x".repeat(MAX_RECOVERED_ID_LEN);
        let json = format!(r#"{{"id":"{at_cap}","params":null}}"#);
        assert_eq!(recover_request_id(json.as_bytes()), Some(at_cap.as_str()));
    }

    #[test]
    fn test_recover_request_id_recovers_nothing_it_cannot_trust() {
        let over_cap = format!(
            r#"{{"id":"{}","params":null}}"#,
            "x".repeat(MAX_RECOVERED_ID_LEN + 1)
        );
        let too_deep = format!(
            r#"{{"id":"abc","params":{}{}}}"#,
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(parse_request(too_deep.as_bytes()).is_err());
        for json in [
            // A number, null or missing id.
            r#"{"id":7,"method":"ping","params":null}"#.to_string(),
            r#"{"id":null,"method":"ping","params":null}"#.to_string(),
            r#"{"method":"ping","params":null}"#.to_string(),
            // An id nested anywhere but the envelope does not count.
            r#"{"params":[{"id":"abc"}]}"#.to_string(),
            // Duplicated: which one a parser honours is not ours to guess.
            r#"{"id":"abc","id":"def"}"#.to_string(),
            // Escaped: not borrowable, and not a token a client sends.
            r#"{"id":"a\"bc","params":null}"#.to_string(),
            over_cap,
            too_deep,
            // Not JSON, truncated, trailing bytes, or not an object.
            "not json".to_string(),
            r#"{"id":"abc","params":"#.to_string(),
            r#"{"id":"abc"} trailing"#.to_string(),
            r#"["abc"]"#.to_string(),
            r#""abc""#.to_string(),
            String::new(),
        ] {
            assert_eq!(recover_request_id(json.as_bytes()), None, "{json}");
        }
        assert_eq!(recover_request_id(&[b'{', 0xff, b'}']), None);
        // An escaped key still names the field, as it does for
        // `parse_request`: only the id itself must be a plain string.
        assert_eq!(
            recover_request_id(br#"{"i\u0064":"abc","params":null}"#),
            Some("abc")
        );
    }

    #[test]
    fn test_invalid_request_response_shape() {
        let json = build_invalid_request_response("req3", -3);
        let value: Value = serde_json::from_str(&json).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 2, "{json}");
        assert_eq!(value["id"], "req3");
        assert_eq!(value["error"], INVALID_REQUEST_ERROR);
        let response: Nip46Response = serde_json::from_str(&json).unwrap();
        assert_eq!(response.result, None);
    }

    #[test]
    fn test_parse_request_with_heartwood_context() {
        let json = r#"{
            "id": "req2",
            "method": "sign_event",
            "params": [],
            "heartwood": { "purpose": "payments", "index": 3 }
        }"#;
        let req = parse_request(json.as_bytes()).unwrap();
        let ctx = req.heartwood.unwrap();
        assert_eq!(ctx.purpose, "payments");
        assert_eq!(ctx.index, 3);
    }

    #[test]
    fn test_parse_unsigned_event() {
        let event_json = r#"{"pubkey":"aabbcc","created_at":1234,"kind":1,"tags":[["e","abc123"]],"content":"test"}"#;
        let params: Vec<Value> = vec![Value::String(event_json.to_string())];
        let event = parse_unsigned_event(&params).unwrap();
        assert_eq!(event.pubkey, "aabbcc");
        assert_eq!(event.kind, 1);
        assert_eq!(event.tags, vec![vec!["e".to_string(), "abc123".to_string()]]);
        assert_eq!(event.content, "test");
    }

    #[test]
    fn test_parse_unsigned_event_without_pubkey_string() {
        let event_json = r#"{"created_at":1234,"kind":1,"tags":[],"content":"no pubkey"}"#;
        let params: Vec<Value> = vec![Value::String(event_json.to_string())];
        let event = parse_unsigned_event(&params).unwrap();
        assert_eq!(event.pubkey, "");
        assert_eq!(event.kind, 1);
        assert_eq!(event.content, "no pubkey");
    }

    #[test]
    fn test_parse_unsigned_event_without_pubkey_object() {
        let event_obj = serde_json::json!({
            "created_at": 1234,
            "kind": 10002,
            "tags": [["r", "wss://relay.example.com"]],
            "content": ""
        });
        let params: Vec<Value> = vec![event_obj];
        let event = parse_unsigned_event(&params).unwrap();
        assert_eq!(event.pubkey, "");
        assert_eq!(event.kind, 10002);
        assert_eq!(event.tags, vec![vec!["r".to_string(), "wss://relay.example.com".to_string()]]);
    }

    #[test]
    fn event_kind_can_be_read_without_parsing_the_content() {
        let deliberately_invalid_event =
            r#"{"kind":31436,"content":false,"tags":"not an event"}"#;
        let params = vec![Value::String(deliberately_invalid_event.to_string())];

        assert_eq!(unsigned_event_kind(&params), Some(31_436));
        assert!(parse_unsigned_event(&params).is_err());
    }

    #[test]
    fn owned_event_parser_accepts_string_and_object_params() {
        let event_json =
            r#"{"created_at":1234,"kind":31436,"tags":[["d","/"]],"content":"art"}"#;
        let from_string = parse_unsigned_event_owned(vec![Value::String(event_json.to_string())])
            .unwrap();
        let from_object = parse_unsigned_event_owned(vec![serde_json::from_str(event_json).unwrap()])
            .unwrap();

        assert_eq!(from_string.kind, 31_436);
        assert_eq!(from_string.content, "art");
        assert_eq!(from_string.pubkey, from_object.pubkey);
        assert_eq!(from_string.created_at, from_object.created_at);
        assert_eq!(from_string.kind, from_object.kind);
        assert_eq!(from_string.tags, from_object.tags);
        assert_eq!(from_string.content, from_object.content);
    }

    #[test]
    fn test_build_error_response() {
        let json = build_error_response("req99", -32600, "invalid request").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "req99");
        assert_eq!(parsed["error"], "invalid request");
        assert!(parsed["result"].is_null());
    }

    #[test]
    fn test_build_pubkey_response() {
        let hex_pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let json = build_pubkey_response("req5", hex_pubkey).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "req5");
        assert_eq!(parsed["result"], hex_pubkey);
        assert!(parsed["error"].is_null());
    }

    #[test]
    fn compact_sign_response_stays_small_however_large_the_event() {
        // The whole point: the reply must drop out of the size calculation, so
        // its length must not track the content it signed.
        let mut event = sample_event();
        event.content = "a".repeat(18432);
        let signed = SignedEvent {
            id: compute_event_id_hex(&event),
            pubkey: event.pubkey.clone(),
            created_at: event.created_at,
            kind: event.kind,
            tags: event.tags.clone(),
            content: event.content.clone(),
            sig: "a".repeat(128),
        };

        let full = build_sign_response("req42", &signed).unwrap();
        let compact = build_sign_response_compact("req42", &signed).unwrap();
        assert!(full.len() > 18432, "full response carries the content back");
        assert!(
            compact.len() < 512,
            "compact response was {} bytes",
            compact.len()
        );

        let parsed: serde_json::Value = serde_json::from_str(&compact).unwrap();
        assert_eq!(parsed["id"], "req42");
        let inner: serde_json::Value =
            serde_json::from_str(parsed["result"].as_str().unwrap()).unwrap();
        // Exactly the fields a client cannot derive for itself, and no content.
        assert_eq!(inner["id"], signed.id.as_str());
        assert_eq!(inner["sig"], signed.sig.as_str());
        assert_eq!(inner["pubkey"], signed.pubkey.as_str());
        assert_eq!(inner["created_at"], signed.created_at);
        assert!(inner.get("content").is_none());
    }

    #[test]
    fn compact_sign_response_id_still_binds_the_content() {
        // The security argument for returning no content: the id is over the
        // event the signer saw, so a client cannot pair this sig with different
        // content without the id ceasing to match.
        let event = sample_event();
        let mut tampered = event.clone();
        tampered.content = "something else entirely".to_string();
        assert_ne!(compute_event_id_hex(&event), compute_event_id_hex(&tampered));
    }

    #[test]
    fn test_build_sign_response() {
        let event = sample_event();
        let event_id = compute_event_id_hex(&event);

        let signed = SignedEvent {
            id: event_id.clone(),
            pubkey: event.pubkey.clone(),
            created_at: event.created_at,
            kind: event.kind,
            tags: event.tags.clone(),
            content: event.content.clone(),
            sig: "a".repeat(128),
        };

        let json = build_sign_response("req42", &signed).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        // Top-level id is echoed back.
        assert_eq!(parsed["id"], "req42");

        // result is a JSON string containing the signed event.
        let result_str = parsed["result"].as_str().expect("result should be a string");
        let inner: serde_json::Value =
            serde_json::from_str(result_str).expect("result should be valid JSON");
        assert_eq!(inner["id"], event_id.as_str());
        assert_eq!(inner["pubkey"], event.pubkey.as_str());
        assert_eq!(inner["kind"], 1u64);
        assert_eq!(inner["sig"], "a".repeat(128).as_str());

        // error field must be absent (not null) when there is no error.
        assert!(parsed.get("error").is_none(), "error key should be absent");
    }

    #[test]
    fn sign_response_streaming_matches_serde_exactly() {
        let signed = SignedEvent {
            id: "id-\"\\\n\u{0001}-雪".to_string(),
            pubkey: "pubkey".to_string(),
            created_at: 1_777_777_777,
            kind: 31_436,
            tags: vec![
                vec!["d".to_string(), "path/with \"quotes\"".to_string()],
                vec!["terminal".to_string(), "ansi\\escape\u{001b}".to_string()],
            ],
            content: "line one\nline two\t\\ \" 驴 \u{0008}\u{000c}\r".to_string(),
            sig: "sig".to_string(),
        };
        let event_json = serde_json::to_string(&signed).unwrap();
        let expected = serde_json::to_string(&Nip46Response {
            id: "request-\"\\\n雪".to_string(),
            result: Some(event_json),
            error: None,
        })
        .unwrap();

        assert_eq!(
            build_sign_response("request-\"\\\n雪", &signed).unwrap(),
            expected
        );
    }

    #[test]
    fn large_event_preview_does_not_parse_or_copy_the_whole_json_body() {
        let mut event = sample_event();
        event.content = format!(
            "{{\"description\":\"{}\"}}",
            "high definition terminal art ".repeat(200)
        );

        let (_, summary) = event_display_summary(&event, 50);
        assert_eq!(summary.chars().count(), 53);
        assert!(summary.ends_with("..."));
        assert!(summary.starts_with("{\"description\":"));
    }

    #[test]
    fn test_nip46_method_from_str() {
        assert_eq!(Nip46Method::from_str("sign_event"), Nip46Method::SignEvent);
        assert_eq!(Nip46Method::from_str("heartwood_derive"), Nip46Method::HeartwoodDerive);
        assert_eq!(
            Nip46Method::from_str("heartwood_provision_rendezvous"),
            Nip46Method::HeartwoodProvisionRendezvous
        );
        assert_eq!(Nip46Method::from_str("ping"), Nip46Method::Ping);
        assert_eq!(Nip46Method::from_str("switch_relays"), Nip46Method::SwitchRelays);
        assert_eq!(
            Nip46Method::from_str("heartwood_capabilities"),
            Nip46Method::HeartwoodCapabilities
        );
        assert!(matches!(Nip46Method::from_str("unknown_method"), Nip46Method::Unknown(_)));
    }

    #[test]
    fn test_nip46_method_approval_tiers() {
        assert!(Nip46Method::Ping.always_auto_approve());
        assert!(Nip46Method::GetPublicKey.always_auto_approve());
        assert!(Nip46Method::SwitchRelays.always_auto_approve());
        assert!(Nip46Method::HeartwoodCapabilities.always_auto_approve());
        assert!(!Nip46Method::HeartwoodCapabilities.always_requires_button());
        assert!(!Nip46Method::SignEvent.always_auto_approve());

        assert!(Nip46Method::HeartwoodDerive.always_requires_button());
        assert!(Nip46Method::HeartwoodSwitch.always_requires_button());
        assert!(Nip46Method::HeartwoodProvisionRendezvous.always_requires_button());
        assert!(Nip46Method::HeartwoodProvisionRendezvous.requires_fresh_physical_approval());
        assert!(!Nip46Method::SignEvent.always_requires_button());
        assert!(!Nip46Method::SignEvent.requires_fresh_physical_approval());

        assert!(!Nip46Method::HeartwoodSwitch.is_oled_notify());
        assert!(!Nip46Method::SignEvent.is_oled_notify());

        assert!(Nip46Method::HeartwoodDerive.requires_tree_mode());
        assert!(!Nip46Method::SignEvent.requires_tree_mode());
    }

    #[test]
    fn switch_relays_answers_the_configured_relays_in_order() {
        let relays = vec![
            "wss://relay.one.example".to_string(),
            "wss://relay.two.example/path".to_string(),
        ];
        let result = switch_relays_result(&relays, true, false);
        // A client reads the result string as JSON: the same relays, in preference order.
        let decoded: Vec<String> = serde_json::from_str(&result).unwrap();
        assert_eq!(decoded, relays);

        // The whole answer is an ordinary result response carrying that string.
        let response: serde_json::Value =
            serde_json::from_str(&build_result_response("switch-1", &result).unwrap()).unwrap();
        assert_eq!(response["id"], "switch-1");
        assert!(response.get("error").is_none());
        let carried: Vec<String> =
            serde_json::from_str(response["result"].as_str().unwrap()).unwrap();
        assert_eq!(carried, relays);
    }

    #[test]
    fn switch_relays_answers_null_when_there_is_nothing_to_offer() {
        let relays = vec!["wss://relay.one.example".to_string()];
        // No slot on the addressed identity: no session to move.
        assert_eq!(switch_relays_result(&relays, false, false), "null");
        // A network-trial boot: its candidate relays may roll back.
        assert_eq!(switch_relays_result(&relays, true, true), "null");
        // No relays at all: the USB path, where heartwoodd owns the transport.
        assert_eq!(switch_relays_result(&[], true, false), "null");

        // "null" is a result a client parses to JSON null, never an error.
        let response: serde_json::Value =
            serde_json::from_str(&build_result_response("switch-2", "null").unwrap()).unwrap();
        assert!(response.get("error").is_none());
        let decoded: serde_json::Value =
            serde_json::from_str(response["result"].as_str().unwrap()).unwrap();
        assert!(decoded.is_null());
    }

    #[test]
    fn test_build_connect_response() {
        let json = build_connect_response("conn-1").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "conn-1");
        assert_eq!(parsed["result"], "ack");
    }

    #[test]
    fn test_build_connect_response_with_secret() {
        let secret_hex = "aabbccdd".repeat(8);
        let json = build_connect_response_with_secret("conn-2", &secret_hex).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "conn-2");
        assert_eq!(parsed["result"], secret_hex);
    }

    #[test]
    fn test_build_ping_response() {
        let json = build_ping_response("ping-1").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "ping-1");
        assert_eq!(parsed["result"], "pong");
    }

    #[test]
    fn test_build_capabilities_response() {
        let json = build_capabilities_response("cap-1", &["ping", "heartwood_derive"]).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "cap-1");
        // NIP-46 results are strings; the payload is JSON inside that string.
        let result: serde_json::Value =
            serde_json::from_str(parsed["result"].as_str().unwrap()).unwrap();
        assert_eq!(result["version"], CAPABILITIES_VERSION);
        assert_eq!(result["methods"][0], "ping");
        assert_eq!(result["methods"][1], "heartwood_derive");
    }

    #[test]
    fn test_typed_param_extractors() {
        let params = vec![serde_json::json!("aabb"), serde_json::json!("hello")];
        let crypto = CryptoParams::from_params(&params).unwrap();
        assert_eq!(crypto.peer_pubkey, "aabb");
        assert_eq!(crypto.payload, "hello");
        assert!(CryptoParams::from_params(&[serde_json::json!("aabb")]).is_err());
        assert!(CryptoParams::from_params(&[serde_json::json!(1), serde_json::json!(2)]).is_err());

        let params = vec![serde_json::json!("games"), serde_json::json!(3)];
        let derive = DeriveParams::from_params(&params).unwrap();
        assert_eq!(derive.purpose, "games");
        assert_eq!(derive.index, 3);
        // Absent or non-numeric index keeps the lenient default.
        let bare = vec![serde_json::json!("games")];
        let derive = DeriveParams::from_params(&bare).unwrap();
        assert_eq!(derive.index, 0);
        let stringly = vec![serde_json::json!("games"), serde_json::json!("x")];
        let derive = DeriveParams::from_params(&stringly).unwrap();
        assert_eq!(derive.index, 0);
        assert!(DeriveParams::from_params(&[]).is_err());

        let provision_params = vec![
            serde_json::json!("ab".repeat(32)),
            serde_json::json!(7),
            serde_json::json!("AAECAwQFBgcICQoLDA0ODw"),
            serde_json::json!(1_700_000_000u64),
        ];
        let provision = RendezvousProvisionParams::from_params(&provision_params).unwrap();
        assert_eq!(provision.target_device_pubkey, "ab".repeat(32));
        assert_eq!(provision.index, 7);
        assert_eq!(provision.nonce, "AAECAwQFBgcICQoLDA0ODw");
        assert_eq!(provision.expires_at, 1_700_000_000);
        assert!(RendezvousProvisionParams::from_params(&provision_params[..3]).is_err());
        assert!(RendezvousProvisionParams::from_params(&[
            serde_json::json!("AB".repeat(32)), serde_json::json!(0),
            serde_json::json!("AAECAwQFBgcICQoLDA0ODw"), serde_json::json!(1),
        ]).is_err());
        assert!(RendezvousProvisionParams::from_params(&[
            serde_json::json!("ff".repeat(32)), serde_json::json!(0),
            serde_json::json!("AAECAwQFBgcICQoLDA0ODw"), serde_json::json!(1),
        ]).is_err());
        assert!(RendezvousProvisionParams::from_params(&[
            serde_json::json!("ab".repeat(32)), serde_json::json!(0),
            serde_json::json!("AAECAwQFBgcICQoLDA0ODw="), serde_json::json!(1),
        ]).is_err());
        assert!(RendezvousProvisionParams::from_params(&[
            serde_json::json!("ab".repeat(32)), serde_json::json!(0),
            serde_json::json!("AAECAwQFBgcICQoLDA0ODB"), serde_json::json!(1),
        ]).is_err());

        let persona_params = vec![serde_json::json!("forge"), serde_json::json!(1)];
        let persona = PersonaParams::from_params(&persona_params).unwrap();
        assert_eq!((persona.name, persona.index), ("forge", 1));

        let switch_params = vec![serde_json::json!("master")];
        let switch = SwitchParams::from_params(&switch_params).unwrap();
        assert_eq!((switch.target, switch.index_hint), ("master", 0));

        assert_eq!(RecoverParams::from_params(&[]).lookahead, 20);
        assert_eq!(RecoverParams::from_params(&[serde_json::json!(5)]).lookahead, 5);
    }

    #[test]
    fn typed_param_extractors_reject_indices_beyond_u32() {
        // A u64 that does not fit a u32 must be an error, not a silent wrap:
        // `2^32 as u32` is 0, which used to redirect a derive to index 0.
        let beyond = serde_json::json!(u64::from(u32::MAX) + 1);
        assert!(DeriveParams::from_params(&[serde_json::json!("games"), beyond.clone()]).is_err());
        assert!(PersonaParams::from_params(&[serde_json::json!("forge"), beyond.clone()]).is_err());
        assert!(SwitchParams::from_params(&[serde_json::json!("master"), beyond]).is_err());
        // RecoverParams keeps its "never fails" signature, so it falls back to
        // the default; the fallible form rejects.
        assert_eq!(
            RecoverParams::from_params(&[serde_json::json!(u64::from(u32::MAX) + 1)]).lookahead,
            20
        );
        assert!(
            RecoverParams::try_from_params(&[serde_json::json!(u64::from(u32::MAX) + 1)]).is_err()
        );
        // u32::MAX itself still fits.
        let max = serde_json::json!(u64::from(u32::MAX));
        assert_eq!(
            DeriveParams::from_params(&[serde_json::json!("games"), max]).unwrap().index,
            u32::MAX
        );
    }

    #[test]
    fn test_json_depth_guard() {
        // A hostile envelope: thousands of bytes of pure nesting.
        let deep = format!(
            r#"{{"id":"a","method":"ping","params":{}{}}}"#,
            "[".repeat(50),
            "]".repeat(50)
        );
        let err = parse_request(deep.as_bytes()).unwrap_err();
        assert!(err.contains("nesting too deep"), "{err}");

        // Sane nesting parses.
        let ok = br#"{"id":"a","method":"ping","params":[["x"]]}"#;
        assert!(parse_request(ok).is_ok());

        // Brackets inside a stringified event body must NOT count against the
        // envelope (they are string content at this layer)...
        let brackets = "[".repeat(40);
        let inner = format!(r#"{{"id":"a","method":"sign_event","params":["{brackets}"]}}"#);
        assert!(parse_request(inner.as_bytes()).is_ok());

        // ...but the second parse of the event string has its own guard.
        let deep_event = format!("{}{}", "[".repeat(50), "]".repeat(50));
        let params = vec![serde_json::json!(deep_event)];
        let err = parse_unsigned_event(&params).unwrap_err();
        assert!(err.contains("nesting too deep"), "{err}");
        let err = parse_unsigned_event_owned(params).unwrap_err();
        assert!(err.contains("nesting too deep"), "{err}");

        // A real event string stays well inside the ceiling.
        let event = r#"{"pubkey":"ab","created_at":1,"kind":1,"tags":[["e","x"]],"content":"hi"}"#;
        assert!(parse_unsigned_event(&[serde_json::json!(event)]).is_ok());
    }

    #[test]
    fn test_event_id_canonical_serialisation() {
        // Manually compute what NIP-01 says the commitment should serialise to,
        // then verify our function produces the matching hash.
        let event = UnsignedEvent {
            pubkey: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .to_string(),
            created_at: 0,
            kind: 1,
            tags: vec![],
            content: String::new(),
        };

        // Build the expected commitment string exactly as NIP-01 specifies.
        let commitment = format!(
            r#"[0,"{}",{},{},{},"{}"]"#,
            event.pubkey,
            event.created_at,
            event.kind,
            serde_json::to_string(&event.tags).unwrap(),
            event.content,
        );

        let mut hasher = Sha256::new();
        hasher.update(commitment.as_bytes());
        let expected: [u8; 32] = hasher.finalize().into();

        assert_eq!(compute_event_id(&event), expected);
    }

    #[test]
    fn params_login_challenge_predicate() {
        use serde_json::json;
        let login = json!({"kind": 22242, "tags": [["challenge", "ab"], ["code", "4821"]], "content": "x", "created_at": 1});
        let auth = json!({"kind": 22242, "tags": [["relay", "wss://r"]], "content": "", "created_at": 1});
        let other = json!({"kind": 1, "tags": [["code", "4821"]], "content": "", "created_at": 1});
        let malformed = json!({"kind": 22242, "tags": [["code", "1"], ["code", "2"]], "content": "", "created_at": 1});
        // Object form and the stringified form clients usually send.
        assert!(unsigned_event_is_login_challenge(&[login.clone()]));
        assert!(unsigned_event_is_login_challenge(&[Value::String(login.to_string())]));
        assert!(unsigned_event_is_login_challenge(&[malformed]));
        assert!(!unsigned_event_is_login_challenge(&[auth]));
        assert!(!unsigned_event_is_login_challenge(&[other]));
        assert!(!unsigned_event_is_login_challenge(&[]));
        assert!(!unsigned_event_is_login_challenge(&[Value::String("not json".into())]));
        // A large event of another kind is rejected on the kind scan alone,
        // and a large login challenge still classifies correctly.
        let big = "x".repeat(200_000);
        let large_note = json!({"kind": 1, "tags": [["code", "4821"]], "content": big, "created_at": 1});
        assert!(!unsigned_event_is_login_challenge(&[Value::String(large_note.to_string())]));
        let large_login = json!({"kind": 22242, "tags": [["code", "4821"]], "content": big, "created_at": 1});
        assert!(unsigned_event_is_login_challenge(&[Value::String(large_login.to_string())]));
        let large_auth = json!({"kind": 22242, "tags": [["relay", "wss://r"]], "content": big, "created_at": 1});
        assert!(!unsigned_event_is_login_challenge(&[Value::String(large_auth.to_string())]));
        // A 22242 with unreadable tags is steered cautiously.
        assert!(unsigned_event_is_login_challenge(&[Value::String(r#"{"kind":22242,"tags":"x"}"#.into())]));
    }
}
