// common/src/policy.rs
//
// Client approval policy types shared between firmware and bridge.
#[allow(unused_imports)]
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde::{Deserialize, Serialize};

pub use crate::method_set::MethodSet;

/// Maximum connection slots per master, and one more than the highest slot
/// index. 16 until phase C of the compact pairing record (2026-12-04): a
/// firmware with the old cap refuses a table holding more than 16 slots, or
/// any slot index of 16 or more, and quarantines that identity (the record
/// decoder's `TooManySlots` / `SlotIndex`, and `validate_slot_table` for a
/// JSON table), so a downgrade fails closed. Whether a table fits is still
/// decided by the NVS growth gate first (`nvs_budget::growth_allowed`).
pub const MAX_CONNECT_SLOTS: u8 = 32;

/// The longest slot label a new pairing or a rename may set, in bytes of
/// UTF-8. Set 2026-12-04: before it labels had no limit, so one long label
/// made a `list_clients` page of its own and one past NIP-44's limit stopped
/// a paged walk there. Only creation and rename apply it; a stored label of
/// any length still decodes, lists, exports and imports, and nothing
/// rewrites it.
pub const MAX_SLOT_LABEL_LEN: usize = 64;

/// The refusal where the owner or the operator typed the label.
pub const SLOT_LABEL_TOO_LONG: &str = "label too long: at most 64 bytes";

/// A label the owner or the operator typed: refused, not cut, over
/// [`MAX_SLOT_LABEL_LEN`] bytes.
pub fn check_slot_label(label: &str) -> Result<(), &'static str> {
    if label.len() <= MAX_SLOT_LABEL_LEN {
        Ok(())
    } else {
        Err(SLOT_LABEL_TOO_LONG)
    }
}

/// A label an app supplied for itself (a `nostrconnect` name, `connect`
/// metadata): cut to at most [`MAX_SLOT_LABEL_LEN`] bytes at a character
/// boundary, so a long name never costs the app its pairing.
pub fn truncate_slot_label(label: &str) -> &str {
    if label.len() <= MAX_SLOT_LABEL_LEN {
        return label;
    }
    let mut end = MAX_SLOT_LABEL_LEN;
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    &label[..end]
}

/// How many bytes serde_json writes for `s` as a JSON string, quotes
/// included, counted without writing it: a quote, a backslash and the five
/// control bytes with a short escape (`\b \t \n \f \r`) take two, every other byte
/// below 0x20 takes six (`\u00XX`), and everything else is written as is.
pub fn json_string_len(s: &str) -> usize {
    2 + s
        .bytes()
        .map(|b| match b {
            b'"' | b'\\' | 0x08 | 0x09 | 0x0a | 0x0c | 0x0d => 2,
            0..=0x1f => 6,
            _ => 1,
        })
        .sum::<usize>()
}

/// A floor under one slot's JSON, from the only strings a stored slot can
/// carry at any length: its label (uncapped before 2026-12-04, and never
/// rewritten) and its method names (at most 32 of 64 bytes, any UTF-8),
/// each at its escaped length, less the method names in `skip`, which a
/// writer leaves out. The JSON carries at least these bytes, so a counter
/// can refuse on this floor before it writes a slot into a scratch buffer,
/// and a label of control bytes (six bytes each, escaped) is never written
/// out only to be refused.
pub fn slot_json_floor(slot: &ConnectSlot, skip: &[&str]) -> usize {
    json_string_len(&slot.label)
        + slot
            .allowed_methods
            .iter()
            .filter(|m| !skip.contains(m))
            .map(json_string_len)
            .sum::<usize>()
}

/// Maximum client pubkeys retained per slot. A slot's secret is a shared
/// credential, so every device that pairs with it is remembered and stays
/// auto-approved. Beyond this cap the oldest entry is dropped (FIFO), never
/// the current one, on both the legacy and the per-client-consent path
/// (`authorize_pubkey_on_slot`; the consent path refused a ninth key from
/// 2026-09-22 until 2026-10-09). Keep
/// this modest: the persisted blob for a full table must fit the NVS read
/// buffer in the firmware's `load_from_nvs`.
pub const MAX_AUTHORIZED_PUBKEYS: usize = 8;

/// Maximum identities recorded as approved per slot. Beyond it an identity
/// still works but prompts on every request; nothing is evicted. With
/// 16-hex-char tags the field adds at most 265 bytes to a slot's JSON.
pub const MAX_APPROVED_IDENTITIES: usize = 16;

/// Bytes of an x-only pubkey kept per approved identity (stored as hex).
pub const IDENTITY_TAG_BYTES: usize = 8;

/// A named connection slot for a specific master.
///
/// Each slot has its own bunker URI secret. The slot -- not the ephemeral
/// client pubkey -- is the stable identity. Every client that connects with
/// the slot secret is remembered in `authorized_pubkeys` and stays auto-approved;
/// clients are never evicted by a later pairing, so multiple devices sharing one
/// slot (e.g. signet-app on a phone plus a desktop) all sign without prompting.
#[derive(Debug, Clone)]
pub struct ConnectSlot {
    /// Slot index (0 to `MAX_CONNECT_SLOTS` - 1).
    pub slot_index: u8,
    /// Human-readable label (e.g. "nostrudel desktop").
    pub label: String,
    /// The 32-byte bunker secret, generated by hardware RNG. Lowercase hex
    /// on every wire and in every file ([`parse_key_hex`] reads it back).
    pub secret: [u8; 32],
    /// The most-recently-connected client pubkey. Always also present in
    /// `authorized_pubkeys`; kept separately for display ("who's active").
    pub current_pubkey: Option<[u8; 32]>,
    /// Which NIP-46 methods are auto-approved for this slot.
    /// Empty means no policy-controlled method is auto-approved.
    /// Held as a [`MethodSet`]: the order given and every entry are kept.
    pub allowed_methods: MethodSet,
    /// Which event kinds are auto-approved for sign_event.
    pub allowed_kinds: Vec<u64>,
    /// Whether to auto-approve matching requests (true) or just OLED-notify (false).
    pub auto_approve: bool,
    /// True once the user has physically approved a sign_event via button press.
    pub signing_approved: bool,
    /// When true, methods and event kinds outside this slot's policy are denied
    /// instead of falling back to a physical button prompt. New remotely-managed
    /// v2 slots set this; legacy slots default false to preserve first-sign TOFU.
    pub strict_permissions: bool,
    /// Every client pubkey that has paired with this slot's secret. All are
    /// auto-approvable (subject to the slot's other gates). Capped at
    /// `MAX_AUTHORIZED_PUBKEYS`. Old NVS blobs without this field deserialise
    /// to an empty vec; `current_pubkey` still matches via [`slot_authorizes`],
    /// so an already-bound client keeps working until it next re-pairs.
    /// Held as raw keys, lowercase hex on every wire.
    pub authorized_pubkeys: Vec<[u8; 32]>,
    /// Family-bunker C4 (2026-08-14 escalation schema §1.5): when true, an
    /// interactive (ButtonRequired) request on this slot is parked and
    /// escalated to the guardian's phone instead of running the physical
    /// button window. Default false keeps today's button behaviour.
    pub escalate: bool,
    /// C4 §1.2: when true, a strict auto-deny on this slot records a
    /// petition and emits a low-priority guardian notice. The deny stays
    /// enforced throughout; the petition is purely a message.
    pub petition_on_deny: bool,
    /// C5 §2.1: when true, device-emitted audit rumors for this slot's
    /// bound identity are additionally gift-wrapped to this slot's client
    /// pubkey (the child's own paired device), best effort.
    pub audit_child_wrap: bool,
    /// C4/C5 guardian copy: when true, notices addressed to this slot's bound
    /// identity are additionally gift-wrapped to its current client key.
    /// Kept distinct from `audit_child_wrap`, so a dependant's audit reader
    /// never becomes an implicit guardian-notice recipient.
    pub guardian_notice_wrap: bool,
    /// The identity (64-char hex pubkey) this pairing is bound to, when the
    /// operator recorded one. The C5 child-wrap scan keys off it: a
    /// policy-decided signing as identity X wraps to every slot of the owning
    /// master with `audit_child_wrap` and `bound_identity == X`.
    ///
    /// Setting it also APPROVES that identity for this pairing: the identity
    /// gate ([`identity_approved`]) treats the binding as approved on legacy
    /// and strict slots alike, without a button. Change it only through
    /// [`set_slot_bound_identity`], which clears the approved list.
    pub bound_identity: Option<String>,
    /// Identities the owner has physically approved this pairing to sign,
    /// encrypt or decrypt as: [`identity_tag`]s (16 lowercase hex chars each)
    /// concatenated with no separator, at most [`MAX_APPROVED_IDENTITIES`].
    /// A remote client acting as any other identity is raised to a physical
    /// prompt, or escalated. Serialised as `ids` to keep the NVS blob small;
    /// old blobs without it deserialise empty, seeded lazily: `bound_identity`
    /// counts as approved and anything else prompts once.
    pub approved_identities: String,
    /// True once any client key has ever been bound to this slot. A key the
    /// slot never authorised binding to a slot that was bound before is a new
    /// holder of the credential and clears `approved_identities`, even when
    /// the previous key has since been removed (`current_pubkey` is `None`).
    /// Old blobs default to false: their first bind keeps what it has.
    pub was_bound: bool,
    /// Client-specific authority. Persistence uses the downgrade-safe slot codec.
    pub client_grants: Option<crate::client_grants::GrantSnapshot>,
}

/// A client's approval policy for a specific master.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientPolicy {
    /// Hex-encoded client public key (64 chars).
    pub client_pubkey: String,
    /// Human-readable label (e.g. "Bark browser").
    #[serde(default)]
    pub label: String,
    /// Which NIP-46 methods are auto-approved.
    /// Empty means no policy-controlled method is auto-approved.
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Which event kinds are auto-approved for sign_event.
    /// Empty = all kinds allowed.
    #[serde(default)]
    pub allowed_kinds: Vec<u64>,
    /// Whether to auto-approve matching requests (true) or just OLED-notify (false).
    #[serde(default)]
    pub auto_approve: bool,
}

/// Methods auto-approved on connect when the client provides a valid secret.
/// These are non-signing operations -- safe to grant without physical approval.
pub const CONNECT_SAFE_METHODS: &[&str] = &[
    "nip44_encrypt",
    "nip44_decrypt",
    "nip04_encrypt",
    "nip04_decrypt",
    "get_public_key",
];

/// Methods auto-approved after first physical button approval.
/// Includes signing -- only granted after the user explicitly approves once.
pub const TOFU_SAFE_METHODS: &[&str] = &[
    "sign_event",
    // Naming this in an exact slot only permits the client to present a
    // rendezvous provision request. Firmware pins each fresh request to a
    // physical approval; it is never a silent key-export permission.
    "heartwood_provision_rendezvous",
    "nip44_encrypt",
    "nip44_decrypt",
    "nip04_encrypt",
    "nip04_decrypt",
    "get_public_key",
];

/// Methods an authenticated operator may name in an exact v2 slot policy.
///
/// This deliberately extends, rather than changes, the legacy TOFU surface:
/// a remembered legacy client cannot gain persona-management authority merely
/// by updating firmware. An exact policy is installed through the authenticated
/// management path and is a hard ceiling for a strict slot. The three added
/// extensions only manage personas belonging to the slot's owning master;
/// they never select a caller-supplied signing identity.
pub const EXACT_POLICY_METHODS: &[&str] = &[
    "sign_event",
    // Reading the identity list. A strict slot is denied it unless listed;
    // a legacy slot earns it on a LIST IDS card, and a backup of that slot
    // must still validate on import.
    "heartwood_list_identities",
    "heartwood_provision_rendezvous",
    "heartwood_derive_persona",
    "heartwood_remove_persona",
    "heartwood_rename_persona",
    "nip44_encrypt",
    "nip44_decrypt",
    "nip04_encrypt",
    "nip04_decrypt",
    "get_public_key",
];

/// Bound exact remotely-managed policies so an authenticated but buggy manager
/// cannot grow the persisted NVS blob without limit.
pub const MAX_ALLOWED_KINDS: usize = 64;

/// A validated, exact auto-approval policy supplied by the authenticated
/// operator. `signing_approved` is deliberately not supplied independently: it
/// is derived from whether `sign_event` is present, so the two gates cannot
/// drift into an accidentally broader state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactSlotPolicy {
    pub allowed_methods: Vec<String>,
    pub allowed_kinds: Vec<u64>,
    pub auto_approve: bool,
    pub signing_approved: bool,
    /// C4 escalation gate (schema doc §1.5). Additive; defaults false.
    pub escalate: bool,
    /// C4 petition gate (schema doc §1.5). Additive; defaults false.
    pub petition_on_deny: bool,
    /// C5 dual-address child wrap (schema doc §2.1). Additive; defaults false.
    pub audit_child_wrap: bool,
    /// C4/C5 guardian client copy. Additive and opt-in; defaults false.
    pub guardian_notice_wrap: bool,
    /// Identity binding for the child-wrap scan (schema doc §2.1).
    pub bound_identity: Option<String>,
}

/// Validate and canonicalise an exact operator policy before any slot state is
/// mutated. Only methods implemented by Heartwood's standard NIP-46 handler are
/// accepted. Event kinds are meaningful only when `sign_event` is present.
pub fn validate_exact_slot_policy(
    allowed_methods: Vec<String>,
    allowed_kinds: Vec<u64>,
    auto_approve: bool,
) -> Result<ExactSlotPolicy, &'static str> {
    let mut methods = Vec::new();
    for method in allowed_methods {
        if !EXACT_POLICY_METHODS.contains(&method.as_str()) {
            return Err("policy contains an unsupported method");
        }
        if !methods.iter().any(|existing| existing == &method) {
            methods.push(method);
        }
    }

    if allowed_kinds.len() > MAX_ALLOWED_KINDS {
        return Err("policy contains too many event kinds");
    }
    let mut kinds = allowed_kinds;
    kinds.sort_unstable();
    kinds.dedup();

    let signing_approved = methods.iter().any(|method| method == "sign_event");
    if !signing_approved && !kinds.is_empty() {
        return Err("event kinds require sign_event permission");
    }

    Ok(ExactSlotPolicy {
        allowed_methods: methods,
        allowed_kinds: kinds,
        auto_approve,
        signing_approved,
        escalate: false,
        petition_on_deny: false,
        audit_child_wrap: false,
        guardian_notice_wrap: false,
        bound_identity: None,
    })
}

/// Evaluate the policy-controlled part of a slot request. Protocol-wide
/// invariants such as ping/get_public_key are handled by the caller first; this
/// helper is deliberately pure so the firmware's exact deny boundary runs in
/// host CI as well as on the ESP.
///
/// Test-only: it treats every request as not a login challenge. Production
/// code holds the event and must use [`evaluate_slot_policy_for_event`] with
/// [`is_login_challenge`], or a login challenge could be auto-approved.
#[cfg(test)]
pub fn evaluate_slot_policy(
    slot: &ConnectSlot,
    method: &str,
    event_kind: Option<u64>,
) -> ApprovalTier {
    evaluate_slot_policy_for_event(slot, method, event_kind, false)
}

/// [`evaluate_slot_policy`] for a request whose event is known:
/// `login_challenge` is [`is_login_challenge`] of the event about to be signed.
pub fn evaluate_slot_policy_for_event(
    slot: &ConnectSlot,
    method: &str,
    event_kind: Option<u64>,
    login_challenge: bool,
) -> ApprovalTier {
    if !slot.allowed_methods.iter().any(|allowed| allowed == method) {
        return if strict_slot_denies_method(slot, method) {
            ApprovalTier::Denied
        } else {
            ApprovalTier::ButtonRequired
        };
    }

    if method == "sign_event" {
        if !slot.signing_approved {
            return if slot.strict_permissions {
                ApprovalTier::Denied
            } else {
                ApprovalTier::ButtonRequired
            };
        }
        if let Some(kind) = event_kind {
            if !slot.allowed_kinds.is_empty() && !slot.allowed_kinds.contains(&kind) {
                return if slot.strict_permissions {
                    ApprovalTier::Denied
                } else {
                    ApprovalTier::ButtonRequired
                };
            }
        }
    }

    // A login challenge (kind 22242 carrying a `code` tag) logs somebody in to
    // a node's dashboard, and the login page is reachable by anyone who can
    // see the node. It is therefore never silent, whatever the slot allows: a
    // button press with the code on screen is the only way it signs. (A strict
    // slot that excludes the kind was already denied above. Plain NIP-42 relay
    // AUTH, with no `code` tag, is not a login challenge and is unaffected.)
    if method == "sign_event" && login_challenge {
        return ApprovalTier::ButtonRequired;
    }

    if slot.auto_approve {
        ApprovalTier::AutoApprove
    } else {
        ApprovalTier::ButtonRequired
    }
}

/// The event kind of an Archipelago node login challenge. Always owes a
/// physical press: see [`evaluate_slot_policy`].
pub const LOGIN_EVENT_KIND: u64 = 22242;

/// How an event reads as a node login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginChallenge<'a> {
    /// Not a login challenge: another kind, or 22242 with no `code` tag
    /// (plain NIP-42 relay AUTH). Treated exactly as before.
    No,
    /// A login challenge with exactly one valid code, to show on the card.
    Valid(&'a str),
    /// Kind 22242 with a `code` tag that is not exactly one 4 to 8 digit
    /// value. Still a login challenge for policy, but it cannot be displayed,
    /// so it must be refused: never signed, never shown as an ordinary card.
    Malformed,
}

/// Classify an event about to be signed. The one predicate every path uses.
pub fn classify_login(kind: u64, tags: &[Vec<String>]) -> LoginChallenge<'_> {
    if kind != LOGIN_EVENT_KIND {
        return LoginChallenge::No;
    }
    if !tags.iter().any(|tag| tag.first().map(String::as_str) == Some("code")) {
        return LoginChallenge::No;
    }
    match login_code_from_tags(tags) {
        Some(code) => LoginChallenge::Valid(code),
        None => LoginChallenge::Malformed,
    }
}

/// Whether the press on a sign card should record the identity it approved.
///
/// Only an `AllowAs { record: true }` card records, and never for a login
/// challenge: its heading says LOG IN, so the press consents to that login
/// alone. Any later request as the identity raises its own grant card.
pub fn press_records_identity(card: Option<CardKind>, login_challenge: bool) -> bool {
    !login_challenge && matches!(card, Some(CardKind::AllowAs { record: true }))
}

/// Whether an event is a login challenge: kind 22242 carrying any `code`
/// tag. Such an event always needs a button press.
pub fn is_login_challenge(kind: u64, tags: &[Vec<String>]) -> bool {
    classify_login(kind, tags) != LoginChallenge::No
}

/// The code a login approval screen shows large: the value of the event's one
/// `code` tag, when it is 4 to 8 ASCII digits.
///
/// Anything else yields `None` so the caller draws the ordinary sign screen:
/// no `code` tag, a value that is not 4 to 8 ASCII digits, or MORE THAN ONE
/// `code` tag. Two tags are refused rather than resolved by position, because
/// the page and the device must agree on which one the owner is comparing.
pub fn login_code_from_tags(tags: &[Vec<String>]) -> Option<&str> {
    let mut found = tags
        .iter()
        .filter(|tag| tag.first().map(String::as_str) == Some("code"));
    let tag = found.next()?;
    if found.next().is_some() {
        return None;
    }
    let value = tag.get(1)?.as_str();
    let ok = (4..=8).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
    ok.then_some(value)
}

/// The login code for an event about to be signed: [`login_code_from_tags`],
/// but only for [`LOGIN_EVENT_KIND`]. Any other kind returns `None`, so a
/// `code` tag on an ordinary event can never dress it up as a login.
pub fn login_code_for_event(kind: u64, tags: &[Vec<String>]) -> Option<&str> {
    if kind == LOGIN_EVENT_KIND {
        login_code_from_tags(tags)
    } else {
        None
    }
}

/// Exact v2 slots impose a hard method ceiling before legacy Heartwood method
/// invariants (button, OLED notify, or always-auto) are considered.
pub fn strict_slot_denies_method(slot: &ConnectSlot, method: &str) -> bool {
    slot.strict_permissions
        && !slot
            .allowed_methods
            .iter()
            .any(|allowed| allowed == method)
}

/// Grant sign_event after an explicit button/operator approval without
/// broadening any previously configured encryption or event-kind ceiling.
pub fn grant_slot_signing(slot: &mut ConnectSlot) {
    slot.signing_approved = true;
    if !slot
        .allowed_methods
        .iter()
        .any(|method| method == "sign_event")
    {
        slot.allowed_methods.insert(0, "sign_event".to_string());
    }
}

/// Whether a request acts AS an identity with that identity's key and may
/// win approval for it on a card: `sign_event` (both encodings), the four
/// NIP-04/NIP-44 methods, and `get_public_key` when it carries a Heartwood
/// context (caller supplied or a session's active identity). Without a
/// context `get_public_key` is protocol plumbing naming the identity the
/// client already addressed.
pub fn method_uses_identity_key(method: &str, has_context: bool) -> bool {
    match method {
        "sign_event" | "sign_event_compact" | "nip44_encrypt" | "nip44_decrypt"
        | "nip04_encrypt" | "nip04_decrypt" => true,
        "get_public_key" => has_context,
        _ => false,
    }
}

/// Bearer-note methods that act with the served identity's key (sealing a
/// send, deriving a share or claim key, signing an address proof with a
/// share's or legacy branch's key). They are scoped like signing but
/// have no identity card of their own: an unapproved identity is refused, and
/// approval comes from a sign or crypto prompt.
pub fn method_uses_served_key(method: &str) -> bool {
    matches!(
        method,
        "heartwood_note_send"
            | "heartwood_note_address"
            | "heartwood_note_claim"
            | "heartwood_note_address_proof"
    )
}

/// Lowercase hex of the first [`IDENTITY_TAG_BYTES`] of an x-only pubkey: the
/// form an approved identity is stored in. Matching a stored tag with another
/// identity needs about 2^64 device derivations, each behind this same gate.
pub fn identity_tag(pubkey: &[u8; 32]) -> [u8; IDENTITY_TAG_BYTES * 2] {
    let mut out = [0u8; IDENTITY_TAG_BYTES * 2];
    lower_hex_into(&pubkey[..IDENTITY_TAG_BYTES], &mut out);
    out
}

fn lower_hex_into(bytes: &[u8], out: &mut [u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for (i, byte) in bytes.iter().enumerate() {
        out[i * 2] = DIGITS[(byte >> 4) as usize];
        out[i * 2 + 1] = DIGITS[(byte & 0x0f) as usize];
    }
}

/// Whether a slot may act as `pubkey` under its ordinary policy.
///
/// A recorded `bound_identity` (full lowercase hex, as every writer stores it)
/// is always approved, strict slot or not. Otherwise the identity's tag must be
/// in `approved_identities`. An empty list (every slot written before this
/// field existed) approves nothing but the binding, so the first request after
/// upgrade prompts once for whatever identity it uses.
pub fn identity_approved(slot: &ConnectSlot, pubkey: &[u8; 32]) -> bool {
    if slot.client_grants.is_some() { return false; } // A G4 decision requires a client key.
    let mut full = [0u8; 64];
    lower_hex_into(pubkey, &mut full);
    let tag = &full[..IDENTITY_TAG_BYTES * 2];
    slot.bound_identity.as_deref().map(str::as_bytes) == Some(&full[..])
        || slot.approved_identities.as_bytes().chunks(IDENTITY_TAG_BYTES * 2).any(|t| t == tag)
}

/// Resolve persona consent for the actual authenticated client credential.
pub fn client_identity_approved(slot: &ConnectSlot, client: Option<&str>, identity: &[u8; 32]) -> bool {
    match &slot.client_grants {
        None => identity_approved(slot, identity),
        Some(grants) => client.and_then(decode_client_key).is_some_and(|key| grants.allows(&key, identity)),
    }
}

/// Re-deriving a persona is a lookup, not a mutation, when the persona is
/// already in the registry and this client may already act as it: the answer
/// names a pubkey the client can use anyway and nothing is written, so a press
/// would buy nothing. Every other `heartwood_derive_persona` keeps its press,
/// so a client cannot probe persona names to collect the owner's pubkeys.
pub fn persona_rederive_is_lookup(
    slot: Option<&ConnectSlot>,
    client: &str,
    persona_registered: bool,
    persona: &[u8; 32],
) -> bool {
    persona_registered && slot.is_some_and(|slot| client_identity_approved(slot, Some(client), persona))
}

pub fn decode_client_key(key: &str) -> Option<[u8; 32]> {
    parse_key_hex(key)
}

pub use crate::hex::parse_key_hex;

/// A slot key or secret as the lowercase hex every wire carries.
pub fn key_hex(key: &[u8; 32]) -> String {
    crate::hex::hex_encode(key)
}

/// Serialises a slot key as its lowercase hex string, without a heap copy.
pub struct HexKey<'a>(pub &'a [u8; 32]);

impl Serialize for HexKey<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 64];
        lower_hex_into(self.0, &mut buf);
        serializer.serialize_str(core::str::from_utf8(&buf).map_err(serde::ser::Error::custom)?)
    }
}

/// Serialises a list of slot keys as lowercase hex strings.
pub struct HexKeys<'a>(pub &'a [[u8; 32]]);

impl Serialize for HexKeys<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(HexKey))
    }
}

/// Only a physically/operator approved request may call this mutation.
pub fn record_client_identity(slot: &mut ConnectSlot, client: &str, identity: &[u8; 32]) -> bool {
    match &mut slot.client_grants {
        None => record_approved_identity(slot, identity),
        Some(grants) => decode_client_key(client).and_then(|key| grants.approve(&key, identity).ok()).unwrap_or(false),
    }
}

/// The card must say approve-once when remembered-consent capacity is full.
pub fn can_record_client_identity(slot: &ConnectSlot) -> bool {
    slot.client_grants.as_ref().map_or(
        slot.approved_identities.len() < MAX_APPROVED_IDENTITIES * IDENTITY_TAG_BYTES * 2,
        |g| g.grant_count() < 16,
    )
}

/// Fold identity approval into a policy tier: an unapproved identity raises
/// any non-denied tier to a physical prompt (or escalation), whatever
/// `auto_approve` or `allowed_kinds` say. Approval never lifts a tier.
pub fn apply_identity_gate(tier: ApprovalTier, approved: bool) -> ApprovalTier {
    if approved || tier == ApprovalTier::Denied {
        tier
    } else {
        ApprovalTier::ButtonRequired
    }
}

/// Record a physically approved identity on a slot. Returns true when the
/// list changed. Already approved (listed or bound) records nothing, and a
/// full list records nothing either: identities beyond it keep prompting on
/// every request, and nothing is ever evicted.
pub fn record_approved_identity(slot: &mut ConnectSlot, pubkey: &[u8; 32]) -> bool {
    if slot.client_grants.is_some() { return false; }
    let tag_chars = IDENTITY_TAG_BYTES * 2;
    if identity_approved(slot, pubkey)
        || slot.approved_identities.len() >= MAX_APPROVED_IDENTITIES * tag_chars
        // Only whole tags are ever written; anything else is not ours to extend.
        || slot.approved_identities.len() % tag_chars != 0
    {
        return false;
    }
    slot.approved_identities
        .extend(identity_tag(pubkey).iter().map(|&b| b as char));
    true
}

/// The approved identity tags of a slot, for read-only display.
pub fn approved_identity_tags(slot: &ConnectSlot) -> Vec<&str> {
    slot.approved_identities
        .as_bytes()
        .chunks(IDENTITY_TAG_BYTES * 2)
        .filter_map(|tag| core::str::from_utf8(tag).ok())
        .collect()
}

/// Change a slot's identity binding. A different binding clears the approved
/// identity list: approvals were given for the pairing as it was bound, and
/// the new binding is itself approved. Returns true when the binding changed.
pub fn set_slot_bound_identity(slot: &mut ConnectSlot, bound_identity: Option<String>) -> bool {
    if slot.bound_identity == bound_identity {
        return false;
    }
    slot.bound_identity = bound_identity;
    slot.approved_identities.clear();
    if let Some(grants) = &mut slot.client_grants { grants.clear_identities(); }
    true
}

/// Parse an identity named by a management caller: a 64-character hex x-only
/// pubkey (either case) or an `npub1...`. Anything else is refused.
pub fn parse_identity_pubkey(input: &str) -> Result<[u8; 32], &'static str> {
    const INVALID: &str = "invalid_identity: expected a 64-hex pubkey or an npub";
    if input.len() == 64 && input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return crate::hex::hex_decode(input)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(INVALID);
    }
    crate::encoding::decode_npub(input).ok_or(INVALID)
}

/// Whether `pubkey` is the slot's recorded binding. Compared without regard to
/// case, so a binding written in any case is never mistaken for a revocable
/// approval.
fn is_bound_identity(slot: &ConnectSlot, pubkey: &[u8; 32]) -> bool {
    slot.bound_identity
        .as_deref()
        .is_some_and(|bound| bound.eq_ignore_ascii_case(&crate::hex::hex_encode(pubkey)))
}

/// An identity named for revocation: a whole pubkey, or the 16-hex tag
/// `list_clients` shows for an approval whose pubkey the caller cannot name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityRef {
    Pubkey([u8; 32]),
    /// Lowercase hex, as [`identity_tag`] writes it.
    Tag([u8; IDENTITY_TAG_BYTES * 2]),
}

impl IdentityRef {
    /// The stored tag this identity is approved under.
    pub fn tag(&self) -> [u8; IDENTITY_TAG_BYTES * 2] {
        match self {
            IdentityRef::Pubkey(pubkey) => identity_tag(pubkey),
            IdentityRef::Tag(tag) => *tag,
        }
    }

    /// Whether `pubkey` is this identity: the whole key, or any key with this
    /// tag.
    pub fn matches(&self, pubkey: &[u8; 32]) -> bool {
        match self {
            IdentityRef::Pubkey(own) => own == pubkey,
            IdentityRef::Tag(tag) => identity_tag(pubkey) == *tag,
        }
    }
}

/// Parse an identity named for revocation: a 64-hex pubkey or an npub (as
/// [`parse_identity_pubkey`]), or a 16-hex identity tag in either case.
pub fn parse_identity_ref(input: &str) -> Result<IdentityRef, &'static str> {
    const INVALID: &str = "invalid_identity: expected a 64-hex pubkey, an npub or a 16-hex identity tag";
    let tag_chars = IDENTITY_TAG_BYTES * 2;
    if input.len() == tag_chars && input.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut tag = [0u8; IDENTITY_TAG_BYTES * 2];
        for (out, byte) in tag.iter_mut().zip(input.bytes()) {
            *out = byte.to_ascii_lowercase();
        }
        return Ok(IdentityRef::Tag(tag));
    }
    parse_identity_pubkey(input).map(IdentityRef::Pubkey).map_err(|_| INVALID)
}

/// Whether `identity` names the slot's binding: the whole key for a pubkey,
/// the binding's tag for a tag. Case-insensitive, so a binding written in any
/// case is never mistaken for a revocable approval.
fn names_bound_identity(slot: &ConnectSlot, identity: &IdentityRef) -> bool {
    let Some(bound) = slot.bound_identity.as_deref() else {
        return false;
    };
    match identity {
        IdentityRef::Pubkey(pubkey) => is_bound_identity(slot, pubkey),
        IdentityRef::Tag(tag) => bound
            .as_bytes()
            .get(..IDENTITY_TAG_BYTES * 2)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(tag)),
    }
}

/// What revoking one approved identity did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeIdentity {
    /// Its tag was in the approved list and is gone.
    Removed,
    /// It was not in the list: nothing changed.
    Absent,
    /// It is the slot's binding, which is approved without a list entry.
    /// Removing a tag would leave it approved, so nothing is changed.
    Bound,
}

/// Withdraw one identity's approval from a slot, leaving the pairing, its
/// methods, kinds, binding and client keys alone. The next request as that
/// identity meets the identity gate's card again. Every copy of its tag goes,
/// and only whole tags are compared.
pub fn revoke_approved_identity(slot: &mut ConnectSlot, pubkey: &[u8; 32]) -> RevokeIdentity {
    revoke_approved_identity_ref(slot, &IdentityRef::Pubkey(*pubkey))
}

/// [`revoke_approved_identity`] for a pubkey or a tag. A tag that matches the
/// binding's tag is refused like the binding itself.
pub fn revoke_approved_identity_ref(slot: &mut ConnectSlot, identity: &IdentityRef) -> RevokeIdentity {
    if slot.client_grants.is_some() {
        return revoke_client_identity_ref(slot, None, identity);
    }
    if names_bound_identity(slot, identity) {
        return RevokeIdentity::Bound;
    }
    let tag = identity.tag();
    let kept: Vec<u8> = slot
        .approved_identities
        .as_bytes()
        .chunks(IDENTITY_TAG_BYTES * 2)
        .filter(|chunk| *chunk != &tag[..])
        .flatten()
        .copied()
        .collect();
    if kept.len() == slot.approved_identities.len() {
        return RevokeIdentity::Absent;
    }
    // A removed chunk is whole ASCII, so what is left is still valid UTF-8.
    match String::from_utf8(kept) {
        Ok(kept) => {
            slot.approved_identities = kept;
            RevokeIdentity::Removed
        }
        Err(_) => RevokeIdentity::Absent,
    }
}

/// Withdraw consent for a selected credential, or all credentials in the slot.
/// A tag deliberately withdraws every matching exact or grandfathered identity.
pub fn revoke_client_identity_ref(slot: &mut ConnectSlot, client: Option<&str>, identity: &IdentityRef) -> RevokeIdentity {
    let Some(grants) = &mut slot.client_grants else { return revoke_approved_identity_ref(slot, identity); };
    let clients = match client { Some(key) => decode_client_key(key).into_iter().collect(), None => grants.client_keys() };
    let mut changed = false;
    for key in clients {
        let identities = match identity {
            IdentityRef::Pubkey(pubkey) => vec![*pubkey],
            IdentityRef::Tag(tag) => {
                let mut identities: Vec<_> = grants.approved_keys(&key).into_iter().filter(|id| identity.matches(id)).collect();
                if let Ok(bytes) = crate::hex::hex_decode(core::str::from_utf8(tag).unwrap_or("")) {
                    if bytes.len() == 8 {
                        let mut placeholder = [0u8; 32];
                        placeholder[..8].copy_from_slice(&bytes);
                        identities.push(placeholder);
                    }
                }
                identities
            }
        };
        for pubkey in identities { changed |= grants.revoke_identity(&key, &pubkey).unwrap_or(false); }
    }
    if changed { RevokeIdentity::Removed } else { RevokeIdentity::Absent }
}

/// Withdraw every recorded identity approval from a slot. The binding, if any,
/// stays approved: change it through [`set_slot_bound_identity`]. True when
/// the list changed.
pub fn clear_approved_identities(slot: &mut ConnectSlot) -> bool {
    if let Some(grants) = &mut slot.client_grants {
        slot.approved_identities.clear();
        return grants.clear_identities();
    }
    if slot.approved_identities.is_empty() {
        return false;
    }
    slot.approved_identities.clear();
    true
}

/// Whether a live approve-once verdict falls with an identity approval
/// withdrawn from `slot`: it was given to one of the slot's client keys for an
/// identity-scoped request, and for `revoked` (the whole key, or any key with
/// the tag), or (`None`, clearing
/// the list) for any identity but the slot's binding, which stays approved.
/// A verdict for a request that uses no identity key is untouched.
pub fn verdict_withdrawn(
    slot: &ConnectSlot,
    client_pubkey: &str,
    granted: Option<&[u8; 32]>,
    revoked: Option<&IdentityRef>,
) -> bool {
    let Some(granted) = granted else {
        return false;
    };
    slot_authorizes(slot, client_pubkey)
        && match revoked {
            Some(revoked) => revoked.matches(granted),
            None => slot.client_grants.is_some() || !is_bound_identity(slot, granted),
        }
}

/// Add one method to a legacy slot's auto-approved set after an explicit
/// physical approval, the way [`grant_slot_signing`] adds `sign_event`.
pub fn grant_slot_method(slot: &mut ConnectSlot, method: &str) -> bool {
    if slot.allowed_methods.iter().any(|allowed| allowed == method) {
        return false;
    }
    slot.allowed_methods.push(method.to_string());
    true
}

/// Which physical card the gate asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardKind {
    /// `ALLOW AS <identity>?`: approval lets this pairing act as the identity
    /// for every method, and is recorded unless the list is full (`record`).
    AllowAs { record: bool },
    /// `NPUB AS <identity>?`: discloses one derived pubkey, records nothing.
    NpubAs,
    /// `LIST IDS FOR <app>?`: approval adds `heartwood_list_identities` to a
    /// legacy slot's allowed methods.
    ListIds,
    /// `SWITCH TO <identity>?`: the physical hold `heartwood_switch` always
    /// needed, which now also approves the target identity like `ALLOW AS`
    /// (recorded unless the list is full, `record`). A switch policy lets
    /// through silently, or a guardian verdict, is not a card and records
    /// nothing.
    SwitchTo { record: bool },
}

/// The gate's decision for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Nothing more from the gate: the policy tier governs as before.
    Allow,
    /// Stop for this physical card first.
    Card(CardKind),
    /// Refuse.
    Deny,
}

/// Everything the gate decides from. Pure data, so the relay's pre-dispatch
/// decision and the handler's decision are the same function of the same
/// facts.
#[derive(Debug, Clone, Copy)]
pub struct GateRequest<'a> {
    /// A remote client (relay author, encrypted USB client key or a
    /// bridge-injected client). Direct USB is never gated here.
    pub has_client: bool,
    pub client_pubkey: Option<&'a str>,
    /// The client's slot; `None` for an unbound client.
    pub slot: Option<&'a ConnectSlot>,
    pub method: &'a str,
    /// The slot policy tier (`PolicyEngine::check`, pins applied).
    pub tier: ApprovalTier,
    /// The caller supplied a top-level Heartwood context.
    pub explicit_context: bool,
    /// A context applies: explicit, or a session's active identity.
    pub has_context: bool,
    /// The x-only pubkey of the key the request will use, when it uses one.
    pub identity: Option<&'a [u8; 32]>,
    /// A live guardian approve-once verdict covers this request (and, for an
    /// identity-scoped request, this identity).
    pub verdict: bool,
}

/// NIP-04/NIP-44 methods, which a remote client may use only when policy
/// auto-approves them.
fn is_crypto_method(method: &str) -> bool {
    matches!(method, "nip44_encrypt" | "nip44_decrypt" | "nip04_encrypt" | "nip04_decrypt")
}

/// The single identity and list-identities gate for a remote request.
///
/// In order: direct USB is never gated; a policy denial or an explicit
/// context on a strict slot is refused; an unbound client is refused for any
/// identity-scoped method or identity listing; a crypto method policy would
/// only prompt for is refused (a remote crypto oracle is never offered on a
/// card); `heartwood_list_identities` needs a card unless the slot lists it;
/// `heartwood_switch` policy would prompt for is the `SWITCH TO` card; an
/// identity-scoped method acting as an unapproved identity needs a card.
pub fn gate_request(request: &GateRequest<'_>) -> Gate {
    gate_request_with_vault(request, crate::owner_pairing::VaultContext::NONE)
}

/// [`gate_request`] with Rule V (one-hold pairing spec 6): on an owner
/// pairing (`owner_pairing::is_owner_pairing`), a request carrying an
/// EXPLICIT vault context (`vault`, built by
/// `owner_pairing::VaultContext::from_explicit` from the caller-supplied
/// context only) and a Rule V method (`get_public_key`, `nip44_encrypt`,
/// `nip44_decrypt`, or `sign_event` / `sign_event_compact` of kind 30078) is
/// allowed with no identity card and nothing recorded. It sits after the
/// crypto-method refusal, so a crypto method whose tier would prompt is
/// still refused, and before the `lists` check. `Gate::Allow` only skips the
/// identity card: the tier still governs through [`gate_tier`]. With
/// `VaultContext::NONE` this is exactly [`gate_request`], so every other
/// slot and request decides as before.
///
/// A separate entry point rather than a `GateRequest` field so the firmware
/// keeps compiling untouched until both its callers (the handler's
/// `plan_gate` and the relay planner, through `PolicyEngine::gate`) pass the
/// same `vault`.
pub fn gate_request_with_vault(request: &GateRequest<'_>, vault: crate::owner_pairing::VaultContext) -> Gate {
    if !request.has_client {
        return Gate::Allow;
    }
    if request.tier == ApprovalTier::Denied {
        return Gate::Deny;
    }
    let method = request.method;
    let lists = method == "heartwood_list_identities";
    let switch = method == "heartwood_switch";
    let scoped = method_uses_identity_key(method, request.has_context) || method_uses_served_key(method);
    let Some(slot) = request.slot else {
        return if scoped || lists || switch { Gate::Deny } else { Gate::Allow };
    };
    if slot.strict_permissions && request.explicit_context {
        return Gate::Deny;
    }
    if is_crypto_method(method) && request.tier == ApprovalTier::ButtonRequired {
        return Gate::Deny;
    }
    // Rule V: backups are quiet on an owner pairing.
    if crate::owner_pairing::rule_v_allows(slot, method, request.explicit_context, vault) {
        return Gate::Allow;
    }
    if lists {
        return if request.verdict || slot.allowed_methods.iter().any(|allowed| allowed == method) {
            Gate::Allow
        } else {
            Gate::Card(CardKind::ListIds)
        };
    }
    let record = can_record_client_identity(slot);
    if switch {
        return if !request.verdict && request.tier == ApprovalTier::ButtonRequired {
            Gate::Card(CardKind::SwitchTo { record })
        } else {
            Gate::Allow
        };
    }
    if !scoped {
        return Gate::Allow;
    }
    let Some(identity) = request.identity else {
        return Gate::Deny;
    };
    if request.verdict || client_identity_approved(slot, request.client_pubkey, identity) {
        Gate::Allow
    } else if method == "get_public_key" {
        Gate::Card(CardKind::NpubAs)
    } else {
        Gate::Card(CardKind::AllowAs { record })
    }
}

/// The tier a gate decision stands for, for callers that plan around tiers
/// (relay escalation, rollback snapshots, audit outcomes).
pub fn gate_tier(gate: Gate, tier: ApprovalTier) -> ApprovalTier {
    match gate {
        Gate::Allow => tier,
        Gate::Card(_) => ApprovalTier::ButtonRequired,
        Gate::Deny => ApprovalTier::Denied,
    }
}

/// What a deferred card showed, kept with the ask so its resumed dispatch can
/// prove the hold still answers the same question.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShownCard {
    /// The gate card it was (a sign card carrying ALLOW AS counts as
    /// `AllowAs`), or `None` for a policy card: HOLD TO SIGN or the method's
    /// own card.
    pub card: Option<CardKind>,
    /// The identity the card named and the request would act as: the
    /// effective identity, or a switch's target. `None` when the request uses
    /// no identity key.
    pub identity: Option<[u8; 32]>,
}

/// How a resumed ask may proceed on a completed hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeDecision {
    /// The hold answers exactly this request as it now stands.
    Proceed,
    /// The request would now act as a different identity from the card's:
    /// refuse, and never act on or record the new identity.
    IdentityChanged,
    /// The request now needs a different card from the one held: answer
    /// "send the request again" so it meets the right card.
    CardChanged,
    /// A gate card was held (the identity is now approved), but the method's
    /// own card has not been shown: answer "send the request again".
    OwnCardNext,
}

/// Compare what a card showed with what its resumed request now needs.
/// `card_now` is the gate card the request needs now (`None` for none or a
/// policy card); `identity_now` the identity it would act as now; `own_card`
/// whether the method's own card is still due after any gate card.
///
/// `recorded` says the slot itself now holds what the shown card grants: the
/// identity in its approved list (or binding) for `ALLOW AS`, the method in its
/// allowed set for `LIST IDS`. That is how a batch reads after its first ask
/// recorded the grant: the later asks need no card, and the one hold answers
/// them too. A verdict or anything else that merely lets a request through is
/// not `recorded`, so it still answers "send the request again".
pub fn resume_decision(
    shown: &ShownCard,
    card_now: Option<CardKind>,
    identity_now: Option<&[u8; 32]>,
    own_card: bool,
    recorded: bool,
) -> ResumeDecision {
    if shown.identity.as_ref() != identity_now {
        return ResumeDecision::IdentityChanged;
    }
    let granted_by_this_hold = card_now.is_none()
        && recorded
        && matches!(shown.card, Some(CardKind::AllowAs { .. } | CardKind::ListIds));
    let kind = |card: Option<CardKind>| {
        card.map(|card| match card {
            CardKind::AllowAs { .. } => 1,
            CardKind::NpubAs => 2,
            CardKind::ListIds => 3,
            CardKind::SwitchTo { .. } => 4,
        })
    };
    if kind(shown.card) != kind(card_now) && !granted_by_this_hold {
        return ResumeDecision::CardChanged;
    }
    if shown.card.is_some() && own_card {
        return ResumeDecision::OwnCardNext;
    }
    ResumeDecision::Proceed
}

/// Whether an approve-once verdict granted for `granted` (the identity the
/// guardian's notice named, if any) covers a request acting as `requested`.
/// A request that uses no identity key is covered by the method match alone;
/// an identity-scoped one only by a verdict for exactly its identity.
pub fn verdict_covers_identity(granted: Option<&[u8; 32]>, requested: Option<&[u8; 32]>) -> bool {
    requested.map_or(true, |requested| granted == Some(requested))
}

/// A marker for an ask's batching key: asks for different cards never share
/// one hold.
pub fn card_batch_marker(card: Option<CardKind>) -> &'static str {
    match card {
        None => "",
        Some(CardKind::AllowAs { .. }) => "#allow",
        Some(CardKind::NpubAs) => "#npub",
        Some(CardKind::ListIds) => "#list",
        Some(CardKind::SwitchTo { .. }) => "#switch",
    }
}

/// Sanitise one connection slot from a backup before import: signing and kind
/// ceilings are stripped (a restore never carries silent signing), as are the
/// owner mark and `heartwood_approve_bundle`, then the method ceiling is
/// re-validated. Identity approvals and the bound flag are
/// kept. Returns whether signing was stripped.
pub fn sanitise_imported_slot(slot: &mut ConnectSlot) -> Result<bool, &'static str> {
    if slot.client_grants.is_none() {
        slot.client_grants = Some(crate::client_grants::GrantSnapshot::from_legacy(slot).map_err(|_| "invalid saved client authority")?);
    }
    clear_approved_identities(slot);
    let had_signing =
        slot.signing_approved || slot.allowed_methods.iter().any(|m| m == "sign_event");
    slot.signing_approved = false;
    slot.allowed_methods.retain(|m| m != "sign_event");
    // The owner mark and the setup hold are never carried by a backup (one-hold
    // pairing spec 5.2): a hand-edited file cannot make an owner pairing, and
    // stripping them before validation keeps a backup that carries them
    // (exported on older firmware after a downgrade) importable. A restore
    // needs the setup hold again, as it needs signing approved again.
    crate::owner_pairing::strip_owner_names(&mut slot.allowed_methods);
    // Kind ceilings are meaningless without sign_event (and the validator
    // rejects the combination), so they go with it.
    slot.allowed_kinds.clear();
    let policy =
        validate_exact_slot_policy(slot.allowed_methods.to_vec(), Vec::new(), slot.auto_approve)?;
    slot.allowed_methods = policy.allowed_methods.into();
    slot.allowed_kinds = policy.allowed_kinds;
    slot.auto_approve = policy.auto_approve;
    Ok(had_signing)
}

/// Approval decision for a specific request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalTier {
    /// Proceed immediately without user interaction.
    AutoApprove,
    /// Show briefly on OLED (1s) but don't wait for button.
    OledNotify,
    /// Full OLED display with countdown bar, wait for button approval.
    ButtonRequired,
    /// The request is outside the operator-approved policy ceiling.
    Denied,
}

// ---------------------------------------------------------------------------
// Pure policy helpers (testable on host, used by firmware PolicyEngine)
// ---------------------------------------------------------------------------

/// Create a connect-time TOFU policy (no signing -- only granted on valid secret).
pub fn make_connect_policy(client_pubkey: &str) -> ClientPolicy {
    ClientPolicy {
        client_pubkey: client_pubkey.to_string(),
        label: String::new(),
        allowed_methods: CONNECT_SAFE_METHODS.iter().map(|s| s.to_string()).collect(),
        allowed_kinds: vec![],
        auto_approve: true,
    }
}

/// Create a full TOFU policy for a client after first physical button approval.
/// Includes sign_event -- only call this after the user has pressed the button.
pub fn make_tofu_policy(client_pubkey: &str) -> ClientPolicy {
    ClientPolicy {
        client_pubkey: client_pubkey.to_string(),
        label: String::new(),
        allowed_methods: TOFU_SAFE_METHODS.iter().map(|s| s.to_string()).collect(),
        allowed_kinds: vec![],
        auto_approve: true,
    }
}

/// Find a policy by client pubkey.
pub fn find_policy<'a>(
    policies: &'a [ClientPolicy],
    client_pubkey: &str,
) -> Option<&'a ClientPolicy> {
    policies.iter().find(|p| p.client_pubkey == client_pubkey)
}

/// Remove a client policy by pubkey. Returns true if found and removed.
pub fn revoke_policy(policies: &mut Vec<ClientPolicy>, client_pubkey: &str) -> bool {
    let before = policies.len();
    policies.retain(|p| p.client_pubkey != client_pubkey);
    policies.len() < before
}

/// Upsert a client policy. Replaces if client_pubkey matches, otherwise adds.
pub fn upsert_policy(policies: &mut Vec<ClientPolicy>, policy: ClientPolicy) {
    if let Some(existing) = policies
        .iter_mut()
        .find(|p| p.client_pubkey == policy.client_pubkey)
    {
        *existing = policy;
    } else {
        policies.push(policy);
    }
}

// ---------------------------------------------------------------------------
// ConnectSlot helpers (testable on host, used by firmware PolicyEngine)
// ---------------------------------------------------------------------------

/// Validate and migrate one complete master's table before serving requests.
/// Existing full-format snapshots are never reconstructed from legacy tags.
/// All candidate snapshots are prepared before any live slot is mutated.
pub fn validate_slot_table(slots: &[ConnectSlot]) -> Result<(), &'static str> {
    if slots.len() > MAX_CONNECT_SLOTS as usize { return Err("too many slots"); }
    for (position, slot) in slots.iter().enumerate() {
        if slots[..position].iter().any(|s| s.slot_index == slot.slot_index || s.secret == slot.secret) {
            return Err("duplicate slot or credential");
        }
        crate::slot_codec::validate_slot(slot)?;
    }
    Ok(())
}

pub fn migrate_client_grants(slots: &mut [ConnectSlot]) -> Result<bool, &'static str> {
    validate_slot_table(slots)?;
    let mut prepared = Vec::new();
    for slot in slots.iter() {
        prepared.push(if slot.client_grants.is_none() {
            Some(crate::client_grants::GrantSnapshot::from_legacy(slot).map_err(|_| "invalid legacy consent")?)
        } else { None });
    }
    let mut changed = false;
    for (slot, snapshot) in slots.iter_mut().zip(prepared) {
        if let Some(snapshot) = snapshot {
            slot.client_grants = Some(snapshot);
            slot.approved_identities.clear();
            changed = true;
        }
    }
    Ok(changed)
}

/// True if `pubkey` is authorised for this slot -- either the current binding
/// or any pubkey that has previously paired with the slot secret.
pub fn slot_authorizes(slot: &ConnectSlot, pubkey: &str) -> bool {
    parse_key_hex(pubkey).is_some_and(|key| slot_authorizes_key(slot, &key))
}

/// A test key from its hex, which must be lowercase 64-hex.
#[cfg(test)]
pub(crate) fn key_of(hex: &str) -> [u8; 32] {
    parse_key_hex(hex).expect("a test key is lowercase 64-hex")
}

/// [`slot_authorizes`] for a key already parsed.
pub fn slot_authorizes_key(slot: &ConnectSlot, key: &[u8; 32]) -> bool {
    slot.current_pubkey.as_ref() == Some(key) || slot.authorized_pubkeys.contains(key)
}

/// How a `connect` request's client key relates to the slot's current binding
/// and its retained authority. Computed from the slot's pre-mutation device
/// state, not from whatever state the client last observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectPubkeyClass {
    /// The pubkey is already the slot's current binding.
    Current,
    /// Not current, but present in `authorized_pubkeys`; a still-authorised
    /// client of the same pairing.
    Known,
    /// No current key, no retained keys, and `was_bound` is false: first-ever
    /// binding of the slot.
    FirstUse,
    /// Neither current nor retained, and the slot is not first-use.
    Unknown,
}

/// Classify a `connect` client key against `slot` without mutating it.
///
/// `Known` reuses [`slot_authorizes`]; because `Current` is checked first this
/// means "retained, not current". `was_bound == false` with retained keys is
/// `Unknown` only for a key not in that retained set: a legacy blob that lost
/// `was_bound` must not let a stranger inherit an existing pairing's
/// authority, while keys already present in `authorized_pubkeys` still
/// classify as `Known`.
pub fn classify_connect_pubkey(slot: &ConnectSlot, pubkey: &str) -> ConnectPubkeyClass {
    let key = parse_key_hex(pubkey);
    if key.is_some() && slot.current_pubkey == key {
        ConnectPubkeyClass::Current
    } else if slot_authorizes(slot, pubkey) {
        ConnectPubkeyClass::Known
    } else if slot.current_pubkey.is_none()
        && !slot.was_bound
        && slot.authorized_pubkeys.is_empty()
    {
        ConnectPubkeyClass::FirstUse
    } else {
        ConnectPubkeyClass::Unknown
    }
}

/// The `ADD DEVICE` card a `connect` waits on before its key is bound
/// ([`connect_card`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectCard {
    /// The pairing can sign now, so the new device would gain its signing
    /// (DS-H2).
    AddDevice,
    /// The pairing is full, so the new device pushes out the oldest one,
    /// whether or not the pairing can sign (#228).
    ReplaceOldest,
}

impl ConnectCard {
    /// The line under `ADD DEVICE`, where the owner reads that a device goes.
    /// It is cut where the panel ends: `ui-preview` checks it fits them all.
    pub fn line(self) -> &'static str {
        match self {
            ConnectCard::AddDevice => "connect",
            ConnectCard::ReplaceOldest => "replaces oldest",
        }
    }
}

/// Which card a `connect` that presented `slot`'s secret waits on, or `None`
/// when its key may be bound at once.
///
/// A device the pairing remembers never waits, nor does the first device of a
/// pairing that was never used. Any other key is a new holder of the slot
/// secret, a bearer credential that may have been copied, so it waits for the
/// owner when binding it would give it signing or push another device out.
pub fn connect_card(slot: &ConnectSlot, pubkey: &str) -> Option<ConnectCard> {
    if classify_connect_pubkey(slot, pubkey) != ConnectPubkeyClass::Unknown {
        return None;
    }
    if pairing_is_full(slot) {
        Some(ConnectCard::ReplaceOldest)
    } else if slot.allowed_methods.iter().any(|m| m == "sign_event") {
        Some(ConnectCard::AddDevice)
    } else {
        None
    }
}

/// Whether [`authorize_pubkey_on_slot`] would forget a key to make room for
/// one it does not hold.
fn pairing_is_full(slot: &ConnectSlot) -> bool {
    let held = match &slot.client_grants {
        Some(grants) => grants.member_count(),
        None => {
            let apart = slot.current_pubkey.as_ref().is_some_and(|key| !slot.authorized_pubkeys.contains(key));
            slot.authorized_pubkeys.len() + usize::from(apart)
        }
    };
    held >= MAX_AUTHORIZED_PUBKEYS
}

/// Return current client keys explicitly opted in to receive a guardian's
/// C4/C5 copy. A matching identity alone is not enough: the policy flag keeps
/// child audit readers from becoming guardian-notice recipients by accident.
/// The relay validates the returned public-key strings before use.
pub fn guardian_notice_recipient_pubkeys(
    slots: &[ConnectSlot],
    guardian_identity: &str,
) -> Vec<[u8; 32]> {
    slots
        .iter()
        .filter(|slot| {
            slot.guardian_notice_wrap
                && slot.bound_identity.as_deref() == Some(guardian_identity)
        })
        .filter_map(|slot| slot.current_pubkey)
        .collect()
}

/// Remove a stale remembered client key without changing the slot credential
/// or policy. The current key is deliberately not removable here: it is the
/// live holder and must be evicted by revoking/rotating the whole slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveAuthorizedPubkey {
    Removed,
    Current,
    Missing,
}

pub fn remove_authorized_pubkey(
    slot: &mut ConnectSlot,
    pubkey: &str,
) -> RemoveAuthorizedPubkey {
    // A key that is not lowercase 64-hex names no stored key.
    let Some(key) = parse_key_hex(pubkey) else { return RemoveAuthorizedPubkey::Missing; };
    if slot.current_pubkey == Some(key) {
        return RemoveAuthorizedPubkey::Current;
    }
    let before = slot.authorized_pubkeys.len();
    slot.authorized_pubkeys.retain(|candidate| *candidate != key);
    if let Some(grants) = &mut slot.client_grants { let _ = grants.remove_client(&key); }
    if slot.authorized_pubkeys.len() < before {
        RemoveAuthorizedPubkey::Removed
    } else {
        RemoveAuthorizedPubkey::Missing
    }
}

/// Authorise `pubkey` on a slot: make it the current binding and remember it in
/// `authorized_pubkeys`. The outgoing `current_pubkey` is preserved in the set,
/// so an earlier device stays auto-approved instead of being evicted. The set
/// is de-duplicated and FIFO-capped at [`MAX_AUTHORIZED_PUBKEYS`].
pub fn authorize_pubkey_on_slot(slot: &mut ConnectSlot, pubkey: &str) -> bool {
    // Keys are held as bytes, so a key that is not lowercase 64-hex cannot be
    // bound. The grant path always refused one; the legacy path used to store
    // it, and the slot then failed validation at its next save.
    let Some(key) = parse_key_hex(pubkey) else { return false; };
    // A key this slot never authorised is a new holder of the credential: an
    // owner pairing's mark was given to the phone whose words the owner
    // compared, so it goes (one-hold pairing spec 5.2: any connect class but
    // Current/Known). The new key must run the setup hold itself.
    let new_holder = !slot_authorizes_key(slot, &key);
    if let Some(grants) = &mut slot.client_grants {
        // A full pairing forgets its oldest key, as `MAX_AUTHORIZED_PUBKEYS`
        // always promised, rather than refusing the newcomer. Never the
        // current key, and with it go only that key's own consent records,
        // so a device that comes back later is new and asks again. On the
        // signer a new key gets here only after the owner's hold when the
        // pairing is full or can sign (`connect_card`).
        let mut next = grants.clone();
        let mut evicted = None;
        match next.add_client(key) {
            Ok(_) => {}
            Err(crate::client_grants::GrantError::ClientCapacity) => {
                let current = slot.current_pubkey;
                let Some(oldest) = next.client_keys().into_iter().find(|k| Some(*k) != current) else {
                    return false;
                };
                if next.remove_client(&oldest).is_err() || next.add_client(key).is_err() {
                    return false;
                }
                evicted = Some(oldest);
            }
            Err(_) => return false,
        }
        *grants = next;
        if let Some(oldest) = evicted {
            slot.authorized_pubkeys.retain(|p| *p != oldest);
        }
        slot.was_bound = true;
        if let Some(previous) = slot.current_pubkey.take() {
            if !slot.authorized_pubkeys.contains(&previous) { push_key(&mut slot.authorized_pubkeys, previous); }
        }
        if !slot.authorized_pubkeys.contains(&key) { push_key(&mut slot.authorized_pubkeys, key); }
        slot.current_pubkey = Some(key);
        if new_holder { crate::owner_pairing::drop_owner_mark(slot); }
        return true;
    }
    // A client key this slot has never authorised, replacing one it had, is a
    // new holder of the credential: identity approvals were given to the old
    // one and do not carry over. A key that paired before keeps them, so two
    // devices sharing one slot do not reset each other.
    if (slot.was_bound || slot.current_pubkey.is_some() || !slot.authorized_pubkeys.is_empty())
        && !slot_authorizes_key(slot, &key)
    {
        slot.approved_identities.clear();
    }
    if new_holder {
        crate::owner_pairing::drop_owner_mark(slot);
    }
    slot.was_bound = true;
    if let Some(prev) = slot.current_pubkey.take() {
        if prev != key {
            push_authorized(slot, prev);
        }
    }
    push_authorized(slot, key);
    slot.current_pubkey = Some(key);
    true
}

/// Move `pubkey` onto exactly one slot within a master, then authorise it there.
///
/// A client key must never inherit whichever policy happens to appear first in
/// the slot vector. Before binding the target, remove that key from every other
/// slot's current and retained-authority fields. Other clients sharing those
/// slots are preserved. Returns false without mutation when `slot_index` does
/// not exist.
pub fn authorize_pubkey_on_unique_slot(
    slots: &mut [ConnectSlot],
    slot_index: u8,
    pubkey: &str,
) -> bool {
    let Some(target_pos) = slots.iter().position(|slot| slot.slot_index == slot_index) else {
        return false;
    };

    let mut target = slots[target_pos].clone();
    if !authorize_pubkey_on_slot(&mut target, pubkey) { return false; }
    // `authorize_pubkey_on_slot` refuses a key that does not parse.
    let Some(key) = parse_key_hex(pubkey) else { return false; };
    for (position, slot) in slots.iter_mut().enumerate() {
        if position == target_pos {
            continue;
        }
        if slot.current_pubkey == Some(key) {
            slot.current_pubkey = None;
        }
        slot.authorized_pubkeys.retain(|candidate| *candidate != key);
        if let Some(grants) = &mut slot.client_grants { let _ = grants.remove_client(&key); }
    }

    slots[target_pos] = target;
    true
}

/// True when `after` differs from `before` in anything a waiting approval may
/// depend on, so the approval must be withdrawn and asked again.
///
/// Two things are deliberately not authority. Which of a slot's authorised
/// keys is the current one: a retained client reconnecting only moves that
/// marker, and cancelling every waiting card for it meant two apps sharing a
/// pairing cancelled each other's cards whenever they took turns to connect.
/// And the display label. The set of authorised keys still counts, and so
/// does the current key on a slot that sends guardian notices, because those
/// go to the current key.
pub fn slot_authority_changed(before: &[ConnectSlot], after: &[ConnectSlot]) -> bool {
    before.len() != after.len()
        || before.iter().zip(after).any(|(a, b)| !same_slot_authority(a, b))
}

fn same_slot_authority(a: &ConnectSlot, b: &ConnectSlot) -> bool {
    // Exhaustive on purpose: a new field fails to compile here until someone
    // decides whether it is authority.
    let ConnectSlot {
        slot_index,
        label: _,
        secret,
        current_pubkey,
        allowed_methods,
        allowed_kinds,
        auto_approve,
        signing_approved,
        strict_permissions,
        authorized_pubkeys: _,
        escalate,
        petition_on_deny,
        audit_child_wrap,
        guardian_notice_wrap,
        bound_identity,
        approved_identities,
        was_bound,
        client_grants,
    } = a;
    *slot_index == b.slot_index
        && *secret == b.secret
        && *allowed_methods == b.allowed_methods
        && *allowed_kinds == b.allowed_kinds
        && *auto_approve == b.auto_approve
        && *signing_approved == b.signing_approved
        && *strict_permissions == b.strict_permissions
        && *escalate == b.escalate
        && *petition_on_deny == b.petition_on_deny
        && *audit_child_wrap == b.audit_child_wrap
        && *guardian_notice_wrap == b.guardian_notice_wrap
        && *bound_identity == b.bound_identity
        && *approved_identities == b.approved_identities
        && *was_bound == b.was_bound
        && *client_grants == b.client_grants
        && client_key_set(a) == client_key_set(b)
        && (!*guardian_notice_wrap || *current_pubkey == b.current_pubkey)
}

fn client_key_set(slot: &ConnectSlot) -> Vec<&[u8; 32]> {
    let mut keys: Vec<&[u8; 32]> = slot
        .current_pubkey
        .iter()
        .chain(slot.authorized_pubkeys.iter())
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Remove every client pubkey that is authorised by more than one slot.
///
/// This is the fail-closed boot migration for state written before unique slot
/// ownership was enforced. Picking the first or last slot could silently retain
/// the broader policy; removing an ambiguous key from all slots forces the app
/// to prove possession of exactly one slot secret on its next connect. Returns
/// true when any authority field changed.
pub fn remove_ambiguous_pubkeys(slots: &mut [ConnectSlot]) -> bool {
    let mut owners: Vec<([u8; 32], usize)> = Vec::new();
    let mut ambiguous: Vec<[u8; 32]> = Vec::new();

    for (position, slot) in slots.iter().enumerate() {
        for pubkey in slot
            .current_pubkey
            .iter()
            .chain(slot.authorized_pubkeys.iter())
        {
            if ambiguous.iter().any(|candidate| candidate == pubkey) {
                continue;
            }
            match owners.iter().find(|(candidate, _)| candidate == pubkey) {
                Some((_, owner)) if *owner != position => ambiguous.push(*pubkey),
                Some(_) => {}
                None => owners.push((*pubkey, position)),
            }
        }
    }

    if ambiguous.is_empty() {
        return false;
    }

    let mut changed = false;
    for slot in slots.iter_mut() {
        if slot
            .current_pubkey
            .as_ref()
            .map(|pubkey| ambiguous.iter().any(|candidate| candidate == pubkey))
            .unwrap_or(false)
        {
            slot.current_pubkey = None;
            changed = true;
        }
        let before = slot.authorized_pubkeys.len();
        slot.authorized_pubkeys
            .retain(|pubkey| !ambiguous.iter().any(|candidate| candidate == pubkey));
        if let Some(grants) = &mut slot.client_grants {
            for key in &ambiguous { let _ = grants.remove_client(key); }
        }
        changed |= slot.authorized_pubkeys.len() != before;
    }
    changed
}

/// Add a pubkey to a slot's authorised set (de-duplicated, FIFO-capped).
fn push_authorized(slot: &mut ConnectSlot, pubkey: [u8; 32]) {
    if slot.authorized_pubkeys.contains(&pubkey) {
        return;
    }
    while slot.authorized_pubkeys.len() >= MAX_AUTHORIZED_PUBKEYS {
        slot.authorized_pubkeys.remove(0);
    }
    push_key(&mut slot.authorized_pubkeys, pubkey);
}

/// Append a key with room for exactly one more: a pairing holds a key or two,
/// and `Vec`'s first growth reserves four (128 bytes) for every one of them.
fn push_key(keys: &mut Vec<[u8; 32]>, key: [u8; 32]) {
    keys.reserve_exact(1);
    keys.push(key);
}

/// Find a slot that authorises this client pubkey (current binding or set).
pub fn find_slot_by_pubkey<'a>(slots: &'a [ConnectSlot], pubkey: &str) -> Option<&'a ConnectSlot> {
    let key = parse_key_hex(pubkey)?;
    slots.iter().find(|s| slot_authorizes_key(s, &key))
}

/// Find a mutable slot that authorises this client pubkey (current binding or set).
pub fn find_slot_by_pubkey_mut<'a>(
    slots: &'a mut [ConnectSlot],
    pubkey: &str,
) -> Option<&'a mut ConnectSlot> {
    let key = parse_key_hex(pubkey)?;
    slots.iter_mut().find(|s| slot_authorizes_key(s, &key))
}

/// Find a slot by its secret using constant-time comparison.
/// Always iterates all slots to prevent timing-based slot identification.
/// Returns the first matching slot (lowest index).
pub fn find_slot_by_secret<'a>(slots: &'a [ConnectSlot], secret: &str) -> Option<&'a ConnectSlot> {
    secret_match(slots, secret).map(|i| &slots[i])
}

/// Find a mutable slot by its secret using constant-time comparison.
/// Always iterates all slots to prevent timing-based slot identification.
/// Returns the first matching slot (lowest index).
pub fn find_slot_by_secret_mut<'a>(
    slots: &'a mut [ConnectSlot],
    secret: &str,
) -> Option<&'a mut ConnectSlot> {
    secret_match(slots, secret).map(move |i| &mut slots[i])
}

/// The first slot whose secret is the one a client presented, compared in
/// constant time against every slot. A secret that is not lowercase 64-hex
/// matches nothing, as its string never equalled a stored one: parsing it
/// first reveals only the shape of what the client sent.
fn secret_match(slots: &[ConnectSlot], secret: &str) -> Option<usize> {
    let presented = parse_key_hex(secret)?;
    let mut matched: Option<usize> = None;
    for (i, slot) in slots.iter().enumerate() {
        if constant_time_eq(&slot.secret, &presented) && matched.is_none() {
            matched = Some(i);
        }
    }
    matched
}

/// The lowest free slot index below `MAX_CONNECT_SLOTS`; None when the table
/// is full. Lowest first, so a new slot fills a hole a revoked one left.
pub fn next_slot_index(slots: &[ConnectSlot]) -> Option<u8> {
    for i in 0..MAX_CONNECT_SLOTS {
        if !slots.iter().any(|s| s.slot_index == i) {
            return Some(i);
        }
    }
    None
}

/// A slot as Soft mode's slot replies show it: the legacy JSON shape with
/// `secret` empty and no grant snapshot. A secret held as bytes has no
/// empty value, so the redaction is a view that serialises, not a copy.
pub fn redact_slot(slot: &ConnectSlot) -> crate::slot_codec::RedactedSlot<'_> {
    crate::slot_codec::RedactedSlot(slot)
}

/// Constant-time equality of two secrets (prevents timing attacks on secret
/// comparison).
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Whether `after` grants a client nothing `before` did not: the same slot
/// with at most a new label, fewer auto-approved methods, a narrower kind
/// list (empty means every kind) and auto-approval turned off, but never on.
/// Anything else, including any change to keys, grants or family flags, is
/// not treated as narrowing. Used to save such an update as a revocation: on
/// failure it must not be rolled back to the wider permissions.
pub fn narrows_only(before: &ConnectSlot, after: &ConnectSlot) -> bool {
    let methods_narrow = after.allowed_methods.iter().all(|m| before.allowed_methods.contains(m));
    let kinds_narrow = before.allowed_kinds.is_empty()
        || (!after.allowed_kinds.is_empty()
            && after.allowed_kinds.iter().all(|k| before.allowed_kinds.contains(k)));
    let auto_narrow = before.auto_approve || !after.auto_approve;
    if !(methods_narrow && kinds_narrow && auto_narrow) {
        return false;
    }
    let mut probe = after.clone();
    // Plain clones: `clone_from` would add its own copies of Vec's clone.
    probe.label = before.label.clone();
    probe.allowed_methods = before.allowed_methods.clone();
    probe.allowed_kinds = before.allowed_kinds.clone();
    probe.auto_approve = before.auto_approve;
    // Byte comparison of the stored encoding: the same codec the slot table
    // is persisted with, so no second (Value) path through it.
    matches!(
        (serde_json::to_vec(&probe), serde_json::to_vec(before)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// Whether the table a master's `connslots_N` holds on flash (`stored`, or
/// `None` when the key is absent) differs from the one RAM enforces (`ram`):
/// a change RAM already holds that no save has written, such as a
/// revocation whose save failed. Compared as the stored encoding, in the
/// codec the stored table was written with: a compact record
/// (`pairing_record`) against RAM's record, JSON (a table not yet migrated,
/// or one the record cannot hold) against RAM's JSON. An absent table and an
/// empty one are the same (no pairings), so neither is "unsaved" for the
/// other.
pub fn slot_table_unsaved(stored: Option<&[u8]>, ram: &[ConnectSlot]) -> bool {
    match stored {
        Some(bytes) if crate::pairing_record::is_record(bytes) => {
            !crate::pairing_record::encodes_to(ram, bytes)
        }
        Some(bytes) => !serde_json::to_vec(ram).is_ok_and(|encoded| encoded == bytes),
        None => !ram.is_empty(),
    }
}

/// How a master's `connslots_N` reads after a revocation's save failed.
/// `Readable` means it reads and parses, as the repeat path needs
/// (`PolicyEngine::unsaved_slot_revocation`): a table that is present but
/// does not parse is `Unreadable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredSlotTable {
    Absent,
    Readable,
    Unreadable,
}

/// What a restart finds after a revocation whose save failed, and what can
/// still save it ([`unsaved_revocation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsavedRevocation {
    /// The old table is on flash and readable: repeating the request saves
    /// the narrower one.
    RepeatSaves,
    /// The old table may be on flash, but nothing can save the revocation in
    /// this boot: the master's pairings are quarantined (none is served, and
    /// none is written), or its stored table cannot be read, so a repeat
    /// finds nothing to save and answers "not found". After a restart the
    /// table loads again, or the master stays quarantined.
    RestartFirst,
    /// The old table is on flash, readable, and was not rewritten for lack
    /// of room (an in-place rewrite with no room for a second copy). A
    /// repeat on the same board meets the same refusal; freeing room first
    /// lets it save.
    NoRoom,
    /// The table was erased to make room and could not be rewritten; a later
    /// save can still bring the other pairings back.
    TableLost,
    /// As `TableLost`, with the key blocked until a restart.
    TableGone,
    /// A write failed part-way over a present (or unreadable) table.
    Uncertain,
}

/// Classify a revocation whose save failed. `blocked`: the table's key is
/// blocked for this boot after a part-written write. `storage_ready`: the
/// master is not quarantined. `no_room`: the write was refused for lack of
/// room.
///
/// Quarantine decides first: a quarantined master's save writes nothing, so
/// neither the stored state nor a block on its key is the save's doing, and
/// "saved" cannot be read off an absent table. A migration that could not
/// persist leaves exactly that: no table (its failed write blocking the key)
/// and a live legacy credential, which the next boot turns back into the
/// pairing just revoked. Then a part-written write, whose key is blocked
/// whatever else holds; then the stored table.
pub fn unsaved_revocation(
    blocked: bool,
    storage_ready: bool,
    stored: StoredSlotTable,
    no_room: bool,
) -> UnsavedRevocation {
    match (storage_ready, blocked, stored) {
        (false, _, _) => UnsavedRevocation::RestartFirst,
        (true, true, StoredSlotTable::Absent) => UnsavedRevocation::TableGone,
        (true, true, _) => UnsavedRevocation::Uncertain,
        (true, false, StoredSlotTable::Absent) => UnsavedRevocation::TableLost,
        (true, false, StoredSlotTable::Unreadable) => UnsavedRevocation::RestartFirst,
        (true, false, StoredSlotTable::Readable) if no_room => UnsavedRevocation::NoRoom,
        (true, false, StoredSlotTable::Readable) => UnsavedRevocation::RepeatSaves,
    }
}

/// The stored copy of pairing `slot_index` when RAM no longer has it: an
/// earlier revocation of that pairing whose save failed (the reply said it
/// holds until the next restart only). Repeating the revocation should then
/// save the narrower table, not answer "not found" while the pairing comes
/// back at the next restart. `None` when RAM still has the pairing (an
/// ordinary revocation) or flash never had it (a real "not found").
pub fn unsaved_slot_revocation<'a>(
    stored: &'a [ConnectSlot],
    ram: &[ConnectSlot],
    slot_index: u8,
) -> Option<&'a ConnectSlot> {
    if ram.iter().any(|slot| slot.slot_index == slot_index) {
        return None;
    }
    stored.iter().find(|slot| slot.slot_index == slot_index)
}

/// Whether removing `pubkey` from pairing `slot_index` is a removal RAM
/// already holds and flash does not: the stored copy of the same pairing
/// (same secret) still authorises the key and RAM's no longer does.
pub fn unsaved_key_removal(stored: &[ConnectSlot], ram: &[ConnectSlot], slot_index: u8, pubkey: &str) -> bool {
    let find = |slots: &[ConnectSlot]| slots.iter().find(|slot| slot.slot_index == slot_index).cloned();
    match (find(stored), find(ram)) {
        (Some(stored), Some(ram)) => {
            stored.secret == ram.secret && slot_authorizes(&stored, pubkey) && !slot_authorizes(&ram, pubkey)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A source file of the repository, for the tests that read firmware glue.
    fn src(path: &str) -> String {
        std::fs::read_to_string(std::format!("{}/../{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn between<'a>(text: &'a str, from: &str, to: &str) -> &'a str {
        let at = text.find(from).unwrap_or_else(|| panic!("{from}"));
        let rest = &text[at..];
        &rest[..rest.find(to).unwrap_or_else(|| panic!("{to} after {from}"))]
    }

    #[test]
    fn every_path_that_names_a_pairing_applies_the_label_cap() {
        // Firmware glue, read from its source: where the owner or operator
        // types a label it is refused before anything is made or a card
        // goes up; where an app names itself it is cut.
        let relay = src("firmware/src/relay/mgmt.rs");
        let create = between(&relay, "\"create_client\" | \"create_client_v2\" => {", "\"nostrconnect\" | \"nostrconnect_v2\" => {");
        let check = create.find("check_slot_label(&label)?").unwrap();
        assert!(check < create.find(".create_slot(").unwrap() && check < create.find("create_slot_with_exact_policy(").unwrap());
        let connect = between(&relay, "\"nostrconnect\" | \"nostrconnect_v2\" => {", "update_slot(");
        assert!(connect.contains("truncate_slot_label("));
        let update = between(&relay, "\"update_client\" => {", ".update_slot(master_slot, slot_index");
        assert!(update.contains("check_slot_label(label)?"));
        let handler = src("firmware/src/nip46_handler.rs");
        assert!(between(&handler, "fn connect_app_label(", "\n}\n").contains("truncate_slot_label("));
        let usb = src("firmware/src/connslot.rs");
        let usb_create = between(&usb, "pub fn handle_create(", "\n}\n");
        assert!(usb_create.find("check_slot_label(&label)").unwrap() < usb_create.find(".create_slot(").unwrap());
        let usb_update = between(&usb, "pub fn handle_update(", "\n}\n");
        assert!(usb_update.find("check_slot_label").unwrap() < usb_update.find("run_approval_loop(").unwrap());
        // Site links refuse a label the phone sent over the same cap.
        assert_eq!(crate::site_link::MAX_LABEL_LEN, MAX_SLOT_LABEL_LEN);
        // The wallet pairing's own name is cleaned to 24 characters of
        // printable ASCII, inside the cap.
        assert!(between(&handler, "fn pair_wallet_label(", "\n}\n").contains(".take(24)"));
    }

    #[test]
    fn json_string_len_is_what_serde_json_writes() {
        // Every ASCII byte alone and in a run, and multi-byte characters.
        for b in 0u8..0x80 {
            let one = (b as char).to_string();
            for text in [one.clone(), one.repeat(7), format!("a{one}b")] {
                assert_eq!(json_string_len(&text), serde_json::to_string(&text).unwrap().len(), "byte {b:#04x}");
            }
        }
        for text in ["", "caf\u{e9}", "\u{20AC}\u{1F600}", "\u{7f}\u{80}\u{2028}", "\"\\\u{1}\u{1f}"] {
            assert_eq!(json_string_len(text), serde_json::to_string(text).unwrap().len(), "{text:?}");
        }
        // A control byte is six bytes once escaped: the floor sees that.
        assert_eq!(json_string_len(&"\u{1}".repeat(20_000)), 2 + 6 * 20_000);
    }

    #[test]
    fn a_slot_floor_is_never_more_than_the_slot_writes() {
        let mut slot = ConnectSlot {
            slot_index: 0,
            label: "\u{1}\"x\n".repeat(50),
            secret: [7; 32],
            current_pubkey: None,
            allowed_methods: ["sign_event", "\u{2}odd\u{3}", crate::owner_pairing::OWNER_MARK]
                .iter()
                .map(|m| m.to_string())
                .collect(),
            allowed_kinds: vec![1, 7],
            auto_approve: false,
            signing_approved: false,
            strict_permissions: false,
            authorized_pubkeys: Vec::new(),
            escalate: false,
            petition_on_deny: false,
            audit_child_wrap: false,
            guardian_notice_wrap: false,
            bound_identity: None,
            approved_identities: String::new(),
            was_bound: false,
            client_grants: None,
        };
        let whole = serde_json::to_string(&slot).unwrap().len();
        assert!(slot_json_floor(&slot, &[]) <= whole);
        // Skipping a name a writer leaves out: still under the stripped slot.
        let skip = [crate::owner_pairing::OWNER_MARK];
        let floor = slot_json_floor(&slot, &skip);
        crate::owner_pairing::strip_owner_names(&mut slot.allowed_methods);
        assert!(floor <= serde_json::to_string(&slot).unwrap().len());
        assert_eq!(floor, slot_json_floor(&slot, &[]));
    }

    #[test]
    fn slot_labels_are_capped_at_64_bytes_on_a_character_boundary() {
        assert_eq!(check_slot_label(""), Ok(()));
        assert_eq!(check_slot_label(&"a".repeat(64)), Ok(()));
        assert_eq!(check_slot_label(&"a".repeat(65)), Err(SLOT_LABEL_TOO_LONG));
        assert_eq!(check_slot_label(&"é".repeat(32)), Ok(()), "64 bytes of two-byte characters");
        assert_eq!(check_slot_label(&"é".repeat(33)), Err(SLOT_LABEL_TOO_LONG));
        assert_eq!(truncate_slot_label("short"), "short");
        assert_eq!(truncate_slot_label(&"a".repeat(64)), "a".repeat(64));
        assert_eq!(truncate_slot_label(&"a".repeat(200)), "a".repeat(64));
        // 63 bytes, then a four-byte character across the cap: cut before it.
        let across = format!("{}\u{1F600}tail", "a".repeat(63));
        assert_eq!(truncate_slot_label(&across), "a".repeat(63));
        // Three-byte characters: 21 of them are 63 bytes.
        assert_eq!(truncate_slot_label(&"\u{20AC}".repeat(30)), "\u{20AC}".repeat(21));
        for n in 0..80 {
            let label = "\u{00E9}x".repeat(n);
            let cut = truncate_slot_label(&label);
            assert!(cut.len() <= MAX_SLOT_LABEL_LEN && label.starts_with(cut));
            assert!(check_slot_label(cut).is_ok());
        }
    }

    fn sample_pubkey(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn sample_policy(c: char) -> ClientPolicy {
        ClientPolicy {
            client_pubkey: sample_pubkey(c),
            label: format!("Client {c}"),
            allowed_methods: vec!["sign_event".into()],
            allowed_kinds: vec![1, 7],
            auto_approve: true,
        }
    }

    // --- Serde roundtrip ---

    #[test]
    fn serde_roundtrip() {
        let policy = sample_policy('a');
        let json = serde_json::to_string(&policy).unwrap();
        let decoded: ClientPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.client_pubkey, policy.client_pubkey);
        assert_eq!(decoded.label, "Client a");
        assert_eq!(decoded.allowed_kinds, vec![1, 7]);
        assert!(decoded.auto_approve);
    }

    #[test]
    fn serde_defaults() {
        // Minimal JSON with only the required field.
        let json = r#"{"client_pubkey":"aa"}"#;
        let policy: ClientPolicy = serde_json::from_str(json).unwrap();
        assert_eq!(policy.client_pubkey, "aa");
        assert_eq!(policy.label, "");
        assert!(policy.allowed_methods.is_empty());
        assert!(policy.allowed_kinds.is_empty());
        assert!(!policy.auto_approve);
    }

    #[test]
    fn serde_vec_roundtrip() {
        let policies = vec![sample_policy('a'), sample_policy('b')];
        let json = serde_json::to_string(&policies).unwrap();
        let decoded: Vec<ClientPolicy> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].label, "Client a");
        assert_eq!(decoded[1].label, "Client b");
    }

    // --- TOFU defaults ---

    #[test]
    fn tofu_policy_has_correct_defaults() {
        let policy = make_tofu_policy(&sample_pubkey('x'));
        assert!(policy.auto_approve);
        assert!(policy.label.is_empty());
        assert!(policy.allowed_kinds.is_empty());
        assert_eq!(policy.allowed_methods.len(), TOFU_SAFE_METHODS.len());
        for method in TOFU_SAFE_METHODS {
            assert!(policy.allowed_methods.contains(&method.to_string()));
        }
    }

    #[test]
    fn tofu_safe_methods_includes_essentials() {
        assert!(TOFU_SAFE_METHODS.contains(&"sign_event"));
        assert!(TOFU_SAFE_METHODS.contains(&"nip44_encrypt"));
        assert!(TOFU_SAFE_METHODS.contains(&"nip44_decrypt"));
        assert!(TOFU_SAFE_METHODS.contains(&"get_public_key"));
    }

    #[test]
    fn exact_policy_extends_tofu_only_for_persona_management() {
        for method in TOFU_SAFE_METHODS {
            assert!(
                EXACT_POLICY_METHODS.contains(method),
                "{method} is in TOFU_SAFE but not EXACT_POLICY_METHODS",
            );
        }
        for method in [
            "heartwood_derive_persona",
            "heartwood_remove_persona",
            "heartwood_rename_persona",
        ] {
            assert!(EXACT_POLICY_METHODS.contains(&method));
            assert!(
                !TOFU_SAFE_METHODS.contains(&method),
                "{method} must not broaden legacy TOFU pairings",
            );
        }
    }

    // --- Connect-safe methods ---

    #[test]
    fn connect_safe_methods_excludes_signing() {
        assert!(!CONNECT_SAFE_METHODS.contains(&"sign_event"));
    }

    #[test]
    fn connect_safe_methods_includes_crypto() {
        assert!(CONNECT_SAFE_METHODS.contains(&"nip44_encrypt"));
        assert!(CONNECT_SAFE_METHODS.contains(&"nip44_decrypt"));
        assert!(CONNECT_SAFE_METHODS.contains(&"nip04_encrypt"));
        assert!(CONNECT_SAFE_METHODS.contains(&"nip04_decrypt"));
        assert!(CONNECT_SAFE_METHODS.contains(&"get_public_key"));
    }

    #[test]
    fn connect_safe_is_subset_of_tofu_safe() {
        for method in CONNECT_SAFE_METHODS {
            assert!(
                TOFU_SAFE_METHODS.contains(method),
                "{} is in CONNECT_SAFE but not TOFU_SAFE",
                method
            );
        }
    }

    #[test]
    fn connect_policy_has_correct_defaults() {
        let policy = make_connect_policy(&sample_pubkey('x'));
        assert!(policy.auto_approve);
        assert!(policy.label.is_empty());
        assert!(policy.allowed_kinds.is_empty());
        assert_eq!(policy.allowed_methods.len(), CONNECT_SAFE_METHODS.len());
        assert!(!policy.allowed_methods.contains(&"sign_event".to_string()));
        for method in CONNECT_SAFE_METHODS {
            assert!(policy.allowed_methods.contains(&method.to_string()));
        }
    }

    // --- Exact remotely-managed slot policies ---

    #[test]
    fn exact_policy_is_canonical_and_derives_signing_gate() {
        let policy = validate_exact_slot_policy(
            vec![
                "get_public_key".into(),
                "sign_event".into(),
                "sign_event".into(),
            ],
            vec![1059, 13, 13],
            true,
        )
        .unwrap();

        assert_eq!(policy.allowed_methods, vec!["get_public_key", "sign_event"]);
        assert_eq!(policy.allowed_kinds, vec![13, 1059]);
        assert!(policy.auto_approve);
        assert!(policy.signing_approved);
    }

    #[test]
    fn exact_policy_can_grant_crypto_without_signing() {
        let policy = validate_exact_slot_policy(
            vec!["get_public_key".into(), "nip44_decrypt".into()],
            vec![],
            true,
        )
        .unwrap();

        assert!(!policy.signing_approved);
        assert!(!policy.allowed_methods.contains(&"sign_event".to_string()));
    }

    #[test]
    fn exact_policy_can_name_rendezvous_provision_without_signing() {
        let policy = validate_exact_slot_policy(
            vec!["heartwood_provision_rendezvous".into()],
            vec![],
            true,
        )
        .unwrap();
        assert_eq!(policy.allowed_methods, vec!["heartwood_provision_rendezvous"]);
        assert!(!policy.signing_approved);
    }

    #[test]
    fn exact_policy_can_name_persona_management_without_signing() {
        let policy = validate_exact_slot_policy(
            vec![
                "heartwood_derive_persona".into(),
                "heartwood_remove_persona".into(),
                "heartwood_rename_persona".into(),
            ],
            vec![],
            true,
        )
        .unwrap();

        assert_eq!(
            policy.allowed_methods,
            vec![
                "heartwood_derive_persona",
                "heartwood_remove_persona",
                "heartwood_rename_persona",
            ],
        );
        assert!(!policy.signing_approved);
    }

    #[test]
    fn exact_policy_rejects_unknown_methods_and_orphan_kinds() {
        assert_eq!(
            validate_exact_slot_policy(vec!["delete_everything".into()], vec![], true),
            Err("policy contains an unsupported method"),
        );
        assert_eq!(
            validate_exact_slot_policy(vec!["get_public_key".into()], vec![1], true),
            Err("event kinds require sign_event permission"),
        );
    }

    #[test]
    fn exact_policy_bounds_kind_count() {
        let kinds = (0..=MAX_ALLOWED_KINDS as u64).collect();
        assert_eq!(
            validate_exact_slot_policy(vec!["sign_event".into()], kinds, true),
            Err("policy contains too many event kinds"),
        );
    }

    // --- Find ---

    #[test]
    fn find_existing_policy() {
        let policies = vec![sample_policy('a'), sample_policy('b')];
        let found = find_policy(&policies, &sample_pubkey('b'));
        assert!(found.is_some());
        assert_eq!(found.unwrap().label, "Client b");
    }

    #[test]
    fn find_missing_policy() {
        let policies = vec![sample_policy('a')];
        assert!(find_policy(&policies, &sample_pubkey('z')).is_none());
    }

    #[test]
    fn find_in_empty_list() {
        let policies: Vec<ClientPolicy> = vec![];
        assert!(find_policy(&policies, &sample_pubkey('a')).is_none());
    }

    // --- Revoke ---

    #[test]
    fn revoke_existing_policy() {
        let mut policies = vec![sample_policy('a'), sample_policy('b'), sample_policy('c')];
        assert!(revoke_policy(&mut policies, &sample_pubkey('b')));
        assert_eq!(policies.len(), 2);
        assert!(find_policy(&policies, &sample_pubkey('b')).is_none());
        // Others untouched.
        assert!(find_policy(&policies, &sample_pubkey('a')).is_some());
        assert!(find_policy(&policies, &sample_pubkey('c')).is_some());
    }

    #[test]
    fn revoke_missing_policy() {
        let mut policies = vec![sample_policy('a')];
        assert!(!revoke_policy(&mut policies, &sample_pubkey('z')));
        assert_eq!(policies.len(), 1);
    }

    #[test]
    fn revoke_from_empty_list() {
        let mut policies: Vec<ClientPolicy> = vec![];
        assert!(!revoke_policy(&mut policies, &sample_pubkey('a')));
    }

    // --- Upsert ---

    #[test]
    fn upsert_adds_new_policy() {
        let mut policies = vec![sample_policy('a')];
        upsert_policy(&mut policies, sample_policy('b'));
        assert_eq!(policies.len(), 2);
        assert_eq!(
            find_policy(&policies, &sample_pubkey('b')).unwrap().label,
            "Client b"
        );
    }

    #[test]
    fn upsert_replaces_existing_policy() {
        let mut policies = vec![sample_policy('a')];
        let mut updated = sample_policy('a');
        updated.label = "Updated".into();
        updated.auto_approve = false;
        upsert_policy(&mut policies, updated);
        assert_eq!(policies.len(), 1);
        let found = find_policy(&policies, &sample_pubkey('a')).unwrap();
        assert_eq!(found.label, "Updated");
        assert!(!found.auto_approve);
    }

    #[test]
    fn upsert_into_empty_list() {
        let mut policies: Vec<ClientPolicy> = vec![];
        upsert_policy(&mut policies, sample_policy('a'));
        assert_eq!(policies.len(), 1);
    }

    // --- Approval tier ---

    #[test]
    fn approval_tier_values_are_distinct() {
        assert_ne!(ApprovalTier::AutoApprove, ApprovalTier::ButtonRequired);
        assert_ne!(ApprovalTier::AutoApprove, ApprovalTier::OledNotify);
        assert_ne!(ApprovalTier::AutoApprove, ApprovalTier::Denied);
        assert_ne!(ApprovalTier::OledNotify, ApprovalTier::ButtonRequired);
    }

    // --- ConnectSlot ---

    fn sample_slot(index: u8, label: &str) -> ConnectSlot {
        ConnectSlot {
            slot_index: index,
            label: label.to_string(),
            secret: crate::policy::key_of(&"ab".repeat(32)),
            current_pubkey: None,
            allowed_methods: CONNECT_SAFE_METHODS.iter().map(|s| s.to_string()).collect(),
            allowed_kinds: vec![],
            auto_approve: true,
            signing_approved: false,
            strict_permissions: false,
            authorized_pubkeys: vec![],
            escalate: false,
            petition_on_deny: false,
            audit_child_wrap: false,
            guardian_notice_wrap: false,
            bound_identity: None,
            approved_identities: String::new(),
            was_bound: false,
            client_grants: None,
        }
    }

    // --- Per-identity scoping ---

    const IDENTITY_A: [u8; 32] = [0xaa; 32];
    const IDENTITY_B: [u8; 32] = [0xbb; 32];
    const IDENTITY_C: [u8; 32] = [0xcc; 32];

    fn full_hex(pubkey: &[u8; 32]) -> String {
        crate::hex::hex_encode(pubkey)
    }

    /// A legacy slot that has signed before and auto-approves everything.
    fn trusted_legacy_slot() -> ConnectSlot {
        let mut slot = sample_slot(0, "legacy app");
        grant_slot_signing(&mut slot);
        slot
    }

    /// The tier firmware reaches for a policy-controlled method acting as
    /// `identity`: the slot policy, then the identity gate on top.
    fn scoped_tier(slot: &ConnectSlot, method: &str, kind: Option<u64>, identity: &[u8; 32]) -> ApprovalTier {
        apply_identity_gate(evaluate_slot_policy(slot, method, kind), identity_approved(slot, identity))
    }

    #[test]
    fn identity_scoped_methods_are_signing_crypto_contextual_pubkey_and_notes() {
        for method in [
            "sign_event",
            "sign_event_compact",
            "nip44_encrypt",
            "nip44_decrypt",
            "nip04_encrypt",
            "nip04_decrypt",
        ] {
            assert!(method_uses_identity_key(method, false), "{method}");
            assert!(method_uses_identity_key(method, true), "{method}");
            assert!(!method_uses_served_key(method), "{method}");
        }
        // get_public_key without a context is handshake plumbing; with one
        // (explicit or a heartwood_switch active identity) it is scoped.
        assert!(!method_uses_identity_key("get_public_key", false));
        assert!(method_uses_identity_key("get_public_key", true));
        for method in [
            "heartwood_note_send",
            "heartwood_note_address",
            "heartwood_note_claim",
            "heartwood_note_address_proof",
        ] {
            assert!(method_uses_served_key(method), "{method}");
            assert!(!method_uses_identity_key(method, true), "{method}");
        }
        for method in [
            "connect",
            "ping",
            "heartwood_switch",
            "heartwood_list_identities",
            "heartwood_provision_rendezvous",
            "heartwood_note_export",
        ] {
            assert!(!method_uses_identity_key(method, true), "{method}");
            assert!(!method_uses_served_key(method), "{method}");
        }
    }

    #[test]
    fn gate_matrix_matches_the_specification() {
        #[derive(Clone, Copy, PartialEq)]
        enum Family { Sign, Crypto, Pubkey, Note, List, Switch, Other }
        #[derive(Clone, Copy, PartialEq)]
        enum Context { None, Active, Explicit }
        #[derive(Clone, Copy, PartialEq)]
        enum Bound { None, Same, Other }

        let identity = IDENTITY_A;
        let mut cases = 0usize;
        for (family, method) in [
            (Family::Sign, "sign_event"),
            (Family::Sign, "sign_event_compact"),
            (Family::Crypto, "nip44_decrypt"),
            (Family::Crypto, "nip04_encrypt"),
            (Family::Pubkey, "get_public_key"),
            (Family::Note, "heartwood_note_send"),
            (Family::Note, "heartwood_note_claim"),
            (Family::Note, "heartwood_note_address_proof"),
            (Family::List, "heartwood_list_identities"),
            (Family::Switch, "heartwood_switch"),
            (Family::Other, "heartwood_derive"),
            (Family::Other, "ping"),
        ] {
        for tier in [
            ApprovalTier::AutoApprove,
            ApprovalTier::OledNotify,
            ApprovalTier::ButtonRequired,
            ApprovalTier::Denied,
        ] {
        for approved in [false, true] {
        for strict in [false, true] {
        for bound in [Bound::None, Bound::Same, Bound::Other] {
        for context in [Context::None, Context::Active, Context::Explicit] {
        for unbound in [false, true] {
        for full in [false, true] {
        for verdict in [false, true] {
        for lists_allowed in [false, true] {
        for has_client in [false, true] {
            let mut slot = sample_slot(0, "matrix");
            slot.strict_permissions = strict;
            slot.bound_identity = match bound {
                Bound::None => None,
                Bound::Same => Some(full_hex(&identity)),
                Bound::Other => Some(full_hex(&IDENTITY_B)),
            };
            if full {
                for i in 0..MAX_APPROVED_IDENTITIES - usize::from(approved) {
                    assert!(record_approved_identity(&mut slot, &[0x40 + i as u8; 32]));
                }
            }
            if approved {
                // Written directly: a binding to the same identity would make
                // `record_approved_identity` (rightly) record nothing.
                let tag = identity_tag(&identity);
                slot.approved_identities.push_str(core::str::from_utf8(&tag).unwrap());
            }
            if lists_allowed {
                grant_slot_method(&mut slot, "heartwood_list_identities");
            }
            let request = GateRequest {
                client_pubkey: None,
                has_client,
                slot: (!unbound).then_some(&slot),
                method,
                tier,
                explicit_context: context == Context::Explicit,
                has_context: context != Context::None,
                identity: Some(&identity),
                verdict,
            };
            let gate = gate_request(&request);
            cases += 1;

            // The specification, stated independently of the implementation.
            let scoped = matches!(family, Family::Sign | Family::Crypto | Family::Note)
                || (family == Family::Pubkey && context != Context::None);
            let expected = if !has_client {
                Gate::Allow
            } else if tier == ApprovalTier::Denied {
                Gate::Deny
            } else if unbound {
                if scoped || matches!(family, Family::List | Family::Switch) { Gate::Deny } else { Gate::Allow }
            } else if strict && context == Context::Explicit {
                Gate::Deny
            } else if family == Family::Crypto && tier == ApprovalTier::ButtonRequired {
                Gate::Deny
            } else if family == Family::List {
                if verdict || lists_allowed { Gate::Allow } else { Gate::Card(CardKind::ListIds) }
            } else if family == Family::Switch {
                if !verdict && tier == ApprovalTier::ButtonRequired {
                    Gate::Card(CardKind::SwitchTo { record: !full })
                } else {
                    Gate::Allow
                }
            } else if !scoped {
                Gate::Allow
            } else if approved || bound == Bound::Same || verdict {
                Gate::Allow
            } else if family == Family::Pubkey {
                Gate::Card(CardKind::NpubAs)
            } else {
                Gate::Card(CardKind::AllowAs { record: !full })
            };
            assert_eq!(
                gate, expected,
                "method={method} tier={tier:?} approved={approved} strict={strict} \
                 bound={} context={} unbound={unbound} full={full} verdict={verdict} \
                 lists={lists_allowed} client={has_client}",
                bound as u8, context as u8,
            );

            // Invariants that must hold whatever the table above says.
            if has_client && scoped && !approved && bound != Bound::Same && !verdict {
                assert_ne!(gate, Gate::Allow, "{method}: unapproved identity passed silently");
            }
            if has_client && !unbound && strict && context == Context::Explicit {
                assert_eq!(gate, Gate::Deny, "{method}: strict explicit context");
            }
            if bound == Bound::Other && has_client && scoped && !approved && !verdict {
                assert_ne!(gate, Gate::Allow, "{method}: another identity's binding approved this one");
            }
            assert_eq!(
                gate_tier(gate, tier) == ApprovalTier::Denied,
                gate == Gate::Deny || (gate == Gate::Allow && tier == ApprovalTier::Denied),
            );
            // A switch is a card only where it always needed a press: a
            // verdict or a silent policy never records its target.
            if family == Family::Switch && (verdict || tier != ApprovalTier::ButtonRequired) {
                assert!(!matches!(gate, Gate::Card(_)), "switch carded without a press");
            }
        }}}}}}}}}}}
        assert_eq!(cases, 12 * 4 * 2 * 2 * 3 * 3 * 2 * 2 * 2 * 2 * 2);
    }

    #[test]
    fn a_resumed_strict_ask_on_an_active_identity_is_not_explicit() {
        // A strict slot whose session holds an active identity: dispatch writes
        // that context into the request before deferring. The resumed request
        // must be judged on what the CALLER sent, or it is wrongly refused.
        let mut slot = sample_slot(0, "strict");
        slot.strict_permissions = true;
        slot.allowed_methods = vec!["sign_event".into()].into();
        slot.signing_approved = true;
        let fresh = GateRequest {
            client_pubkey: None,
            has_client: true,
            slot: Some(&slot),
            method: "sign_event",
            tier: ApprovalTier::AutoApprove,
            explicit_context: false,
            has_context: true,
            identity: Some(&IDENTITY_A),
            verdict: false,
        };
        assert_eq!(gate_request(&fresh), Gate::Card(CardKind::AllowAs { record: true }));
        let resumed_as_captured = GateRequest { explicit_context: false, ..fresh };
        assert_eq!(gate_request(&resumed_as_captured), gate_request(&fresh));
        let resumed_misread = GateRequest { explicit_context: true, ..fresh };
        assert_eq!(gate_request(&resumed_misread), Gate::Deny);
    }

    #[test]
    fn scoped_identity_that_cannot_be_derived_is_refused() {
        let slot = trusted_legacy_slot();
        let request = GateRequest {
            client_pubkey: None,
            has_client: true,
            slot: Some(&slot),
            method: "sign_event",
            tier: ApprovalTier::AutoApprove,
            explicit_context: true,
            has_context: true,
            identity: None,
            verdict: true,
        };
        assert_eq!(gate_request(&request), Gate::Deny);
    }

    #[test]
    fn a_new_client_over_an_existing_one_clears_identity_approvals() {
        let mut slot = trusted_legacy_slot();
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        // The same client, or one that paired with this slot before, keeps them.
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        assert!(identity_approved(&slot, &IDENTITY_A));
        // A key this slot never authorised replaces the holder: cleared.
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('b'));
        assert!(!identity_approved(&slot, &IDENTITY_A));
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        assert!(identity_approved(&slot, &IDENTITY_B));
        // First bind of a fresh slot keeps what its pairing approval seeded.
        let mut fresh = trusted_legacy_slot();
        assert!(record_approved_identity(&mut fresh, &IDENTITY_C));
        authorize_pubkey_on_slot(&mut fresh, &sample_pubkey('c'));
        assert!(identity_approved(&fresh, &IDENTITY_C));
    }

    #[test]
    fn changing_the_binding_clears_approvals_and_approves_the_new_binding() {
        let mut slot = trusted_legacy_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(!set_slot_bound_identity(&mut slot, None));
        assert!(identity_approved(&slot, &IDENTITY_A));
        assert!(set_slot_bound_identity(&mut slot, Some(full_hex(&IDENTITY_B))));
        assert!(!identity_approved(&slot, &IDENTITY_A));
        assert!(identity_approved(&slot, &IDENTITY_B));
        assert!(approved_identity_tags(&slot).is_empty());
        assert!(record_approved_identity(&mut slot, &IDENTITY_C));
        assert_eq!(approved_identity_tags(&slot), vec!["cccccccccccccccc"]);
    }

    #[test]
    fn switch_card_only_where_a_press_was_already_needed() {
        let slot = trusted_legacy_slot();
        let request = GateRequest {
            client_pubkey: None,
            has_client: true,
            slot: Some(&slot),
            method: "heartwood_switch",
            tier: ApprovalTier::ButtonRequired,
            explicit_context: false,
            has_context: false,
            identity: None,
            verdict: false,
        };
        assert_eq!(gate_request(&request), Gate::Card(CardKind::SwitchTo { record: true }));
        // A guardian verdict: no card, nothing recorded.
        assert_eq!(gate_request(&GateRequest { verdict: true, ..request }), Gate::Allow);
        // A slot that lists the method with auto-approve: no card either.
        assert_eq!(gate_request(&GateRequest { tier: ApprovalTier::AutoApprove, ..request }), Gate::Allow);
        // Unbound or strict-unlisted: refused, as the method ceiling already was.
        assert_eq!(gate_request(&GateRequest { slot: None, ..request }), Gate::Deny);
        assert_eq!(gate_request(&GateRequest { tier: ApprovalTier::Denied, ..request }), Gate::Deny);
        // A full list still shows the card and records nothing.
        let mut full_slot = slot.clone();
        for i in 0..MAX_APPROVED_IDENTITIES {
            assert!(record_approved_identity(&mut full_slot, &[0x50 + i as u8; 32]));
        }
        let full = GateRequest { slot: Some(&full_slot), ..request };
        assert_eq!(gate_request(&full), Gate::Card(CardKind::SwitchTo { record: false }));
    }

    #[test]
    fn a_guardian_verdict_answers_the_identity_gate_a_note_send_meets() {
        // #160: on an escalate slot the guardian answers for an identity the
        // pairing has never been approved for, so the verdict has to satisfy
        // the ALLOW AS the request would otherwise meet, and only for the
        // identity the notice named.
        let slot = trusted_legacy_slot();
        let request = GateRequest {
            client_pubkey: None,
            has_client: true,
            slot: Some(&slot),
            method: "heartwood_note_send",
            tier: ApprovalTier::ButtonRequired,
            explicit_context: false,
            has_context: false,
            identity: Some(&IDENTITY_A),
            verdict: false,
        };
        // Unapproved and no verdict: its own approval is still owed.
        assert_eq!(gate_request(&request), Gate::Card(CardKind::AllowAs { record: true }));
        // The guardian's verdict for this identity answers it, and records
        // nothing on the slot.
        assert_eq!(gate_request(&GateRequest { verdict: true, ..request }), Gate::Allow);
        assert!(!identity_approved(&slot, &IDENTITY_A));
        // A slot approval for another identity does not help this one.
        let mut other = trusted_legacy_slot();
        assert!(record_approved_identity(&mut other, &IDENTITY_B));
        assert_eq!(
            gate_request(&GateRequest { slot: Some(&other), ..request }),
            Gate::Card(CardKind::AllowAs { record: true }),
        );
    }

    #[test]
    fn an_approved_switch_leaves_its_target_silent_for_pubkey_and_sign() {
        // Bark: switch (one press, which records the target), then
        // get_public_key and the first sign with the active identity.
        let mut slot = trusted_legacy_slot();
        let target = IDENTITY_B;
        assert!(record_approved_identity(&mut slot, &target));
        for (method, tier) in [
            ("get_public_key", ApprovalTier::AutoApprove),
            ("sign_event", ApprovalTier::AutoApprove),
        ] {
            let request = GateRequest {
                client_pubkey: None,
                has_client: true,
                slot: Some(&slot),
                method,
                tier,
                explicit_context: false,
                has_context: true,
                identity: Some(&target),
                verdict: false,
            };
            assert_eq!(gate_request(&request), Gate::Allow, "{method}");
        }
    }

    #[test]
    fn a_switch_between_defer_and_press_is_refused() {
        // A HOLD TO SIGN / ALLOW AS card shown for the master (no context);
        // before the press a silent switch makes the session act as a child.
        let master = IDENTITY_A;
        let child = IDENTITY_B;
        let shown = ShownCard { card: Some(CardKind::AllowAs { record: true }), identity: Some(master) };
        assert_eq!(
            resume_decision(&shown, Some(CardKind::AllowAs { record: true }), Some(&child), false, false),
            ResumeDecision::IdentityChanged,
        );
        // The same identity proceeds, whatever the record flag now says.
        assert_eq!(
            resume_decision(&shown, Some(CardKind::AllowAs { record: false }), Some(&master), false, false),
            ResumeDecision::Proceed,
        );
        // A plain HOLD TO SIGN card is held to its identity too.
        let plain = ShownCard { card: None, identity: Some(master) };
        assert_eq!(resume_decision(&plain, None, Some(&child), false, false), ResumeDecision::IdentityChanged);
        assert_eq!(resume_decision(&plain, None, Some(&master), false, false), ResumeDecision::Proceed);
    }

    #[test]
    fn resume_identity_distinguishes_no_context_context_and_persona_addressing() {
        let served_master = IDENTITY_A;
        let context_child = IDENTITY_B;
        let persona = IDENTITY_C;
        // Shown with no identity key at all (a non-scoped method): a request
        // that now acts as any identity is refused.
        let none = ShownCard { card: None, identity: None };
        assert_eq!(resume_decision(&none, None, None, true, false), ResumeDecision::Proceed);
        assert_eq!(resume_decision(&none, None, Some(&served_master), false, false), ResumeDecision::IdentityChanged);
        // Shown without context (master), resumed with a context child.
        let master = ShownCard { card: None, identity: Some(served_master) };
        assert_eq!(resume_decision(&master, None, Some(&context_child), false, false), ResumeDecision::IdentityChanged);
        // Persona-addressed ask, resumed after a master-addressed switch made
        // the session derive a child of the persona.
        let addressed = ShownCard { card: Some(CardKind::AllowAs { record: true }), identity: Some(persona) };
        assert_eq!(
            resume_decision(&addressed, Some(CardKind::AllowAs { record: true }), Some(&context_child), false, false),
            ResumeDecision::IdentityChanged,
        );
        // A switch keeps its stored target; a vanished target reads as None.
        let switch = ShownCard { card: Some(CardKind::SwitchTo { record: true }), identity: Some(persona) };
        assert_eq!(resume_decision(&switch, Some(CardKind::SwitchTo { record: true }), None, false, false), ResumeDecision::IdentityChanged);
        assert_eq!(resume_decision(&switch, Some(CardKind::SwitchTo { record: true }), Some(&persona), false, false), ResumeDecision::Proceed);
    }

    #[test]
    fn a_hold_releases_only_the_card_it_was_shown_on() {
        let id = Some(IDENTITY_A);
        let gate = ShownCard { card: Some(CardKind::AllowAs { record: true }), identity: id };
        let own = ShownCard { card: None, identity: id };
        // Gate hold never releases the method's own card.
        assert_eq!(resume_decision(&gate, Some(CardKind::AllowAs { record: true }), id.as_ref(), true, false), ResumeDecision::OwnCardNext);
        // Own-card hold never stands in for a gate card that is now due.
        assert_eq!(resume_decision(&own, Some(CardKind::AllowAs { record: true }), id.as_ref(), true, false), ResumeDecision::CardChanged);
        // Gate hold whose gate card is no longer due (approved meanwhile).
        assert_eq!(resume_decision(&gate, None, id.as_ref(), false, false), ResumeDecision::CardChanged);
        // Different gate cards never answer each other.
        assert_eq!(resume_decision(&gate, Some(CardKind::NpubAs), id.as_ref(), false, false), ResumeDecision::CardChanged);
        // Each held on its own card proceeds.
        assert_eq!(resume_decision(&own, None, id.as_ref(), true, false), ResumeDecision::Proceed);
        assert_eq!(resume_decision(&gate, Some(CardKind::AllowAs { record: true }), id.as_ref(), false, false), ResumeDecision::Proceed);
        // Batching markers keep every card kind apart.
        let markers = [
            card_batch_marker(None),
            card_batch_marker(Some(CardKind::AllowAs { record: true })),
            card_batch_marker(Some(CardKind::NpubAs)),
            card_batch_marker(Some(CardKind::ListIds)),
            card_batch_marker(Some(CardKind::SwitchTo { record: true })),
        ];
        for (i, a) in markers.iter().enumerate() {
            for b in &markers[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(card_batch_marker(Some(CardKind::AllowAs { record: false })), card_batch_marker(Some(CardKind::AllowAs { record: true })));
    }

    #[test]
    fn a_batched_allow_as_hold_answers_every_ask_in_the_batch() {
        // Eight nip44_decrypt asks collapsed onto one ALLOW AS card. The first
        // records the identity; the rest now need no card, and the hold covers
        // them because the slot holds the grant.
        let mut slot = trusted_legacy_slot();
        let shown = ShownCard { card: Some(CardKind::AllowAs { record: true }), identity: Some(IDENTITY_A) };
        for ask in 0..8 {
            let request = GateRequest {
                client_pubkey: None,
                has_client: true,
                slot: Some(&slot),
                method: "nip44_decrypt",
                tier: ApprovalTier::AutoApprove,
                explicit_context: false,
                has_context: true,
                identity: Some(&IDENTITY_A),
                verdict: false,
            };
            let card_now = match gate_request(&request) {
                Gate::Card(kind) => Some(kind),
                Gate::Allow => None,
                Gate::Deny => panic!("ask {ask} denied"),
            };
            let recorded = identity_approved(&slot, &IDENTITY_A);
            assert_eq!(
                resume_decision(&shown, card_now, Some(&IDENTITY_A), false, recorded),
                ResumeDecision::Proceed,
                "ask {ask}",
            );
            // What dispatch does on the approved gate card.
            if card_now.is_some() {
                record_approved_identity(&mut slot, &IDENTITY_A);
            }
        }
        assert!(identity_approved(&slot, &IDENTITY_A));

        // LIST IDS batches the same way.
        let shown = ShownCard { card: Some(CardKind::ListIds), identity: None };
        assert_eq!(resume_decision(&shown, Some(CardKind::ListIds), None, false, false), ResumeDecision::Proceed);
        assert_eq!(resume_decision(&shown, None, None, false, true), ResumeDecision::Proceed);
        // A note method in the batch still owes its own card.
        let shown = ShownCard { card: Some(CardKind::AllowAs { record: true }), identity: Some(IDENTITY_A) };
        assert_eq!(resume_decision(&shown, None, Some(&IDENTITY_A), true, true), ResumeDecision::OwnCardNext);
    }

    // --- Revoking identity approvals ---

    /// The slot as JSON with its approved list removed: everything a
    /// revocation must leave alone.
    fn without_identities(slot: &ConnectSlot) -> serde_json::Value {
        let mut value = serde_json::to_value(slot).unwrap();
        value.as_object_mut().unwrap().remove("ids");
        value
    }

    /// A slot with the parts a revocation must not touch filled in.
    fn populated_slot() -> ConnectSlot {
        let mut slot = trusted_legacy_slot();
        slot.label = "phone".into();
        slot.allowed_kinds = vec![1, 7];
        slot.current_pubkey = Some(crate::policy::key_of(&"11".repeat(32)));
        slot.authorized_pubkeys = vec![crate::policy::key_of(&"22".repeat(32)), crate::policy::key_of(&"11".repeat(32))];
        slot.escalate = true;
        slot.was_bound = true;
        slot.bound_identity = Some(full_hex(&IDENTITY_C));
        slot
    }

    fn gate_for(slot: &ConnectSlot, method: &str, tier: ApprovalTier, identity: &[u8; 32], verdict: bool) -> Gate {
        gate_request(&GateRequest {
            client_pubkey: None,
            has_client: true,
            slot: Some(slot),
            method,
            tier,
            explicit_context: false,
            has_context: false,
            identity: Some(identity),
            verdict,
        })
    }

    #[test]
    fn revoking_a_present_identity_removes_only_its_tag() {
        let mut slot = populated_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        let untouched = without_identities(&slot);

        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_A), RevokeIdentity::Removed);
        assert!(!identity_approved(&slot, &IDENTITY_A));
        assert!(identity_approved(&slot, &IDENTITY_B));
        assert!(identity_approved(&slot, &IDENTITY_C), "the binding stays approved");
        assert_eq!(approved_identity_tags(&slot), vec!["bbbbbbbbbbbbbbbb"]);
        assert_eq!(without_identities(&slot), untouched);

        // Revoking the last one leaves the list empty, and it serialises away.
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_B), RevokeIdentity::Removed);
        assert!(slot.approved_identities.is_empty());
        assert!(serde_json::to_value(&slot).unwrap().get("ids").is_none());
        assert_eq!(without_identities(&slot), untouched);
    }

    #[test]
    fn revoking_an_absent_identity_is_a_no_op() {
        let mut slot = populated_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        let before = serde_json::to_value(&slot).unwrap();
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_A), RevokeIdentity::Absent);
        assert_eq!(serde_json::to_value(&slot).unwrap(), before);
        // Idempotent: the second revoke of the same identity changes nothing.
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_B), RevokeIdentity::Removed);
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_B), RevokeIdentity::Absent);
        // Only a whole tag matches: a key sharing seven bytes is not revoked.
        let mut near = IDENTITY_B;
        near[7] = 0x00;
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        assert_eq!(revoke_approved_identity(&mut slot, &near), RevokeIdentity::Absent);
        assert!(identity_approved(&slot, &IDENTITY_B));
        // A torn list keeps whatever it cannot read as a whole tag.
        slot.approved_identities = format!("{}bbbb", "a".repeat(16));
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_A), RevokeIdentity::Removed);
        assert_eq!(slot.approved_identities, "bbbb");
    }

    #[test]
    fn clearing_removes_every_approval_but_keeps_the_binding() {
        let mut slot = populated_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        let untouched = without_identities(&slot);
        assert!(clear_approved_identities(&mut slot));
        assert!(!identity_approved(&slot, &IDENTITY_A));
        assert!(!identity_approved(&slot, &IDENTITY_B));
        assert!(identity_approved(&slot, &IDENTITY_C));
        assert!(approved_identity_tags(&slot).is_empty());
        assert_eq!(without_identities(&slot), untouched);
        assert!(!clear_approved_identities(&mut slot), "clearing an empty list changes nothing");
    }

    #[test]
    fn revoking_the_bound_identity_is_refused() {
        let mut slot = populated_slot();
        // Even with its tag also listed (an imported backup could carry both).
        slot.approved_identities = core::str::from_utf8(&identity_tag(&IDENTITY_C)).unwrap().to_string();
        let before = serde_json::to_value(&slot).unwrap();
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_C), RevokeIdentity::Bound);
        assert_eq!(serde_json::to_value(&slot).unwrap(), before);
        // A binding stored in upper case is still the binding.
        slot.bound_identity = Some(full_hex(&IDENTITY_C).to_uppercase());
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_C), RevokeIdentity::Bound);
        // With no binding the same identity is an ordinary approval.
        slot.bound_identity = None;
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_C), RevokeIdentity::Removed);
    }

    #[test]
    fn a_tag_names_an_identity_for_revocation() {
        let tag = |pubkey: &[u8; 32]| core::str::from_utf8(&identity_tag(pubkey)).unwrap().to_string();
        let mut slot = populated_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));

        // Exactly as list_clients shows it, or in upper case.
        assert_eq!(parse_identity_ref(&tag(&IDENTITY_A)), Ok(IdentityRef::Tag(identity_tag(&IDENTITY_A))));
        assert_eq!(parse_identity_ref(&tag(&IDENTITY_A).to_uppercase()), Ok(IdentityRef::Tag(identity_tag(&IDENTITY_A))));
        // Pubkeys still parse as pubkeys.
        assert_eq!(parse_identity_ref(&full_hex(&IDENTITY_A)), Ok(IdentityRef::Pubkey(IDENTITY_A)));
        assert_eq!(
            parse_identity_ref(&crate::encoding::encode_npub(&IDENTITY_A)),
            Ok(IdentityRef::Pubkey(IDENTITY_A)),
        );

        let by_tag = parse_identity_ref(&tag(&IDENTITY_A).to_uppercase()).unwrap();
        assert_eq!(revoke_approved_identity_ref(&mut slot, &by_tag), RevokeIdentity::Removed);
        assert!(!identity_approved(&slot, &IDENTITY_A));
        assert!(identity_approved(&slot, &IDENTITY_B));
        assert_eq!(revoke_approved_identity_ref(&mut slot, &by_tag), RevokeIdentity::Absent);

        // A tag verdict match covers every key with that tag, and no other.
        let client = "11".repeat(32);
        assert!(verdict_withdrawn(&slot, &client, Some(&IDENTITY_A), Some(&by_tag)));
        assert!(!verdict_withdrawn(&slot, &client, Some(&IDENTITY_B), Some(&by_tag)));
        let mut same_tag = IDENTITY_A;
        same_tag[31] = 0x01;
        assert!(verdict_withdrawn(&slot, &client, Some(&same_tag), Some(&by_tag)));
        assert!(!verdict_withdrawn(&slot, &client, Some(&same_tag), Some(&IdentityRef::Pubkey(IDENTITY_A))));

        // The binding's tag is refused like the binding, in either case, even
        // when that tag is also listed, and nothing changes.
        slot.approved_identities.push_str(&tag(&IDENTITY_C));
        let before = serde_json::to_value(&slot).unwrap();
        for input in [tag(&IDENTITY_C), tag(&IDENTITY_C).to_uppercase()] {
            let identity = parse_identity_ref(&input).unwrap();
            assert_eq!(revoke_approved_identity_ref(&mut slot, &identity), RevokeIdentity::Bound);
        }
        slot.bound_identity = Some(full_hex(&IDENTITY_C).to_uppercase());
        assert_eq!(
            revoke_approved_identity_ref(&mut slot, &IdentityRef::Tag(identity_tag(&IDENTITY_C))),
            RevokeIdentity::Bound,
        );
        slot.bound_identity = Some(full_hex(&IDENTITY_C));
        assert_eq!(serde_json::to_value(&slot).unwrap(), before);

        // Malformed: every length but 16, 64 and a valid npub, and non-hex.
        let hex = full_hex(&IDENTITY_A);
        for len in [0, 1, 8, 15, 17, 32, 63, 65] {
            let input: String = hex.chars().cycle().take(len).collect();
            assert!(parse_identity_ref(&input).is_err(), "length {len}");
        }
        for bad in ["aaaaaaaaaaaaaaag", " aaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaa ", "0xaaaaaaaaaaaaaa"] {
            assert_eq!(
                parse_identity_ref(bad),
                Err("invalid_identity: expected a 64-hex pubkey, an npub or a 16-hex identity tag"),
                "{bad:?}",
            );
        }
    }

    #[test]
    fn identity_input_is_hex_or_npub_and_nothing_else() {
        let hex = full_hex(&IDENTITY_A);
        let npub = crate::encoding::encode_npub(&IDENTITY_A);
        assert_eq!(parse_identity_pubkey(&hex), Ok(IDENTITY_A));
        assert_eq!(parse_identity_pubkey(&hex.to_uppercase()), Ok(IDENTITY_A));
        assert_eq!(parse_identity_pubkey(&npub), Ok(IDENTITY_A));
        let tag = core::str::from_utf8(&identity_tag(&IDENTITY_A)).unwrap().to_string();
        for bad in [
            String::new(),
            hex[..63].to_string(),
            format!("{hex}0"),
            format!("0x{}", &hex[2..]),
            format!("{}g", &hex[..63]),
            format!(" {hex}"),
            tag,
            npub[..62].to_string(),
            format!("{npub} "),
            bech32::encode::<bech32::Bech32>(bech32::Hrp::parse("nsec").unwrap(), &IDENTITY_A).unwrap(),
        ] {
            assert!(parse_identity_pubkey(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_revoked_identity_meets_the_allow_as_card_again() {
        for strict in [false, true] {
            let mut slot = trusted_legacy_slot();
            if strict {
                slot.strict_permissions = true;
                slot.allowed_methods = vec!["sign_event".into(), "nip44_decrypt".into()].into();
            }
            assert!(record_approved_identity(&mut slot, &IDENTITY_A));
            assert!(record_approved_identity(&mut slot, &IDENTITY_B));
            for method in ["sign_event", "nip44_decrypt"] {
                assert_eq!(gate_for(&slot, method, ApprovalTier::AutoApprove, &IDENTITY_A, false), Gate::Allow);
            }
            assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_A), RevokeIdentity::Removed);
            for method in ["sign_event", "nip44_decrypt"] {
                assert_eq!(
                    gate_for(&slot, method, ApprovalTier::AutoApprove, &IDENTITY_A, false),
                    Gate::Card(CardKind::AllowAs { record: true }),
                    "{method} strict={strict}",
                );
                assert_eq!(gate_for(&slot, method, ApprovalTier::AutoApprove, &IDENTITY_B, false), Gate::Allow);
            }
            assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_A), ApprovalTier::ButtonRequired);
            assert!(clear_approved_identities(&mut slot));
            assert_eq!(
                gate_for(&slot, "sign_event", ApprovalTier::AutoApprove, &IDENTITY_B, false),
                Gate::Card(CardKind::AllowAs { record: true }),
            );
        }
    }

    #[test]
    fn a_revocation_withdraws_live_verdicts_for_that_identity_only() {
        let mut slot = populated_slot();
        let client = "11".repeat(32);
        let earlier_client = "22".repeat(32);
        let stranger = "33".repeat(32);
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        // A live verdict for A lets A through; once withdrawn, the card is back.
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_A), RevokeIdentity::Removed);
        assert_eq!(gate_for(&slot, "sign_event", ApprovalTier::AutoApprove, &IDENTITY_A, true), Gate::Allow);
        assert!(verdict_withdrawn(&slot, &client, Some(&IDENTITY_A), Some(&IdentityRef::Pubkey(IDENTITY_A))));
        assert_eq!(
            gate_for(&slot, "sign_event", ApprovalTier::AutoApprove, &IDENTITY_A, false),
            Gate::Card(CardKind::AllowAs { record: true }),
        );
        // Every client key of the slot, and no other slot's client.
        assert!(verdict_withdrawn(&slot, &earlier_client, Some(&IDENTITY_A), Some(&IdentityRef::Pubkey(IDENTITY_A))));
        assert!(!verdict_withdrawn(&slot, &stranger, Some(&IDENTITY_A), Some(&IdentityRef::Pubkey(IDENTITY_A))));
        // A verdict for another identity, or for a request with no identity
        // key, survives a single revocation.
        assert!(!verdict_withdrawn(&slot, &client, Some(&IDENTITY_B), Some(&IdentityRef::Pubkey(IDENTITY_A))));
        assert!(!verdict_withdrawn(&slot, &client, None, Some(&IdentityRef::Pubkey(IDENTITY_A))));
        // Clearing withdraws every identity verdict except the binding's.
        assert!(verdict_withdrawn(&slot, &client, Some(&IDENTITY_A), None));
        assert!(verdict_withdrawn(&slot, &client, Some(&IDENTITY_B), None));
        assert!(!verdict_withdrawn(&slot, &client, Some(&IDENTITY_C), None));
        assert!(!verdict_withdrawn(&slot, &client, None, None));
    }

    #[test]
    fn an_ask_waiting_on_a_revoked_approval_is_refused_on_resume() {
        // A legacy slot that has not signed: sign_event prompts HOLD TO SIGN.
        // A was approved, so the ask was deferred on the policy card alone.
        let mut slot = sample_slot(0, "legacy");
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        let tier = evaluate_slot_policy(&slot, "sign_event", Some(1));
        assert_eq!(tier, ApprovalTier::ButtonRequired);
        let card_now = |slot: &ConnectSlot| match gate_for(slot, "sign_event", tier, &IDENTITY_A, false) {
            Gate::Card(kind) => Some(kind),
            Gate::Allow => None,
            Gate::Deny => panic!("denied"),
        };
        let recorded = |slot: &ConnectSlot| identity_approved(slot, &IDENTITY_A);
        let shown = ShownCard { card: card_now(&slot), identity: Some(IDENTITY_A) };
        assert_eq!(shown.card, None);
        assert_eq!(resume_decision(&shown, card_now(&slot), Some(&IDENTITY_A), true, recorded(&slot)), ResumeDecision::Proceed);

        // Revoked while the card waited: the hold no longer answers the ask.
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_A), RevokeIdentity::Removed);
        assert_eq!(
            resume_decision(&shown, card_now(&slot), Some(&IDENTITY_A), true, recorded(&slot)),
            ResumeDecision::CardChanged,
        );
        // The same after clearing.
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(clear_approved_identities(&mut slot));
        assert_eq!(
            resume_decision(&shown, card_now(&slot), Some(&IDENTITY_A), true, recorded(&slot)),
            ResumeDecision::CardChanged,
        );

        // A crypto ask that rode the approval (no card of its own) likewise.
        let mut slot = trusted_legacy_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        let shown = ShownCard { card: None, identity: Some(IDENTITY_A) };
        assert_eq!(revoke_approved_identity(&mut slot, &IDENTITY_A), RevokeIdentity::Removed);
        let now = match gate_for(&slot, "nip44_decrypt", ApprovalTier::AutoApprove, &IDENTITY_A, false) {
            Gate::Card(kind) => Some(kind),
            other => panic!("{other:?}"),
        };
        assert_eq!(resume_decision(&shown, now, Some(&IDENTITY_A), false, false), ResumeDecision::CardChanged);

        // An ask whose own card is ALLOW AS A is not released by the earlier
        // approval either: its hold is a fresh approval of the identity that
        // card names, so it proceeds and records A again.
        let shown = ShownCard { card: Some(CardKind::AllowAs { record: true }), identity: Some(IDENTITY_A) };
        assert_eq!(resume_decision(&shown, now, Some(&IDENTITY_A), false, false), ResumeDecision::Proceed);
    }

    #[test]
    fn a_batch_whose_identity_changed_mid_way_is_refused() {
        let shown = ShownCard { card: Some(CardKind::AllowAs { record: true }), identity: Some(IDENTITY_A) };
        // First ask proceeds and records A; a switch then makes the next ask
        // act as B, which the slot has not approved.
        assert_eq!(resume_decision(&shown, Some(CardKind::AllowAs { record: true }), Some(&IDENTITY_A), false, false), ResumeDecision::Proceed);
        assert_eq!(resume_decision(&shown, Some(CardKind::AllowAs { record: true }), Some(&IDENTITY_B), false, false), ResumeDecision::IdentityChanged);
        // Even when B happens to be approved already, the card never named it.
        assert_eq!(resume_decision(&shown, None, Some(&IDENTITY_B), false, true), ResumeDecision::IdentityChanged);
    }

    #[test]
    fn a_full_list_batch_still_rides_its_hold_and_a_verdict_does_not() {
        // Full list: the first ask's hold records nothing, so the next ask
        // still needs the same ALLOW AS card, and the batch's hold answers it.
        let shown = ShownCard { card: Some(CardKind::AllowAs { record: false }), identity: Some(IDENTITY_A) };
        assert_eq!(
            resume_decision(&shown, Some(CardKind::AllowAs { record: false }), Some(&IDENTITY_A), false, false),
            ResumeDecision::Proceed,
        );
        // Let through without a record (a guardian verdict): not this hold's
        // grant, so the client asks again rather than riding the hold.
        assert_eq!(resume_decision(&shown, None, Some(&IDENTITY_A), false, false), ResumeDecision::CardChanged);
        // NPUB AS and SWITCH TO record nothing to ride on.
        let npub = ShownCard { card: Some(CardKind::NpubAs), identity: Some(IDENTITY_A) };
        assert_eq!(resume_decision(&npub, None, Some(&IDENTITY_A), false, true), ResumeDecision::CardChanged);
    }

    #[test]
    fn verdicts_cover_only_the_identity_they_were_given_for() {
        assert!(verdict_covers_identity(None, None));
        assert!(verdict_covers_identity(Some(&IDENTITY_A), None));
        assert!(verdict_covers_identity(Some(&IDENTITY_A), Some(&IDENTITY_A)));
        assert!(!verdict_covers_identity(Some(&IDENTITY_A), Some(&IDENTITY_B)));
        assert!(!verdict_covers_identity(None, Some(&IDENTITY_A)));
    }

    #[test]
    fn rebind_clears_even_after_the_previous_key_was_removed() {
        let mut slot = trusted_legacy_slot();
        // First bind keeps a pairing seed.
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        assert!(identity_approved(&slot, &IDENTITY_A));
        assert!(slot.was_bound);
        // The key is removed (ambiguity migration or unique reassignment).
        slot.current_pubkey = None;
        slot.authorized_pubkeys.clear();
        // A never-authorised key binding now is a new holder: cleared.
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('b'));
        assert!(!identity_approved(&slot, &IDENTITY_A));

        // The flag persists and old blobs default to "never bound".
        let json = serde_json::to_string(&slot).unwrap();
        assert!(json.contains(r#""wb":true"#), "{json}");
        let old: ConnectSlot = serde_json::from_str(r#"{"slot_index":0,"label":"old","secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ids":"aaaaaaaaaaaaaaaa"}"#).unwrap();
        assert!(!old.was_bound);
        let mut old = old;
        authorize_pubkey_on_slot(&mut old, &sample_pubkey('c'));
        assert!(identity_approved(&old, &IDENTITY_A), "an old blob's first bind keeps its approvals");
        assert!(!serde_json::to_string(&trusted_legacy_slot()).unwrap().contains("wb"));

        // Unique reassignment removes a key from its old slot; that slot's
        // next new key still clears.
        let mut first = trusted_legacy_slot();
        first.slot_index = 0;
        authorize_pubkey_on_slot(&mut first, &sample_pubkey('d'));
        assert!(record_approved_identity(&mut first, &IDENTITY_B));
        let mut slots = vec![first, sample_slot(1, "other")];
        assert!(authorize_pubkey_on_unique_slot(&mut slots, 1, &sample_pubkey('d')));
        assert!(slots[0].current_pubkey.is_none());
        assert!(authorize_pubkey_on_unique_slot(&mut slots, 0, &sample_pubkey('e')));
        assert!(!identity_approved(&slots[0], &IDENTITY_B));
    }

    #[test]
    fn a_backup_restore_retains_discovery_but_requires_new_identity_consent() {
        let mut slot = trusted_legacy_slot();
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        assert!(grant_slot_method(&mut slot, "heartwood_list_identities"));
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        let payload = crate::backup::BackupPayload {
            persona_registry_unreadable: 0,
            created_at: 1,
            device_id: "00".repeat(32),
            masters: vec![crate::backup::BackupMaster {
                personas: None,
                slot: 0,
                label: "m".into(),
                mode: 0,
                derivation_version: 0,
                pubkey: "11".repeat(32),
                connection_slots: vec![slot],
            }],
            bridge_secret: "22".repeat(32),
            note_inventory: None,
            note_inventory_unreadable: 0,
        };
        let json = serde_json::to_string(&payload).unwrap();
        let mut restored: crate::backup::BackupPayload = serde_json::from_str(&json).unwrap();
        let slot = &mut restored.masters[0].connection_slots[0];
        assert_eq!(sanitise_imported_slot(slot), Ok(true));
        assert!(slot.allowed_methods.iter().any(|m| m == "heartwood_list_identities"));
        assert!(!slot.allowed_methods.iter().any(|m| m == "sign_event"));
        assert!(!client_identity_approved(slot, Some(&sample_pubkey('a')), &IDENTITY_A));
        assert!(slot.client_grants.is_some());
        assert!(slot.was_bound);
        // An unknown method still fails the whole import.
        slot.allowed_methods.push("delete_everything");
        assert!(sanitise_imported_slot(slot).is_err());
    }

    #[test]
    fn list_identities_grant_is_idempotent() {
        let mut slot = trusted_legacy_slot();
        assert!(grant_slot_method(&mut slot, "heartwood_list_identities"));
        assert!(!grant_slot_method(&mut slot, "heartwood_list_identities"));
        assert_eq!(
            slot.allowed_methods.iter().filter(|m| *m == "heartwood_list_identities").count(),
            1,
        );
    }

    #[test]
    fn switched_active_identity_prompts_until_approved() {
        // heartwood_switch leaves a session active identity that dispatch
        // resolves into the request's context; the child it names is the
        // effective identity, and an approved master does not cover it.
        let mut slot = trusted_legacy_slot();
        let master = IDENTITY_A;
        let switched_child = IDENTITY_B;
        assert!(record_approved_identity(&mut slot, &master));
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &switched_child), ApprovalTier::ButtonRequired);
        assert_eq!(scoped_tier(&slot, "nip44_decrypt", None, &switched_child), ApprovalTier::ButtonRequired);
    }

    #[test]
    fn identity_tag_is_first_eight_bytes_lowercase_hex() {
        let mut pubkey = [0u8; 32];
        pubkey[0] = 0xAB;
        pubkey[7] = 0x0F;
        pubkey[8] = 0xFF; // beyond the tag
        assert_eq!(&identity_tag(&pubkey), b"ab0000000000000f");
    }

    #[test]
    fn legacy_auto_slot_is_silent_only_for_its_approved_identity() {
        let mut slot = trusted_legacy_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));

        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_A), ApprovalTier::AutoApprove);
        // An explicit context to another identity (e.g. natural-person) must
        // not ride the slot's auto_approve or its empty kind list.
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_B), ApprovalTier::ButtonRequired);
        for method in ["nip44_decrypt", "nip04_decrypt", "nip44_encrypt", "nip04_encrypt"] {
            assert_eq!(scoped_tier(&slot, method, None, &IDENTITY_A), ApprovalTier::AutoApprove, "{method}");
            assert_eq!(scoped_tier(&slot, method, None, &IDENTITY_B), ApprovalTier::ButtonRequired, "{method}");
        }
        // get_public_key is auto in firmware before the slot is consulted;
        // with a context the gate still raises it.
        assert_eq!(
            apply_identity_gate(ApprovalTier::AutoApprove, identity_approved(&slot, &IDENTITY_B)),
            ApprovalTier::ButtonRequired,
        );
    }

    #[test]
    fn approving_an_identity_adds_it_without_widening_anything_else() {
        let mut slot = trusted_legacy_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_B), ApprovalTier::AutoApprove);
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_A), ApprovalTier::AutoApprove);
        assert_eq!(scoped_tier(&slot, "nip44_decrypt", None, &IDENTITY_C), ApprovalTier::ButtonRequired);
        // Idempotent.
        assert!(!record_approved_identity(&mut slot, &IDENTITY_B));
        assert_eq!(slot.approved_identities, "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb");
    }

    #[test]
    fn tags_match_only_on_whole_tag_boundaries() {
        // A tag straddling two stored tags must not match.
        let mut slot = trusted_legacy_slot();
        let mut first = [0u8; 32];
        first[..8].copy_from_slice(&[0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22]);
        let mut second = [0u8; 32];
        second[..8].copy_from_slice(&[0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44]);
        assert!(record_approved_identity(&mut slot, &first));
        assert!(record_approved_identity(&mut slot, &second));
        let mut straddle = [0u8; 32];
        straddle[..8].copy_from_slice(&[0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33]);
        assert!(!identity_approved(&slot, &straddle));
        // A malformed stored value is never extended.
        slot.approved_identities.push('x');
        assert!(!record_approved_identity(&mut slot, &straddle));
    }

    #[test]
    fn a_tag_matches_only_its_own_prefix() {
        let mut slot = trusted_legacy_slot();
        let mut near = IDENTITY_A;
        near[31] = 0x00; // same tag: accepted by design (2^64 to find one)
        let mut other = IDENTITY_A;
        other[7] = 0x00; // differs inside the tag
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(identity_approved(&slot, &near));
        assert!(!identity_approved(&slot, &other));
    }

    #[test]
    fn identity_gate_never_lifts_a_policy_prompt_or_denial() {
        let mut slot = trusted_legacy_slot();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        slot.allowed_kinds = vec![1];
        // Approved identity, kind outside the legacy ceiling: still a prompt.
        assert_eq!(scoped_tier(&slot, "sign_event", Some(4), &IDENTITY_A), ApprovalTier::ButtonRequired);
        assert_eq!(apply_identity_gate(ApprovalTier::Denied, false), ApprovalTier::Denied);
        assert_eq!(apply_identity_gate(ApprovalTier::Denied, true), ApprovalTier::Denied);
        assert_eq!(apply_identity_gate(ApprovalTier::OledNotify, false), ApprovalTier::ButtonRequired);
    }

    #[test]
    fn empty_list_seeds_from_the_binding_and_nothing_else() {
        let mut slot = trusted_legacy_slot();
        slot.bound_identity = Some(full_hex(&IDENTITY_A));
        assert!(identity_approved(&slot, &IDENTITY_A));
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_A), ApprovalTier::AutoApprove);
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_B), ApprovalTier::ButtonRequired);
        // The binding is approved as a whole key, never by a prefix of it.
        let mut near = IDENTITY_A;
        near[31] = 0x00;
        assert!(!identity_approved(&slot, &near));

        // Approving another identity must not un-approve the binding, and the
        // binding is never copied into the list.
        assert!(!record_approved_identity(&mut slot, &IDENTITY_A));
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        assert!(identity_approved(&slot, &IDENTITY_A));
        assert_eq!(slot.approved_identities, "bbbbbbbbbbbbbbbb");
    }

    #[test]
    fn empty_list_without_binding_prompts_for_the_first_identity() {
        let slot = trusted_legacy_slot();
        assert!(slot.approved_identities.is_empty());
        for identity in [IDENTITY_A, IDENTITY_B] {
            assert!(!identity_approved(&slot, &identity));
            assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &identity), ApprovalTier::ButtonRequired);
        }
    }

    #[test]
    fn full_identity_list_prompts_every_time_and_records_nothing() {
        let mut slot = trusted_legacy_slot();
        for i in 0..MAX_APPROVED_IDENTITIES {
            assert!(record_approved_identity(&mut slot, &[i as u8; 32]));
        }
        let before = slot.approved_identities.clone();
        let newcomer = [0xee; 32];
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &newcomer), ApprovalTier::ButtonRequired);
        // An approval of the newcomer is not remembered and nothing is evicted.
        assert!(!record_approved_identity(&mut slot, &newcomer));
        assert_eq!(slot.approved_identities, before);
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &newcomer), ApprovalTier::ButtonRequired);
        // Everything already approved keeps working.
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &[0u8; 32]), ApprovalTier::AutoApprove);
    }

    #[test]
    fn strict_slot_binding_is_approved_and_other_identities_prompt_once() {
        let mut slot = sample_slot(0, "persona app");
        slot.strict_permissions = true;
        slot.allowed_methods = vec!["sign_event".into(), "nip44_decrypt".into()].into();
        slot.signing_approved = true;
        slot.bound_identity = Some(full_hex(&IDENTITY_A));

        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_A), ApprovalTier::AutoApprove);
        // Addressing another persona is a prompt (or escalation), not a
        // denial, so guardian setups bound to a different persona still work.
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_B), ApprovalTier::ButtonRequired);
        assert_eq!(scoped_tier(&slot, "nip44_decrypt", None, &IDENTITY_B), ApprovalTier::ButtonRequired);
        assert!(record_approved_identity(&mut slot, &IDENTITY_B));
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_B), ApprovalTier::AutoApprove);
        // The strict method and kind ceiling still wins over an approval.
        assert_eq!(scoped_tier(&slot, "nip04_decrypt", None, &IDENTITY_B), ApprovalTier::Denied);
    }

    #[test]
    fn strict_unbound_slot_uses_the_approved_list() {
        let mut slot = sample_slot(0, "master app");
        slot.strict_permissions = true;
        slot.allowed_methods = vec!["sign_event".into()].into();
        slot.signing_approved = true;
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_A), ApprovalTier::ButtonRequired);
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert_eq!(scoped_tier(&slot, "sign_event", Some(1), &IDENTITY_A), ApprovalTier::AutoApprove);
    }

    #[test]
    fn old_slot_blob_deserialises_with_no_approved_identities() {
        let json = r#"[{"slot_index":0,"label":"old","secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","current_pubkey":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "allowed_methods":["sign_event"],"auto_approve":true,"signing_approved":true,
            "authorized_pubkeys":["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],"bound_identity":null}]"#;
        let slots: Vec<ConnectSlot> = serde_json::from_str(json).unwrap();
        assert!(slots[0].approved_identities.is_empty());

        let mut slot = slots[0].clone();
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        let json = serde_json::to_string(&slot).unwrap();
        assert!(json.contains(r#""ids":"aaaaaaaaaaaaaaaa""#), "{json}");
        let round: ConnectSlot = serde_json::from_str(&json).unwrap();
        assert!(identity_approved(&round, &IDENTITY_A));
    }

    #[test]
    fn worst_case_identity_list_bytes() {
        let mut slot = trusted_legacy_slot();
        let without = serde_json::to_string(&slot).unwrap().len();
        for i in 0..MAX_APPROVED_IDENTITIES {
            record_approved_identity(&mut slot, &[0x10 + i as u8; 32]);
        }
        let with = serde_json::to_string(&slot).unwrap().len();
        // `,"ids":"` + 16 tags + `"`; nothing at all when empty.
        assert_eq!(with - without, 8 + 16 * 16 + 1);
        assert_eq!(with - without, 265);
        assert!(!serde_json::to_string(&trusted_legacy_slot()).unwrap().contains("ids"));
    }

    #[test]
    fn strict_slot_denies_methods_and_kinds_outside_the_ceiling() {
        let mut slot = sample_slot(0, "strict");
        slot.strict_permissions = true;
        slot.allowed_methods = vec!["get_public_key".into(), "sign_event".into()].into();
        slot.allowed_kinds = vec![1, 7];
        slot.signing_approved = true;

        assert_eq!(
            evaluate_slot_policy(&slot, "sign_event", Some(1)),
            ApprovalTier::AutoApprove,
        );
        assert_eq!(
            evaluate_slot_policy(&slot, "sign_event", Some(0)),
            ApprovalTier::Denied,
        );
        assert_eq!(
            evaluate_slot_policy(&slot, "nip44_decrypt", None),
            ApprovalTier::Denied,
        );
    }

    fn login_slot(auto: bool, kinds: Vec<u64>, strict: bool) -> ConnectSlot {
        let mut slot = sample_slot(0, "login");
        slot.allowed_methods = vec!["sign_event".into()].into();
        slot.allowed_kinds = kinds;
        slot.auto_approve = auto;
        slot.strict_permissions = strict;
        slot.signing_approved = true;
        slot
    }

    #[test]
    fn login_kind_is_never_auto_approved() {
        // auto_approve with no kind ceiling: every other kind is silent,
        // the login kind is not.
        let open = login_slot(true, vec![], false);
        assert_eq!(evaluate_slot_policy(&open, "sign_event", Some(1)), ApprovalTier::AutoApprove);
        assert_eq!(evaluate_slot_policy_for_event(&open, "sign_event", Some(LOGIN_EVENT_KIND), true), ApprovalTier::ButtonRequired);

        // auto_approve with the kind explicitly listed, strict or legacy.
        for strict in [false, true] {
            let listed = login_slot(true, vec![1, LOGIN_EVENT_KIND], strict);
            assert_eq!(evaluate_slot_policy(&listed, "sign_event", Some(1)), ApprovalTier::AutoApprove);
            assert_eq!(
                evaluate_slot_policy_for_event(&listed, "sign_event", Some(LOGIN_EVENT_KIND), true),
                ApprovalTier::ButtonRequired,
                "strict={strict}",
            );
        }

        // Plain NIP-42 relay AUTH (22242, no `code` tag) is not a login
        // challenge and keeps today's behaviour, listed or not.
        assert_eq!(evaluate_slot_policy_for_event(&open, "sign_event", Some(LOGIN_EVENT_KIND), false), ApprovalTier::AutoApprove);
        // An event whose kind could not be read is not a login and keeps
        // today's behaviour. That is safe only because every signing caller
        // derives the kind from the event it signs (an unparseable event is
        // refused before signing): never feed a scanner-derived kind into a
        // signing decision.
        assert_eq!(evaluate_slot_policy(&open, "sign_event", None), ApprovalTier::AutoApprove);
    }

    #[test]
    fn login_kind_excluded_by_a_strict_slot_is_still_denied() {
        let strict = login_slot(true, vec![1, 7], true);
        assert_eq!(evaluate_slot_policy_for_event(&strict, "sign_event", Some(LOGIN_EVENT_KIND), true), ApprovalTier::Denied);
        // A legacy slot that excludes it falls back to the button, as for any kind.
        let legacy = login_slot(true, vec![1, 7], false);
        assert_eq!(evaluate_slot_policy_for_event(&legacy, "sign_event", Some(LOGIN_EVENT_KIND), true), ApprovalTier::ButtonRequired);
    }

    #[test]
    fn login_kind_leaves_other_methods_and_unapproved_slots_alone() {
        let mut slot = login_slot(true, vec![], true);
        slot.allowed_methods.push("nip44_encrypt");
        assert_eq!(evaluate_slot_policy(&slot, "nip44_encrypt", None), ApprovalTier::AutoApprove);
        // A strict slot that never signed still denies, as before.
        slot.signing_approved = false;
        assert_eq!(evaluate_slot_policy_for_event(&slot, "sign_event", Some(LOGIN_EVENT_KIND), true), ApprovalTier::Denied);
    }

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| p.to_string()).collect()
    }

    #[test]
    fn login_code_extraction() {
        let challenge = tag(&["challenge", &"ab".repeat(32)]);
        // Valid, at both length limits.
        for code in ["1234", "0007", "12345678"] {
            let tags = vec![challenge.clone(), tag(&["code", code])];
            assert_eq!(login_code_from_tags(&tags), Some(code));
        }
        // Missing tag, and a tag with no value.
        assert_eq!(login_code_from_tags(&[]), None);
        assert_eq!(login_code_from_tags(&[challenge.clone()]), None);
        assert_eq!(login_code_from_tags(&[tag(&["code"])]), None);
        // Wrong length.
        for code in ["", "123", "123456789"] {
            assert_eq!(login_code_from_tags(&[tag(&["code", code])]), None, "{code:?}");
        }
        // Not ASCII digits (including Unicode digits and padding).
        for code in ["12a4", "12 4", "-123", "+123", "12.4", "\u{0661}\u{0662}\u{0663}\u{0664}", "1234\n"] {
            assert_eq!(login_code_from_tags(&[tag(&["code", code])]), None, "{code:?}");
        }
        // More than one code tag, identical or not: none.
        let two = vec![tag(&["code", "1234"]), tag(&["code", "5678"])];
        assert_eq!(login_code_from_tags(&two), None);
        let same = vec![tag(&["code", "1234"]), tag(&["code", "1234"])];
        assert_eq!(login_code_from_tags(&same), None);
        // A second, invalid code tag still disqualifies the valid one.
        let mixed = vec![tag(&["code", "1234"]), tag(&["code", "x"])];
        assert_eq!(login_code_from_tags(&mixed), None);
        // Extra elements after the value are ignored; the name must match exactly.
        assert_eq!(login_code_from_tags(&[tag(&["code", "1234", "extra"])]), Some("1234"));
        assert_eq!(login_code_from_tags(&[tag(&["Code", "1234"])]), None);
    }

    #[test]
    fn login_code_only_applies_to_the_login_kind() {
        let tags = vec![tag(&["code", "1234"])];
        assert_eq!(login_code_for_event(LOGIN_EVENT_KIND, &tags), Some("1234"));
        assert_eq!(login_code_for_event(1, &tags), None);
        assert_eq!(login_code_for_event(LOGIN_EVENT_KIND, &[]), None);
    }

    #[test]
    fn login_challenge_classification() {
        let valid = vec![tag(&["challenge", "ab"]), tag(&["code", "4821"])];
        assert_eq!(classify_login(LOGIN_EVENT_KIND, &valid), LoginChallenge::Valid("4821"));
        assert!(is_login_challenge(LOGIN_EVENT_KIND, &valid));
        // Plain NIP-42 relay AUTH: 22242 with no code tag is not a login.
        let auth = vec![tag(&["relay", "wss://r"]), tag(&["challenge", "x"])];
        assert_eq!(classify_login(LOGIN_EVENT_KIND, &auth), LoginChallenge::No);
        assert!(!is_login_challenge(LOGIN_EVENT_KIND, &auth));
        assert!(!is_login_challenge(LOGIN_EVENT_KIND, &[]));
        // Another kind with a code tag is not a login either.
        assert_eq!(classify_login(1, &valid), LoginChallenge::No);
        // A code tag that cannot be shown is malformed, and still a challenge
        // for policy: wrong length, non-digits, no value, several tags.
        for tags in [
            vec![tag(&["code", "12"])],
            vec![tag(&["code", "12a4"])],
            vec![tag(&["code"])],
            vec![tag(&["code", "1234"]), tag(&["code", "5678"])],
        ] {
            assert_eq!(classify_login(LOGIN_EVENT_KIND, &tags), LoginChallenge::Malformed, "{tags:?}");
            assert!(is_login_challenge(LOGIN_EVENT_KIND, &tags));
        }
    }

    #[test]
    fn plain_relay_auth_is_unchanged_by_the_login_rule() {
        let open = login_slot(true, vec![], false);
        assert_eq!(evaluate_slot_policy_for_event(&open, "sign_event", Some(LOGIN_EVENT_KIND), false), ApprovalTier::AutoApprove);
        assert_eq!(evaluate_slot_policy(&open, "sign_event", Some(LOGIN_EVENT_KIND)), ApprovalTier::AutoApprove);
        let strict = login_slot(true, vec![1], true);
        assert_eq!(evaluate_slot_policy_for_event(&strict, "sign_event", Some(LOGIN_EVENT_KIND), false), ApprovalTier::Denied);
    }

    #[test]
    fn guardian_notice_recipient_requires_an_explicit_guardian_flag() {
        let guardian = "11".repeat(32);
        let recipient = "22".repeat(32);
        let mut opted_in = sample_slot(0, "guardian app");
        opted_in.bound_identity = Some(guardian.clone());
        opted_in.current_pubkey = Some(crate::policy::key_of(&recipient));
        opted_in.guardian_notice_wrap = true;

        // A child-audit reader with the same identity binding is not enough.
        let mut child_only = sample_slot(1, "child audit reader");
        child_only.bound_identity = Some(guardian.clone());
        child_only.current_pubkey = Some(crate::policy::key_of(&"33".repeat(32)));
        child_only.audit_child_wrap = true;

        assert_eq!(
            guardian_notice_recipient_pubkeys(&[opted_in, child_only], &guardian),
            vec![crate::policy::key_of(&recipient)],
        );
    }

    #[test]
    fn persona_rederive_is_a_lookup_only_for_an_approved_registered_persona() {
        let client = "ab".repeat(32);
        let persona = [0x5a; 32];
        let mut slot = sample_slot(0, "app");
        slot.current_pubkey = Some(crate::policy::key_of(&client));
        // Registered but never approved for this client: still a press.
        assert!(!persona_rederive_is_lookup(Some(&slot), &client, true, &persona));
        assert!(record_client_identity(&mut slot, &client, &persona));
        assert!(persona_rederive_is_lookup(Some(&slot), &client, true, &persona));
        // A new registry entry is a mutation whatever the approval says.
        assert!(!persona_rederive_is_lookup(Some(&slot), &client, false, &persona));
        // Another persona, or no slot at all, keeps the press.
        assert!(!persona_rederive_is_lookup(Some(&slot), &client, true, &[0x5b; 32]));
        assert!(!persona_rederive_is_lookup(None, &client, true, &persona));
    }

    #[test]
    fn listed_heartwood_extension_follows_slot_policy() {
        // The firmware's check() defers an explicitly-listed extension (e.g.
        // heartwood_derive_persona for the Sapwood manager pairing) to this
        // evaluation: auto_approve lifts it to silent approval, without
        // auto_approve it stays a physical prompt. Consent for the lift is
        // the button-confirmed (or operator-authorised) ceiling install.
        let mut slot = sample_slot(0, "manager");
        slot.allowed_methods = vec![
            "get_public_key".into(),
            "heartwood_derive_persona".into(),
            "heartwood_remove_persona".into(),
            "heartwood_rename_persona".into(),
        ].into();
        slot.strict_permissions = true;
        slot.auto_approve = true;
        for method in [
            "heartwood_derive_persona",
            "heartwood_remove_persona",
            "heartwood_rename_persona",
        ] {
            assert_eq!(
                evaluate_slot_policy(&slot, method, None),
                ApprovalTier::AutoApprove,
            );
        }
        slot.auto_approve = false;
        assert_eq!(
            evaluate_slot_policy(&slot, "heartwood_derive_persona", None),
            ApprovalTier::ButtonRequired,
        );
        // The strict ceiling remains fail-closed if a later policy update
        // removes an extension.
        slot.auto_approve = true;
        slot.allowed_methods = vec!["get_public_key".into()].into();
        assert_eq!(
            evaluate_slot_policy(&slot, "heartwood_derive_persona", None),
            ApprovalTier::Denied,
        );
    }

    #[test]
    fn strict_slot_requires_explicit_signing_approval() {
        let mut slot = sample_slot(0, "strict");
        slot.strict_permissions = true;
        slot.allowed_methods = vec!["sign_event".into()].into();
        slot.signing_approved = false;
        assert_eq!(
            evaluate_slot_policy(&slot, "sign_event", Some(1)),
            ApprovalTier::Denied,
        );
    }

    #[test]
    fn strict_slot_denies_unlisted_heartwood_extensions() {
        let mut slot = sample_slot(0, "strict-posting");
        slot.strict_permissions = true;
        slot.allowed_methods = vec!["get_public_key".into(), "sign_event".into()].into();
        slot.signing_approved = true;

        for extension in [
            "heartwood_derive",
            "heartwood_switch",
            "heartwood_list_identities",
            "heartwood_derive_persona",
            "heartwood_remove_persona",
            "heartwood_rename_persona",
            "heartwood_verify_proof",
            "heartwood_provision_rendezvous",
        ] {
            assert!(strict_slot_denies_method(&slot, extension));
            assert_eq!(
                evaluate_slot_policy(&slot, extension, None),
                ApprovalTier::Denied,
                "{extension} escaped the strict method ceiling",
            );
        }

        slot.strict_permissions = false;
        assert!(!strict_slot_denies_method(&slot, "heartwood_derive"));
    }

    #[test]
    fn legacy_slot_retains_button_fallback_but_empty_methods_never_auto_approve() {
        let mut slot = sample_slot(0, "legacy");
        slot.allowed_methods.clear();
        assert_eq!(
            evaluate_slot_policy(&slot, "sign_event", Some(1)),
            ApprovalTier::ButtonRequired,
        );
    }

    #[test]
    fn signing_upgrade_preserves_existing_method_and_kind_ceiling() {
        let mut slot = sample_slot(0, "posting");
        slot.allowed_methods = vec!["get_public_key".into()].into();
        slot.allowed_kinds = vec![1, 7];

        grant_slot_signing(&mut slot);
        assert!(slot.signing_approved);
        assert_eq!(slot.allowed_methods, ["sign_event", "get_public_key"]);
        assert_eq!(slot.allowed_kinds, vec![1, 7]);

        grant_slot_signing(&mut slot);
        assert_eq!(slot.allowed_methods, ["sign_event", "get_public_key"]);
    }

    #[test]
    fn connect_slot_serde_roundtrip() {
        let slot = sample_slot(0, "nostrudel desktop");
        let json = serde_json::to_string(&slot).unwrap();
        let decoded: ConnectSlot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.slot_index, 0);
        assert_eq!(decoded.label, "nostrudel desktop");
        assert_eq!(decoded.secret, crate::policy::key_of(&"ab".repeat(32)));
        assert!(decoded.current_pubkey.is_none());
        assert!(!decoded.signing_approved);
    }

    #[test]
    fn connect_slot_serde_with_pubkey() {
        let mut slot = sample_slot(3, "Bark laptop");
        slot.current_pubkey = Some(crate::policy::key_of(&sample_pubkey('c')));
        slot.signing_approved = true;
        let json = serde_json::to_string(&slot).unwrap();
        let decoded: ConnectSlot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.current_pubkey, Some(crate::policy::key_of(&sample_pubkey('c'))));
        assert!(decoded.signing_approved);
    }

    #[test]
    fn connect_slot_vec_serde_roundtrip() {
        let slots = vec![
            sample_slot(0, "nostrudel desktop"),
            sample_slot(1, "Bark laptop"),
        ];
        let json = serde_json::to_string(&slots).unwrap();
        let decoded: Vec<ConnectSlot> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].label, "nostrudel desktop");
        assert_eq!(decoded[1].slot_index, 1);
    }

    #[test]
    fn connect_slot_defaults() {
        let json = r#"{"slot_index":0,"label":"test","secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let slot: ConnectSlot = serde_json::from_str(json).unwrap();
        assert!(slot.current_pubkey.is_none());
        assert!(slot.allowed_methods.is_empty());
        assert!(slot.allowed_kinds.is_empty());
        assert!(!slot.auto_approve);
        assert!(!slot.signing_approved);
        assert!(!slot.strict_permissions);
        // Old NVS blobs (no field) deserialise to an empty authorised set.
        assert!(slot.authorized_pubkeys.is_empty());
    }

    #[test]
    fn authorize_preserves_previous_client() {
        let mut slot = sample_slot(0, "Signet");
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('b'));
        // Most recent is current; the earlier client is retained, not evicted.
        assert_eq!(slot.current_pubkey, Some(crate::policy::key_of(&sample_pubkey('b'))));
        assert!(slot_authorizes(&slot, &sample_pubkey('a')));
        assert!(slot_authorizes(&slot, &sample_pubkey('b')));
        assert_eq!(slot.authorized_pubkeys.len(), 2);
    }

    #[test]
    fn authorize_is_idempotent() {
        let mut slot = sample_slot(0, "Signet");
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        assert_eq!(slot.authorized_pubkeys, vec![crate::policy::key_of(&sample_pubkey('a'))]);
        assert_eq!(slot.current_pubkey, Some(crate::policy::key_of(&sample_pubkey('a'))));
    }

    #[test]
    fn removes_only_a_stale_authorized_key() {
        let mut slot = sample_slot(0, "Signet");
        let stale = sample_pubkey('a');
        let current = sample_pubkey('b');
        authorize_pubkey_on_slot(&mut slot, &stale);
        authorize_pubkey_on_slot(&mut slot, &current);

        assert_eq!(
            remove_authorized_pubkey(&mut slot, &stale),
            RemoveAuthorizedPubkey::Removed,
        );
        assert!(!slot_authorizes(&slot, &stale));
        assert!(slot_authorizes(&slot, &current));
        assert_eq!(
            remove_authorized_pubkey(&mut slot, &current),
            RemoveAuthorizedPubkey::Current,
        );
        assert_eq!(
            remove_authorized_pubkey(&mut slot, &stale),
            RemoveAuthorizedPubkey::Missing,
        );
    }

    #[test]
    fn reauthorizing_earlier_client_keeps_both() {
        let mut slot = sample_slot(0, "Signet");
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('b'));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a')); // 'a' reconnects
        assert_eq!(slot.current_pubkey, Some(crate::policy::key_of(&sample_pubkey('a'))));
        assert_eq!(slot.authorized_pubkeys.len(), 2);
        assert!(slot_authorizes(&slot, &sample_pubkey('a')));
        assert!(slot_authorizes(&slot, &sample_pubkey('b')));
    }

    #[test]
    fn a_retained_client_reconnecting_changes_no_authority() {
        let mut slot = sample_slot(0, "Signet");
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('b'));
        let before = vec![slot.clone()];

        let mut rebound = slot.clone();
        authorize_pubkey_on_slot(&mut rebound, &sample_pubkey('a'));
        rebound.label = "Signet on the phone".into();
        assert_ne!(rebound.current_pubkey, slot.current_pubkey);
        assert!(!slot_authority_changed(&before, &[rebound]));

        // A key the slot never authorised is a new holder.
        let mut widened = slot.clone();
        authorize_pubkey_on_slot(&mut widened, &sample_pubkey('c'));
        assert!(slot_authority_changed(&before, &[widened]));

        // Guardian notices go to the current key, so there it is authority.
        let mut guardian = slot.clone();
        guardian.guardian_notice_wrap = true;
        let mut moved = guardian.clone();
        authorize_pubkey_on_slot(&mut moved, &sample_pubkey('a'));
        assert!(slot_authority_changed(&[guardian], &[moved]));

        // Any policy field still counts.
        let mut policy = slot.clone();
        policy.auto_approve = !policy.auto_approve;
        assert!(slot_authority_changed(&before, &[policy]));
        assert!(slot_authority_changed(&before, &[]));
    }

    #[test]
    fn a_change_to_the_owner_mark_is_a_change_of_authority() {
        // One-hold pairing spec 5.2: adding or dropping the mark withdraws
        // waiting cards (`allowed_methods` is compared).
        let slot = sample_slot(0, "My Signet");
        let before = vec![slot.clone()];
        let mut marked = slot.clone();
        assert!(grant_slot_method(&mut marked, crate::owner_pairing::OWNER_MARK));
        assert!(slot_authority_changed(&before, &[marked.clone()]));
        let mut dropped = marked.clone();
        assert!(crate::owner_pairing::drop_owner_mark(&mut dropped));
        assert!(slot_authority_changed(&[marked], &[dropped]));
    }

    // --- Rule V (one-hold pairing spec 6) ---

    const VAULT_CLIENT: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// A cable "Everything" pairing after the setup hold.
    fn rule_v_owner_slot() -> ConnectSlot {
        let mut slot = sample_slot(0, "My Signet");
        slot.current_pubkey = Some(crate::policy::key_of(&VAULT_CLIENT));
        slot.authorized_pubkeys = vec![crate::policy::key_of(&VAULT_CLIENT)];
        slot.was_bound = true;
        crate::owner_pairing::apply_bundle_press(&mut slot, VAULT_CLIENT, &[IDENTITY_A], crate::owner_pairing::Style::Everyday)
            .unwrap();
        slot
    }

    fn rule_v_request<'a>(slot: &'a ConnectSlot, method: &'a str, tier: ApprovalTier, identity: &'a [u8; 32]) -> GateRequest<'a> {
        GateRequest {
            client_pubkey: Some(VAULT_CLIENT),
            has_client: true,
            slot: Some(slot),
            method,
            tier,
            explicit_context: true,
            has_context: true,
            identity: Some(identity),
            verdict: false,
        }
    }

    #[test]
    fn rule_v_lets_an_owner_pairings_vault_requests_through_with_no_card() {
        use crate::owner_pairing::VaultContext;
        let owner = rule_v_owner_slot();
        let vault_key = [0x77; 32];
        let vault = VaultContext::from_explicit(Some("signet:vault:contacts"), None);
        let backup = VaultContext::from_explicit(Some("signet:vault:contacts"), Some(30078));
        for method in ["get_public_key", "nip44_encrypt", "nip44_decrypt"] {
            let request = rule_v_request(&owner, method, ApprovalTier::AutoApprove, &vault_key);
            assert_eq!(gate_request_with_vault(&request, vault), Gate::Allow, "{method}");
            // Without Rule V the vault key would raise its card.
            assert!(matches!(gate_request(&request), Gate::Card(_)), "{method}");
        }
        for method in ["sign_event", "sign_event_compact"] {
            let request = rule_v_request(&owner, method, ApprovalTier::AutoApprove, &vault_key);
            assert_eq!(gate_request_with_vault(&request, backup), Gate::Allow, "{method}");
            // Another kind under a vault context takes today's path.
            let post = VaultContext::from_explicit(Some("signet:vault:contacts"), Some(1));
            assert_eq!(
                gate_request_with_vault(&request, post),
                Gate::Card(CardKind::AllowAs { record: true }),
                "{method}"
            );
        }
        // The setup hold made the four methods automatic, so the tier does too.
        for (method, kind) in [("sign_event", Some(30078)), ("nip44_encrypt", None), ("nip44_decrypt", None)] {
            assert_eq!(evaluate_slot_policy_for_event(&owner, method, kind, false), ApprovalTier::AutoApprove, "{method}");
        }
        // Nothing is recorded: the vault key is still not an approved identity.
        assert!(!client_identity_approved(&owner, Some(VAULT_CLIENT), &vault_key));
    }

    #[test]
    fn rule_v_sits_after_the_crypto_refusal() {
        // A crypto method under a vault context is still refused when its tier
        // would prompt: Rule V never turns an oracle into a card or an allow.
        use crate::owner_pairing::VaultContext;
        let owner = rule_v_owner_slot();
        let vault = VaultContext::from_explicit(Some("signet:vault:contacts"), None);
        for method in ["nip44_encrypt", "nip44_decrypt"] {
            let request = rule_v_request(&owner, method, ApprovalTier::ButtonRequired, &[0x77; 32]);
            assert_eq!(gate_request_with_vault(&request, vault), Gate::Deny, "{method}");
        }
        // A policy denial and a strict slot's explicit context come first too.
        let request = rule_v_request(&owner, "nip44_encrypt", ApprovalTier::Denied, &[0x77; 32]);
        assert_eq!(gate_request_with_vault(&request, vault), Gate::Deny);
        let mut strict = owner.clone();
        strict.strict_permissions = true;
        let request = rule_v_request(&strict, "nip44_encrypt", ApprovalTier::AutoApprove, &[0x77; 32]);
        assert_eq!(gate_request_with_vault(&request, vault), Gate::Deny);
        // Rule V only skips the identity card: a prompting sign tier still
        // stands for a card through gate_tier.
        let request = rule_v_request(&owner, "sign_event", ApprovalTier::ButtonRequired, &[0x77; 32]);
        let backup = VaultContext::from_explicit(Some("signet:vault:contacts"), Some(30078));
        let gate = gate_request_with_vault(&request, backup);
        assert_eq!(gate, Gate::Allow);
        assert_eq!(gate_tier(gate, request.tier), ApprovalTier::ButtonRequired);
    }

    #[test]
    fn rule_v_changes_nothing_without_the_mark_or_an_explicit_vault_context() {
        use crate::owner_pairing::VaultContext;
        let owner = rule_v_owner_slot();
        let vault = VaultContext::from_explicit(Some("signet:vault:contacts"), None);
        let mut plain = owner.clone();
        crate::owner_pairing::drop_owner_mark(&mut plain);
        let request = rule_v_request(&plain, "get_public_key", ApprovalTier::AutoApprove, &[0x77; 32]);
        assert_eq!(gate_request_with_vault(&request, vault), Gate::Card(CardKind::NpubAs));
        // An active (session) context is not an explicit one.
        let active = GateRequest { explicit_context: false, ..rule_v_request(&owner, "get_public_key", ApprovalTier::AutoApprove, &[0x77; 32]) };
        assert_eq!(gate_request_with_vault(&active, vault), Gate::Card(CardKind::NpubAs));
        // A non-vault purpose.
        let persona = VaultContext::from_explicit(Some("nostr:persona:work"), None);
        let request = rule_v_request(&owner, "get_public_key", ApprovalTier::AutoApprove, &[0x77; 32]);
        assert_eq!(gate_request_with_vault(&request, persona), Gate::Card(CardKind::NpubAs));
        // With no vault context the two entry points agree everywhere.
        for tier in [ApprovalTier::AutoApprove, ApprovalTier::ButtonRequired, ApprovalTier::Denied] {
            for method in ["sign_event", "nip44_encrypt", "get_public_key", "heartwood_list_identities", "heartwood_switch"] {
                let request = rule_v_request(&owner, method, tier, &IDENTITY_A);
                assert_eq!(gate_request_with_vault(&request, VaultContext::NONE), gate_request(&request), "{method}");
            }
        }
    }

    // --- Connect rebind classification (G1) ---

    fn class_matrix_slot(
        current: Option<&str>,
        authorized: &[&str],
        was_bound: bool,
    ) -> ConnectSlot {
        let mut slot = sample_slot(0, "classifier");
        slot.current_pubkey = current.map(crate::policy::key_of);
        slot.authorized_pubkeys = authorized.iter().map(|s| crate::policy::key_of(s)).collect();
        slot.was_bound = was_bound;
        slot
    }

    #[test]
    fn classify_connect_pubkey_matrix() {
        let a = sample_pubkey('a');
        let b = sample_pubkey('b');
        let c = sample_pubkey('c');

        // Current wins even when the key is also in the retained set.
        let slot = class_matrix_slot(Some(&a), &[&a, &b], true);
        assert_eq!(
            classify_connect_pubkey(&slot, &a),
            ConnectPubkeyClass::Current
        );

        // Retained, not current: Known with or without a current binding.
        let slot = class_matrix_slot(Some(&b), &[&a, &b], true);
        assert_eq!(
            classify_connect_pubkey(&slot, &a),
            ConnectPubkeyClass::Known
        );
        let slot = class_matrix_slot(None, &[&a], true);
        assert_eq!(
            classify_connect_pubkey(&slot, &a),
            ConnectPubkeyClass::Known
        );

        // First use: no current, no retained, never bound. sign_event in
        // the ceiling does not change the classification.
        let mut slot = class_matrix_slot(None, &[], false);
        assert_eq!(
            classify_connect_pubkey(&slot, &a),
            ConnectPubkeyClass::FirstUse
        );
        slot.allowed_methods = vec!["sign_event".into()].into();
        assert_eq!(
            classify_connect_pubkey(&slot, &a),
            ConnectPubkeyClass::FirstUse
        );

        // Unknown: anything else. Independent of allowed_methods, and not
        // upgraded to FirstUse by a missing was_bound when keys are retained.
        for (current, retained, was_bound) in [
            (Some(b.clone()), vec![a.clone()], true),
            (None, vec![], true),
            (None, vec![a.clone()], false),
            (Some(b.clone()), vec![], true),
        ] {
            let mut slot = class_matrix_slot(
                current.as_deref(),
                &retained.iter().map(String::as_str).collect::<Vec<_>>(),
                was_bound,
            );
            assert_eq!(
                classify_connect_pubkey(&slot, &c),
                ConnectPubkeyClass::Unknown
            );
            slot.allowed_methods = vec!["sign_event".into()].into();
            assert_eq!(
                classify_connect_pubkey(&slot, &c),
                ConnectPubkeyClass::Unknown
            );
        }
    }

    #[test]
    fn classify_connect_pubkey_revocation_and_fifo_eviction_are_unknown() {
        // Revocation: current removed, was_bound stays true, retained empty.
        let revoked = class_matrix_slot(None, &[], true);
        let a = sample_pubkey('a');
        assert_eq!(
            classify_connect_pubkey(&revoked, &a),
            ConnectPubkeyClass::Unknown
        );

        // FIFO eviction: the evicted key is neither current nor retained.
        let mut slot = sample_slot(0, "fifo");
        for i in 0..(MAX_AUTHORIZED_PUBKEYS + 2) {
            authorize_pubkey_on_slot(&mut slot, &format!("{i:0>64x}"));
        }
        let evicted = format!("{:0>64x}", 0);
        assert!(!slot_authorizes(&slot, &evicted));
        assert_eq!(
            classify_connect_pubkey(&slot, &evicted),
            ConnectPubkeyClass::Unknown
        );
        // A retained key that is not current is Known, not Unknown. The
        // loop writes MAX_AUTHORIZED_PUBKEYS+2 keys, evicting both 0 and 1;
        // the oldest survivor is index 2.
        let retained = format!("{:0>64x}", 2);
        assert!(slot_authorizes(&slot, &retained));
        assert_eq!(
            classify_connect_pubkey(&slot, &retained),
            ConnectPubkeyClass::Known
        );
    }

    /// Pairings holding `devices` keys, the oldest first: with and without
    /// per-client consent, each both able and unable to sign.
    fn pairings_with(devices: usize) -> Vec<(ConnectSlot, bool)> {
        let mut out = Vec::new();
        for consent in [true, false] {
            for signs in [true, false] {
                let mut slot = sample_slot(0, "app");
                slot.client_grants = consent.then(crate::client_grants::GrantSnapshot::empty);
                slot.allowed_methods = if signs { TOFU_SAFE_METHODS } else { CONNECT_SAFE_METHODS }
                    .iter()
                    .map(|m| m.to_string())
                    .collect();
                for n in 0..devices {
                    assert!(authorize_pubkey_on_slot(&mut slot, &device(n)));
                }
                out.push((slot, signs));
            }
        }
        out
    }

    fn device(n: usize) -> String {
        format!("{:064x}", 0x100 + n)
    }

    fn stranger(n: usize) -> String {
        format!("{:064x}", 0x9000 + n)
    }

    #[test]
    fn a_new_device_waits_for_a_card_that_says_what_it_costs() {
        for devices in 1..=MAX_AUTHORIZED_PUBKEYS {
            for (slot, signs) in pairings_with(devices) {
                let mut after = slot.clone();
                assert!(authorize_pubkey_on_slot(&mut after, &stranger(0)));
                let pushed_out = (0..devices).filter(|n| !slot_authorizes(&after, &device(*n))).count();
                assert_eq!(pushed_out, usize::from(devices == MAX_AUTHORIZED_PUBKEYS));
                let expected = match (pushed_out > 0, signs) {
                    (true, _) => Some(ConnectCard::ReplaceOldest),
                    (false, true) => Some(ConnectCard::AddDevice),
                    (false, false) => None,
                };
                assert_eq!(connect_card(&slot, &stranger(0)), expected, "{devices} devices, signs {signs}");
                // A device it remembers comes back without one, full or not.
                for n in 0..devices {
                    assert_eq!(connect_card(&slot, &device(n)), None, "device {n} of {devices}");
                }
            }
        }
        // Nor does the first device of a pairing that was never used.
        for (slot, _) in pairings_with(0) {
            assert_eq!(connect_card(&slot, &device(0)), None);
        }
    }

    #[test]
    fn a_copied_pairing_secret_cannot_push_a_device_out_from_afar() {
        // #228: with nobody at the board every card times out, and a key that
        // needs one is not bound. Whoever holds the secret may use up the free
        // places of a pairing that cannot sign, but every device stays.
        for devices in 1..=MAX_AUTHORIZED_PUBKEYS {
            for (mut slot, signs) in pairings_with(devices) {
                for n in 0..3 * MAX_AUTHORIZED_PUBKEYS {
                    if connect_card(&slot, &stranger(n)).is_none() {
                        assert!(authorize_pubkey_on_slot(&mut slot, &stranger(n)));
                    }
                }
                for n in 0..devices {
                    assert!(slot_authorizes(&slot, &device(n)), "device {n} of {devices}, signs {signs}");
                }
            }
        }
    }

    #[test]
    fn the_signer_asks_before_it_binds_a_new_device() {
        // Firmware glue, read from its source: for a key the pairing does not
        // hold, the card `connect_card` names goes up, now or in the relay's
        // queue, before anything is bound.
        let handler = src("firmware/src/nip46_handler.rs");
        assert_eq!(handler.matches("let card = connect_card(slot, &client_hex);").count(), 1);
        let arm = between(&handler, "ConnectPubkeyClass::Unknown => {", "pubkey swapped");
        let at = |text: &str| arm.find(text).unwrap_or_else(|| panic!("{text}"));
        let asks = at("if let Some(card) = card {");
        let now = at("hold_for_card(approval, false, display, buttons, &heading, card.line(), ");
        let queued = at("method: card.line().to_string(),");
        assert!(asks < now && now < queued && queued < at(".assign_pubkey_to_slot("));
    }

    #[test]
    fn retain_then_reconnect_a_b_a_keeps_identity_approvals() {
        // A pairs first, then B; both are retained on the slot. A reconnects
        // via a Known rebind, which must not clear identity approvals that
        // were granted on this slot.
        let mut slot = trusted_legacy_slot();
        let a = sample_pubkey('a');
        let b = sample_pubkey('b');
        authorize_pubkey_on_slot(&mut slot, &a);
        authorize_pubkey_on_slot(&mut slot, &b);
        // Record the identity approval only after B has bound: this is the
        // approval the test is proving survives A's Known rebind.
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert_eq!(
            classify_connect_pubkey(&slot, &a),
            ConnectPubkeyClass::Known
        );
        // Known rebind does not re-run `record_identity`; identity survives.
        let mut slots = vec![slot];
        assert!(authorize_pubkey_on_unique_slot(&mut slots, 0, &a));
        let slot = slots.remove(0);
        assert!(identity_approved(&slot, &IDENTITY_A));
        assert!(slot_authorizes(&slot, &a));
        assert!(slot_authorizes(&slot, &b));
    }

    #[test]
    fn unknown_client_on_retained_only_slot_clears_identity_approvals() {
        // Legacy state: a slot that has a retained key A but no current key and
        // was_bound=false. An unknown client C binding here is a new holder and
        // must clear persona grants recorded for IDENTITY_A.
        let mut slot = trusted_legacy_slot();
        let a = sample_pubkey('a');
        let c = sample_pubkey('c');
        slot.current_pubkey = None;
        slot.was_bound = false;
        slot.authorized_pubkeys = vec![crate::policy::key_of(&a)];
        assert!(record_approved_identity(&mut slot, &IDENTITY_A));
        assert_eq!(
            classify_connect_pubkey(&slot, &a),
            ConnectPubkeyClass::Known
        );
        assert_eq!(
            classify_connect_pubkey(&slot, &c),
            ConnectPubkeyClass::Unknown
        );
        authorize_pubkey_on_slot(&mut slot, &c);
        assert!(!identity_approved(&slot, &IDENTITY_A));
        assert!(slot.was_bound);
    }

    #[test]
    fn classify_uses_authorise_and_revoke_helpers() {
        // Revoking a stale retained key makes it Unknown; the helper must
        // agree with the classifier's `slot_authorizes` call.
        let mut slot = sample_slot(0, "revoke");
        let stale = sample_pubkey('a');
        let current = sample_pubkey('b');
        authorize_pubkey_on_slot(&mut slot, &stale);
        authorize_pubkey_on_slot(&mut slot, &current);
        assert_eq!(
            classify_connect_pubkey(&slot, &stale),
            ConnectPubkeyClass::Known
        );
        assert_eq!(
            remove_authorized_pubkey(&mut slot, &stale),
            RemoveAuthorizedPubkey::Removed
        );
        assert_eq!(
            classify_connect_pubkey(&slot, &stale),
            ConnectPubkeyClass::Unknown
        );
        // The current key is still Current, not merely Known.
        assert_eq!(
            classify_connect_pubkey(&slot, &current),
            ConnectPubkeyClass::Current
        );
    }

    #[test]
    fn unique_assignment_retains_other_clients_and_keeps_classification() {
        let client = sample_pubkey('a');
        let retained = sample_pubkey('b');
        let mut first = sample_slot(0, "older broad policy");
        authorize_pubkey_on_slot(&mut first, &retained);
        authorize_pubkey_on_slot(&mut first, &client);
        let target = sample_slot(1, "new strict policy");
        let mut third = sample_slot(2, "stale duplicate");
        // Mark the older slot as a real, previously-used binding so its
        // removal on assignment is judged against a realistic state.
        third.was_bound = true;
        third.current_pubkey = Some(crate::policy::key_of(&client));
        let mut slots = vec![first, target, third];

        assert!(authorize_pubkey_on_unique_slot(&mut slots, 1, &client));
        // Another client of the source slot is preserved and stays Known.
        assert_eq!(
            classify_connect_pubkey(&slots[0], &retained),
            ConnectPubkeyClass::Known
        );
        // The moved key is Unknown on the source: removed from both current
        // and retained authority by the unique assignment.
        assert_eq!(
            classify_connect_pubkey(&slots[0], &client),
            ConnectPubkeyClass::Unknown
        );
        // The target now has the key as its current binding.
        assert_eq!(
            classify_connect_pubkey(&slots[1], &client),
            ConnectPubkeyClass::Current
        );
        // The stale duplicate slot no longer carries the key: it is neither
        // current nor retained there.
        assert_eq!(
            classify_connect_pubkey(&slots[2], &client),
            ConnectPubkeyClass::Unknown
        );
    }

    #[test]
    fn find_slot_by_pubkey_matches_set_member() {
        // current_pubkey is 'b', but 'a' is still in the authorised set.
        let mut slot = sample_slot(0, "Signet");
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('a'));
        authorize_pubkey_on_slot(&mut slot, &sample_pubkey('b'));
        let slots = vec![slot, sample_slot(1, "other")];
        assert!(find_slot_by_pubkey(&slots, &sample_pubkey('a')).is_some());
        assert!(find_slot_by_pubkey(&slots, &sample_pubkey('b')).is_some());
    }

    #[test]
    fn unique_assignment_moves_client_out_of_every_other_slot() {
        let client = sample_pubkey('a');
        let retained = sample_pubkey('b');
        let mut first = sample_slot(0, "older broad policy");
        authorize_pubkey_on_slot(&mut first, &retained);
        authorize_pubkey_on_slot(&mut first, &client);
        let mut target = sample_slot(1, "new strict policy");
        let mut third = sample_slot(2, "stale duplicate");
        third.current_pubkey = Some(crate::policy::key_of(&client));
        let mut slots = vec![first, target.clone(), third];

        assert!(authorize_pubkey_on_unique_slot(&mut slots, 1, &client));

        assert!(!slot_authorizes(&slots[0], &client));
        assert!(slot_authorizes(&slots[0], &retained));
        assert!(slot_authorizes(&slots[1], &client));
        assert_eq!(slots[1].current_pubkey, Some(crate::policy::key_of(&client)));
        assert!(!slot_authorizes(&slots[2], &client));
        assert!(slots[2].current_pubkey.is_none());

        // Keep the fixture honest: assignment changed only authority fields on
        // the target; its policy/secret identity remains the requested slot.
        target.current_pubkey = Some(crate::policy::key_of(&client));
        target.authorized_pubkeys.push(crate::policy::key_of(&client));
        assert_eq!(slots[1].slot_index, target.slot_index);
        assert_eq!(slots[1].secret, target.secret);
        assert_eq!(slots[1].allowed_methods, target.allowed_methods);
    }

    #[test]
    fn unique_assignment_missing_target_is_an_atomic_noop() {
        let client = sample_pubkey('a');
        let mut slot = sample_slot(0, "existing");
        authorize_pubkey_on_slot(&mut slot, &client);
        let before = serde_json::to_string(&slot).unwrap();
        let mut slots = vec![slot];

        assert!(!authorize_pubkey_on_unique_slot(&mut slots, 9, &client));
        assert_eq!(serde_json::to_string(&slots[0]).unwrap(), before);
    }

    #[test]
    fn boot_migration_removes_ambiguous_client_from_broad_and_strict_slots() {
        let duplicate = sample_pubkey('a');
        let unique = sample_pubkey('b');
        let mut broad = sample_slot(0, "old broad");
        broad.allowed_methods.push("sign_event");
        broad.signing_approved = true;
        authorize_pubkey_on_slot(&mut broad, &unique);
        authorize_pubkey_on_slot(&mut broad, &duplicate);

        let mut strict = sample_slot(1, "new strict");
        strict.strict_permissions = true;
        strict.allowed_methods = vec!["get_public_key".into()].into();
        strict.current_pubkey = Some(crate::policy::key_of(&duplicate));
        strict.authorized_pubkeys = vec![crate::policy::key_of(&duplicate)];
        let mut slots = vec![broad, strict];

        assert!(remove_ambiguous_pubkeys(&mut slots));
        assert!(!slot_authorizes(&slots[0], &duplicate));
        assert!(!slot_authorizes(&slots[1], &duplicate));
        assert!(slot_authorizes(&slots[0], &unique));
        assert!(find_slot_by_pubkey(&slots, &duplicate).is_none());
        assert!(!remove_ambiguous_pubkeys(&mut slots));
    }

    #[test]
    fn authorize_caps_at_max_fifo() {
        let mut slot = sample_slot(0, "Signet");
        // Authorise MAX + 2 distinct clients.
        for i in 0..(MAX_AUTHORIZED_PUBKEYS + 2) {
            authorize_pubkey_on_slot(&mut slot, &format!("{i:0>64x}"));
        }
        assert_eq!(slot.authorized_pubkeys.len(), MAX_AUTHORIZED_PUBKEYS);
        // The two oldest were dropped (FIFO).
        assert!(!slot_authorizes(&slot, &format!("{:0>64x}", 0)));
        assert!(!slot_authorizes(&slot, &format!("{:0>64x}", 1)));
        // The newest is still current and authorised.
        let last = format!("{:0>64x}", MAX_AUTHORIZED_PUBKEYS + 1);
        assert_eq!(slot.current_pubkey, Some(crate::policy::key_of(&last)));
        assert!(slot_authorizes(&slot, &last));
    }

    #[test]
    fn find_slot_by_pubkey_found() {
        let mut slot = sample_slot(0, "test");
        slot.current_pubkey = Some(crate::policy::key_of(&sample_pubkey('a')));
        let slots = vec![slot, sample_slot(1, "other")];
        let found = find_slot_by_pubkey(&slots, &sample_pubkey('a'));
        assert!(found.is_some());
        assert_eq!(found.unwrap().label, "test");
    }

    #[test]
    fn find_slot_by_pubkey_not_found() {
        let slots = vec![sample_slot(0, "test")];
        assert!(find_slot_by_pubkey(&slots, &sample_pubkey('z')).is_none());
    }

    #[test]
    fn find_slot_by_pubkey_empty() {
        let slots: Vec<ConnectSlot> = vec![];
        assert!(find_slot_by_pubkey(&slots, &sample_pubkey('a')).is_none());
    }

    #[test]
    fn find_slot_by_secret_found() {
        let slots = vec![sample_slot(0, "first"), sample_slot(1, "second")];
        // sample_slot uses "ab".repeat(32) for secret
        let found = find_slot_by_secret(&slots, &"ab".repeat(32));
        assert!(found.is_some());
        // Both have same secret in this test -- first match wins
        assert_eq!(found.unwrap().slot_index, 0);
    }

    #[test]
    fn find_slot_by_secret_not_found() {
        let slots = vec![sample_slot(0, "test")];
        assert!(find_slot_by_secret(&slots, &"ff".repeat(32)).is_none());
    }

    #[test]
    fn next_slot_index_empty() {
        let slots: Vec<ConnectSlot> = vec![];
        assert_eq!(next_slot_index(&slots), Some(0));
    }

    #[test]
    fn next_slot_index_gaps() {
        let slots = vec![sample_slot(0, "a"), sample_slot(2, "c")];
        assert_eq!(next_slot_index(&slots), Some(1));
    }

    #[test]
    fn next_slot_index_full() {
        let slots: Vec<ConnectSlot> = (0..MAX_CONNECT_SLOTS).map(|i| sample_slot(i, "x")).collect();
        assert_eq!(next_slot_index(&slots), None);
        assert_eq!(next_slot_index(&slots[..31]), Some(31));
        assert_eq!(next_slot_index(&slots[1..]), Some(0));
    }

    #[test]
    fn redact_slot_hides_secret() {
        let slot = sample_slot(0, "test");
        // The redacted view is a serialiser now (the secret is bytes, with no
        // empty form to set), so the check reads what it writes.
        let redacted = serde_json::to_value(redact_slot(&slot)).unwrap();
        assert_eq!(redacted["secret"], "");
        assert_eq!(redacted["label"], "test");
        assert_eq!(redacted["slot_index"], 0);
    }

    fn narrowing_slot() -> ConnectSlot {
        let mut slot = sample_slot(0, "app");
        slot.allowed_methods = vec!["sign_event".into(), "nip44_encrypt".into()].into();
        slot.allowed_kinds = vec![1, 7];
        slot.auto_approve = true;
        slot
    }

    #[test]
    fn narrowing_a_slot_is_recognised_and_widening_is_not() {
        let before = narrowing_slot();
        let mut after = before.clone();
        after.label = "renamed".into();
        after.allowed_methods = vec!["sign_event".into()].into();
        after.allowed_kinds = vec![1];
        after.auto_approve = false;
        assert!(narrows_only(&before, &after));
        assert!(narrows_only(&before, &before.clone()));

        let widen = |f: &dyn Fn(&mut ConnectSlot)| {
            let mut w = before.clone();
            f(&mut w);
            narrows_only(&before, &w)
        };
        assert!(!widen(&|s| s.allowed_methods.push("get_public_key")));
        assert!(!widen(&|s| s.allowed_kinds.push(4)));
        assert!(!widen(&|s| s.allowed_kinds.clear()), "empty kinds allow every kind");
        assert!(!widen(&|s| s.escalate = !s.escalate));
        assert!(!widen(&|s| s.authorized_pubkeys.push(crate::policy::key_of(&"ab".repeat(32)))));
        assert!(!widen(&|s| s.secret = crate::policy::key_of(&"cd".repeat(32))));
        let mut off = before.clone();
        off.auto_approve = false;
        let mut on = off.clone();
        on.auto_approve = true;
        assert!(!narrows_only(&off, &on));
        let mut all_kinds = before.clone();
        all_kinds.allowed_kinds.clear();
        assert!(narrows_only(&all_kinds, &before));
    }

    #[test]
    fn a_table_differing_from_flash_is_unsaved_and_absent_equals_empty() {
        let table = vec![sample_slot(0, "a"), sample_slot(1, "b")];
        let encoded = serde_json::to_vec(&table).unwrap();
        assert!(!slot_table_unsaved(Some(&encoded), &table));
        assert!(slot_table_unsaved(Some(&encoded), &table[..1]), "a revocation RAM holds");
        assert!(slot_table_unsaved(Some(b"[]"), &table));
        assert!(slot_table_unsaved(None, &table), "nothing on flash, pairings in RAM");
        assert!(!slot_table_unsaved(None, &[]), "absent and empty both mean no pairings");
        assert!(!slot_table_unsaved(Some(b"[]"), &[]));
    }

    #[test]
    fn an_unsaved_revocation_advises_a_repeat_only_where_one_can_save_it() {
        use StoredSlotTable::{Absent, Readable, Unreadable};
        use UnsavedRevocation::*;
        // Every input, so a new arm cannot slip in unexamined.
        for blocked in [false, true] {
            for ready in [false, true] {
                for stored in [Absent, Readable, Unreadable] {
                    for no_room in [false, true] {
                        let got = unsaved_revocation(blocked, ready, stored, no_room);
                        let want = match (ready, blocked, stored, no_room) {
                            (false, _, _, _) => RestartFirst,
                            (true, true, Absent, _) => TableGone,
                            (true, true, _, _) => Uncertain,
                            (true, false, Absent, _) => TableLost,
                            (true, false, Unreadable, _) => RestartFirst,
                            (true, false, Readable, true) => NoRoom,
                            (true, false, Readable, false) => RepeatSaves,
                        };
                        assert_eq!(got, want, "blocked {blocked}, ready {ready}, {stored:?}, no room {no_room}");
                    }
                }
            }
        }
        // The cases a repeat used to be advised for and cannot help.
        assert_eq!(unsaved_revocation(false, false, Readable, false), RestartFirst, "quarantined");
        assert_eq!(unsaved_revocation(false, false, Absent, false), RestartFirst, "quarantined, legacy migration unsaved");
        assert_eq!(
            unsaved_revocation(true, false, Absent, false),
            RestartFirst,
            "quarantined after a migration write that failed part-way: never \"saved\""
        );
        assert_eq!(unsaved_revocation(false, true, Unreadable, false), RestartFirst, "table unreadable mid-boot");
        assert_eq!(unsaved_revocation(false, true, Readable, true), NoRoom, "refused in place for room");
        assert_eq!(unsaved_revocation(false, true, Readable, false), RepeatSaves);
    }

    #[test]
    fn only_a_pairing_flash_still_has_and_ram_does_not_is_an_unsaved_revocation() {
        let stored = vec![sample_slot(0, "a"), sample_slot(3, "b")];
        let ram = vec![sample_slot(0, "a")];
        assert_eq!(unsaved_slot_revocation(&stored, &ram, 3).map(|s| s.label.as_str()), Some("b"));
        assert!(unsaved_slot_revocation(&stored, &ram, 0).is_none(), "still live: an ordinary revocation");
        assert!(unsaved_slot_revocation(&stored, &ram, 5).is_none(), "never existed: not found");
        assert!(unsaved_slot_revocation(&ram, &ram, 3).is_none(), "already saved: not found");
    }

    #[test]
    fn a_key_removal_is_unsaved_only_on_the_same_pairing() {
        let key = "11".repeat(32);
        let mut stored_slot = sample_slot(2, "a");
        stored_slot.authorized_pubkeys.push(crate::policy::key_of(&key));
        let ram_slot = sample_slot(2, "a");
        assert!(unsaved_key_removal(&[stored_slot.clone()], &[ram_slot.clone()], 2, &key));
        assert!(!unsaved_key_removal(&[ram_slot.clone()], &[ram_slot.clone()], 2, &key), "saved already");
        assert!(!unsaved_key_removal(&[stored_slot.clone()], &[stored_slot.clone()], 2, &key), "RAM still has it");
        let mut reused = ram_slot.clone();
        reused.secret = crate::policy::key_of(&"cd".repeat(32));
        assert!(!unsaved_key_removal(&[stored_slot.clone()], &[reused], 2, &key), "a different pairing at that index");
        assert!(!unsaved_key_removal(&[stored_slot], &[], 2, &key), "no such pairing in RAM");
    }
}
