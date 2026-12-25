//! Pure authentication + replay rules for relay-mediated management (kind
//! 24134). No I/O, no hardware, no crypto — just the decisions the firmware
//! applies once an inbound management event has been parsed and (for the replay
//! check) NIP-44-decrypted.
//!
//! This lives in `common`, apart from `firmware/src/relay.rs`, so the
//! security-critical rules can be unit-tested on the host — the firmware crate
//! only builds for the ESP32 target and cannot run host tests.
//!
//! ## The rules
//!
//! 1. **Operator-only.** A command runs only if the event author equals the
//!    baked operator key (`op_mgmt`) — the sole management authority. NIP-44
//!    already gives confidentiality *and* forgery-resistance (you cannot encrypt
//!    under the device⇄operator conversation key without the operator secret),
//!    so a relay or third party cannot mint a valid command. Matching the author
//!    is the explicit authority gate on top of that.
//!
//! 2. **No replay.** Every state-changing or credential-returning request carries the current
//!    device-issued mutation challenge. Firmware compares it with the challenge
//!    persisted in NVS, then persists a fresh random challenge *before* it
//!    dispatches the mutation. A captured request is therefore stale forever,
//!    including after reboot and after its request id leaves the bounded recent
//!    id set. Public/read-only discovery methods do not consume the challenge;
//!    `client_uri` does because it returns a bearer credential.
//!
//! The request's unpredictable inner id remains a useful RAM-only
//! duplicate-delivery guard while several relays are live. It is bounded
//! (`SEEN_MAX` in `relay.rs`) and deliberately not persisted: Sapwood polls reads
//! every four seconds, so persistence would create needless NVS wear. An evicted
//! mutation id still carries a consumed challenge and fails closed.
#[allow(unused_imports)]
use alloc::{format, string::{String, ToString}, vec, vec::Vec};

use sha2::{Digest, Sha256};

use crate::hex::{hex_decode, hex_encode};
#[cfg(feature = "nip46")]
use crate::policy::ConnectSlot;


/// Whether an event author is the authorised operator.
///
/// Plain equality of x-only pubkeys. The caller checks this *before* decrypting
/// so a stranger's event is dropped cheaply; decryption would fail for a
/// non-operator regardless, since they cannot derive the conversation key.
pub fn is_operator(author: &[u8; 32], op_mgmt: &[u8; 32]) -> bool {
    author == op_mgmt
}

/// Authorise a management author against a per-identity operator scope.
///
/// Each master may carry its own operator (`identity_op`); the device also has
/// a fallback operator (`device_op`). A command for a given master is
/// authorised if its author matches EITHER — so a delegated operator manages
/// only the one identity it was set on, while the device operator (the owner)
/// still manages every identity. A master with no per-identity operator falls
/// back to the device operator alone (the historical behaviour). With neither
/// set, nothing is authorised.
pub fn is_authorised_operator(
    author: &[u8; 32],
    identity_op: Option<&[u8; 32]>,
    device_op: Option<&[u8; 32]>,
) -> bool {
    identity_op == Some(author) || device_op == Some(author)
}

/// Non-secret stable identity for a client slot credential. Management callers
/// bind numeric slot operations to this value so a stale UI cannot act on a
/// different app after revoke + index reuse. Valid slot secrets hash their raw
/// 32 bytes; malformed legacy state hashes its stored bytes deterministically.
pub fn credential_fingerprint(secret_hex: &str) -> String {
    if let Some(secret) = crate::hex::parse_key_hex(secret_hex) {
        return secret_fingerprint(&secret);
    }
    let mut hasher = Sha256::new();
    match hex_decode(secret_hex) {
        Ok(secret) => hasher.update(&secret),
        Err(_) => hasher.update(secret_hex.as_bytes()),
    }
    hex_encode(&hasher.finalize())
}

/// [`credential_fingerprint`] of a slot's secret as held (its raw bytes,
/// hashed as the hex form's valid case always was).
pub fn secret_fingerprint(secret: &[u8; 32]) -> String {
    hex_encode(&Sha256::digest(secret))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialFingerprintMatch {
    Match,
    Missing,
    Malformed,
    Mismatch,
}

pub fn classify_credential_fingerprint(
    expected: Option<&str>,
    actual: &str,
) -> CredentialFingerprintMatch {
    let Some(expected) = expected else {
        return CredentialFingerprintMatch::Missing;
    };
    if expected.len() != 64
        || !expected
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return CredentialFingerprintMatch::Malformed;
    }
    if expected == actual {
        CredentialFingerprintMatch::Match
    } else {
        CredentialFingerprintMatch::Mismatch
    }
}

/// Public consent scoped to each actual client credential, never the bunker secret.
#[cfg(feature = "nip46")]
pub fn client_approval_summary(slot: &ConnectSlot) -> serde_json::Value {
    match &slot.client_grants {
        None => serde_json::Value::Null,
        Some(grants) => serde_json::Value::Array(grants.client_keys().iter().map(|client| serde_json::json!({
            "client_pubkey": crate::hex::hex_encode(client),
            "approved_identities": grants.approved_keys(client).iter().map(|key| crate::hex::hex_encode(key)).collect::<Vec<_>>(),
            "legacy_identity_tags": grants.approved_tags(client).iter().map(|tag| crate::hex::hex_encode(tag)).collect::<Vec<_>>(),
        })).collect()),
    }
}

/// Public management representation of a client slot. The bearer secret is
/// deliberately absent; callers get only its stable non-secret fingerprint so
/// later numeric-index actions can bind to the exact credential they observed.
#[cfg(feature = "nip46")]
pub fn client_summary(slot: &ConnectSlot) -> serde_json::Value {
    serde_json::json!({
        "slot_index": slot.slot_index,
        "label": slot.label.clone(),
        "secret_fingerprint": secret_fingerprint(&slot.secret),
        "auto_approve": slot.auto_approve,
        "signing_approved": slot.signing_approved,
        "strict_permissions": slot.strict_permissions,
        "current_pubkey": slot.current_pubkey.as_ref().map(crate::policy::key_hex),
        "authorized_pubkeys": slot.authorized_pubkeys.iter().map(crate::policy::key_hex).collect::<Vec<_>>(),
        "allowed_kinds": slot.allowed_kinds.clone(),
        "allowed_methods": slot.allowed_methods.clone(),
        "escalate": slot.escalate,
        "petition_on_deny": slot.petition_on_deny,
        "audit_child_wrap": slot.audit_child_wrap,
        "guardian_notice_wrap": slot.guardian_notice_wrap,
        "bound_identity": slot.bound_identity.clone(),
        // Read-only: 16-hex-char tags of the identities approved on a card.
        "approved_identities": crate::policy::approved_identity_tags(slot),
        "client_approvals": client_approval_summary(slot),
    })
}

/// One slot as [`client_summary`] shows it, serialised without the tree.
/// With `usb`, also the three fields the USB slot list (frame 0x42) has
/// always added to that summary: `secret` (empty), `ids` and `wb`.
#[cfg(feature = "nip46")]
struct ClientSummaryView<'a> {
    slot: &'a ConnectSlot,
    usb: bool,
}

#[cfg(feature = "nip46")]
impl serde::Serialize for ClientSummaryView<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let slot = self.slot;
        // Sorted, as serde_json's default (BTreeMap) map writes them.
        let mut m = s.serialize_map(Some(if self.usb { 20 } else { 17 }))?;
        m.serialize_entry("allowed_kinds", &slot.allowed_kinds)?;
        m.serialize_entry("allowed_methods", &slot.allowed_methods)?;
        m.serialize_entry("approved_identities", &crate::policy::approved_identity_tags(slot))?;
        m.serialize_entry("audit_child_wrap", &slot.audit_child_wrap)?;
        m.serialize_entry("authorized_pubkeys", &crate::policy::HexKeys(&slot.authorized_pubkeys))?;
        m.serialize_entry("auto_approve", &slot.auto_approve)?;
        m.serialize_entry("bound_identity", &slot.bound_identity)?;
        m.serialize_entry("client_approvals", &ClientApprovalsView(slot))?;
        m.serialize_entry("current_pubkey", &slot.current_pubkey.as_ref().map(crate::policy::HexKey))?;
        m.serialize_entry("escalate", &slot.escalate)?;
        m.serialize_entry("guardian_notice_wrap", &slot.guardian_notice_wrap)?;
        if self.usb {
            m.serialize_entry("ids", &slot.approved_identities)?;
        }
        m.serialize_entry("label", &slot.label)?;
        m.serialize_entry("petition_on_deny", &slot.petition_on_deny)?;
        if self.usb {
            m.serialize_entry("secret", "")?;
        }
        m.serialize_entry("secret_fingerprint", &secret_fingerprint(&slot.secret))?;
        m.serialize_entry("signing_approved", &slot.signing_approved)?;
        m.serialize_entry("slot_index", &slot.slot_index)?;
        m.serialize_entry("strict_permissions", &slot.strict_permissions)?;
        if self.usb {
            m.serialize_entry("wb", &slot.was_bound)?;
        }
        m.end()
    }
}

/// [`client_approval_summary`] without the tree.
#[cfg(feature = "nip46")]
struct ClientApprovalsView<'a>(&'a ConnectSlot);

#[cfg(feature = "nip46")]
impl serde::Serialize for ClientApprovalsView<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        struct HexList<const N: usize>(Vec<[u8; N]>);
        impl<const N: usize> serde::Serialize for HexList<N> {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut seq = s.serialize_seq(Some(self.0.len()))?;
                for item in &self.0 {
                    seq.serialize_element(&hex_encode(item))?;
                }
                seq.end()
            }
        }
        let Some(grants) = &self.0.client_grants else {
            return s.serialize_none();
        };
        let clients = grants.client_keys();
        let mut seq = s.serialize_seq(Some(clients.len()))?;
        for client in &clients {
            struct Approval<'a>(&'a crate::client_grants::GrantSnapshot, &'a [u8; 32]);
            impl serde::Serialize for Approval<'_> {
                fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                    let (grants, client) = (self.0, self.1);
                    let mut m = s.serialize_map(Some(3))?;
                    m.serialize_entry("approved_identities", &HexList(grants.approved_keys(client)))?;
                    m.serialize_entry("client_pubkey", &hex_encode(client))?;
                    m.serialize_entry("legacy_identity_tags", &HexList(grants.approved_tags(client)))?;
                    m.end()
                }
            }
            seq.serialize_element(&Approval(grants, client))?;
        }
        seq.end()
    }
}

/// NIP-44's plaintext limit: a longer reply cannot be encrypted at all.
#[cfg(feature = "nip46")]
pub const NIP44_MAX_PLAINTEXT: usize = 65_535;

/// Why [`encode_list_clients_reply`] or [`encode_usb_slot_list`] built
/// nothing.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListClientsEncodeError {
    /// The reply would be at least this many bytes, more than its transport
    /// can carry in one message: the exact length once counted, or a floor
    /// past the limit when counting stopped at a slot that certainly could
    /// not fit. Retrying cannot help; only fewer or smaller slots can.
    TooLarge(usize),
    /// The one buffer, this many bytes, could not be reserved.
    OutOfMemory(usize),
    /// The serialiser failed. It writes only to memory, so this should not
    /// happen; it is an error rather than a panic all the same.
    Encode,
}

/// Where [`emit_slot_list`] sends a reply's pieces: counted, or written.
///
/// Both passes walk the same pieces, so the count cannot drift from what is
/// written. Counting runs each slot through `out` as a scratch buffer
/// (cleared per piece, so it grows only to the largest slot's JSON) and
/// keeps the total; writing appends to `out`, reserved up front. Either way
/// serde_json writes into a `Vec<u8>`, the writer the rest of the firmware
/// already uses, so no second copy of its serialiser is compiled: the Heltec
/// app slot has little room to spare.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
struct Sink {
    out: Vec<u8>,
    counting: bool,
    len: usize,
    /// While counting, the most the reply may come to: a slot whose
    /// [`crate::policy::slot_json_floor`] would carry the count past it is
    /// refused before it is written into the scratch buffer.
    cap: usize,
}

#[cfg(all(feature = "nip46", any(test, feature = "std")))]
impl Sink {
    fn text(&mut self, t: &str) {
        if self.counting {
            self.len += t.len();
        } else {
            self.out.extend_from_slice(t.as_bytes());
        }
    }

    /// One slot's summary. While counting, refused as
    /// [`ListClientsEncodeError::TooLarge`] (with the floor as its length)
    /// when the floor alone passes `cap`: a stored label of control bytes,
    /// six bytes each once escaped, is never written out only to be refused.
    fn slot(&mut self, slot: &ConnectSlot, usb: bool) -> Result<(), ListClientsEncodeError> {
        if self.counting {
            let floor = self.len.saturating_add(crate::policy::slot_json_floor(slot, &[]));
            if floor > self.cap {
                return Err(ListClientsEncodeError::TooLarge(floor));
            }
        }
        self.json(&ClientSummaryView { slot, usb })
    }

    fn json<T: serde::Serialize + ?Sized>(&mut self, value: &T) -> Result<(), ListClientsEncodeError> {
        if self.counting {
            self.out.clear();
        }
        serde_json::to_writer(&mut self.out, value).map_err(|_| ListClientsEncodeError::Encode)?;
        if self.counting {
            self.len += self.out.len();
        }
        Ok(())
    }
}

/// Which slots a list carries: every slot in table order (the reply as it
/// has always been), or one page of [`ListClientsRequest::Page`], whose
/// slots are the table's slots whose index is in `mask`, in index order,
/// followed by `next`.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
#[derive(Clone, Copy)]
enum ListShape<'a> {
    Whole(&'a [ConnectSlot]),
    Page { slots: &'a [ConnectSlot], mask: u32, next: Option<u8> },
}

#[cfg(all(feature = "nip46", any(test, feature = "std")))]
impl ListShape<'_> {
    /// The slots, in the order the list writes them. A page walks slot
    /// indices upwards and finds each in the table, so no sorted copy of the
    /// table is made (at most 32 x 32 comparisons).
    fn for_each(&self, mut f: impl FnMut(&ConnectSlot) -> Result<(), ListClientsEncodeError>) -> Result<(), ListClientsEncodeError> {
        match *self {
            ListShape::Whole(slots) => slots.iter().try_for_each(f),
            ListShape::Page { slots, mask, .. } => {
                for index in 0..crate::policy::MAX_CONNECT_SLOTS {
                    if mask & (1u32 << index) != 0 {
                        if let Some(slot) = slots.iter().find(|s| s.slot_index == index) {
                            f(slot)?;
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

/// The relay reply `{"id":…,"result":{"clients":[…]}}` when `id` is given,
/// else the USB list's bare `[…]`, as compact JSON, piece by piece. A page
/// adds `"next"` after the list: `{"id":…,"result":{"clients":[…],"next":N}}`
/// on the relay, `{"clients":[…],"next":N}` on USB (an object, so a host can
/// tell it from an older firmware's bare array).
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
fn emit_slot_list(
    sink: &mut Sink,
    id: Option<&str>,
    shape: ListShape<'_>,
    usb: bool,
) -> Result<(), ListClientsEncodeError> {
    let page = matches!(shape, ListShape::Page { .. });
    match id {
        Some(id) => {
            sink.text("{\"id\":");
            sink.json(id)?;
            sink.text(",\"result\":{\"clients\":[");
        }
        None if page => sink.text("{\"clients\":["),
        None => sink.text("["),
    }
    let mut first = true;
    shape.for_each(|slot| {
        if !first {
            sink.text(",");
        }
        first = false;
        sink.slot(slot, usb)
    })?;
    sink.text("]");
    // A page closes its object (the relay's `result`, or USB's whole reply)
    // after `next`; the relay reply then closes its envelope.
    if let ListShape::Page { next, .. } = shape {
        sink.text(",\"next\":");
        sink.json(&next)?;
        sink.text("}");
    }
    if id.is_some() {
        sink.text(if page { "}" } else { "}}" });
    }
    Ok(())
}

/// Count the list, refuse it over `limit`, reserve one buffer fallibly at
/// `capacity(len)` (room for what the transport does to it next), then write
/// it there without regrowing. A low-memory board gets an error, not an
/// allocator abort.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
fn encode_slot_list(
    id: Option<&str>,
    shape: ListShape<'_>,
    usb: bool,
    limit: usize,
    capacity: fn(usize) -> usize,
) -> Result<String, ListClientsEncodeError> {
    let mut count = Sink { out: Vec::new(), counting: true, len: 0, cap: limit };
    emit_slot_list(&mut count, id, shape, usb)?;
    let len = count.len;
    drop(count);
    if len > limit {
        return Err(ListClientsEncodeError::TooLarge(len));
    }
    let capacity = capacity(len);
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(capacity)
        .map_err(|_| ListClientsEncodeError::OutOfMemory(capacity))?;
    let mut write = Sink { out, counting: false, len: 0, cap: usize::MAX };
    emit_slot_list(&mut write, id, shape, usb)?;
    String::from_utf8(write.out).map_err(|_| ListClientsEncodeError::Encode)
}

/// The relay `list_clients` reply, `{"id", "result": {"clients": [...]}}`,
/// built straight from the slots in one buffer, never regrown.
///
/// The JSON is the same as wrapping each slot's [`client_summary`] in
/// `json!`, without building those trees. On a board without PSRAM the trees
/// were the problem: several times the reply's size, alive while the reply
/// string grew beside them (`tests/list_clients_memory.rs` measures both),
/// and a T-Display reset under the breadcrumb "relay mgmt list_clients". Keys
/// come out in the order serde_json's default map gives them, so the bytes
/// match the old reply too. [`client_summary`] stays as the reference the
/// tests compare against; the firmware no longer calls it.
///
/// The buffer is sized for NIP-44 (`nip44::owned_capacity`, when the `nip44`
/// feature is on), so `encrypt_owned` pads and frames the reply in place, and
/// a reply over NIP-44's plaintext limit is refused. The caller still runs
/// its usual transport guard on the result. Peak heap is that buffer plus a
/// few short-lived strings (a fingerprint, a hex key), or, while counting,
/// a scratch buffer the size of the largest slot's JSON.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
pub fn encode_list_clients_reply(
    id: &str,
    slots: &[ConnectSlot],
) -> Result<String, ListClientsEncodeError> {
    fn for_nip44(len: usize) -> usize {
        #[cfg(feature = "nip44")]
        let len = crate::nip44::owned_capacity(len).unwrap_or(len);
        len
    }
    encode_slot_list(Some(id), ListShape::Whole(slots), false, NIP44_MAX_PLAINTEXT, for_nip44)
}

/// The USB slot list (frame 0x43's payload): a JSON array of each slot's
/// summary plus `secret` (always empty), `ids` and `wb`, the same bytes the
/// firmware built from [`client_summary`] trees before. One buffer with room
/// for the frame around it, so the firmware's `write_owned_frame` frames it
/// in place; over the frame's payload limit is refused.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
pub fn encode_usb_slot_list(slots: &[ConnectSlot]) -> Result<String, ListClientsEncodeError> {
    fn with_frame(len: usize) -> usize {
        len + crate::types::FRAME_OVERHEAD
    }
    encode_slot_list(None, ListShape::Whole(slots), true, crate::types::MAX_PAYLOAD_SIZE, with_frame)
}

/// `get_status.capabilities` entry for firmware that pages `list_clients`
/// and the USB slot list, and holds up to 32 pairings per identity.
pub const LIST_CLIENTS_PAGED_CAPABILITY: &str = "list_clients_paged_v1";

/// FIRMWARE_INFO and the device operator's full `get_status` name the
/// per-identity pairing cap under this key, so a manager on the cable alone
/// (which has no `capabilities`) can tell 32 from 16. Device-wide like the
/// other operator fields, so neither delegate status shape carries it; a
/// delegate reads the capability above instead. A host that finds neither
/// assumes 16.
pub const MAX_CLIENT_SLOTS_KEY: &str = "max_client_slots";

/// The most bytes a page of `list_clients` or of the USB slot list is
/// filled to, the whole reply included (id, envelope and `next`), unless its
/// one slot alone is larger. 8 KB: 32 typical pairings take five pages (the
/// largest 7,270 bytes, 19.3 KB peak through NIP-44 on the host), and a page
/// needs no contiguous block above the 16 KB floor `relay.rs`'s
/// `response_transportable` asks of any reply. The largest slot the caps
/// allow with a 64-byte label is a 6,609-byte page
/// (`tests/list_clients_memory.rs`), so it pages alone, within the budget.
/// A label stored before the 64-byte cap may be any length, so a slot with
/// a label of tens of KB makes a page of its own over the budget, and one
/// over NIP-44's limit is refused as [`ListClientsEncodeError::TooLarge`], as
/// the whole list always was, on its floor and before it is written out.
pub const LIST_CLIENTS_PAGE_BUDGET: usize = 8 * 1024;

#[cfg(feature = "nip46")]
const _: () = assert!(crate::policy::MAX_CONNECT_SLOTS as u32 <= u32::BITS, "a page's mask holds every slot index");

/// What a `list_clients` request, or a USB slot list frame, asks for.
#[cfg(feature = "nip46")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListClientsRequest {
    /// Every slot in one reply, exactly as before paging existed.
    Whole,
    /// The page of slots whose index is `from` or more, in index order.
    Page { from: u8 },
}

/// The refusal for a `from` that is not a slot index.
#[cfg(feature = "nip46")]
pub const LIST_CLIENTS_BAD_FROM: &str = "invalid params.from: expected a slot index from 0 to 31";

/// `list_clients`'s `params`. Paging is opt in: only a `from` key asks for
/// a page, so a request without one (an older manager's `{}`, no params at
/// all, or params that are not an object, which were ignored before) gets
/// the whole list as it always did. `from` must be an integer slot index
/// (0 to 31); anything else, `null` included, is refused, never read as the
/// whole list.
#[cfg(feature = "nip46")]
pub fn list_clients_request(params: Option<&serde_json::Value>) -> Result<ListClientsRequest, &'static str> {
    let Some(from) = params.and_then(|p| p.as_object()).and_then(|p| p.get("from")) else {
        return Ok(ListClientsRequest::Whole);
    };
    from.as_u64()
        .filter(|&n| n < u64::from(crate::policy::MAX_CONNECT_SLOTS))
        .map(|n| ListClientsRequest::Page { from: n as u8 })
        .ok_or(LIST_CLIENTS_BAD_FROM)
}

/// The USB slot list request (frame 0x42): `[master]` for the whole list as
/// before, `[master, from]` for a page. Firmware before paging reads only the
/// first byte, so it answers `[master, from]` with its whole bare array.
/// Returns the master and the request.
#[cfg(feature = "nip46")]
pub fn usb_slot_list_request(payload: &[u8]) -> Result<(u8, ListClientsRequest), &'static str> {
    match *payload {
        [master] => Ok((master, ListClientsRequest::Whole)),
        [master, from] if from < crate::policy::MAX_CONNECT_SLOTS => Ok((master, ListClientsRequest::Page { from })),
        [_, _] => Err("bad slot list cursor"),
        _ => Err("bad slot list request"),
    }
}

/// Choose the slots of the page that starts at `from`: index order, filled
/// while the whole reply stays within `budget`, at least one slot. Returns
/// the index mask and `next`, the index of the first slot left for the next
/// page (`None` when there is none). Counts each slot through a scratch
/// buffer as the encoder does, so it costs what the counting pass costs.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
fn choose_page(
    id: Option<&str>,
    slots: &[ConnectSlot],
    from: u8,
    usb: bool,
    budget: usize,
    limit: usize,
) -> Result<(u32, Option<u8>), ListClientsEncodeError> {
    // The envelope with no slots and the longest `next` ("null" is longer
    // than any index up to 255).
    let mut sink = Sink { out: Vec::new(), counting: true, len: 0, cap: usize::MAX };
    emit_slot_list(&mut sink, id, ListShape::Page { slots: &[], mask: 0, next: None }, usb)?;
    let mut total = sink.len;
    let mut mask = 0u32;
    for index in from..crate::policy::MAX_CONNECT_SLOTS {
        let Some(slot) = slots.iter().find(|s| s.slot_index == index) else { continue };
        // A slot that certainly does not fit is decided on its floor, never
        // written into the scratch buffer: left for the next page when this
        // one has slots, refused when it would be the page's first (alone,
        // it would pass the transport's limit).
        let floor = crate::policy::slot_json_floor(slot, &[]) + usize::from(mask != 0);
        if mask != 0 && total + floor > budget {
            return Ok((mask, Some(index)));
        }
        if mask == 0 && total + floor > limit {
            return Err(ListClientsEncodeError::TooLarge(total + floor));
        }
        sink.len = 0;
        sink.json(&ClientSummaryView { slot, usb })?;
        let add = sink.len + usize::from(mask != 0);
        if mask != 0 && total + add > budget {
            return Ok((mask, Some(index)));
        }
        total += add;
        mask |= 1u32 << index;
    }
    Ok((mask, None))
}

/// One page of the relay `list_clients` reply:
/// `{"id","result":{"clients":[...],"next":N|null}}`, slots in index order
/// from `from`, filled to [`LIST_CLIENTS_PAGE_BUDGET`]. Built in one buffer
/// sized for NIP-44, as [`encode_list_clients_reply`] builds the whole list,
/// with the same errors. `next` is the `from` of the following page; `null`
/// ends the list. A page past the last slot is empty with `next` null.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
pub fn encode_list_clients_page(
    id: &str,
    slots: &[ConnectSlot],
    from: u8,
) -> Result<String, ListClientsEncodeError> {
    fn for_nip44(len: usize) -> usize {
        #[cfg(feature = "nip44")]
        let len = crate::nip44::owned_capacity(len).unwrap_or(len);
        len
    }
    let (mask, next) = choose_page(Some(id), slots, from, false, LIST_CLIENTS_PAGE_BUDGET, NIP44_MAX_PLAINTEXT)?;
    encode_slot_list(Some(id), ListShape::Page { slots, mask, next }, false, NIP44_MAX_PLAINTEXT, for_nip44)
}

/// One page of the USB slot list (frame 0x43): `{"clients":[...],"next":N|null}`,
/// each slot as [`encode_usb_slot_list`] writes it, filled to
/// [`LIST_CLIENTS_PAGE_BUDGET`], in one buffer with room for the frame.
#[cfg(all(feature = "nip46", any(test, feature = "std")))]
pub fn encode_usb_slot_list_page(slots: &[ConnectSlot], from: u8) -> Result<String, ListClientsEncodeError> {
    fn with_frame(len: usize) -> usize {
        len + crate::types::FRAME_OVERHEAD
    }
    let (mask, next) = choose_page(None, slots, from, true, LIST_CLIENTS_PAGE_BUDGET, crate::types::MAX_PAYLOAD_SIZE)?;
    encode_slot_list(None, ListShape::Page { slots, mask, next }, true, crate::types::MAX_PAYLOAD_SIZE, with_frame)
}

/// Error for revoking a slot's bound identity: the binding is approved without
/// a list entry, so only changing the binding withdraws it.
pub const BOUND_IDENTITY_ERROR: &str =
    "bound_identity: identity is the slot's binding; change the binding instead";

/// `revoke_client_identity`: withdraw one identity's approval from a slot.
/// `identity` is a 64-hex pubkey or an npub (its tag is derived here), or the
/// 16-hex tag `client_summary` lists, in either case. Returns the parsed
/// identity (so the caller can drop verdicts for it) and whether the
/// approved list changed. Revoking an identity that is not approved is a
/// successful no-op; revoking the slot's binding is refused and changes
/// nothing, whether it is named by pubkey or by the binding's tag. The pairing,
/// methods, kinds, binding and client keys are untouched.
#[cfg(feature = "nip46")]
pub fn revoke_client_identity(
    slot: &mut ConnectSlot,
    identity: &str,
) -> Result<(crate::policy::IdentityRef, bool), &'static str> {
    use crate::policy::{parse_identity_ref, revoke_approved_identity_ref, RevokeIdentity};
    let identity = parse_identity_ref(identity)?;
    match revoke_approved_identity_ref(slot, &identity) {
        RevokeIdentity::Removed => Ok((identity, true)),
        RevokeIdentity::Absent => Ok((identity, false)),
        RevokeIdentity::Bound => Err(BOUND_IDENTITY_ERROR),
    }
}

/// The result of `revoke_client_identity` / `clear_client_identities`: whether
/// anything changed (the approved list, or a live approve-once verdict
/// dropped), and the slot's approvals as they now stand.
#[cfg(feature = "nip46")]
pub fn identity_revocation_result(
    slot: &ConnectSlot,
    list_changed: bool,
    verdicts_dropped: usize,
) -> serde_json::Value {
    serde_json::json!({
        "slot_index": slot.slot_index,
        "secret_fingerprint": secret_fingerprint(&slot.secret),
        "changed": list_changed || verdicts_dropped > 0,
        "verdicts_dropped": verdicts_dropped,
        "approved_identities": crate::policy::approved_identity_tags(slot),
        "client_approvals": client_approval_summary(slot),
        "bound_identity": slot.bound_identity.clone(),
    })
}

/// Outcome of the replay/freshness check on a request's inner id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replay {
    /// First time we've seen this id — safe to execute.
    Fresh,
    /// Empty/missing id — reject (a well-formed request always carries one).
    Empty,
    /// Id already in the seen-set — a replay; reject.
    Seen,
}

/// Classify a request's inner id against the seen-set. Pure: never mutates.
pub fn classify_replay(inner_id: &str, seen: &[String]) -> Replay {
    if inner_id.is_empty() {
        return Replay::Empty;
    }
    if seen.iter().any(|s| s == inner_id) {
        return Replay::Seen;
    }
    Replay::Fresh
}

/// Record an accepted id in the bounded RAM seen-set, evicting the oldest first
/// if full. Assumes `inner_id` was just classified `Fresh`.
pub fn remember(inner_id: &str, seen: &mut Vec<String>, max: usize) {
    if max == 0 {
        return;
    }
    seen.push(inner_id.to_string());
    while seen.len() > max {
        seen.remove(0);
    }
}

/// Challenge gate result for one authenticated management request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationChallenge {
    /// This is a known read-only method and must remain usable without a nonce.
    NotRequired,
    /// A mutation omitted the challenge entirely.
    Missing,
    /// The supplied value was not a 32-byte lowercase/uppercase hex string.
    Malformed,
    /// A different mutation consumed this challenge already.
    Stale,
    /// The supplied challenge is current and may be atomically rotated.
    Current,
}

/// Only these methods are allowed to bypass the mutation challenge. Unknown
/// methods default to state-changing, so adding a future dispatch arm cannot
/// accidentally create an unprotected mutation.
pub fn requires_mutation_challenge(method: &str) -> bool {
    !matches!(
        method,
        "get_management_challenge"
            | "get_network_config"
            | "list_clients"
            | "list_identities"
            | "list_unlock_phones"
            | "get_status"
    )
}

/// What a manager is told when a reply does not fit the heap and nothing
/// else was learnt: a read, a refusal or a failure. Sapwood matches the
/// "device low on memory" prefix.
pub const LOW_MEMORY_UNCHANGED: &str = "device low on memory; state unchanged, retry shortly";

/// What a manager is told when a mutation succeeded but its reply did not fit
/// the heap. The change is on the board and the one-time challenge is spent,
/// so "state unchanged, retry" would invite a second, unwanted change.
pub const LOW_MEMORY_AFTER_CHANGE: &str =
    "device low on memory; the change was applied but its reply could not be sent, read the state before retrying";

/// The error that replaces a management reply too large for the heap.
/// `succeeded` is whether the method returned a result rather than an error.
pub fn low_memory_reply(method: &str, succeeded: bool) -> &'static str {
    if succeeded && requires_mutation_challenge(method) {
        LOW_MEMORY_AFTER_CHANGE
    } else {
        LOW_MEMORY_UNCHANGED
    }
}

/// Pure validation for the persisted one-time mutation challenge. The firmware
/// owns rotation/persistence; keeping this decision in `common` makes the
/// fail-closed method classification host-testable.
pub fn classify_mutation_challenge(
    method: &str,
    supplied: Option<&str>,
    current: &str,
) -> MutationChallenge {
    if !requires_mutation_challenge(method) {
        return MutationChallenge::NotRequired;
    }
    let Some(supplied) = supplied else {
        return MutationChallenge::Missing;
    };
    if supplied.len() != 64 || !supplied.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return MutationChallenge::Malformed;
    }
    if current.len() != 64 || !current.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return MutationChallenge::Stale;
    }
    if supplied.eq_ignore_ascii_case(current) {
        MutationChallenge::Current
    } else {
        MutationChallenge::Stale
    }
}

/// Exact read-back check used after persisting the next challenge. Keeping the
/// decision pure makes missing, truncated, and mismatched NVS results testable
/// without pretending host tests exercise the ESP-IDF storage driver itself.
pub fn persisted_challenge_matches(expected: &[u8; 32], stored: Option<&[u8]>) -> bool {
    matches!(stored, Some(value) if value == expected.as_slice())
}

/// NVS key for an identity-scoped management challenge.
///
/// ESP-IDF limits NVS keys to 15 ASCII bytes. Four public-key bytes give a
/// compact, deterministic suffix while the record stored under the key binds
/// the *whole* operator key. A deliberately or accidentally colliding prefix
/// therefore fails closed in firmware; it never lets two operators share a
/// replay boundary.
pub fn operator_challenge_nvs_key(operator: &[u8; 32]) -> String {
    let hex = hex_encode(operator);
    format!("mgmt_{}", &hex[..8])
}

/// The public-key binding plus the opaque one-time challenge kept at an
/// identity-scoped NVS key. It contains no operator secret and no request.
pub const OPERATOR_CHALLENGE_RECORD_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorChallengeRecord {
    Missing,
    /// The record belongs to this operator and supplies its current nonce.
    Current([u8; 32]),
    /// Same shortened NVS key, but a different full operator key: fail closed.
    ScopeMismatch,
    Malformed,
}

pub fn encode_operator_challenge_record(
    operator: &[u8; 32],
    challenge: &[u8; 32],
) -> [u8; OPERATOR_CHALLENGE_RECORD_LEN] {
    let mut record = [0u8; OPERATOR_CHALLENGE_RECORD_LEN];
    record[..32].copy_from_slice(operator);
    record[32..].copy_from_slice(challenge);
    record
}

/// Decode a scoped record without I/O so the crucial collision and corruption
/// distinction is host-tested. A foreign full key is never treated as a stale
/// or replaceable local record.
pub fn classify_operator_challenge_record(
    operator: &[u8; 32],
    stored: Option<&[u8]>,
) -> OperatorChallengeRecord {
    let Some(stored) = stored else {
        return OperatorChallengeRecord::Missing;
    };
    if stored.len() != OPERATOR_CHALLENGE_RECORD_LEN {
        return OperatorChallengeRecord::Malformed;
    }
    if stored[..32] != operator[..] {
        return OperatorChallengeRecord::ScopeMismatch;
    }
    let mut challenge = [0u8; 32];
    challenge.copy_from_slice(&stored[32..]);
    OperatorChallengeRecord::Current(challenge)
}

/// Build a NIP-46 `bunker://` connection URI addressed to one identity.
///
/// Shared by `create_client` (which passes `Some(secret)` to bind the connecting
/// client key to a policy slot) and `list_identities` (which passes `None` —
/// pure discovery). Discovery and authorisation are deliberately orthogonal: the
/// `#p` pubkey selects *which identity signs*, while a secret binds a *client
/// key* to a slot's policy. That is why discovery URIs carry no secret — one
/// secret shared across identities would make distinct client keys collide on a
/// single slot. `relays` are advertised so the client knows where to publish; an
/// empty list yields a bare `bunker://<pubkey>`.
pub fn bunker_uri(pubkey_hex: &str, relays: &[String], secret: Option<&str>) -> String {
    let mut params: Vec<String> = relays.iter().map(|r| format!("relay={r}")).collect();
    if let Some(s) = secret {
        params.push(format!("secret={s}"));
    }
    if params.is_empty() {
        format!("bunker://{pubkey_hex}")
    } else {
        format!("bunker://{pubkey_hex}?{}", params.join("&"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_operator_manages_only_its_identity() {
        let owner = [1u8; 32];      // device operator
        let delegate = [2u8; 32];   // per-identity operator (e.g. a partner)
        let stranger = [3u8; 32];

        // An identity delegated to `delegate`: both the delegate and the
        // device owner are authorised; a stranger is not.
        assert!(is_authorised_operator(&delegate, Some(&delegate), Some(&owner)));
        assert!(is_authorised_operator(&owner, Some(&delegate), Some(&owner)));
        assert!(!is_authorised_operator(&stranger, Some(&delegate), Some(&owner)));

        // A non-delegated identity: only the device owner. The delegate has no
        // reach here — this is the whole point of scoping.
        assert!(is_authorised_operator(&owner, None, Some(&owner)));
        assert!(!is_authorised_operator(&delegate, None, Some(&owner)));

        // No operator configured anywhere: nothing is authorised.
        assert!(!is_authorised_operator(&owner, None, None));
    }

    const OP: [u8; 32] = [0x11; 32];

    fn other_key() -> [u8; 32] {
        let mut k = OP;
        k[0] ^= 0x01; // flip one bit — a different author
        k
    }

    #[test]
    fn operator_is_accepted() {
        assert!(is_operator(&OP, &OP));
    }

    #[test]
    fn non_operator_is_rejected() {
        // The core security claim: an event from anyone but op_mgmt fails the gate.
        assert!(!is_operator(&other_key(), &OP));
    }

    #[test]
    fn bunker_uri_discovery_carries_no_secret() {
        // list_identities shape: relays advertised, no secret appended.
        let relays = vec!["wss://a.example".to_string(), "wss://b.example".to_string()];
        assert_eq!(
            bunker_uri("abcd", &relays, None),
            "bunker://abcd?relay=wss://a.example&relay=wss://b.example"
        );
    }

    #[test]
    fn bunker_uri_with_secret_appends_it_after_relays() {
        // create_client shape: secret last, so the addressed pubkey stays first.
        let relays = vec!["wss://a.example".to_string()];
        assert_eq!(
            bunker_uri("abcd", &relays, Some("s3cr3t")),
            "bunker://abcd?relay=wss://a.example&secret=s3cr3t"
        );
    }

    #[test]
    fn bunker_uri_without_relays_is_bare() {
        assert_eq!(bunker_uri("abcd", &[], None), "bunker://abcd");
        assert_eq!(bunker_uri("abcd", &[], Some("x")), "bunker://abcd?secret=x");
    }

    #[test]
    fn fresh_id_is_fresh() {
        let seen: Vec<String> = vec!["aaa".into(), "bbb".into()];
        assert_eq!(classify_replay("ccc", &seen), Replay::Fresh);
    }

    #[test]
    fn empty_id_is_rejected() {
        let seen: Vec<String> = Vec::new();
        assert_eq!(classify_replay("", &seen), Replay::Empty);
    }

    #[test]
    fn duplicate_id_is_a_replay() {
        let seen: Vec<String> = vec!["aaa".into(), "bbb".into()];
        assert_eq!(classify_replay("bbb", &seen), Replay::Seen);
    }

    #[test]
    fn remember_then_classify_detects_replay() {
        let mut seen: Vec<String> = Vec::new();
        assert_eq!(classify_replay("req-1", &seen), Replay::Fresh);
        remember("req-1", &mut seen, 64);
        // The same command, replayed, is now caught.
        assert_eq!(classify_replay("req-1", &seen), Replay::Seen);
    }

    #[test]
    fn ram_seen_set_suppresses_live_duplicate_delivery() {
        let mut seen: Vec<String> = Vec::new();
        remember("req-A", &mut seen, 64);
        assert_eq!(classify_replay("req-A", &seen), Replay::Seen);
    }

    #[test]
    fn consumed_challenge_still_rejects_a_mutation_after_id_eviction() {
        let mut seen: Vec<String> = Vec::new();
        for i in 0..70 {
            remember(&format!("req-{i}"), &mut seen, 64);
        }
        assert_eq!(seen.len(), 64);
        // 70 inserts, window 64: req-0..req-5 evicted, req-6..req-69 retained.
        assert_eq!(classify_replay("req-69", &seen), Replay::Seen); // newest kept
        assert_eq!(classify_replay("req-6", &seen), Replay::Seen); // oldest kept
        // The id-only layer is deliberately bounded.
        assert_eq!(classify_replay("req-5", &seen), Replay::Fresh); // just evicted
        assert_eq!(classify_replay("req-0", &seen), Replay::Fresh); // long evicted

        // The captured mutation carried the old challenge. Rotation before its
        // first dispatch makes it stale forever, independently of id eviction.
        let consumed = "11".repeat(32);
        let current = "22".repeat(32);
        assert_eq!(
            classify_mutation_challenge("revoke_client", Some(&consumed), &current),
            MutationChallenge::Stale,
        );
    }

    #[test]
    fn zero_max_remembers_nothing() {
        let mut seen: Vec<String> = Vec::new();
        remember("req-x", &mut seen, 0);
        assert!(seen.is_empty());
    }

    #[test]
    fn all_current_read_methods_bypass_the_mutation_challenge() {
        for method in [
            "get_management_challenge",
            "get_network_config",
            "list_clients",
            "list_identities",
            "list_unlock_phones",
            "get_status",
        ] {
            assert!(!requires_mutation_challenge(method), "{method}");
            assert_eq!(
                classify_mutation_challenge(method, None, "11"),
                MutationChallenge::NotRequired,
            );
        }
    }

    #[test]
    fn current_mutations_and_unknown_future_methods_fail_closed() {
        for method in [
            "stage_network_config",
            "activate_network_config",
            "commit_network_config",
            "abort_network_config",
            "create_client",
            "create_client_v2",
            "nostrconnect",
            "nostrconnect_v2",
            "approve_signing",
            "revoke_client",
            "update_client",
            "revoke_client_identity",
            "clear_client_identities",
            "client_uri",
            "set_identity_meta",
            // Adds authority to unlock: the challenge is spent before the
            // card goes up, so a replayed request never raises a second one.
            "enrol_unlock_phone",
            "revoke_unlock_phone",
            "set_announce_operator",
            "future_mutation",
            "",
        ] {
            assert!(requires_mutation_challenge(method), "{method}");
        }
    }

    #[test]
    fn low_memory_reply_says_unchanged_only_when_nothing_was_changed() {
        // A read changes nothing, whatever it answered.
        for method in ["get_status", "list_clients", "get_network_config"] {
            assert_eq!(low_memory_reply(method, true), LOW_MEMORY_UNCHANGED, "{method}");
            assert_eq!(low_memory_reply(method, false), LOW_MEMORY_UNCHANGED, "{method}");
        }
        // A mutation that returned a result has been applied.
        for method in [
            "update_client",
            "revoke_client",
            "stage_network_config",
            "revoke_unlock_phone",
            "no_such_method",
        ] {
            assert_eq!(low_memory_reply(method, true), LOW_MEMORY_AFTER_CHANGE, "{method}");
            assert_eq!(low_memory_reply(method, false), LOW_MEMORY_UNCHANGED, "{method}");
        }
        // Sapwood keys its low-memory handling off this prefix.
        for reply in [LOW_MEMORY_UNCHANGED, LOW_MEMORY_AFTER_CHANGE] {
            assert!(reply.starts_with("device low on memory"), "{reply}");
        }
    }

    #[test]
    fn mutation_challenge_rejects_missing_malformed_and_stale_values() {
        let current = "ab".repeat(32);
        assert_eq!(
            classify_mutation_challenge("update_client", None, &current),
            MutationChallenge::Missing,
        );
        assert_eq!(
            classify_mutation_challenge("update_client", Some("abcd"), &current),
            MutationChallenge::Malformed,
        );
        assert_eq!(
            classify_mutation_challenge("update_client", Some(&"zz".repeat(32)), &current),
            MutationChallenge::Malformed,
        );
        assert_eq!(
            classify_mutation_challenge("update_client", Some(&"cd".repeat(32)), &current),
            MutationChallenge::Stale,
        );
        assert_eq!(
            classify_mutation_challenge("update_client", Some(&current.to_uppercase()), &current),
            MutationChallenge::Current,
        );
    }

    #[test]
    fn power_loss_after_rotation_cannot_reenable_the_undispatched_request() {
        let request_challenge = "10".repeat(32);
        assert_eq!(
            classify_mutation_challenge(
                "create_client_v2",
                Some(&request_challenge),
                &request_challenge,
            ),
            MutationChallenge::Current,
        );

        // Firmware persists this replacement before calling dispatch. Simulate
        // a reset immediately after that durable write: no slot was created,
        // but the captured request can no longer pass after reboot.
        let persisted_after_reboot = "20".repeat(32);
        assert_eq!(
            classify_mutation_challenge(
                "create_client_v2",
                Some(&request_challenge),
                &persisted_after_reboot,
            ),
            MutationChallenge::Stale,
        );
    }

    #[test]
    fn second_manager_loses_a_race_instead_of_mutating_a_reused_slot() {
        let shared_discovery = "31".repeat(32);
        assert_eq!(
            classify_mutation_challenge(
                "revoke_client",
                Some(&shared_discovery),
                &shared_discovery,
            ),
            MutationChallenge::Current,
        );

        // Manager A's revoke rotates first. Manager B's captured update for the
        // same numeric slot is rejected rather than applying to whatever now
        // occupies that slot.
        let after_manager_a = "32".repeat(32);
        assert_eq!(
            classify_mutation_challenge(
                "update_client",
                Some(&shared_discovery),
                &after_manager_a,
            ),
            MutationChallenge::Stale,
        );
    }

    #[test]
    fn challenge_persistence_requires_exact_immediate_read_back() {
        let expected = [0x71; 32];
        let different = [0x72; 32];
        assert!(persisted_challenge_matches(&expected, Some(&expected)));
        assert!(!persisted_challenge_matches(&expected, None));
        assert!(!persisted_challenge_matches(&expected, Some(&expected[..31])));
        assert!(!persisted_challenge_matches(&expected, Some(&different)));
    }

    #[test]
    fn scoped_operator_challenge_records_bind_the_full_public_key() {
        let operator = [0x41; 32];
        let other_operator = [0x42; 32];
        let challenge = [0x73; 32];
        let record = encode_operator_challenge_record(&operator, &challenge);

        assert_eq!(operator_challenge_nvs_key(&operator), "mgmt_41414141");
        assert!(operator_challenge_nvs_key(&operator).len() <= 15);
        assert_eq!(
            classify_operator_challenge_record(&operator, Some(&record)),
            OperatorChallengeRecord::Current(challenge),
        );
        assert_eq!(
            classify_operator_challenge_record(&other_operator, Some(&record)),
            OperatorChallengeRecord::ScopeMismatch,
        );
        assert_eq!(
            classify_operator_challenge_record(&operator, Some(&record[..63])),
            OperatorChallengeRecord::Malformed,
        );
        assert_eq!(
            classify_operator_challenge_record(&operator, None),
            OperatorChallengeRecord::Missing,
        );
    }

    #[test]
    fn credential_fingerprint_is_stable_nonsecret_and_slot_specific() {
        let first = "11".repeat(32);
        let second = "22".repeat(32);
        let fingerprint = credential_fingerprint(&first);
        assert_eq!(fingerprint.len(), 64);
        assert!(fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(fingerprint, first);
        assert_eq!(fingerprint, credential_fingerprint(&first));
        assert_ne!(fingerprint, credential_fingerprint(&second));
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn client_summary_exposes_strictness_and_fingerprint_but_never_secret() {
        let slot = ConnectSlot {
            slot_index: 7,
            label: "exact signer".into(),
            secret: crate::policy::key_of(&"41".repeat(32)),
            current_pubkey: Some(crate::policy::key_of(&"42".repeat(32))),
            allowed_methods: vec!["sign_event".into()].into(),
            allowed_kinds: vec![1],
            auto_approve: true,
            signing_approved: true,
            strict_permissions: true,
            authorized_pubkeys: vec![crate::policy::key_of(&"43".repeat(32))],
            escalate: false,
            petition_on_deny: false,
            audit_child_wrap: false,
            guardian_notice_wrap: false,
            bound_identity: None,
            approved_identities: String::new(),
            was_bound: false,
            client_grants: None,
        };
        let summary = client_summary(&slot);
        assert_eq!(summary["slot_index"], 7);
        assert_eq!(summary["strict_permissions"], true);
        assert_eq!(summary["guardian_notice_wrap"], false);
        assert_eq!(
            summary["secret_fingerprint"],
            secret_fingerprint(&slot.secret),
        );
        assert!(summary.get("secret").is_none());
    }

    #[cfg(feature = "nip46")]
    fn identity_slot() -> ConnectSlot {
        ConnectSlot {
            slot_index: 3,
            label: "phone".into(),
            secret: crate::policy::key_of(&"41".repeat(32)),
            current_pubkey: Some(crate::policy::key_of(&"42".repeat(32))),
            allowed_methods: vec!["sign_event".into()].into(),
            allowed_kinds: vec![1],
            auto_approve: true,
            signing_approved: true,
            strict_permissions: true,
            authorized_pubkeys: vec![crate::policy::key_of(&"42".repeat(32))],
            escalate: false,
            petition_on_deny: false,
            audit_child_wrap: false,
            guardian_notice_wrap: false,
            bound_identity: Some("cc".repeat(32)),
            approved_identities: String::new(),
            was_bound: true,
            client_grants: None,
        }
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn revoke_client_identity_takes_hex_or_npub_and_shows_in_the_summary() {
        use crate::policy::{identity_approved, record_approved_identity, IdentityRef};
        let a = [0xaa; 32];
        let b = [0xbb; 32];
        let mut slot = identity_slot();
        assert!(record_approved_identity(&mut slot, &a));
        assert!(record_approved_identity(&mut slot, &b));
        assert_eq!(
            client_summary(&slot)["approved_identities"],
            serde_json::json!(["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"]),
        );

        // By npub: removed, and the summary follows.
        let npub = crate::encoding::encode_npub(&a);
        assert_eq!(revoke_client_identity(&mut slot, &npub), Ok((IdentityRef::Pubkey(a), true)));
        assert!(!identity_approved(&slot, &a));
        assert_eq!(client_summary(&slot)["approved_identities"], serde_json::json!(["bbbbbbbbbbbbbbbb"]));
        // Again: a successful no-op.
        assert_eq!(revoke_client_identity(&mut slot, &npub), Ok((IdentityRef::Pubkey(a), false)));

        // By hex, either case.
        assert_eq!(revoke_client_identity(&mut slot, &"BB".repeat(32)), Ok((IdentityRef::Pubkey(b), true)));
        assert_eq!(client_summary(&slot)["approved_identities"], serde_json::json!([]));

        // The binding is refused, and so is anything that is not an identity.
        let before = client_summary(&slot);
        assert_eq!(revoke_client_identity(&mut slot, &"cc".repeat(32)), Err(BOUND_IDENTITY_ERROR));
        for bad in ["", "npub1", "bbbbbbbbbbbbbbb", "bbbbbbbbbbbbbbbbb", "zz"] {
            assert!(revoke_client_identity(&mut slot, bad).unwrap_err().starts_with("invalid_identity"), "{bad}");
        }
        assert_eq!(client_summary(&slot), before);
        // By the tag the summary lists, either case; the binding's tag is refused.
        assert!(record_approved_identity(&mut slot, &b));
        assert_eq!(
            revoke_client_identity(&mut slot, "BBBBBBBBBBBBBBBB"),
            Ok((IdentityRef::Tag(*b"bbbbbbbbbbbbbbbb"), true)),
        );
        assert_eq!(client_summary(&slot), before);
        assert_eq!(revoke_client_identity(&mut slot, "cccccccccccccccc"), Err(BOUND_IDENTITY_ERROR));
        assert_eq!(client_summary(&slot), before);
        // Nothing else about the pairing moved.
        assert_eq!(before["bound_identity"], "cc".repeat(32));
        assert_eq!(before["allowed_kinds"], serde_json::json!([1]));
        assert_eq!(before["authorized_pubkeys"], serde_json::json!(["42".repeat(32)]));
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn identity_revocation_result_reports_what_changed() {
        use crate::policy::{clear_approved_identities, record_approved_identity};
        let mut slot = identity_slot();
        assert!(record_approved_identity(&mut slot, &[0xaa; 32]));
        let result = identity_revocation_result(&slot, false, 0);
        assert_eq!(result["changed"], false);
        assert_eq!(result["approved_identities"], serde_json::json!(["aaaaaaaaaaaaaaaa"]));
        assert_eq!(result["secret_fingerprint"], secret_fingerprint(&slot.secret));
        assert!(result.get("secret").is_none());

        assert!(clear_approved_identities(&mut slot));
        let result = identity_revocation_result(&slot, true, 0);
        assert_eq!(result["changed"], true);
        assert_eq!(result["slot_index"], 3);
        assert_eq!(result["approved_identities"], serde_json::json!([]));
        assert_eq!(result["bound_identity"], "cc".repeat(32));
        assert_eq!(client_summary(&slot)["approved_identities"], serde_json::json!([]));

        // A dropped verdict alone is a change.
        let result = identity_revocation_result(&slot, false, 2);
        assert_eq!(result["changed"], true);
        assert_eq!(result["verdicts_dropped"], 2);
    }

    #[test]
    fn expected_credential_fingerprint_fails_closed() {
        let actual = credential_fingerprint(&"11".repeat(32));
        assert_eq!(
            classify_credential_fingerprint(Some(&actual), &actual),
            CredentialFingerprintMatch::Match,
        );
        assert_eq!(
            classify_credential_fingerprint(None, &actual),
            CredentialFingerprintMatch::Missing,
        );
        assert_eq!(
            classify_credential_fingerprint(Some("abcd"), &actual),
            CredentialFingerprintMatch::Malformed,
        );
        assert_eq!(
            classify_credential_fingerprint(Some(&actual.to_uppercase()), &actual),
            CredentialFingerprintMatch::Malformed,
        );
        assert_eq!(
            classify_credential_fingerprint(Some(&"00".repeat(32)), &actual),
            CredentialFingerprintMatch::Mismatch,
        );
    }

    #[cfg(feature = "nip46")]
    fn listed_slot(index: u8, label: &str, grants: bool) -> ConnectSlot {
        use crate::policy::record_approved_identity;
        let client = [0x40 + index; 32];
        let mut slot = identity_slot();
        slot.slot_index = index;
        slot.label = label.into();
        slot.secret = crate::policy::key_of(&hex_encode(&[0x50 + index; 32]));
        slot.current_pubkey = Some(crate::policy::key_of(&hex_encode(&client)));
        slot.authorized_pubkeys = vec![crate::policy::key_of(&hex_encode(&client)), crate::policy::key_of(&"43".repeat(32))];
        slot.allowed_kinds = vec![0, 1, 7, 1059, 30023, u64::MAX];
        slot.allowed_methods = vec!["sign_event".into(), "nip44_encrypt".into()].into();
        assert!(record_approved_identity(&mut slot, &[0xaa; 32]));
        if grants {
            let mut g = crate::client_grants::GrantSnapshot::from_legacy(&slot).unwrap();
            g.approve(&client, &[0xdd; 32]).unwrap();
            slot.client_grants = Some(g);
        }
        slot
    }

    #[cfg(feature = "nip46")]
    fn tree_reply(id: &str, slots: &[ConnectSlot]) -> serde_json::Value {
        let clients: Vec<serde_json::Value> = slots.iter().map(client_summary).collect();
        serde_json::json!({ "id": id, "result": { "clients": clients } })
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn list_clients_reply_matches_the_client_summary_tree() {
        let id = "a1b2";
        let cases: Vec<Vec<ConnectSlot>> = vec![
            vec![],
            vec![identity_slot()],
            vec![
                listed_slot(0, "plain", false),
                listed_slot(1, "quote \" back \\ line\n ctl \u{1} \u{e9}\u{1f600}", true),
                listed_slot(2, "", true),
            ],
        ];
        for slots in &cases {
            let encoded = encode_list_clients_reply(id, slots).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(parsed, tree_reply(id, slots));
            // Same bytes as the reply the tree produced.
            assert_eq!(encoded, tree_reply(id, slots).to_string());
        }
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn list_clients_reply_is_built_in_one_buffer_sized_for_encryption() {
        let slots: Vec<ConnectSlot> = (0..5).map(|i| listed_slot(i, "app", true)).collect();
        let encoded = encode_list_clients_reply("id", &slots).unwrap();
        // A count short of the reply would regrow the buffer past this.
        #[cfg(feature = "nip44")]
        let expected = crate::nip44::owned_capacity(encoded.len()).unwrap();
        #[cfg(not(feature = "nip44"))]
        let expected = encoded.len();
        assert_eq!(encoded.capacity(), expected);
    }

    /// The USB slot list as connslot.rs built it before: each summary tree
    /// with `secret` blanked and `ids` and `wb` added.
    #[cfg(feature = "nip46")]
    fn usb_tree(slots: &[ConnectSlot]) -> serde_json::Value {
        serde_json::Value::Array(
            slots
                .iter()
                .map(|slot| {
                    let mut view = client_summary(slot);
                    view["secret"] = serde_json::Value::String(String::new());
                    view["ids"] = serde_json::Value::String(slot.approved_identities.clone());
                    view["wb"] = serde_json::Value::Bool(slot.was_bound);
                    view
                })
                .collect(),
        )
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn usb_slot_list_matches_the_tree_it_replaces() {
        let cases: Vec<Vec<ConnectSlot>> = vec![
            vec![],
            vec![identity_slot()],
            vec![listed_slot(0, "plain", false), listed_slot(1, "with \"quotes\"", true)],
        ];
        for slots in &cases {
            let encoded = encode_usb_slot_list(slots).unwrap();
            let tree = usb_tree(slots);
            assert_eq!(serde_json::from_str::<serde_json::Value>(&encoded).unwrap(), tree);
            assert_eq!(encoded, serde_json::to_string(&tree).unwrap());
            // Room for the frame, so write_owned_frame never moves it.
            assert_eq!(encoded.capacity(), encoded.len() + crate::types::FRAME_OVERHEAD);
        }
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn a_usb_slot_list_over_the_frame_limit_is_refused_unbuilt() {
        let slots = vec![listed_slot(0, &"x".repeat(crate::types::MAX_PAYLOAD_SIZE), false)];
        match encode_usb_slot_list(&slots) {
            Err(ListClientsEncodeError::TooLarge(n)) => {
                // Refused on the slot's floor, before it was written out.
                assert!(n > crate::types::MAX_PAYLOAD_SIZE);
                assert!(n <= serde_json::to_string(&usb_tree(&slots)).unwrap().len());
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn a_list_clients_reply_nip44_cannot_carry_is_refused_unbuilt() {
        let label = "x".repeat(NIP44_MAX_PLAINTEXT);
        let slots = vec![listed_slot(0, &label, true)];
        match encode_list_clients_reply("id", &slots) {
            Err(ListClientsEncodeError::TooLarge(n)) => {
                assert!(n > NIP44_MAX_PLAINTEXT);
                assert!(n <= tree_reply("id", &slots).to_string().len());
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    // --- paged list_clients and USB slot list (phase C) ---------------------

    /// Walk the relay pages from `from` 0 to `next: null`, as a manager does:
    /// each page's reply, parsed.
    #[cfg(feature = "nip46")]
    fn relay_pages(id: &str, slots: &[ConnectSlot]) -> Vec<(String, serde_json::Value)> {
        let mut pages = Vec::new();
        let mut from = Some(0u8);
        while let Some(f) = from {
            let page = encode_list_clients_page(id, slots, f).unwrap();
            let v: serde_json::Value = serde_json::from_str(&page).unwrap();
            assert_eq!(v["id"], id);
            from = v["result"]["next"].as_u64().map(|n| n as u8);
            assert!(from.map_or(true, |n| n > f), "next moves on: {f} to {from:?}");
            pages.push((page, v));
            assert!(pages.len() <= 33);
        }
        pages
    }

    #[cfg(feature = "nip46")]
    fn page_clients(pages: &[(String, serde_json::Value)]) -> Vec<serde_json::Value> {
        pages.iter().flat_map(|(_, v)| v["result"]["clients"].as_array().unwrap().clone()).collect()
    }

    #[cfg(feature = "nip46")]
    fn sorted_by_index(slots: &[ConnectSlot]) -> Vec<ConnectSlot> {
        let mut sorted = slots.to_vec();
        sorted.sort_by_key(|s| s.slot_index);
        sorted
    }

    #[cfg(feature = "seed-encrypt")]
    #[test]
    fn max_client_slots_is_in_neither_delegate_status_shape() {
        use crate::at_rest_status::{DELEGATE_STATUS_FALLBACK_KEYS, DELEGATE_STATUS_KEYS};
        assert!(!DELEGATE_STATUS_KEYS.contains(&MAX_CLIENT_SLOTS_KEY));
        assert!(!DELEGATE_STATUS_FALLBACK_KEYS.contains(&MAX_CLIENT_SLOTS_KEY));
        // Both surfaces write it from the one constant, and get_status only
        // after the delegate branch has returned.
        let main = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/main.rs")).unwrap();
        let info = &main[main.find("pub fn firmware_info_json(").unwrap()..];
        assert!(info[..info.find("\n}\n").unwrap()].contains("MAX_CLIENT_SLOTS_KEY"));
        let relay = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/relay/mgmt.rs")).unwrap();
        let delegate_return = relay.find("return Ok(serde_json::Value::Object(fields));").unwrap();
        let written = relay.find("status[mgmt::MAX_CLIENT_SLOTS_KEY]").unwrap();
        assert!(delegate_return < written);
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn list_clients_pages_concatenate_to_the_whole_list() {
        let id = "page-id";
        let full: Vec<ConnectSlot> = (0..32).map(|i| listed_slot(i, "app", true)).collect();
        let cases: Vec<Vec<ConnectSlot>> = vec![
            vec![],
            vec![identity_slot()],
            (0..5).map(|i| listed_slot(i, "app", i % 2 == 0)).collect(),
            full.clone(),
        ];
        for slots in &cases {
            let pages = relay_pages(id, slots);
            let whole: serde_json::Value = serde_json::from_str(&encode_list_clients_reply(id, slots).unwrap()).unwrap();
            // Index order is table order here, so the pages are the whole
            // list cut up, byte for byte.
            let joined: Vec<String> = page_clients(&pages).iter().map(|c| c.to_string()).collect();
            let expected = format!("{{\"id\":\"{id}\",\"result\":{{\"clients\":[{}]}}}}", joined.join(","));
            assert_eq!(encode_list_clients_reply(id, slots).unwrap(), expected);
            assert_eq!(page_clients(&pages), *whole["result"]["clients"].as_array().unwrap());
            for (page, v) in &pages {
                let n = v["result"]["clients"].as_array().unwrap().len();
                assert!(page.len() <= LIST_CLIENTS_PAGE_BUDGET || n == 1, "{} B with {n} slots", page.len());
                // Built for NIP-44 in place, as the whole reply is.
                #[cfg(feature = "nip44")]
                assert_eq!(page.capacity(), crate::nip44::owned_capacity(page.len()).unwrap());
            }
        }
        // An empty table: one empty page.
        assert_eq!(encode_list_clients_page("x", &[], 0).unwrap(), r#"{"id":"x","result":{"clients":[],"next":null}}"#);
        // Thirty-two slots take several pages, each within the budget.
        let pages = relay_pages(id, &full);
        assert!(pages.len() >= 3, "{} pages", pages.len());
        // Starting past the last slot: empty, and the end.
        assert_eq!(encode_list_clients_page("x", &full[..3], 3).unwrap(), r#"{"id":"x","result":{"clients":[],"next":null}}"#);
        // The last index alone.
        let last: serde_json::Value = serde_json::from_str(&encode_list_clients_page("x", &full, 31).unwrap()).unwrap();
        assert_eq!(last["result"]["clients"].as_array().unwrap().len(), 1);
        assert_eq!(last["result"]["clients"][0]["slot_index"], 31);
        assert_eq!(last["result"]["next"], serde_json::Value::Null);
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn a_page_is_in_index_order_whatever_the_table_order() {
        // `next_slot_index` fills the lowest hole, so the table is not in
        // index order after a revoke and a new pairing. The whole list keeps
        // table order (unchanged bytes); pages walk indices upwards.
        let mut slots: Vec<ConnectSlot> = [7u8, 2, 30, 0, 15, 16, 3].iter().map(|&i| listed_slot(i, "app", true)).collect();
        slots.extend((20..28).rev().map(|i| listed_slot(i, "app", false)));
        let pages = relay_pages("id", &slots);
        let indices: Vec<u64> = page_clients(&pages).iter().map(|c| c["slot_index"].as_u64().unwrap()).collect();
        let mut want: Vec<u64> = slots.iter().map(|s| u64::from(s.slot_index)).collect();
        want.sort_unstable();
        assert_eq!(indices, want);
        let whole: serde_json::Value =
            serde_json::from_str(&encode_list_clients_reply("id", &sorted_by_index(&slots)).unwrap()).unwrap();
        assert_eq!(page_clients(&pages), *whole["result"]["clients"].as_array().unwrap());
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn the_cursor_survives_a_pairing_added_or_revoked_between_pages() {
        let mut slots: Vec<ConnectSlot> = (0..32).filter(|&i| i != 4).map(|i| listed_slot(i, "app", true)).collect();
        let first: serde_json::Value = serde_json::from_str(&encode_list_clients_page("id", &slots, 0).unwrap()).unwrap();
        let next = first["result"]["next"].as_u64().unwrap() as u8;
        let seen: Vec<u8> = first["result"]["clients"].as_array().unwrap().iter().map(|c| c["slot_index"].as_u64().unwrap() as u8).collect();
        assert!(seen.contains(&3) && !seen.contains(&4) && next > 4, "{seen:?}, next {next}");

        // Between pages: the slot the cursor names is revoked, one already
        // listed is revoked, and a new pairing takes the lowest free index,
        // the hole at 4, below the cursor.
        slots.retain(|s| s.slot_index != next && s.slot_index != 0);
        let added = crate::policy::next_slot_index(&slots).unwrap();
        assert_eq!(added, 0, "the lowest hole");
        slots.push(listed_slot(added, "new", true));
        let added_too = crate::policy::next_slot_index(&slots).unwrap();
        assert_eq!(added_too, 4);
        slots.push(listed_slot(added_too, "new", true));

        let mut rest = Vec::new();
        let mut from = Some(next);
        while let Some(f) = from {
            let v: serde_json::Value = serde_json::from_str(&encode_list_clients_page("id", &slots, f).unwrap()).unwrap();
            rest.extend(v["result"]["clients"].as_array().unwrap().iter().map(|c| c["slot_index"].as_u64().unwrap() as u8));
            from = v["result"]["next"].as_u64().map(|n| n as u8);
        }
        // The walk resumes at the first index above the revoked one: nothing
        // shifted, nothing twice, every listed index strictly rising.
        assert_eq!(rest.first(), Some(&(next + 1)));
        let all: Vec<u8> = seen.iter().chain(rest.iter()).copied().collect();
        assert!(all.windows(2).all(|w| w[0] < w[1]), "{all:?}");
        // What the manager then holds: the revoked slot 0 still (listed before
        // its revoke), not the two new pairings below the cursor, and every
        // other slot once. A manager refreshes after its own changes; another
        // manager's change mid-walk shows on the next full walk.
        assert!(all.contains(&0) && !all.contains(&4) && !all.contains(&next));
        let expected: Vec<u8> = (0..32).filter(|&i| i != 4 && i != next).collect();
        assert_eq!(all, expected);
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn a_slot_over_the_budget_makes_a_page_of_its_own() {
        let big = "x".repeat(LIST_CLIENTS_PAGE_BUDGET);
        let slots = vec![listed_slot(0, "a", true), listed_slot(1, &big, true), listed_slot(2, "c", true)];
        let pages = relay_pages("id", &slots);
        let counts: Vec<usize> = pages.iter().map(|(_, v)| v["result"]["clients"].as_array().unwrap().len()).collect();
        assert_eq!(counts, [1, 1, 1]);
        assert!(pages[1].0.len() > LIST_CLIENTS_PAGE_BUDGET);
        // One NIP-44 cannot carry is refused as the whole list always was.
        let huge = vec![listed_slot(0, &"x".repeat(NIP44_MAX_PLAINTEXT), true)];
        assert!(matches!(encode_list_clients_page("id", &huge, 0), Err(ListClientsEncodeError::TooLarge(_))));
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn list_clients_params_page_only_when_asked_and_refuse_a_bad_cursor() {
        use serde_json::json;
        for whole in [None, Some(json!({})), Some(json!({"page": true})), Some(json!([])), Some(json!("x")), Some(json!(null))] {
            assert_eq!(list_clients_request(whole.as_ref()), Ok(ListClientsRequest::Whole), "{whole:?}");
        }
        assert_eq!(list_clients_request(Some(&json!({"from": 0}))), Ok(ListClientsRequest::Page { from: 0 }));
        assert_eq!(list_clients_request(Some(&json!({"from": 31, "page": 1}))), Ok(ListClientsRequest::Page { from: 31 }));
        for bad in [json!(32), json!(255), json!(256), json!(-1), json!(1.5), json!("3"), json!(null), json!(true), json!([0])] {
            assert_eq!(list_clients_request(Some(&json!({"from": bad}))), Err(LIST_CLIENTS_BAD_FROM), "{bad}");
        }
        assert!(LIST_CLIENTS_BAD_FROM.ends_with(&format!("0 to {}", crate::policy::MAX_CONNECT_SLOTS - 1)));

        assert_eq!(usb_slot_list_request(&[2]), Ok((2, ListClientsRequest::Whole)));
        assert_eq!(usb_slot_list_request(&[2, 0]), Ok((2, ListClientsRequest::Page { from: 0 })));
        assert_eq!(usb_slot_list_request(&[2, 31]), Ok((2, ListClientsRequest::Page { from: 31 })));
        assert_eq!(usb_slot_list_request(&[2, 32]), Err("bad slot list cursor"));
        assert_eq!(usb_slot_list_request(&[]), Err("bad slot list request"));
        assert_eq!(usb_slot_list_request(&[2, 0, 0]), Err("bad slot list request"));
    }

    #[test]
    fn a_delegate_cannot_read_another_identitys_page() {
        // `relay.rs` answers a page, as it does the whole list, only after
        // this gate passes for the master the event is routed to (its #p
        // tag, the `--target`), and builds it from that master's table alone:
        // nothing in the params names a master. A delegate of identity A
        // asking B's route is dropped before decryption.
        let (owner, delegate_a, delegate_b) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        assert!(is_authorised_operator(&delegate_a, Some(&delegate_a), Some(&owner)), "A's own pages");
        assert!(!is_authorised_operator(&delegate_a, Some(&delegate_b), Some(&owner)), "not B's");
        assert!(!is_authorised_operator(&delegate_a, None, Some(&owner)), "nor an undelegated identity's");
        #[cfg(feature = "nip46")]
        {
            let params = serde_json::json!({"from": 0, "master": 1, "identity": "b"});
            assert_eq!(list_clients_request(Some(&params)), Ok(ListClientsRequest::Page { from: 0 }));
        }

        // The relay path, read from its source: in `handle_mgmt_event` the
        // gate runs on the routed master before anything is decrypted, and
        // the `list_clients` arm reads that master's table and nothing the
        // params could name.
        let relay = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../firmware/src/relay/mgmt.rs")).unwrap();
        let handler = &relay[relay.find("fn handle_mgmt_event(").unwrap()..];
        let handler = &handler[..handler.find("\nfn ").unwrap()];
        let gate = handler.find("mgmt::is_authorised_operator(&author, identity_op.as_ref(), device_op.as_ref())").unwrap();
        let decrypt = handler.find("nip44::decrypt(").unwrap();
        let arm_at = handler.find("if method == \"list_clients\" {").unwrap();
        assert!(gate < decrypt && decrypt < arm_at);
        assert!(handler[..gate].contains("let identity_op = ctx.masters[master_idx].operator;"));
        let arm = &handler[arm_at..];
        let arm = &arm[..arm.find("\n        }\n").unwrap()];
        assert!(arm.contains("let master_slot = ctx.masters[master_idx].slot;"), "{arm}");
        assert!(arm.contains("ctx.policy_engine.list_slots(master_slot)"), "{arm}");
        assert_eq!(arm.matches("req.").count(), 1, "params are read once, for the cursor: {arm}");
        assert!(arm.contains("mgmt::list_clients_request(req.get(\"params\"))"), "{arm}");
    }

    #[cfg(feature = "nip46")]
    #[test]
    fn usb_slot_list_pages_concatenate_to_the_whole_list() {
        // Thirty-two of these do not fit one frame whole: the reason the
        // USB list pages too.
        let full: Vec<ConnectSlot> = (0..32).map(|i| listed_slot(i, "app", true)).collect();
        assert!(matches!(encode_usb_slot_list(&full), Err(ListClientsEncodeError::TooLarge(n)) if n > crate::types::MAX_PAYLOAD_SIZE));
        let mut from = Some(0u8);
        let mut count = 0;
        while let Some(f) = from {
            let v: serde_json::Value = serde_json::from_str(&encode_usb_slot_list_page(&full, f).unwrap()).unwrap();
            count += v["clients"].as_array().unwrap().len();
            from = v["next"].as_u64().map(|n| n as u8);
        }
        assert_eq!(count, 32);

        let slots: Vec<ConnectSlot> = (0..20).map(|i| listed_slot(i, "app", true)).collect();
        let whole = encode_usb_slot_list(&slots).unwrap();
        let mut joined = Vec::new();
        let mut from = Some(0u8);
        let mut pages = 0;
        while let Some(f) = from {
            let page = encode_usb_slot_list_page(&slots, f).unwrap();
            assert_eq!(page.capacity(), page.len() + crate::types::FRAME_OVERHEAD);
            let v: serde_json::Value = serde_json::from_str(&page).unwrap();
            assert!(v.is_object(), "an object, unlike the bare array of the whole list");
            assert!(page.len() <= LIST_CLIENTS_PAGE_BUDGET);
            joined.extend(v["clients"].as_array().unwrap().iter().map(|c| c.to_string()));
            from = v["next"].as_u64().map(|n| n as u8);
            pages += 1;
        }
        assert!(pages >= 3);
        assert_eq!(whole, format!("[{}]", joined.join(",")));
        assert_eq!(encode_usb_slot_list_page(&[], 0).unwrap(), r#"{"clients":[],"next":null}"#);
    }
}
