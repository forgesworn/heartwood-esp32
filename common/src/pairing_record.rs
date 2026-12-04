//! The compact on-flash form of one master's pairing table (`connslots_N`).
//!
//! Until this record, a table was JSON through [`crate::slot_codec`]: every
//! long field name, the secret and the client keys as hex, then `g4`, which
//! repeats the methods, adds a 64-hex hash and carries the grant snapshot
//! hex-encoded. About 885 bytes for a typical pairing. The record is about a
//! sixth of that, written to the same key.
//!
//! The JSON codec stays: it reads tables written before this record (the
//! boot migration turns them into records), it is what a table this record
//! cannot represent is still written as ([`encode_for_storage`]), and it is
//! the backup file's format, which does not change.
//!
//! # Layout (version 1)
//!
//! ```text
//! table  = MAGIC VERSION count:u8 record{count} crc32:u32le
//! record = slot_index:u8 flags:u8 present:u8
//!          label_len:leb128 label:utf8
//!          secret:[u8; 32]
//!          method_mask:u32le unknown_count:u8 (len:u8 name:utf8){unknown_count}
//!          [order:u8{methods}]            when present & P_ORDER
//!          kind_count:u8 kind:leb128{kind_count}
//!          [bound_identity:[u8; 32]]      when present & P_BOUND
//!          grant snapshot, binary (GrantSnapshot::encode_binary_into)
//!          [current:u8]                   when present & P_CURRENT
//!          authorized_count:u8 authorized:u8{authorized_count}
//! ```
//!
//! The snapshot's member list is the slot's client-key list: no key is
//! stored anywhere else. `current` and `authorized` are indices into it,
//! which keeps `current_pubkey` and the order of `authorized_pubkeys` exact
//! (the snapshot lists the current key first when it was migrated, and a
//! slot can hold a current key that is not in `authorized_pubkeys`).
//!
//! `methods` is the 32-bit mask over [`METHODS_V1`] plus any other name as a
//! string. A mask has no order, and `allowed_methods` keeps the order it was
//! given in (Sapwood shows it), so a list not already in canonical order
//! (known names in table order, then the others as stored) carries `order`:
//! for each stored position, the index into that canonical list.
//!
//! The decoder is strict and canonical: every table has exactly one byte
//! encoding, and anything else is refused, whole, with a [`DecodeError`]
//! naming the rule. A table that does not decode is treated by the loader as
//! any unreadable table is: the identity is quarantined and no default
//! pairing is synthesised.
//!
//! Memory: encoding allocates only its output buffer, reserved fallibly;
//! the decoder's canonical check streams the re-encoding against the input
//! and allocates nothing. The decoded slots themselves, and
//! `validate_slot_table`'s small working lists, are ordinary infallible
//! allocations, as every table read always made.
//!
//! Only slots that carry a grant snapshot are representable. Since the
//! client-grants migration every slot that reaches a save does (the boot
//! migration, backup import and every constructor give one), so a slot
//! without one is refused here and its table is written as JSON instead
//! ([`encode_for_storage`]): never worse than before this record.

use alloc::string::String;
use alloc::vec::Vec;

use crate::client_grants::GrantSnapshot;
use crate::policy::ConnectSlot;

/// First byte of a record. At or above 0x80 so it is never JSON's first
/// byte, nor whitespace a JSON reader would skip: every older firmware's
/// reader fails on it at byte 0. From 0.18.0-beta.13 that firmware
/// quarantines the identity (no pairing served, nothing rewritten, nothing
/// rebuilt from `master_N_conn`), the empty record included, which those
/// firmwares would have read as `[]`. Up to beta.12 it reads the table as
/// absent: it serves no pairings, may write a new table over the record
/// (losing the pairings), and would rebuild an auto-approving default
/// pairing from `master_N_conn`, which is why no record is ever written
/// while that credential is on flash ([`encode_for_storage`]).
pub const MAGIC: u8 = 0xB5;
/// The only record version this firmware reads or writes.
pub const VERSION: u8 = 1;

const HEADER_LEN: usize = 3;
const CRC_LEN: usize = 4;

/// Most slots in a table (`policy::MAX_CONNECT_SLOTS`).
const MAX_SLOTS: usize = crate::policy::MAX_CONNECT_SLOTS as usize;
/// `slot_codec`'s caps, which every stored slot already meets.
const MAX_METHODS: usize = crate::slot_codec::MAX_METHODS;
const MAX_METHOD_LEN: usize = 64;
const MAX_KINDS: usize = 64;
/// Most client keys in a grant snapshot.
const MAX_MEMBERS: usize = crate::client_grants::MAX_CLIENTS;

/// The eight booleans, one bit each. Every bit is defined, so there is no
/// spare bit to refuse; the bit positions are permanent format.
const F_AUTO: u8 = 1;
const F_SIGNING: u8 = 2;
const F_STRICT: u8 = 4;
const F_ESCALATE: u8 = 8;
const F_PETITION: u8 = 16;
const F_AUDIT_CHILD: u8 = 32;
const F_GUARDIAN: u8 = 64;
const F_WAS_BOUND: u8 = 128;

/// Which optional parts follow. Any other bit is refused.
const P_CURRENT: u8 = 1;
const P_BOUND: u8 = 2;
const P_ORDER: u8 = 4;
const P_KNOWN: u8 = P_CURRENT | P_BOUND | P_ORDER;

/// The method names a version 1 record stores as mask bits: bit `n` is
/// `METHODS_V1[n]`. PERMANENT FORMAT: a record on flash means whatever this
/// table said when it was written, so never reorder, rename or remove an
/// entry, and never reuse a position. New names need no entry: any other
/// name is stored as a string. Bits from `METHODS_V1.len()` to 31 are
/// refused in version 1. The order puts the commonest lists in canonical
/// order, so they need no order bytes: a new pairing's
/// `CONNECT_SAFE_METHODS`, then `sign_event` as the first press appends it.
pub const METHODS_V1: [&str; 19] = [
    "nip44_encrypt",
    "nip44_decrypt",
    "nip04_encrypt",
    "nip04_decrypt",
    "get_public_key",
    "sign_event",
    "heartwood_list_identities",
    "heartwood_provision_rendezvous",
    "heartwood_derive_persona",
    "heartwood_remove_persona",
    "heartwood_rename_persona",
    "heartwood_owner_vault",
    "heartwood_approve_bundle",
    "connect",
    "ping",
    "switch_relays",
    "heartwood_derive",
    "heartwood_switch",
    "heartwood_capabilities",
];

const KNOWN_MASK: u32 = (1u32 << METHODS_V1.len()) - 1;

fn method_bit(name: &str) -> Option<usize> {
    METHODS_V1.iter().position(|m| *m == name)
}

/// Which codec a stored table was read with.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum StoredFormat {
    /// This record.
    Record,
    /// The JSON written before it (`slot_codec`).
    Json,
}

/// Why a table was not encoded as a record. No `Debug` outside tests: the
/// firmware never formats it, and every derive is image bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum EncodeError {
    /// The table fails `policy::validate_slot_table`: no codec writes it.
    Invalid(&'static str),
    /// A valid table this record cannot hold (a slot with no grant snapshot,
    /// or a client key listed twice). [`encode_for_storage`] writes it as
    /// JSON instead.
    Unrepresentable(&'static str),
    /// Longer than the caller's limit (the loader's read cap), in bytes.
    TooLarge(usize),
    /// The output buffer could not be reserved: the heap is short.
    OutOfMemory(usize),
}

/// Why stored bytes were refused, one variant per rule, so a test can pin
/// the rule that refused them. Carries no text of its own (the firmware
/// only asks whether a table decoded); `Table` carries
/// `policy::validate_slot_table`'s, which the firmware has anyway.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum DecodeError {
    /// The bytes end before the record does.
    Truncated,
    /// The first byte is not [`MAGIC`].
    NotRecord,
    /// A version other than [`VERSION`].
    Version,
    /// The CRC-32 does not match the body.
    Checksum,
    /// A count over the cap (`policy::MAX_CONNECT_SLOTS`, 16 before phase C).
    TooManySlots,
    /// A slot index at or over the cap.
    SlotIndex,
    /// A presence bit this version does not define.
    PresenceBits,
    /// A label or method name that is not UTF-8.
    NotUtf8,
    /// A varint with a trailing zero group.
    VarintNotMinimal,
    /// A varint past 64 bits.
    VarintOverflow,
    /// A method bit past the end of [`METHODS_V1`].
    MethodBits,
    /// More than 32 methods.
    TooManyMethods,
    /// A method name stored as a string that is empty or over 64 bytes.
    MethodLength,
    /// A [`METHODS_V1`] name stored as a string rather than its bit.
    TableNameAsString,
    /// The same method name twice.
    DuplicateMethod,
    /// Order bytes that are not a permutation of the methods.
    OrderNotPermutation,
    /// Order bytes that reorder the names stored as strings.
    OrderNotCanonical,
    /// Order bytes for a list already in canonical order.
    OrderPresentButCanonical,
    /// More than 64 kinds.
    TooManyKinds,
    /// The same kind twice.
    DuplicateKind,
    /// The grant snapshot's own decoder refused it.
    Snapshot,
    /// A client-key index past the snapshot's members.
    KeyIndex,
    /// More client keys than the snapshot has members.
    TooManyKeys,
    /// A client-key index listed twice.
    KeyListedTwice,
    /// A snapshot member that is neither the current key nor listed.
    MemberWithoutKey,
    /// Bytes between the last slot and the CRC.
    Trailing,
    /// The slots decode but break a `policy::validate_slot_table` rule.
    Table(&'static str),
    /// The slots decode and validate but do not re-encode to these bytes.
    NotCanonical,
    /// Not a record, and not JSON this firmware reads either.
    UnreadableJson,
}

/// Whether `bytes` claim to be a record (rather than JSON). The claim is
/// all it decides: a record that does not decode is unreadable, never JSON.
pub fn is_record(bytes: &[u8]) -> bool {
    bytes.first() == Some(&MAGIC)
}

/// The table with no pairings, as a record: what an emptied table, and the
/// baseline a backup recovery installs, are written as.
pub fn empty_table() -> [u8; HEADER_LEN + CRC_LEN] {
    let mut out = [MAGIC, VERSION, 0, 0, 0, 0, 0];
    let crc = crc(&out[..HEADER_LEN]);
    out[HEADER_LEN..].copy_from_slice(&crc.to_le_bytes());
    out
}

fn crc(bytes: &[u8]) -> u32 {
    let mut h = crate::crc32::Hasher::new();
    h.update(bytes);
    h.finalize()
}

// --- encoding ---------------------------------------------------------------

/// Where [`emit`] sends a table's bytes.
enum Sink<'a> {
    /// Nowhere: only their count, so the output buffer is sized before it
    /// is reserved.
    Count,
    /// Into a buffer already reserved for them.
    Write(&'a mut Vec<u8>),
    /// Against stored bytes: the decoder's canonical check, with no buffer.
    Compare(&'a [u8]),
}

/// The emitter's cursor. Emitting allocates nothing: the output buffer, when
/// there is one, is the caller's.
struct Out<'a> {
    sink: Sink<'a>,
    len: usize,
    /// For [`Sink::Compare`]: every byte so far matched.
    same: bool,
}

impl<'a> Out<'a> {
    fn new(sink: Sink<'a>) -> Self {
        Out { sink, len: 0, same: true }
    }

    fn put(&mut self, bytes: &[u8]) {
        match &mut self.sink {
            Sink::Count => {}
            Sink::Write(buf) => buf.extend_from_slice(bytes),
            Sink::Compare(expected) => {
                if self.same {
                    self.same = expected.get(self.len..).is_some_and(|rest| rest.starts_with(bytes));
                }
            }
        }
        self.len += bytes.len();
    }

    fn byte(&mut self, b: u8) {
        self.put(&[b]);
    }

    fn leb128(&mut self, mut v: u64) {
        loop {
            let low = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.byte(low);
                return;
            }
            self.byte(low | 0x80);
        }
    }
}

fn flags_of(slot: &ConnectSlot) -> u8 {
    let mut f = 0u8;
    for (set, bit) in [
        (slot.auto_approve, F_AUTO),
        (slot.signing_approved, F_SIGNING),
        (slot.strict_permissions, F_STRICT),
        (slot.escalate, F_ESCALATE),
        (slot.petition_on_deny, F_PETITION),
        (slot.audit_child_wrap, F_AUDIT_CHILD),
        (slot.guardian_notice_wrap, F_GUARDIAN),
        (slot.was_bound, F_WAS_BOUND),
    ] {
        if set {
            f |= bit;
        }
    }
    f
}

/// A lowercase 64-hex string as its 32 bytes, without allocating.
fn key_bytes(hex: &str) -> Option<[u8; 32]> {
    let h = hex.as_bytes();
    if h.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = (nibble(h[2 * i])? << 4) | nibble(h[2 * i + 1])?;
    }
    Some(key)
}

/// No [`METHODS_V1`] bit: the name is stored as a string.
const NO_BIT: u8 = u8::MAX;

fn emit_slot(slot: &ConnectSlot, out: &mut Out<'_>) -> Result<(), EncodeError> {
    let Some(snapshot) = slot.client_grants.as_ref() else {
        return Err(EncodeError::Unrepresentable("slot without a grant snapshot"));
    };
    // `validate_slot` refuses identity tags beside a snapshot; checked here
    // too so nothing is dropped silently if that ever changes.
    if !slot.approved_identities.is_empty() {
        return Err(EncodeError::Unrepresentable("slot keeps legacy identity tags"));
    }
    let members = snapshot.member_count();
    let index_of = |key: &[u8; 32]| -> Result<u8, EncodeError> {
        snapshot
            .member_index(key)
            .map(|i| i as u8)
            .ok_or(EncodeError::Unrepresentable("client key not in the grant snapshot"))
    };
    let current = slot.current_pubkey.as_ref().map(index_of).transpose()?;
    // Distinct indices below `members` (at most MAX_MEMBERS), so they fit.
    let mut authorized = [0u8; MAX_MEMBERS];
    let mut authorized_len = 0;
    for key in &slot.authorized_pubkeys {
        let i = index_of(key)?;
        if authorized[..authorized_len].contains(&i) {
            return Err(EncodeError::Unrepresentable("client key listed twice"));
        }
        *authorized.get_mut(authorized_len).ok_or(EncodeError::Invalid("too many members"))? = i;
        authorized_len += 1;
    }
    let authorized = &authorized[..authorized_len];
    let covered = (0..members as u8).all(|i| current == Some(i) || authorized.contains(&i));
    if !covered {
        return Err(EncodeError::Unrepresentable("grant snapshot member with no client key"));
    }

    // Each stored method's bit, looked up once. Distinct names (validated).
    let methods = &slot.allowed_methods;
    if methods.len() > MAX_METHODS {
        return Err(EncodeError::Invalid("too many methods"));
    }
    let mut bits = [NO_BIT; MAX_METHODS];
    for (bit, m) in bits.iter_mut().zip(methods) {
        if let Some(b) = method_bit(m) {
            *bit = b as u8;
        }
    }
    let bits = &bits[..methods.len()];
    let known = bits.iter().filter(|&&b| b != NO_BIT).count();
    // Where stored method `i` sits in the canonical list: known names in
    // table order, then the others as stored.
    let position = |i: usize| -> u8 {
        let p = if bits[i] != NO_BIT {
            bits.iter().filter(|&&b| b != NO_BIT && b < bits[i]).count()
        } else {
            known + bits[..i].iter().filter(|&&b| b == NO_BIT).count()
        };
        p as u8
    };
    let in_order = (0..methods.len()).all(|i| usize::from(position(i)) == i);

    let secret = slot.secret;
    let bound = slot
        .bound_identity
        .as_deref()
        .map(|b| key_bytes(b).ok_or(EncodeError::Invalid("bound_identity not lowercase 64-hex")))
        .transpose()?;

    let mut present = 0u8;
    if current.is_some() {
        present |= P_CURRENT;
    }
    if bound.is_some() {
        present |= P_BOUND;
    }
    if !in_order {
        present |= P_ORDER;
    }

    out.byte(slot.slot_index);
    out.byte(flags_of(slot));
    out.byte(present);
    out.leb128(slot.label.len() as u64);
    out.put(slot.label.as_bytes());
    out.put(&secret);

    let mask = bits.iter().filter(|&&b| b != NO_BIT).fold(0u32, |mask, &b| mask | 1 << b);
    out.put(&mask.to_le_bytes());
    out.byte((methods.len() - known) as u8);
    for (m, &b) in methods.iter().zip(bits) {
        if b == NO_BIT {
            out.byte(m.len() as u8);
            out.put(m.as_bytes());
        }
    }
    if !in_order {
        for i in 0..methods.len() {
            out.byte(position(i));
        }
    }

    out.byte(slot.allowed_kinds.len() as u8);
    for &kind in &slot.allowed_kinds {
        out.leb128(kind);
    }
    if let Some(bound) = bound {
        out.put(&bound);
    }

    snapshot.encode_binary_with(|bytes| out.put(bytes));

    if let Some(i) = current {
        out.byte(i);
    }
    out.byte(authorized.len() as u8);
    out.put(authorized);
    Ok(())
}

fn emit(slots: &[ConnectSlot], out: &mut Out<'_>) -> Result<(), EncodeError> {
    out.put(&[MAGIC, VERSION, slots.len() as u8]);
    for slot in slots {
        emit_slot(slot, out)?;
    }
    Ok(())
}

/// Encode a valid table as a record. The output buffer is the encoder's
/// only allocation: sized by a counting pass, reserved fallibly
/// (`try_reserve_exact`) and never regrown. (`validate_slot_table`, which
/// runs first, makes small infallible allocations of its own.) `limit` is
/// the most bytes the caller will store (the loader's read cap).
pub fn encode(slots: &[ConnectSlot], limit: usize) -> Result<Vec<u8>, EncodeError> {
    crate::policy::validate_slot_table(slots).map_err(EncodeError::Invalid)?;
    let mut count = Out::new(Sink::Count);
    emit(slots, &mut count)?;
    let len = count.len + CRC_LEN;
    if len > limit {
        return Err(EncodeError::TooLarge(len));
    }
    let mut buf: Vec<u8> = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| EncodeError::OutOfMemory(len))?;
    emit(slots, &mut Out::new(Sink::Write(&mut buf)))?;
    let crc = crc(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    debug_assert_eq!(buf.len(), len);
    Ok(buf)
}

/// The length [`encode`] would write for `slots`, from its counting pass
/// alone: no buffer. A restore sizes the room its tables will need before
/// its card from this.
pub fn encoded_len(slots: &[ConnectSlot]) -> Result<usize, EncodeError> {
    crate::policy::validate_slot_table(slots).map_err(EncodeError::Invalid)?;
    let mut count = Out::new(Sink::Count);
    emit(slots, &mut count)?;
    Ok(count.len + CRC_LEN)
}

/// Whether `bytes` are exactly the record of `slots`, which the caller has
/// validated. Streams the encoding against them: no buffer, so a short heap
/// can never make an intact table look non-canonical.
fn matches_encoding(slots: &[ConnectSlot], bytes: &[u8]) -> bool {
    let mut out = Out::new(Sink::Compare(bytes));
    if emit(slots, &mut out).is_err() || !out.same {
        return false;
    }
    let n = out.len;
    bytes.len() == n + CRC_LEN && bytes[n..] == crc(&bytes[..n]).to_le_bytes()
}

/// Whether `bytes` are the record of the valid table `slots`, compared
/// without building a copy of the record.
pub fn encodes_to(slots: &[ConnectSlot], bytes: &[u8]) -> bool {
    crate::policy::validate_slot_table(slots).is_ok() && matches_encoding(slots, bytes)
}

/// What a save writes: the record, or the JSON written before it for a valid
/// table the record cannot hold ([`EncodeError::Unrepresentable`]) and
/// whenever `record_allowed` is false. A caller passes false while the
/// pre-migration `master_N_conn` credential is still on flash: firmware up
/// to 0.18.0-beta.12 reads an unparseable table as absent and rebuilds an
/// auto-approving default pairing from that credential, so a record must
/// never sit beside it.
pub fn encode_for_storage(
    slots: &[ConnectSlot],
    limit: usize,
    record_allowed: bool,
) -> Result<(Vec<u8>, StoredFormat), EncodeError> {
    let as_json = || -> Result<(Vec<u8>, StoredFormat), EncodeError> {
        crate::policy::validate_slot_table(slots).map_err(EncodeError::Invalid)?;
        let json = serde_json::to_vec(slots).map_err(|_| EncodeError::Invalid("table does not serialise"))?;
        if json.len() > limit {
            return Err(EncodeError::TooLarge(json.len()));
        }
        Ok((json, StoredFormat::Json))
    };
    if !record_allowed {
        return as_json();
    }
    match encode(slots, limit) {
        Ok(record) => Ok((record, StoredFormat::Record)),
        Err(EncodeError::Unrepresentable(_)) => as_json(),
        Err(e) => Err(e),
    }
}

// --- decoding ---------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.bytes.len()).ok_or(DecodeError::Truncated)?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn key(&mut self) -> Result<[u8; 32], DecodeError> {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.take(32)?);
        Ok(k)
    }

    /// Unsigned LEB128, minimal: no trailing zero group, no overflow.
    fn leb128(&mut self) -> Result<u64, DecodeError> {
        let mut value = 0u64;
        for i in 0..10 {
            let b = self.u8()?;
            let group = u64::from(b & 0x7f);
            if i == 9 && b > 1 {
                return Err(DecodeError::VarintOverflow);
            }
            value |= group << (7 * i);
            if b & 0x80 == 0 {
                if i > 0 && b == 0 {
                    return Err(DecodeError::VarintNotMinimal);
                }
                return Ok(value);
            }
        }
        Err(DecodeError::VarintOverflow)
    }

    fn utf8(&mut self, len: usize) -> Result<String, DecodeError> {
        let bytes = self.take(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| DecodeError::NotUtf8)?;
        Ok(String::from(s))
    }
}

fn decode_slot(r: &mut Reader<'_>) -> Result<ConnectSlot, DecodeError> {
    let slot_index = r.u8()?;
    if usize::from(slot_index) >= MAX_SLOTS {
        return Err(DecodeError::SlotIndex);
    }
    let flags = r.u8()?;
    let present = r.u8()?;
    if present & !P_KNOWN != 0 {
        return Err(DecodeError::PresenceBits);
    }
    let label_len = r.leb128()?;
    let label_len = usize::try_from(label_len).map_err(|_| DecodeError::Truncated)?;
    let label = r.utf8(label_len)?;
    let secret = r.key()?;

    let mut mask_bytes = [0u8; 4];
    mask_bytes.copy_from_slice(r.take(4)?);
    let mask = u32::from_le_bytes(mask_bytes);
    if mask & !KNOWN_MASK != 0 {
        return Err(DecodeError::MethodBits);
    }
    let mut canonical: Vec<String> = METHODS_V1
        .iter()
        .enumerate()
        .filter(|(bit, _)| mask & (1 << bit) != 0)
        .map(|(_, name)| String::from(*name))
        .collect();
    let known = canonical.len();
    let unknown_count = usize::from(r.u8()?);
    if known + unknown_count > MAX_METHODS {
        return Err(DecodeError::TooManyMethods);
    }
    for _ in 0..unknown_count {
        let len = usize::from(r.u8()?);
        if len == 0 || len > MAX_METHOD_LEN {
            return Err(DecodeError::MethodLength);
        }
        let name = r.utf8(len)?;
        if method_bit(&name).is_some() {
            return Err(DecodeError::TableNameAsString);
        }
        if canonical.contains(&name) {
            return Err(DecodeError::DuplicateMethod);
        }
        canonical.push(name);
    }
    let allowed_methods = if present & P_ORDER != 0 {
        let order = r.take(canonical.len())?;
        let n = canonical.len();
        let mut seen = [false; MAX_METHODS];
        let mut last_unknown: Option<u8> = None;
        for &p in order {
            let i = usize::from(p);
            if i >= n || seen[i] {
                return Err(DecodeError::OrderNotPermutation);
            }
            seen[i] = true;
            if i >= known {
                // The others keep their stored order: one encoding only.
                if last_unknown.is_some_and(|last| p < last) {
                    return Err(DecodeError::OrderNotCanonical);
                }
                last_unknown = Some(p);
            }
        }
        if order.iter().enumerate().all(|(i, &p)| usize::from(p) == i) {
            return Err(DecodeError::OrderPresentButCanonical);
        }
        let mut slots: Vec<Option<String>> = canonical.into_iter().map(Some).collect();
        order.iter().map(|&p| slots[usize::from(p)].take().unwrap_or_default()).collect()
    } else {
        canonical
    };

    let kind_count = usize::from(r.u8()?);
    if kind_count > MAX_KINDS {
        return Err(DecodeError::TooManyKinds);
    }
    let mut allowed_kinds: Vec<u64> = Vec::with_capacity(kind_count);
    for _ in 0..kind_count {
        let k = r.leb128()?;
        if allowed_kinds.contains(&k) {
            return Err(DecodeError::DuplicateKind);
        }
        allowed_kinds.push(k);
    }
    let bound_identity = if present & P_BOUND != 0 {
        Some(crate::hex::hex_encode(&r.key()?))
    } else {
        None
    };

    let (snapshot, used) =
        GrantSnapshot::decode_binary_prefix(&r.bytes[r.at..]).map_err(|_| DecodeError::Snapshot)?;
    r.take(used)?;
    let members = snapshot.client_keys();
    let member = |i: u8| -> Result<[u8; 32], DecodeError> {
        members.get(usize::from(i)).copied().ok_or(DecodeError::KeyIndex)
    };
    let current = if present & P_CURRENT != 0 { Some(r.u8()?) } else { None };
    let current_pubkey = current.map(member).transpose()?;
    let authorized_count = usize::from(r.u8()?);
    if authorized_count > members.len() {
        return Err(DecodeError::TooManyKeys);
    }
    let authorized = r.take(authorized_count)?;
    let mut authorized_pubkeys: Vec<[u8; 32]> = Vec::with_capacity(authorized_count);
    for (n, &i) in authorized.iter().enumerate() {
        if authorized[..n].contains(&i) {
            return Err(DecodeError::KeyListedTwice);
        }
        authorized_pubkeys.push(member(i)?);
    }
    if !(0..members.len() as u8).all(|i| current == Some(i) || authorized.contains(&i)) {
        return Err(DecodeError::MemberWithoutKey);
    }

    Ok(ConnectSlot {
        slot_index,
        label,
        secret,
        current_pubkey,
        allowed_methods: allowed_methods.into(),
        allowed_kinds,
        auto_approve: flags & F_AUTO != 0,
        signing_approved: flags & F_SIGNING != 0,
        strict_permissions: flags & F_STRICT != 0,
        authorized_pubkeys,
        escalate: flags & F_ESCALATE != 0,
        petition_on_deny: flags & F_PETITION != 0,
        audit_child_wrap: flags & F_AUDIT_CHILD != 0,
        guardian_notice_wrap: flags & F_GUARDIAN != 0,
        bound_identity,
        approved_identities: String::new(),
        was_bound: flags & F_WAS_BOUND != 0,
        client_grants: Some(snapshot),
    })
}

/// Decode a record. Strict: the bytes must be this table's one encoding,
/// with a matching CRC, nothing after it, and a table that passes
/// `policy::validate_slot_table`. Any failure refuses the whole table. The
/// decoded slots are allocated infallibly, as every table read always has
/// been; the canonical check allocates nothing.
pub fn decode(bytes: &[u8]) -> Result<Vec<ConnectSlot>, DecodeError> {
    if bytes.len() < HEADER_LEN + CRC_LEN {
        return Err(DecodeError::Truncated);
    }
    if bytes[0] != MAGIC {
        return Err(DecodeError::NotRecord);
    }
    if bytes[1] != VERSION {
        return Err(DecodeError::Version);
    }
    let (body, tail) = bytes.split_at(bytes.len() - CRC_LEN);
    if tail != crc(body).to_le_bytes() {
        return Err(DecodeError::Checksum);
    }
    let count = usize::from(body[2]);
    if count > MAX_SLOTS {
        return Err(DecodeError::TooManySlots);
    }
    let mut r = Reader { bytes: body, at: HEADER_LEN };
    let mut slots: Vec<ConnectSlot> = Vec::with_capacity(count);
    for _ in 0..count {
        slots.push(decode_slot(&mut r)?);
    }
    if r.at != body.len() {
        return Err(DecodeError::Trailing);
    }
    crate::policy::validate_slot_table(&slots).map_err(DecodeError::Table)?;
    // Belt and braces for "one encoding per table": the checks above should
    // already make this hold, and a table that does not re-encode to the
    // same bytes is refused rather than trusted. Streamed against `bytes`,
    // so it cannot fail for want of heap.
    if !matches_encoding(&slots, bytes) {
        return Err(DecodeError::NotCanonical);
    }
    Ok(slots)
}

/// Decode a stored `connslots_N`, whichever codec wrote it. A record that
/// does not decode is unreadable: it is never retried as JSON.
pub fn decode_stored(bytes: &[u8]) -> Result<(Vec<ConnectSlot>, StoredFormat), DecodeError> {
    if is_record(bytes) {
        decode(bytes).map(|slots| (slots, StoredFormat::Record))
    } else {
        serde_json::from_slice::<Vec<ConnectSlot>>(bytes)
            .map(|slots| (slots, StoredFormat::Json))
            .map_err(|_| DecodeError::UnreadableJson)
    }
}

/// Whether two slots are the same in every field, order included. Every
/// field is named, so a field added to `ConnectSlot` without a line here
/// does not compile.
pub fn slots_identical(a: &ConnectSlot, b: &ConnectSlot) -> bool {
    let ConnectSlot {
        slot_index,
        label,
        secret,
        current_pubkey,
        allowed_methods,
        allowed_kinds,
        auto_approve,
        signing_approved,
        strict_permissions,
        authorized_pubkeys,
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
        && *label == b.label
        && *secret == b.secret
        && *current_pubkey == b.current_pubkey
        && *allowed_methods == b.allowed_methods
        && *allowed_kinds == b.allowed_kinds
        && *auto_approve == b.auto_approve
        && *signing_approved == b.signing_approved
        && *strict_permissions == b.strict_permissions
        && *authorized_pubkeys == b.authorized_pubkeys
        && *escalate == b.escalate
        && *petition_on_deny == b.petition_on_deny
        && *audit_child_wrap == b.audit_child_wrap
        && *guardian_notice_wrap == b.guardian_notice_wrap
        && *bound_identity == b.bound_identity
        && *approved_identities == b.approved_identities
        && *was_bound == b.was_bound
        && *client_grants == b.client_grants
}

/// [`slots_identical`] for whole tables, slot order included.
pub fn tables_identical(a: &[ConnectSlot], b: &[ConnectSlot]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| slots_identical(x, y))
}

#[cfg(test)]
#[path = "pairing_record_host_tests.rs"]
mod tests;
