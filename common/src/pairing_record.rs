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
//! encoding, and anything else is refused, whole. A table that does not
//! decode is treated by the loader as any unreadable table is: the identity
//! is quarantined and no default pairing is synthesised.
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
/// reader fails on it at byte 0 and quarantines the identity.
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredFormat {
    /// This record.
    Record,
    /// The JSON written before it (`slot_codec`).
    Json,
}

/// Why a table was not encoded as a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodeError {
    /// The table fails `policy::validate_slot_table`: no codec writes it.
    Invalid(&'static str),
    /// A valid table this record cannot hold (a slot with no grant snapshot,
    /// or a client key listed twice). [`encode_for_storage`] writes it as
    /// JSON instead.
    Unrepresentable(&'static str),
    /// Longer than the caller's limit (the loader's read cap), in bytes.
    TooLarge(usize),
    /// The buffer could not be reserved: the heap is short.
    OutOfMemory(usize),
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

/// Where [`emit`] writes: counting first, then into a buffer sized from the
/// count, so the buffer is reserved once and never regrown.
struct Out<'a> {
    buf: Option<&'a mut Vec<u8>>,
    len: usize,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) {
        self.len += bytes.len();
        if let Some(buf) = self.buf.as_deref_mut() {
            buf.extend_from_slice(bytes);
        }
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

/// A lowercase 64-hex string as its 32 bytes. Callers have validated it.
fn key_bytes(hex: &str) -> Option<[u8; 32]> {
    crate::policy::decode_client_key(hex)
}

/// The canonical method list: known names in table order, then the others
/// in the order stored.
fn canonical_methods(methods: &[String]) -> Vec<&str> {
    let mut known: Vec<(usize, &str)> = methods
        .iter()
        .filter_map(|m| method_bit(m).map(|bit| (bit, m.as_str())))
        .collect();
    known.sort_unstable_by_key(|(bit, _)| *bit);
    known
        .into_iter()
        .map(|(_, m)| m)
        .chain(methods.iter().map(String::as_str).filter(|m| method_bit(m).is_none()))
        .collect()
}

fn emit_slot(slot: &ConnectSlot, out: &mut Out<'_>) -> Result<(), EncodeError> {
    let Some(snapshot) = slot.client_grants.as_ref() else {
        return Err(EncodeError::Unrepresentable("slot without a grant snapshot"));
    };
    // `validate_slot` refuses identity tags beside a snapshot; checked here
    // too so nothing is dropped silently if that ever changes.
    if !slot.approved_identities.is_empty() {
        return Err(EncodeError::Unrepresentable("slot keeps legacy identity tags"));
    }
    let members = snapshot.client_keys();
    let index_of = |hex: &str| -> Result<u8, EncodeError> {
        let key = key_bytes(hex).ok_or(EncodeError::Invalid("client key not lowercase 64-hex"))?;
        members
            .iter()
            .position(|m| *m == key)
            .map(|i| i as u8)
            .ok_or(EncodeError::Unrepresentable("client key not in the grant snapshot"))
    };
    let current = slot.current_pubkey.as_deref().map(index_of).transpose()?;
    let mut authorized: Vec<u8> = Vec::new();
    authorized
        .try_reserve_exact(slot.authorized_pubkeys.len())
        .map_err(|_| EncodeError::OutOfMemory(slot.authorized_pubkeys.len()))?;
    for key in &slot.authorized_pubkeys {
        let i = index_of(key)?;
        if authorized.contains(&i) {
            return Err(EncodeError::Unrepresentable("client key listed twice"));
        }
        authorized.push(i);
    }
    let covered = (0..members.len() as u8).all(|i| current == Some(i) || authorized.contains(&i));
    if !covered {
        return Err(EncodeError::Unrepresentable("grant snapshot member with no client key"));
    }

    let canonical = canonical_methods(&slot.allowed_methods);
    let order: Vec<u8> = slot
        .allowed_methods
        .iter()
        .map(|m| canonical.iter().position(|c| *c == m.as_str()).unwrap_or(0) as u8)
        .collect();
    let in_order = order.iter().enumerate().all(|(i, &p)| usize::from(p) == i);

    let secret = key_bytes(&slot.secret).ok_or(EncodeError::Invalid("secret not lowercase 64-hex"))?;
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

    let mut mask = 0u32;
    let mut unknown: Vec<&str> = Vec::new();
    for m in &slot.allowed_methods {
        match method_bit(m) {
            Some(bit) => mask |= 1 << bit,
            None => unknown.push(m),
        }
    }
    out.put(&mask.to_le_bytes());
    out.byte(unknown.len() as u8);
    for name in unknown {
        out.byte(name.len() as u8);
        out.put(name.as_bytes());
    }
    if !in_order {
        out.put(&order);
    }

    out.byte(slot.allowed_kinds.len() as u8);
    for &kind in &slot.allowed_kinds {
        out.leb128(kind);
    }
    if let Some(bound) = bound {
        out.put(&bound);
    }

    match out.buf.as_deref_mut() {
        Some(buf) => {
            let before = buf.len();
            snapshot.encode_binary_into(buf);
            out.len += buf.len() - before;
        }
        None => out.len += snapshot.binary_len(),
    }

    if let Some(i) = current {
        out.byte(i);
    }
    out.byte(authorized.len() as u8);
    out.put(&authorized);
    Ok(())
}

fn emit(slots: &[ConnectSlot], out: &mut Out<'_>) -> Result<(), EncodeError> {
    out.put(&[MAGIC, VERSION, slots.len() as u8]);
    for slot in slots {
        emit_slot(slot, out)?;
    }
    Ok(())
}

/// Encode a valid table as a record, in one buffer sized exactly before it
/// is reserved, fallibly, and never regrown. `limit` is the most bytes the
/// caller will store (the loader's read cap).
pub fn encode(slots: &[ConnectSlot], limit: usize) -> Result<Vec<u8>, EncodeError> {
    crate::policy::validate_slot_table(slots).map_err(EncodeError::Invalid)?;
    let mut count = Out { buf: None, len: 0 };
    emit(slots, &mut count)?;
    let len = count.len + CRC_LEN;
    if len > limit {
        return Err(EncodeError::TooLarge(len));
    }
    let mut buf: Vec<u8> = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| EncodeError::OutOfMemory(len))?;
    emit(slots, &mut Out { buf: Some(&mut buf), len: 0 })?;
    let crc = crc(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    debug_assert_eq!(buf.len(), len);
    Ok(buf)
}

/// What a save writes: the record, or for a valid table the record cannot
/// hold ([`EncodeError::Unrepresentable`]) the JSON written before it.
pub fn encode_for_storage(slots: &[ConnectSlot], limit: usize) -> Result<(Vec<u8>, StoredFormat), EncodeError> {
    match encode(slots, limit) {
        Ok(record) => Ok((record, StoredFormat::Record)),
        Err(EncodeError::Unrepresentable(_)) => {
            let json = serde_json::to_vec(slots).map_err(|_| EncodeError::Invalid("table does not serialise"))?;
            if json.len() > limit {
                return Err(EncodeError::TooLarge(json.len()));
            }
            Ok((json, StoredFormat::Json))
        }
        Err(e) => Err(e),
    }
}

// --- decoding ---------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.bytes.len()).ok_or("truncated record")?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn key(&mut self) -> Result<[u8; 32], &'static str> {
        let mut k = [0u8; 32];
        k.copy_from_slice(self.take(32)?);
        Ok(k)
    }

    /// Unsigned LEB128, minimal: no trailing zero group, no overflow.
    fn leb128(&mut self) -> Result<u64, &'static str> {
        let mut value = 0u64;
        for i in 0..10 {
            let b = self.u8()?;
            let group = u64::from(b & 0x7f);
            if i == 9 && b > 1 {
                return Err("varint overflows 64 bits");
            }
            value |= group << (7 * i);
            if b & 0x80 == 0 {
                if i > 0 && b == 0 {
                    return Err("varint not minimal");
                }
                return Ok(value);
            }
        }
        Err("varint overflows 64 bits")
    }

    fn utf8(&mut self, len: usize) -> Result<String, &'static str> {
        let bytes = self.take(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| "text not UTF-8")?;
        Ok(String::from(s))
    }
}

fn decode_slot(r: &mut Reader<'_>) -> Result<ConnectSlot, &'static str> {
    let slot_index = r.u8()?;
    if usize::from(slot_index) >= MAX_SLOTS {
        return Err("slot index out of range");
    }
    let flags = r.u8()?;
    let present = r.u8()?;
    if present & !P_KNOWN != 0 {
        return Err("unknown presence bits");
    }
    let label_len = r.leb128()?;
    let label_len = usize::try_from(label_len).map_err(|_| "truncated record")?;
    let label = r.utf8(label_len)?;
    let secret = crate::hex::hex_encode(&r.key()?);

    let mask = u32::from_le_bytes(r.take(4)?.try_into().map_err(|_| "truncated record")?);
    if mask & !KNOWN_MASK != 0 {
        return Err("unknown method bits");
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
        return Err("too many methods");
    }
    for _ in 0..unknown_count {
        let len = usize::from(r.u8()?);
        if len == 0 || len > MAX_METHOD_LEN {
            return Err("bad method length");
        }
        let name = r.utf8(len)?;
        if method_bit(&name).is_some() {
            return Err("table method stored as a string");
        }
        if canonical.contains(&name) {
            return Err("duplicate method");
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
                return Err("method order not a permutation");
            }
            seen[i] = true;
            if i >= known {
                // The others keep their stored order: one encoding only.
                if last_unknown.is_some_and(|last| p < last) {
                    return Err("method order not canonical");
                }
                last_unknown = Some(p);
            }
        }
        if order.iter().enumerate().all(|(i, &p)| usize::from(p) == i) {
            return Err("method order present but canonical");
        }
        let mut slots: Vec<Option<String>> = canonical.into_iter().map(Some).collect();
        order.iter().map(|&p| slots[usize::from(p)].take().unwrap_or_default()).collect()
    } else {
        canonical
    };

    let kind_count = usize::from(r.u8()?);
    if kind_count > MAX_KINDS {
        return Err("too many kinds");
    }
    let mut allowed_kinds: Vec<u64> = Vec::with_capacity(kind_count);
    for _ in 0..kind_count {
        let k = r.leb128()?;
        if allowed_kinds.contains(&k) {
            return Err("duplicate kind");
        }
        allowed_kinds.push(k);
    }
    let bound_identity = if present & P_BOUND != 0 {
        Some(crate::hex::hex_encode(&r.key()?))
    } else {
        None
    };

    let (snapshot, used) =
        GrantSnapshot::decode_binary_prefix(&r.bytes[r.at..]).map_err(|_| "invalid grant snapshot")?;
    r.take(used)?;
    let members = snapshot.client_keys();
    let member_hex = |i: u8| -> Result<String, &'static str> {
        members.get(usize::from(i)).map(|k| crate::hex::hex_encode(k)).ok_or("client key index out of range")
    };
    let current = if present & P_CURRENT != 0 { Some(r.u8()?) } else { None };
    let current_pubkey = current.map(member_hex).transpose()?;
    let authorized_count = usize::from(r.u8()?);
    if authorized_count > members.len() {
        return Err("too many client keys");
    }
    let authorized = r.take(authorized_count)?;
    let mut authorized_pubkeys: Vec<String> = Vec::with_capacity(authorized_count);
    for (n, &i) in authorized.iter().enumerate() {
        if authorized[..n].contains(&i) {
            return Err("client key listed twice");
        }
        authorized_pubkeys.push(member_hex(i)?);
    }
    if !(0..members.len() as u8).all(|i| current == Some(i) || authorized.contains(&i)) {
        return Err("grant snapshot member with no client key");
    }

    Ok(ConnectSlot {
        slot_index,
        label,
        secret,
        current_pubkey,
        allowed_methods,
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
/// `policy::validate_slot_table`. Any failure refuses the whole table.
pub fn decode(bytes: &[u8]) -> Result<Vec<ConnectSlot>, &'static str> {
    if bytes.len() < HEADER_LEN + CRC_LEN {
        return Err("truncated record");
    }
    if bytes[0] != MAGIC {
        return Err("not a pairing record");
    }
    if bytes[1] != VERSION {
        return Err("unknown pairing record version");
    }
    let (body, tail) = bytes.split_at(bytes.len() - CRC_LEN);
    let stored = u32::from_le_bytes(tail.try_into().map_err(|_| "truncated record")?);
    if crc(body) != stored {
        return Err("pairing record checksum mismatch");
    }
    let count = usize::from(body[2]);
    if count > MAX_SLOTS {
        return Err("too many slots");
    }
    let mut r = Reader { bytes: body, at: HEADER_LEN };
    let mut slots: Vec<ConnectSlot> = Vec::with_capacity(count);
    for _ in 0..count {
        slots.push(decode_slot(&mut r)?);
    }
    if r.at != body.len() {
        return Err("trailing bytes after the last slot");
    }
    crate::policy::validate_slot_table(&slots)?;
    // Belt and braces for "one encoding per table": the checks above should
    // already make this hold, and a table that does not re-encode to the
    // same bytes is refused rather than trusted.
    match encode(&slots, bytes.len()) {
        Ok(again) if again == bytes => Ok(slots),
        _ => Err("pairing record not canonical"),
    }
}

/// Decode a stored `connslots_N`, whichever codec wrote it. A record that
/// does not decode is unreadable: it is never retried as JSON.
pub fn decode_stored(bytes: &[u8]) -> Result<(Vec<ConnectSlot>, StoredFormat), &'static str> {
    if is_record(bytes) {
        decode(bytes).map(|slots| (slots, StoredFormat::Record))
    } else {
        serde_json::from_slice::<Vec<ConnectSlot>>(bytes)
            .map(|slots| (slots, StoredFormat::Json))
            .map_err(|_| "unreadable pairing table")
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
