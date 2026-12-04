//! Host tests for the compact pairing record (`pairing_record`).

use super::*;
use crate::client_grants::GrantSnapshot;
use crate::policy::{migrate_client_grants, ConnectSlot, CONNECT_SAFE_METHODS};
use alloc::format;
use alloc::string::ToString;
use alloc::vec;

const LIMIT: usize = 64 * 1024;

fn hex(b: u8) -> String {
    crate::hex::hex_encode(&[b; 32])
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// A new pairing as the firmware makes one: safe methods, auto-approve, an
/// empty snapshot.
fn fresh(i: u8) -> ConnectSlot {
    ConnectSlot {
        slot_index: i,
        label: format!("app {i}"),
        secret: crate::policy::key_of(&hex(0xA0 + i)),
        current_pubkey: None,
        allowed_methods: names(CONNECT_SAFE_METHODS).into(),
        allowed_kinds: Vec::new(),
        auto_approve: true,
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
        client_grants: Some(GrantSnapshot::empty()),
    }
}

/// A typical app: one key, signing, one identity grant.
fn typical(i: u8) -> ConnectSlot {
    let mut s = fresh(i);
    let key = 0x40 + i;
    s.current_pubkey = Some(crate::policy::key_of(&hex(key)));
    s.authorized_pubkeys = vec![crate::policy::key_of(&hex(key))];
    s.was_bound = true;
    s.allowed_methods.push("sign_event");
    s.signing_approved = true;
    let snap = s.client_grants.as_mut().unwrap();
    snap.add_client([key; 32]).unwrap();
    snap.approve(&[key; 32], &[0x99; 32]).unwrap();
    s
}

/// A slot as an older firmware stored it before client grants: no snapshot,
/// identity tags, and the current key first in neither list's order.
fn legacy_unmigrated(i: u8) -> ConnectSlot {
    let mut s = fresh(i);
    s.client_grants = None;
    s.current_pubkey = Some(crate::policy::key_of(&hex(0x31)));
    s.authorized_pubkeys = vec![crate::policy::key_of(&hex(0x30)), crate::policy::key_of(&hex(0x31)), crate::policy::key_of(&hex(0x32))];
    s.bound_identity = Some(hex(0x77));
    s.approved_identities = "aa".repeat(8) + &"bb".repeat(8);
    s.was_bound = true;
    s
}

/// Every optional part, unknown methods out of order, and the caps.
fn kitchen_sink(i: u8) -> ConnectSlot {
    let mut s = fresh(i);
    s.label = "Ünïcode label, \"quoted\" \u{1F511}".into();
    s.allowed_methods = names(&["sign_event", "custom_method", "get_public_key", "another_one", "ping"]).into();
    s.allowed_kinds = vec![30023, 0, 1, 127, 128, 16383, 16384, u64::MAX];
    s.auto_approve = false;
    s.signing_approved = true;
    s.strict_permissions = true;
    s.escalate = true;
    s.petition_on_deny = true;
    s.audit_child_wrap = true;
    s.guardian_notice_wrap = true;
    s.was_bound = true;
    s.bound_identity = Some(hex(0x55));
    s.current_pubkey = Some(crate::policy::key_of(&hex(0x63)));
    s.authorized_pubkeys = vec![crate::policy::key_of(&hex(0x61)), crate::policy::key_of(&hex(0x62))];
    let mut snap = GrantSnapshot::empty();
    for k in [0x61, 0x62, 0x63] {
        snap.add_client([k; 32]).unwrap();
    }
    snap.approve(&[0x62; 32], &[0x11; 32]).unwrap();
    snap.approve(&[0x63; 32], &[0x12; 32]).unwrap();
    s.client_grants = Some(snap);
    s
}

/// Caps: 8 keys, 16 grants, 16 legacy tags, a bound legacy identity, 32
/// methods, 64 kinds.
fn at_the_caps(i: u8) -> ConnectSlot {
    let mut s = legacy_unmigrated(i);
    s.current_pubkey = Some(crate::policy::key_of(&hex(0x87)));
    s.authorized_pubkeys = (0x80..0x88).map(|b| crate::policy::key_of(&hex(b))).collect();
    s.approved_identities = (0..16u8).map(|t| format!("{t:02x}").repeat(8)).collect();
    let mut methods: Vec<String> = METHODS_V1.iter().map(|m| m.to_string()).collect();
    methods.reverse();
    while methods.len() < MAX_METHODS {
        methods.push(format!("x{:0>63}", methods.len()));
    }
    s.allowed_methods = methods.into();
    s.allowed_kinds = (0..64u64).map(|k| k * 1_000_003).collect();
    let mut v = vec![s];
    migrate_client_grants(&mut v).unwrap();
    let mut s = v.pop().unwrap();
    let snap = s.client_grants.as_mut().unwrap();
    for g in 0..16u8 {
        snap.approve(&[0x80 + g / 2; 32], &[0xC0 + g; 32]).unwrap();
    }
    assert_eq!(snap.grant_count(), 16);
    s
}

fn migrated(mut table: Vec<ConnectSlot>) -> Vec<ConnectSlot> {
    migrate_client_grants(&mut table).unwrap();
    table
}

/// Every table shape the record must carry, as the RAM table looks after
/// the boot migration.
fn corpus() -> Vec<Vec<ConnectSlot>> {
    vec![
        Vec::new(),
        vec![fresh(0)],
        vec![typical(0)],
        (0..6).map(typical).collect(),
        (0..16).map(typical).collect(),
        (0..32).map(typical).collect(),
        migrated(vec![legacy_unmigrated(3)]),
        migrated(vec![legacy_unmigrated(0), fresh(5)]),
        vec![kitchen_sink(7)],
        vec![at_the_caps(15), typical(2)],
        vec![at_the_caps(31), typical(16)],
    ]
}

/// Recompute the CRC after a test has edited a record's body.
fn reseal(mut bytes: Vec<u8>) -> Vec<u8> {
    let n = bytes.len() - CRC_LEN;
    let c = crc(&bytes[..n]);
    bytes[n..].copy_from_slice(&c.to_le_bytes());
    bytes
}

// --- format pins -------------------------------------------------------------

#[test]
fn the_v1_method_table_and_bit_positions_are_frozen() {
    // PERMANENT FORMAT. A record on flash means what this table said when it
    // was written. If this test fails, a v1 record would be misread: add new
    // names nowhere (they are stored as strings) or define version 2.
    assert_eq!(
        METHODS_V1,
        [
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
        ]
    );
    assert_eq!(KNOWN_MASK, 0x0007_FFFF);
    assert_eq!(crate::owner_pairing::OWNER_MARK, METHODS_V1[11]);
    assert_eq!(crate::owner_pairing::BUNDLE_METHOD, METHODS_V1[12]);
    // Flag and presence bits are format too.
    assert_eq!(
        [F_AUTO, F_SIGNING, F_STRICT, F_ESCALATE, F_PETITION, F_AUDIT_CHILD, F_GUARDIAN, F_WAS_BOUND],
        [1, 2, 4, 8, 16, 32, 64, 128]
    );
    assert_eq!([P_CURRENT, P_BOUND, P_ORDER], [1, 2, 4]);
    assert_eq!((MAGIC, VERSION), (0xB5, 1));
    assert_eq!(empty_table(), [0xB5, 0x01, 0x00, 0xA8, 0xD4, 0xCF, 0x25]);
}

#[test]
fn the_empty_table_is_the_encoders_and_decodes() {
    assert_eq!(encode(&[], LIMIT).unwrap(), empty_table());
    assert!(decode(&empty_table()).unwrap().is_empty());
}

#[test]
fn a_new_and_a_signing_pairing_need_no_order_bytes() {
    // The firmware's commonest lists are in table order already.
    for slot in [fresh(0), typical(0)] {
        let bytes = encode(&[slot], LIMIT).unwrap();
        assert_eq!(bytes[5] & P_ORDER, 0);
    }
    let mut owner = typical(0);
    owner.allowed_methods = names(&["sign_event", "nip44_encrypt", crate::owner_pairing::OWNER_MARK]).into();
    let bytes = encode(&[owner.clone()], LIMIT).unwrap();
    assert_ne!(bytes[5] & P_ORDER, 0, "an operator's order is kept");
    assert!(tables_identical(&decode(&bytes).unwrap(), &[owner]));
}

// --- round trips --------------------------------------------------------------

#[test]
fn every_shape_round_trips_field_for_field() {
    for table in corpus() {
        let bytes = encode(&table, LIMIT).unwrap();
        assert!(is_record(&bytes));
        let back = decode(&bytes).unwrap();
        assert!(tables_identical(&back, &table), "{table:?}");
        assert_eq!(decode_stored(&bytes).unwrap().1, StoredFormat::Record);
        assert_eq!(encode(&back, LIMIT).unwrap(), bytes, "one encoding per table");
    }
}

#[test]
fn the_json_path_and_the_record_path_yield_the_same_slots() {
    // What the JSON loader yields for a stored table (both slot_codec wire
    // shapes, then the boot's client-grants migration), against the record
    // of that table read back.
    let mut stored: Vec<Vec<ConnectSlot>> = corpus();
    stored.push(vec![legacy_unmigrated(1)]);
    stored.push(vec![legacy_unmigrated(2), kitchen_sink(4)]);
    let mut odd = legacy_unmigrated(6);
    odd.authorized_pubkeys.clear(); // a current key with no retained list
    odd.approved_identities.clear();
    odd.bound_identity = None;
    stored.push(vec![odd]);
    for table in stored {
        let json = serde_json::to_vec(&table).unwrap();
        let (mut via_json, format) = decode_stored(&json).unwrap();
        assert_eq!(format, StoredFormat::Json);
        migrate_client_grants(&mut via_json).unwrap();
        let record = encode(&via_json, LIMIT).unwrap();
        let (via_record, format) = decode_stored(&record).unwrap();
        assert_eq!(format, StoredFormat::Record);
        assert!(tables_identical(&via_record, &via_json), "{via_json:?}");
    }
}

#[test]
fn slot_codec_fixtures_carry_over() {
    // The shapes slot_codec's own tests use.
    let mut a = fresh(3);
    a.label = "ext".into();
    a.current_pubkey = Some(crate::policy::key_of(&hex(0x22)));
    a.authorized_pubkeys = vec![crate::policy::key_of(&hex(0x22)), crate::policy::key_of(&hex(0x33))];
    a.allowed_methods = names(&["sign_event", "ping"]).into();
    a.allowed_kinds = vec![1, 4, 30023];
    a.strict_permissions = true;
    a.escalate = true;
    a.bound_identity = Some(hex(0x44));
    a.was_bound = true;
    let mut snap = GrantSnapshot::empty();
    snap.add_client([0x22; 32]).unwrap();
    snap.add_client([0x33; 32]).unwrap();
    a.client_grants = Some(snap);
    let mut b = fresh(4);
    b.current_pubkey = Some(crate::policy::key_of(&hex(2)));
    b.authorized_pubkeys = vec![crate::policy::key_of(&hex(1)), crate::policy::key_of(&hex(2))];
    b.approved_identities = "aa".repeat(8);
    b.client_grants = Some(GrantSnapshot::from_legacy(&b).unwrap());
    b.approved_identities.clear();
    let table = vec![a, b];
    let json = serde_json::to_vec(&table).unwrap();
    let from_json: Vec<ConnectSlot> = serde_json::from_slice(&json).unwrap();
    let record = encode(&from_json, LIMIT).unwrap();
    assert!(tables_identical(&decode(&record).unwrap(), &from_json));
    assert!(tables_identical(&from_json, &table));
}

// --- what cannot be a record ----------------------------------------------------

#[test]
fn a_slot_without_a_snapshot_is_refused_and_stored_as_json() {
    let table = vec![legacy_unmigrated(0)];
    assert!(matches!(encode(&table, LIMIT), Err(EncodeError::Unrepresentable(_))));
    let (bytes, format) = encode_for_storage(&table, LIMIT, true).unwrap();
    assert_eq!(format, StoredFormat::Json);
    assert_eq!(bytes, serde_json::to_vec(&table).unwrap());
}

#[test]
fn a_table_is_stored_as_json_while_records_are_not_allowed() {
    // The firmware passes false while `master_N_conn` is on flash.
    let table: Vec<ConnectSlot> = (0..3).map(typical).collect();
    let (bytes, format) = encode_for_storage(&table, LIMIT, false).unwrap();
    assert_eq!(format, StoredFormat::Json);
    assert_eq!(bytes, serde_json::to_vec(&table).unwrap());
    assert_eq!(encode_for_storage(&table, LIMIT, true).unwrap(), (encode(&table, LIMIT).unwrap(), StoredFormat::Record));
    let mut bad = typical(0);
    bad.bound_identity = Some("AA".repeat(32));
    assert!(matches!(encode_for_storage(&[bad], LIMIT, false), Err(EncodeError::Invalid(_))), "validated either way");
    assert_eq!(encode_for_storage(&table, 10, false), Err(EncodeError::TooLarge(bytes.len())));
}

#[test]
fn a_key_listed_twice_is_stored_as_json() {
    // `validate_slot` dedups the client-key union, so a hand-edited table
    // can list a key twice and still be valid; a record cannot say that.
    let mut s = typical(0);
    s.authorized_pubkeys.push(s.authorized_pubkeys[0].clone());
    assert!(crate::policy::validate_slot_table(&[s.clone()]).is_ok());
    assert!(matches!(encode(&[s.clone()], LIMIT), Err(EncodeError::Unrepresentable(_))));
    assert_eq!(encode_for_storage(&[s], LIMIT, true).unwrap().1, StoredFormat::Json);
}

#[test]
fn an_invalid_table_is_written_by_no_codec() {
    let mut s = typical(0);
    s.bound_identity = Some("AA".repeat(32));
    assert!(matches!(encode(&[s.clone()], LIMIT), Err(EncodeError::Invalid(_))));
    assert!(matches!(encode_for_storage(&[s], LIMIT, true), Err(EncodeError::Invalid(_))));
    assert!(matches!(encode(&[typical(0), typical(0)], LIMIT), Err(EncodeError::Invalid(_))));
}

#[test]
fn the_limit_is_checked_before_the_buffer_is_reserved() {
    let table: Vec<ConnectSlot> = (0..6).map(typical).collect();
    let len = encode(&table, LIMIT).unwrap().len();
    assert_eq!(encode(&table, len - 1), Err(EncodeError::TooLarge(len)));
    assert!(encode(&table, len).is_ok());
}

// --- strict decoding -------------------------------------------------------------

/// Assembles a one-slot record piece by piece, so a test can put a
/// non-canonical piece where the encoder never would. Built from `typical`'s
/// parts by default; `canonical` must equal the encoder's bytes.
struct Raw {
    count: u8,
    index: u8,
    flags: u8,
    present: u8,
    label: Vec<u8>,
    label_len: Vec<u8>,
    secret: [u8; 32],
    mask: u32,
    unknown: Vec<Vec<u8>>,
    order: Vec<u8>,
    kinds: Vec<Vec<u8>>,
    kind_count: Option<u8>,
    bound: Option<[u8; 32]>,
    snapshot: Vec<u8>,
    current: Option<u8>,
    authorized: Vec<u8>,
    authorized_count: Option<u8>,
    tail: Vec<u8>,
    version: u8,
    magic: u8,
}

fn leb(v: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    Out::new(Sink::Write(&mut buf)).leb128(v);
    buf
}

impl Raw {
    /// `typical(0)` plus a bound identity and two kinds, so every optional
    /// part is present.
    fn base() -> (Self, ConnectSlot) {
        let mut s = typical(0);
        s.bound_identity = Some(hex(0x55));
        s.allowed_kinds = vec![1, 300];
        let snap = s.client_grants.as_ref().unwrap();
        let mut snapshot = Vec::new();
        snap.encode_binary_into(&mut snapshot);
        let raw = Raw {
            count: 1,
            index: 0,
            flags: F_AUTO | F_SIGNING | F_WAS_BOUND,
            present: P_CURRENT | P_BOUND,
            label: s.label.as_bytes().to_vec(),
            label_len: leb(s.label.len() as u64),
            secret: [0xA0; 32],
            mask: 0b11_1111,
            unknown: Vec::new(),
            order: Vec::new(),
            kinds: vec![leb(1), leb(300)],
            kind_count: None,
            bound: Some([0x55; 32]),
            snapshot,
            current: Some(0),
            authorized: vec![0],
            authorized_count: None,
            tail: Vec::new(),
            version: VERSION,
            magic: MAGIC,
        };
        (raw, s)
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![self.magic, self.version, self.count, self.index, self.flags, self.present];
        b.extend_from_slice(&self.label_len);
        b.extend_from_slice(&self.label);
        b.extend_from_slice(&self.secret);
        b.extend_from_slice(&self.mask.to_le_bytes());
        b.push(self.unknown.len() as u8);
        for u in &self.unknown {
            b.push(u.len() as u8);
            b.extend_from_slice(u);
        }
        b.extend_from_slice(&self.order);
        b.push(self.kind_count.unwrap_or(self.kinds.len() as u8));
        for k in &self.kinds {
            b.extend_from_slice(k);
        }
        if let Some(bound) = self.bound {
            b.extend_from_slice(&bound);
        }
        b.extend_from_slice(&self.snapshot);
        if let Some(c) = self.current {
            b.push(c);
        }
        b.push(self.authorized_count.unwrap_or(self.authorized.len() as u8));
        b.extend_from_slice(&self.authorized);
        b.extend_from_slice(&self.tail);
        b.extend_from_slice(&[0; 4]);
        reseal(b)
    }
}

#[test]
fn the_raw_builder_writes_what_the_encoder_writes() {
    let (raw, slot) = Raw::base();
    assert_eq!(raw.bytes(), encode(&[slot.clone()], LIMIT).unwrap());
    assert!(tables_identical(&decode(&raw.bytes()).unwrap(), &[slot]));
}

/// Refused by the rule `want`, and never retried as JSON.
fn refused(raw: &Raw, want: DecodeError, why: &str) {
    refused_bytes(raw.bytes(), want, why);
}

#[test]
fn every_truncation_and_every_extension_is_refused() {
    for table in corpus() {
        let bytes = encode(&table, LIMIT).unwrap();
        for n in 0..bytes.len() {
            let want = if n < HEADER_LEN + CRC_LEN { DecodeError::Truncated } else { DecodeError::Checksum };
            assert_eq!(decode(&bytes[..n]).err(), Some(want), "prefix of {n} bytes");
            // Even with the checksum made right for the shorter body: the
            // reader runs out, or the snapshot's own length check does.
            if n >= HEADER_LEN + CRC_LEN {
                let got = decode(&reseal(bytes[..n].to_vec())).err();
                assert!(
                    matches!(got, Some(DecodeError::Truncated | DecodeError::Snapshot)),
                    "resealed prefix of {n} bytes: {got:?}"
                );
            }
        }
        let mut longer = bytes.clone();
        longer.insert(bytes.len() - CRC_LEN, 0);
        assert_eq!(decode(&reseal(longer)).err(), Some(DecodeError::Trailing), "a trailing byte");
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(decode(&longer).err(), Some(DecodeError::Checksum), "a byte after the checksum");
    }
    let (mut raw, _) = Raw::base();
    raw.tail = vec![0];
    refused(&raw, DecodeError::Trailing, "trailing bytes after the last slot");
}

#[test]
fn every_flipped_bit_is_refused() {
    // Left unsealed, the checksum catches every flip past the magic and
    // version bytes, which are checked first.
    let bytes = encode(&[kitchen_sink(1), typical(2)], LIMIT).unwrap();
    for i in 0..bytes.len() {
        for bit in 0..8 {
            let mut b = bytes.clone();
            b[i] ^= 1 << bit;
            let want = match i {
                0 => DecodeError::NotRecord,
                1 => DecodeError::Version,
                _ => DecodeError::Checksum,
            };
            assert_eq!(decode(&b).err(), Some(want), "byte {i} bit {bit}");
        }
    }
}

#[test]
fn every_resealed_bit_flip_is_refused_or_is_another_canonical_table() {
    // With the checksum recomputed, a flip reaches the body checks. Each is
    // refused by a body rule, or is a different table that is itself
    // canonical (a flag, a label letter, a key byte): never accepted in a
    // second encoding, and never a panic.
    use alloc::collections::BTreeSet;
    let table = vec![kitchen_sink(1), typical(2)];
    let bytes = encode(&table, LIMIT).unwrap();
    let mut refusals = BTreeSet::new();
    let mut accepted = 0;
    for i in 0..bytes.len() - CRC_LEN {
        for bit in 0..8 {
            let mut b = bytes.clone();
            b[i] ^= 1 << bit;
            let b = reseal(b);
            match decode(&b) {
                Err(e) => {
                    assert_ne!(e, DecodeError::Checksum, "byte {i} bit {bit}: resealed");
                    refusals.insert(format!("{e:?}"));
                }
                Ok(other) => {
                    accepted += 1;
                    assert!(!tables_identical(&other, &table), "byte {i} bit {bit}");
                    assert_eq!(encode(&other, LIMIT).unwrap(), b, "byte {i} bit {bit}: one encoding");
                }
            }
        }
    }
    assert!(accepted > 0);
    // The body rules a single flip reaches in these two slots. The others
    // are pinned by their own tests; `NotCanonical` (the re-encode check)
    // is reached by none, as the rules before it should make it.
    for rule in [
        "NotRecord",
        "Version",
        "TooManySlots",
        "Truncated",
        "SlotIndex",
        "PresenceBits",
        "NotUtf8",
        "VarintNotMinimal",
        "VarintOverflow",
        "MethodBits",
        "TooManyMethods",
        "MethodLength",
        "OrderNotPermutation",
        "TooManyKinds",
        "DuplicateKind",
        "Snapshot",
        "KeyIndex",
        "TooManyKeys",
        "KeyListedTwice",
        "MemberWithoutKey",
        "Trailing",
    ] {
        assert!(refusals.contains(rule), "no flip reached {rule}: {refusals:?}");
    }
}

#[test]
fn the_header_is_checked() {
    let (mut raw, _) = Raw::base();
    raw.version = 2;
    refused(&raw, DecodeError::Version, "version");
    let (mut raw, _) = Raw::base();
    raw.magic = b'[';
    assert_eq!(decode(&raw.bytes()).err(), Some(DecodeError::NotRecord), "not a record");
    assert_eq!(decode_stored(&raw.bytes()).err(), Some(DecodeError::UnreadableJson), "and not JSON");
    let (mut raw, _) = Raw::base();
    raw.count = 2;
    refused(&raw, DecodeError::Truncated, "count larger than the slots present");
    let (mut raw, _) = Raw::base();
    raw.count = 33;
    refused(&raw, DecodeError::TooManySlots, "count over the cap");
    assert_eq!(decode(&[MAGIC, VERSION, 0]).err(), Some(DecodeError::Truncated));
}

#[test]
fn non_minimal_and_overlong_varints_are_refused() {
    let (mut raw, _) = Raw::base();
    let mut padded = raw.label_len.clone();
    padded[0] |= 0x80;
    padded.push(0);
    raw.label_len = padded;
    refused(&raw, DecodeError::VarintNotMinimal, "label length with a trailing zero group");
    let (mut raw, _) = Raw::base();
    raw.kinds[0] = vec![0x81, 0x00];
    refused(&raw, DecodeError::VarintNotMinimal, "kind 1 in two bytes");
    let (mut raw, _) = Raw::base();
    raw.kinds[0] = vec![0xFF; 9].into_iter().chain([0x02]).collect();
    refused(&raw, DecodeError::VarintOverflow, "kind over 64 bits");
    let (mut raw, _) = Raw::base();
    raw.kinds[0] = vec![0xFF; 10].into_iter().chain([0x01]).collect();
    refused(&raw, DecodeError::VarintOverflow, "eleven-byte varint");
    // u64::MAX itself is ten bytes, the last 0x01, and decodes.
    assert_eq!(leb(u64::MAX).len(), 10);
    assert_eq!(*leb(u64::MAX).last().unwrap(), 0x01);
}

#[test]
fn unknown_bits_are_refused() {
    for bit in 3..8 {
        let (mut raw, _) = Raw::base();
        raw.present |= 1 << bit;
        refused(&raw, DecodeError::PresenceBits, "unknown presence bit");
    }
    for bit in METHODS_V1.len()..32 {
        let (mut raw, _) = Raw::base();
        raw.mask |= 1 << bit;
        refused(&raw, DecodeError::MethodBits, "unknown method bit");
    }
}

#[test]
fn the_method_list_has_one_encoding() {
    let (mut raw, _) = Raw::base();
    raw.unknown = vec![b"sign_event".to_vec()];
    refused(&raw, DecodeError::TableNameAsString, "a table name stored as a string");
    let (mut raw, _) = Raw::base();
    raw.unknown = vec![b"custom".to_vec(), b"custom".to_vec()];
    refused(&raw, DecodeError::DuplicateMethod, "duplicate method");
    let (mut raw, _) = Raw::base();
    raw.unknown = vec![Vec::new()];
    refused(&raw, DecodeError::MethodLength, "empty method name");
    let (mut raw, _) = Raw::base();
    raw.unknown = vec![vec![b'x'; 65]];
    refused(&raw, DecodeError::MethodLength, "method name over 64 bytes");
    let (mut raw, _) = Raw::base();
    raw.unknown = vec![vec![0xFF, 0xFE]];
    refused(&raw, DecodeError::NotUtf8, "method name not UTF-8");
    let (mut raw, _) = Raw::base();
    raw.mask = KNOWN_MASK;
    raw.unknown = (0..14).map(|i| format!("m{i}").into_bytes()).collect();
    refused(&raw, DecodeError::TooManyMethods, "33 methods");
    // Order: present but already canonical, not a permutation, a repeat,
    // out of range, or others reordered (two encodings of one list).
    let (mut raw, _) = Raw::base();
    raw.present |= P_ORDER;
    raw.order = (0..6).collect();
    refused(&raw, DecodeError::OrderPresentButCanonical, "identity order");
    let (mut raw, _) = Raw::base();
    raw.present |= P_ORDER;
    raw.order = vec![5, 4, 3, 2, 1, 1];
    refused(&raw, DecodeError::OrderNotPermutation, "repeated position");
    let (mut raw, _) = Raw::base();
    raw.present |= P_ORDER;
    raw.order = vec![5, 4, 3, 2, 1, 6];
    refused(&raw, DecodeError::OrderNotPermutation, "position out of range");
    let (mut raw, _) = Raw::base();
    raw.present |= P_ORDER;
    raw.order = vec![5, 4, 3, 2, 1];
    // Six order bytes are read: the sixth is the kind count, 2, a repeat.
    refused(&raw, DecodeError::OrderNotPermutation, "order too short");
    let (mut raw, _) = Raw::base();
    raw.mask = 1 << 5;
    raw.unknown = vec![b"aa".to_vec(), b"bb".to_vec()];
    raw.present |= P_ORDER;
    raw.order = vec![2, 1, 0];
    refused(&raw, DecodeError::OrderNotCanonical, "others reordered by the order bytes");
    // ...and the same list, written the one way, decodes.
    raw.unknown = vec![b"bb".to_vec(), b"aa".to_vec()];
    raw.order = vec![1, 2, 0];
    let slots = decode(&raw.bytes()).unwrap();
    assert_eq!(slots[0].allowed_methods, names(&["bb", "aa", "sign_event"]));
}

#[test]
fn kinds_are_capped_and_distinct() {
    let (mut raw, _) = Raw::base();
    raw.kinds = vec![leb(7), leb(7)];
    refused(&raw, DecodeError::DuplicateKind, "duplicate kind");
    let (mut raw, _) = Raw::base();
    raw.kinds = (0..65).map(leb).collect();
    refused(&raw, DecodeError::TooManyKinds, "65 kinds");
    let (mut raw, _) = Raw::base();
    raw.kind_count = Some(3);
    // The third kind is read from the bound identity's first byte, and
    // everything after it is out of step: the snapshot is read from the
    // bound identity's tail and refused by its own decoder.
    refused(&raw, DecodeError::Snapshot, "kind count past the kinds");
}

#[test]
fn client_key_indices_are_checked() {
    let (mut raw, _) = Raw::base();
    raw.current = Some(1);
    refused(&raw, DecodeError::KeyIndex, "current index out of range");
    let (mut raw, _) = Raw::base();
    raw.authorized = vec![1];
    refused(&raw, DecodeError::KeyIndex, "authorised index out of range");
    let (mut raw, _) = Raw::base();
    raw.authorized = vec![0, 0];
    refused(&raw, DecodeError::TooManyKeys, "more indices than the one member");
    // Two members, the second listed twice.
    let mut s = typical(0);
    s.client_grants.as_mut().unwrap().add_client([0x41; 32]).unwrap();
    let mut snapshot = Vec::new();
    s.client_grants.as_ref().unwrap().encode_binary_into(&mut snapshot);
    let (mut raw, _) = Raw::base();
    raw.snapshot = snapshot.clone();
    raw.authorized = vec![1, 0];
    let slots = decode(&raw.bytes()).unwrap();
    assert_eq!(slots[0].authorized_pubkeys, vec![crate::policy::key_of(&hex(0x41)), crate::policy::key_of(&hex(0x40))], "the fixture is valid");
    raw.authorized = vec![1, 1];
    refused(&raw, DecodeError::KeyListedTwice, "a key listed twice");
    let (mut raw, _) = Raw::base();
    raw.present &= !P_CURRENT;
    raw.current = None;
    raw.authorized = Vec::new();
    refused(&raw, DecodeError::MemberWithoutKey, "a snapshot member with no client key");
    let (mut raw, _) = Raw::base();
    raw.authorized_count = Some(2);
    refused(&raw, DecodeError::TooManyKeys, "more keys than members");
    // A current key outside the retained list is a valid slot.
    let (mut raw, _) = Raw::base();
    raw.authorized = Vec::new();
    let slots = decode(&raw.bytes()).unwrap();
    assert_eq!(slots[0].current_pubkey, Some(crate::policy::key_of(&hex(0x40))));
    assert!(slots[0].authorized_pubkeys.is_empty());
}

#[test]
fn the_snapshot_is_checked_as_its_own_decoder_checks_it() {
    let (mut raw, _) = Raw::base();
    raw.snapshot[0] = 2;
    refused(&raw, DecodeError::Snapshot, "snapshot version");
    let (mut raw, _) = Raw::base();
    raw.snapshot[1] = 9;
    refused(&raw, DecodeError::Snapshot, "nine members");
    // Two members with the same key.
    let mut s = typical(0);
    let snap = s.client_grants.as_mut().unwrap();
    snap.add_client([0x41; 32]).unwrap();
    s.authorized_pubkeys.push(crate::policy::key_of(&hex(0x41)));
    let mut bytes = Vec::new();
    s.client_grants.as_ref().unwrap().encode_binary_into(&mut bytes);
    // Member 2's key starts after the header (5) and member 1 (35).
    bytes[40..72].copy_from_slice(&[0x40; 32]);
    let (mut raw, _) = Raw::base();
    raw.snapshot = bytes;
    raw.authorized = vec![0, 1];
    refused(&raw, DecodeError::Snapshot, "duplicate snapshot member");
}

#[test]
fn slot_codec_invariants_are_enforced() {
    let (mut raw, _) = Raw::base();
    raw.index = 32;
    refused(&raw, DecodeError::SlotIndex, "slot index out of range");
    let (mut raw, _) = Raw::base();
    raw.index = 31;
    assert!(decode(&raw.bytes()).is_ok(), "the highest index under the cap of 32");
    let (mut raw, _) = Raw::base();
    raw.label = vec![0xC3];
    raw.label_len = leb(1);
    refused(&raw, DecodeError::NotUtf8, "label not UTF-8");
    let (mut raw, _) = Raw::base();
    raw.label_len = leb(1_000);
    refused(&raw, DecodeError::Truncated, "label longer than the record");

    // Two slots with the same index, then with the same secret.
    let one = encode(&[typical(0)], LIMIT).unwrap();
    let body = &one[HEADER_LEN..one.len() - CRC_LEN];
    let mut twice = vec![MAGIC, VERSION, 2];
    twice.extend_from_slice(body);
    twice.extend_from_slice(body);
    twice.extend_from_slice(&[0; 4]);
    refused_bytes(reseal(twice), DecodeError::Table("duplicate slot or credential"), "duplicate slot");
    let other = encode(&[typical(1)], LIMIT).unwrap();
    let mut body2 = other[HEADER_LEN..other.len() - CRC_LEN].to_vec();
    body2[3 + 1 + "app 1".len()..][..32].copy_from_slice(&[0xA0; 32]);
    let mut same_secret = vec![MAGIC, VERSION, 2];
    same_secret.extend_from_slice(body);
    same_secret.extend_from_slice(&body2);
    same_secret.extend_from_slice(&[0; 4]);
    refused_bytes(reseal(same_secret), DecodeError::Table("duplicate slot or credential"), "duplicate secret");
}

fn refused_bytes(bytes: Vec<u8>, want: DecodeError, why: &str) {
    assert_eq!(decode(&bytes).err(), Some(want), "{why}");
    assert_eq!(decode_stored(&bytes).err(), Some(want), "{why}: never retried as JSON");
}

// --- old readers ------------------------------------------------------------------

#[test]
fn no_json_reader_reads_a_record() {
    // Every firmware before this record reads `connslots_N` with
    // `serde_json::from_slice::<Vec<ConnectSlot>>`. On a record it fails at
    // byte 0. From 0.18.0-beta.13 that loader then quarantines the identity;
    // up to beta.12 it reads the table as absent, which is why no record is
    // written beside `master_N_conn` (both loaders are frozen in
    // firmware_policy_host_tests).
    let mut tables = corpus();
    tables.push(Vec::new());
    for table in tables {
        let bytes = encode(&table, LIMIT).unwrap();
        assert!(serde_json::from_slice::<Vec<ConnectSlot>>(&bytes).is_err());
        assert!(serde_json::from_slice::<serde_json::Value>(&bytes).is_err());
        assert!(core::str::from_utf8(&bytes[..1]).is_err(), "not even text");
    }
}

#[test]
fn a_stored_table_is_compared_in_its_own_format() {
    use crate::policy::slot_table_unsaved;
    let table: Vec<ConnectSlot> = (0..3).map(typical).collect();
    let record = encode(&table, LIMIT).unwrap();
    let json = serde_json::to_vec(&table).unwrap();
    assert!(!slot_table_unsaved(Some(&record), &table));
    assert!(!slot_table_unsaved(Some(&json), &table), "a board still on JSON is not unsaved");
    let narrower = &table[..2];
    assert!(slot_table_unsaved(Some(&record), narrower));
    assert!(slot_table_unsaved(Some(&json), narrower));
    assert!(!slot_table_unsaved(Some(&empty_table()), &[]));
    assert!(!slot_table_unsaved(Some(b"[]"), &[]));
    assert!(!slot_table_unsaved(None, &[]));
    assert!(slot_table_unsaved(Some(b"garbage"), &table));
}

#[test]
fn a_stored_label_past_the_cap_still_loads_lists_and_imports() {
    // The 64-byte cap (`policy::MAX_SLOT_LABEL_LEN`) is a creation and
    // rename rule only. A table older firmware stored with a 200-byte label
    // still decodes from the record and from JSON, validates, lists and
    // passes a restore's checks, unchanged.
    use crate::policy::{sanitise_imported_slot, validate_slot_table, MAX_SLOT_LABEL_LEN};
    let mut slot = typical(3);
    slot.label = "z".repeat(200);
    assert!(slot.label.len() > MAX_SLOT_LABEL_LEN);
    let table = vec![typical(0), slot.clone()];
    let record = encode(&table, usize::MAX).unwrap();
    let decoded = decode(&record).unwrap();
    assert_eq!(decoded[1].label, slot.label);
    assert_eq!(validate_slot_table(&decoded), Ok(()));
    let json = serde_json::to_vec(&table).unwrap();
    let read: Vec<ConnectSlot> = serde_json::from_slice(&json).unwrap();
    assert_eq!(read[1].label, slot.label);
    let mut imported = slot.clone();
    assert!(sanitise_imported_slot(&mut imported).is_ok());
    assert_eq!(imported.label, slot.label);
    let listed = crate::mgmt::encode_list_clients_page("1", &decoded, 0).unwrap();
    assert!(listed.contains(&slot.label));
}
