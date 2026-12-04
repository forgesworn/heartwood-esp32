// Host tests for the backup record stream (backup_stream.rs). Every key and
// secret here is a byte-repeat fixture, never a real credential.

use super::*;
use crate::backup::{
    encode_export, export_len, plan_restore, restore_card, stage_one_frame_import, ExportMaster, ExportView,
    NoteInventoryEntry, RestorePlan,
};
use crate::hex::hex_encode;
use crate::pairing_record::tables_identical;
use crate::policy::{authorize_pubkey_on_unique_slot, grant_slot_signing, migrate_client_grants, CONNECT_SAFE_METHODS};
use alloc::string::String;
use core::cell::Cell;

fn key(seed: u8, salt: u8) -> [u8; 32] {
    let mut k = [seed; 32];
    k[0] = salt;
    k[31] = seed.wrapping_mul(31).wrapping_add(salt);
    k
}

/// A pairing as the board makes one: safe methods, a key bound, signing
/// granted on the first press.
fn slot(master: u8, index: u8, label: &str) -> ConnectSlot {
    let b = master.wrapping_mul(32).wrapping_add(index);
    let json = serde_json::json!([{
        "slot_index": index,
        "label": label,
        "secret": hex_encode(&key(b, 0x5e)),
        "allowed_methods": CONNECT_SAFE_METHODS,
        "auto_approve": true,
    }]);
    let mut table: Vec<ConnectSlot> = serde_json::from_value(json).unwrap();
    migrate_client_grants(&mut table).unwrap();
    assert!(authorize_pubkey_on_unique_slot(&mut table, index, &hex_encode(&key(b, 0xc1))));
    let mut slot = table.pop().unwrap();
    grant_slot_signing(&mut slot);
    slot
}

fn master_key(m: u8) -> [u8; 32] {
    key(m, 0xaa)
}

struct Board {
    tables: Vec<Vec<ConnectSlot>>,
    labels: Vec<String>,
    pubkeys: Vec<String>,
    inventory: Vec<NoteInventoryEntry>,
    unreadable: u32,
    bridge: String,
    device_id: String,
}

fn inventory(n: u8) -> Vec<NoteInventoryEntry> {
    (0..n)
        .map(|i| NoteInventoryEntry {
            id: format!("a1b2c3{i:02x}"),
            commitment: hex_encode(&key(i, 0x11)),
            state: "confirmed".to_string(),
            amount_msat: 21_000,
            host: "mint.example/withdraw".to_string(),
            key_index: if i % 2 == 0 { None } else { Some(u32::from(i)) },
            created_at: 1_700_000_000,
            updated_at: 1_700_000_001,
        })
        .collect()
}

fn board(per_master: &[u8]) -> Board {
    Board {
        tables: per_master
            .iter()
            .enumerate()
            .map(|(m, &n)| (0..n).map(|i| slot(m as u8, i, &format!("app {m}/{i}"))).collect())
            .collect(),
        labels: (0..per_master.len()).map(|m| format!("Identity {m}")).collect(),
        pubkeys: (0..per_master.len()).map(|m| hex_encode(&master_key(m as u8))).collect(),
        inventory: inventory(3),
        unreadable: 2,
        bridge: "ef".repeat(32), // pragma: allow-secret
        device_id: "cd".repeat(32),
    }
}

impl Board {
    fn masters(&self) -> Vec<ExportMaster<'_>> {
        self.tables
            .iter()
            .enumerate()
            .map(|(m, t)| ExportMaster {
                personas: &[],
                slot: m as u8,
                label: &self.labels[m],
                mode: 1,
                derivation_version: 1,
                pubkey: &self.pubkeys[m],
                table: t,
            })
            .collect()
    }
}

fn view<'a>(b: &'a Board, masters: &'a [ExportMaster<'a>]) -> ExportView<'a> {
    ExportView {
        stream_version: STREAM_VERSION,
        personas_unreadable: 0,
        device_id: &b.device_id,
        masters,
        bridge_secret: &b.bridge,
        note_inventory: &b.inventory,
        note_inventory_unreadable: b.unreadable,
        redacted: false,
    }
}

const SESSION: SessionId = [7; 8];

/// The host's walk of an export: chunk by chunk to the end, each checked
/// for its session, cursor and budget. Returns the stream and the chunks.
fn walk(v: &ExportView<'_>, budget: usize) -> (Vec<u8>, usize) {
    let largest = export_manifest(v).unwrap().1;
    let mut stream = Vec::new();
    let mut from = 0u16;
    let mut chunks = 0;
    loop {
        let chunk = encode_export_chunk(v, &SESSION, from, budget, largest).unwrap();
        // Never grown past its one reservation, and room to frame in place.
        assert_eq!(chunk.capacity(), EXPORT_CHUNK_HEADER + budget + largest + crate::types::FRAME_OVERHEAD);
        assert!(chunk.capacity() >= chunk.len() + crate::types::FRAME_OVERHEAD);
        let (session, f, next, recs) = decode_export_chunk(&chunk).unwrap();
        assert_eq!(session, SESSION);
        assert_eq!(f, from);
        let n = records(recs).count();
        assert!(n >= 1);
        assert!(recs.len() <= budget || n == 1, "a chunk over budget carries one record");
        stream.extend_from_slice(recs);
        chunks += 1;
        if next == END_OF_STREAM {
            assert_eq!(usize::from(from) + n, export_record_count(v));
            return (stream, chunks);
        }
        assert_eq!(usize::from(next), usize::from(from) + n);
        from = next;
    }
}

#[test]
fn the_stream_rebuilds_the_one_frame_export_value_for_value() {
    for per_master in [&[][..], &[0], &[3], &[5, 0, 2], &[12, 12]] {
        let b = board(per_master);
        let masters = b.masters();
        let v = view(&b, &masters);
        let (manifest, largest) = export_manifest(&v).unwrap();
        assert_eq!(usize::from(manifest.records), export_record_count(&v));
        for budget in [1, 600, 3_072, usize::from(EXPORT_BUDGET)] {
            let (stream, _) = walk(&v, budget);
            assert_eq!(stream.len(), manifest.bytes as usize);
            assert!(records(&stream).all(|r| r.unwrap().1.len() + RECORD_HEADER <= largest));
            let rebuilt = assemble_export(&stream, &manifest, STREAM_VERSION).unwrap();
            let counted = export_len(&v).unwrap();
            let one_frame = encode_export(&v, counted).unwrap();
            let want: serde_json::Value = serde_json::from_str(&one_frame).unwrap();
            assert_eq!(serde_json::to_value(&rebuilt).unwrap(), want, "{per_master:?} at {budget}");
        }
    }
}

#[test]
fn a_streamed_slot_is_the_same_bytes_as_in_the_file() {
    let b = board(&[4]);
    let masters = b.masters();
    let v = view(&b, &masters);
    let one_frame = encode_export(&v, export_len(&v).unwrap()).unwrap();
    let (stream, _) = walk(&v, 8_192);
    for (tag, body) in records(&stream).map(Result::unwrap) {
        if tag == TAG_SLOT {
            assert!(one_frame.contains(core::str::from_utf8(body).unwrap()));
        }
    }
}

#[test]
fn the_manifest_is_the_same_redacted_or_not_and_moves_with_any_change() {
    let mut b = board(&[3, 1]);
    let (real, redacted) = {
        let masters = b.masters();
        let v = view(&b, &masters);
        let real = export_manifest(&v).unwrap().0;
        let redacted = export_manifest(&ExportView { redacted: true, ..v }).unwrap().0;
        (real, redacted)
    };
    assert_eq!((real.records, real.bytes), (redacted.records, redacted.bytes));
    assert_ne!(real.sha256, redacted.sha256, "the redacted pass carries no secret");

    // A rename, a new pairing, a new bridge secret: each a new manifest, and
    // a session serving the old one refuses.
    let changes: [fn(&mut Board); 4] = [
        |b| b.tables[0][1].label.push('!'),
        |b| b.tables[1].push(slot(1, 9, "late")),
        |b| b.bridge = "ab".repeat(32), // pragma: allow-secret
        |b| b.labels[1] = "Renamed".into(),
    ];
    for change in changes {
        let mut c = board(&[3, 1]);
        change(&mut c);
        let masters = c.masters();
        let v = view(&c, &masters);
        assert_eq!(serve_export_chunk(&v, &SESSION, &real, 0), Err(ServeError::Changed));
    }
    b.unreadable = 2;
    let masters = b.masters();
    assert!(serve_export_chunk(&view(&b, &masters), &SESSION, &real, 0).is_ok());
}

#[test]
fn a_pairing_too_large_for_a_frame_is_refused_by_name_before_it_is_copied() {
    let mut b = board(&[2, 3]);
    b.tables[1][2].label = "x".repeat(MAX_RECORD);
    let masters = b.masters();
    let v = ExportView { redacted: true, ..view(&b, &masters) };
    assert_eq!(
        export_manifest(&v),
        Err(ExportStreamError::RecordTooLarge { master_slot: 1, slot_index: Some(2) })
    );
    assert_eq!(record_too_large_reason(1, Some(2)), "backup pairing too large: identity 1 slot 2");
    // A label of control bytes is six bytes each once escaped: refused on
    // its escaped floor, though its raw length would fit.
    let mut b = board(&[2, 3]);
    b.tables[0][1].label = "\u{1}".repeat(MAX_RECORD / 4);
    assert!(b.tables[0][1].label.len() < MAX_RECORD);
    let masters = b.masters();
    let v = ExportView { redacted: true, ..view(&b, &masters) };
    assert_eq!(
        export_manifest(&v),
        Err(ExportStreamError::RecordTooLarge { master_slot: 0, slot_index: Some(1) })
    );
    // Just under the frame still travels, alone.
    let mut b = board(&[2]);
    b.tables[0][1].label = "y".repeat(20_000);
    let masters = b.masters();
    let v = view(&b, &masters);
    let (manifest, largest) = export_manifest(&v).unwrap();
    assert!(largest > 20_000 && largest <= MAX_RECORD);
    let (stream, _) = walk(&v, usize::from(EXPORT_BUDGET));
    assert!(assemble_export(&stream, &manifest, STREAM_VERSION).is_ok());
}

#[test]
fn every_record_index_is_one_item_and_a_cursor_past_the_end_is_refused() {
    let b = board(&[2, 0, 1]);
    let masters = b.masters();
    let v = view(&b, &masters);
    let items: Vec<_> = (0..export_record_count(&v)).map(|n| export_item(&v, n).unwrap()).collect();
    use ExportItem::*;
    assert_eq!(items, [Header, Master(0), Slot(0, 0), Slot(0, 1), Master(1), Master(2), Slot(2, 0), Inventory]);
    assert_eq!(export_item(&v, items.len()), None);
    for from in [items.len() as u16, 300, END_OF_STREAM] {
        assert_eq!(encode_export_chunk(&v, &SESSION, from, 8_192, 4_096), Err(ExportStreamError::BadCursor));
    }
}

#[test]
fn frames_round_trip_and_refuse_other_versions_and_lengths() {
    let manifest = Manifest { records: 9, bytes: 1234, sha256: [3; 32] };
    let begin = ExportBegin { version: STREAM_VERSION, session: SESSION, manifest, budget: EXPORT_BUDGET };
    let wire = begin.encode();
    assert_eq!(wire.len(), 49);
    assert_eq!(ExportBegin::decode(&wire), Some(begin));
    let mut v2 = wire;
    v2[0] = STREAM_VERSION_PERSONAS;
    assert_eq!(ExportBegin::decode(&v2), Some(ExportBegin { version: STREAM_VERSION_PERSONAS, ..begin }));
    let mut v3 = wire;
    v3[0] = 3;
    assert_eq!(ExportBegin::decode(&v3), None);
    assert_eq!(ExportBegin::decode(&wire[..48]), None);

    let ib = encode_import_begin(&manifest);
    assert_eq!(ib.len(), 39);
    assert_eq!(decode_import_begin(&ib), Ok(ImportBegin::v1(manifest)));
    let mut bad = ib;
    bad[0] = 2;
    assert_eq!(decode_import_begin(&bad), Err(ImportRefusal::Malformed));
    assert_eq!(decode_import_begin(&ib[..38]), Err(ImportRefusal::Malformed));
    let zero = encode_import_begin(&Manifest { records: 0, ..manifest });
    assert_eq!(decode_import_begin(&zero), Err(ImportRefusal::Malformed));
    let short = encode_import_begin(&Manifest { records: 9, bytes: 26, ..manifest });
    assert_eq!(decode_import_begin(&short), Err(ImportRefusal::Malformed));

    assert_eq!(decode_chunk_request(&encode_chunk_request(&SESSION, 5)), Some((SESSION, 5)));
    assert_eq!(decode_chunk_request(&[0; 9]), None);
    assert_eq!(decode_import_ack(&encode_import_ack(&SESSION, 4, IMPORT_BUDGET)), Some((SESSION, 4, IMPORT_BUDGET)));
    let chunk = encode_import_chunk(&SESSION, 3, b"abc");
    assert_eq!(decode_import_chunk(&chunk), Some((SESSION, 3, &b"abc"[..])));
    assert_eq!(decode_commit(&SESSION), Some(SESSION));
    assert_eq!(decode_commit(&[0; 9]), None);
}

// ---- import ----

struct Plenty;
impl HeapRoom for Plenty {
    fn room_for(&self, _: usize) -> bool {
        true
    }
}

/// Room for the first `n` asks only.
struct Until(Cell<usize>);
impl HeapRoom for Until {
    fn room_for(&self, _: usize) -> bool {
        let left = self.0.get();
        self.0.set(left.saturating_sub(1));
        left > 0
    }
}

fn payload_of(b: &Board) -> BackupPayload {
    let masters = b.masters();
    let v = view(b, &masters);
    serde_json::from_str(&encode_export(&v, export_len(&v).unwrap()).unwrap()).unwrap()
}

/// Send a whole stream in `budget` chunks; the stager after the last.
fn send(stream: &[u8], manifest: Manifest, budget: usize, room: &dyn HeapRoom) -> Result<ImportStager, ImportRefusal> {
    let mut stager = ImportStager::begin(ImportBegin::v1(manifest), room)?;
    for (from, range) in chunk_ranges(stream, budget) {
        let n = records(&stream[range.clone()]).count() as u16;
        let next = stager.push_chunk(from, &stream[range], room)?;
        assert_eq!(next, from + n);
    }
    Ok(stager)
}

fn device(n: u8) -> Vec<(u8, [u8; 32])> {
    (0..n).map(|m| (m, master_key(m))).collect()
}

fn plan_tables(plan: &RestorePlan) -> Vec<(u8, Vec<ConnectSlot>)> {
    plan.restores.iter().map(|(m, table)| (*m, table.to_vec())).collect()
}

#[test]
fn a_streamed_import_stages_what_the_one_frame_import_does() {
    for per_master in [&[1][..], &[3, 0, 2], &[12, 12]] {
        let b = board(per_master);
        let payload = payload_of(&b);
        let (stream, manifest) = import_stream(&payload).unwrap();
        for budget in [1, 700, usize::from(IMPORT_BUDGET)] {
            let staged = send(&stream, manifest, budget, &Plenty).unwrap().finish().unwrap();
            assert_eq!(staged.inventory.entries, 3);
            assert_eq!(staged.inventory.unreadable_notes, 2);
            let streamed = plan_restore(staged, &device(per_master.len() as u8)).unwrap();
            let json = serde_json::to_vec(&payload).unwrap();
            let one = plan_restore(stage_one_frame_import(&json).unwrap(), &device(per_master.len() as u8)).unwrap();
            assert_eq!(streamed.restore_slots, one.restore_slots);
            assert_eq!(streamed.signing_stripped, one.signing_stripped);
            assert_eq!(*streamed.bridge_secret, *one.bridge_secret);
            assert_eq!(streamed.inventory, one.inventory);
            let (a, z) = (plan_tables(&streamed), plan_tables(&one));
            assert_eq!(a.len(), z.len());
            for ((sa, ta), (sz, tz)) in a.iter().zip(&z) {
                assert_eq!(sa, sz);
                assert!(tables_identical(ta, tz));
                assert!(ta.iter().all(|s| !s.signing_approved), "signing is stripped on the stream too");
            }
        }
    }
}

#[test]
fn a_staged_table_never_grows_past_its_reservation() {
    let b = board(&[7]);
    let (stream, manifest) = import_stream(&payload_of(&b)).unwrap();
    let staged = send(&stream, manifest, 512, &Plenty).unwrap().finish().unwrap();
    let table = &staged.masters[0].connection_slots;
    assert_eq!(table.capacity(), 7, "reserved once at the declared count");
}

#[test]
fn truncation_and_a_commit_before_the_last_record_change_nothing() {
    let b = board(&[3, 2]);
    let (stream, manifest) = import_stream(&payload_of(&b)).unwrap();
    let chunks = chunk_ranges(&stream, 400);
    assert!(chunks.len() > 2);
    for keep in 0..chunks.len() {
        let mut stager = ImportStager::begin(ImportBegin::v1(manifest), &Plenty).unwrap();
        for (from, range) in &chunks[..keep] {
            stager.push_chunk(*from, &stream[range.clone()], &Plenty).unwrap();
        }
        assert_eq!(stager.finish().err(), Some(ImportRefusal::TransferIncomplete), "commit after {keep} chunks");
    }
    // A chunk cut mid-record is malformed.
    let mut stager = ImportStager::begin(ImportBegin::v1(manifest), &Plenty).unwrap();
    let (from, range) = chunks[0].clone();
    assert_eq!(stager.push_chunk(from, &stream[range.start..range.end - 1], &Plenty), Err(ImportRefusal::Malformed));
}

#[test]
fn a_resent_or_early_chunk_is_answered_with_the_cursor_and_never_parsed_twice() {
    let b = board(&[4]);
    let (stream, manifest) = import_stream(&payload_of(&b)).unwrap();
    let chunks = chunk_ranges(&stream, 300);
    assert!(chunks.len() >= 3);
    let mut stager = ImportStager::begin(ImportBegin::v1(manifest), &Plenty).unwrap();
    // Ahead of the board: ignored.
    let (f2, r2) = chunks[2].clone();
    assert_eq!(stager.push_chunk(f2, &stream[r2], &Plenty), Ok(0));
    for (i, (from, range)) in chunks.iter().enumerate() {
        let next = stager.push_chunk(*from, &stream[range.clone()], &Plenty).unwrap();
        // The same chunk again (an ACK lost on the way back): the cursor,
        // and nothing hashed or staged twice.
        assert_eq!(stager.push_chunk(*from, &stream[range.clone()], &Plenty), Ok(next), "chunk {i}");
    }
    let staged = stager.finish().unwrap();
    assert_eq!(staged.masters[0].connection_slots.len(), 4);
}

#[test]
fn reordered_or_spliced_streams_are_refused_before_the_hold() {
    let a = board(&[3, 2]);
    let mut other = board(&[3, 2]);
    // A record in each half differs, so half of one and half of the other
    // is neither stream.
    other.tables[0][1].label = "spliced".into();
    other.tables[1][1].label = "spliced".into();
    let other_payload = payload_of(&other);
    let (sa, ma) = import_stream(&payload_of(&a)).unwrap();
    let (sb, mb) = import_stream(&other_payload).unwrap();
    assert_eq!((ma.records, ma.bytes), (mb.records, mb.bytes), "the same shape and size: only the digest differs");

    // The first half of one transfer and the second half of the other,
    // under either's manifest: the digest refuses it.
    let ca = chunk_ranges(&sa, 400);
    let cb = chunk_ranges(&sb, 400);
    for manifest in [ma, mb] {
        let mut stager = ImportStager::begin(ImportBegin::v1(manifest), &Plenty).unwrap();
        let mut result = Ok(0);
        for (i, (from, range)) in ca.iter().enumerate() {
            let (bytes, from) = if i < ca.len() / 2 {
                (&sa[range.clone()], *from)
            } else {
                let (fb, rb) = cb.iter().find(|(f, _)| *f == stager.next()).cloned().unwrap_or((*from, range.clone()));
                (&sb[rb], fb)
            };
            result = stager.push_chunk(from, bytes, &Plenty);
            if result.is_err() {
                break;
            }
        }
        match result {
            Err(code) => assert!(matches!(code, ImportRefusal::TransferIncomplete | ImportRefusal::Malformed)),
            Ok(_) => assert_eq!(stager.finish().err(), Some(ImportRefusal::TransferIncomplete)),
        }
    }

    // The same records declared under another digest.
    let wrong = Manifest { sha256: mb.sha256, ..ma };
    assert_eq!(send(&sa, wrong, 400, &Plenty).unwrap().finish().err(), Some(ImportRefusal::TransferIncomplete));

    // Records swapped within the stream (two pairings of one identity):
    // the same bytes in another order.
    let recs: Vec<(u8, &[u8])> = records(&sa).map(Result::unwrap).collect();
    let mut swapped = Vec::new();
    for (i, _) in recs.iter().enumerate() {
        let j = match i {
            2 => 3,
            3 => 2,
            _ => i,
        };
        push_record(&mut swapped, recs[j].0, recs[j].1);
    }
    assert_eq!(send(&swapped, ma, 400, &Plenty).unwrap().finish().err(), Some(ImportRefusal::TransferIncomplete));
}

#[test]
fn more_records_or_bytes_than_declared_are_refused_at_once() {
    let b = board(&[3]);
    let (stream, manifest) = import_stream(&payload_of(&b)).unwrap();
    let fewer = Manifest { records: manifest.records - 1, ..manifest };
    assert_eq!(send(&stream, fewer, 10_000, &Plenty).err(), Some(ImportRefusal::TransferIncomplete));
    let smaller = Manifest { bytes: manifest.bytes - 1, ..manifest };
    assert_eq!(send(&stream, smaller, 10_000, &Plenty).err(), Some(ImportRefusal::TransferIncomplete));
    // The stream, then a record more.
    let mut longer = stream.clone();
    push_record(&mut longer, TAG_SLOT, b"{}");
    assert_eq!(send(&longer, manifest, 10_000, &Plenty).err(), Some(ImportRefusal::TransferIncomplete));
}

fn stream_of(records_in: &[(u8, String)]) -> (Vec<u8>, Manifest) {
    let mut out = Vec::new();
    for (tag, body) in records_in {
        push_record(&mut out, *tag, body.as_bytes());
    }
    let manifest =
        Manifest { records: records_in.len() as u16, bytes: out.len() as u32, sha256: Sha256::digest(&out).into() };
    (out, manifest)
}

fn header(masters: usize) -> (u8, String) {
    (TAG_HEADER, format!(r#"{{"v":1,"bridge_secret":"","masters":{masters}}}"#))
}

fn master(m: u8, slots: usize) -> (u8, String) {
    (TAG_MASTER, format!(r#"{{"slot":{m},"pubkey":"{}","slots":{slots}}}"#, hex_encode(&master_key(m))))
}

fn slot_record(m: u8, i: u8) -> (u8, String) {
    (TAG_SLOT, serde_json::to_string(&slot(m, i, "a")).unwrap())
}

fn outcome(recs: &[(u8, String)]) -> Result<StagedImport, ImportRefusal> {
    let (stream, manifest) = stream_of(recs);
    send(&stream, manifest, 10_000, &Plenty)?.finish()
}

#[test]
fn records_out_of_place_unknown_or_reserved_are_malformed() {
    let ok = [header(1), master(0, 1), slot_record(0, 0)];
    assert!(outcome(&ok).is_ok());
    let inv = (TAG_INVENTORY, "[]".to_string());
    let cases: Vec<Vec<(u8, String)>> = vec![
        vec![master(0, 0)],                                         // no header
        vec![header(1), header(1), master(0, 0)],                   // two headers
        vec![header(1), slot_record(0, 0)],                         // a slot before its master
        vec![header(1), master(0, 1), master(0, 0)],                // a master mid-table
        vec![header(1), master(0, 1), inv.clone()],                 // the inventory mid-table
        vec![header(1), master(0, 0), inv.clone(), inv.clone()],    // after the inventory
        vec![header(1), master(0, 0), master(1, 0)],                // more identities than declared
        vec![header(2), master(0, 0)],                              // fewer: incomplete
        vec![header(1), master(0, 2), slot_record(0, 0)],           // fewer slots than declared
        vec![header(1), master(0, 0), (b'X', "{}".into())],         // unknown tag
        vec![header(1), master(0, 0), (TAG_PERSONA, "[]".into())], // version 2 only
        vec![(TAG_HEADER, r#"{"v":2,"bridge_secret":"","masters":0}"#.into())],
        vec![(TAG_HEADER, "not json".into())],
        vec![header(1), (TAG_MASTER, r#"{"slot":0}"#.into())],
        vec![header(1), master(0, 1), (TAG_SLOT, r#"{"slot_index":0}"#.into())],
        vec![(TAG_HEADER, r#"{"v":1,"bridge_secret":"","masters":9}"#.into())], // more masters than records
    ];
    for case in cases {
        assert_eq!(outcome(&case).err(), Some(ImportRefusal::Malformed), "{case:?}");
    }
}

#[test]
fn a_table_past_the_cap_and_an_invalid_pairing_are_refused_with_todays_codes() {
    assert_eq!(outcome(&[header(1), master(0, 33)]).err(), Some(ImportRefusal::TooManySlots));
    // 32 is the cap, not past it: accepted, and then incomplete.
    assert_eq!(outcome(&[header(1), master(0, 32)]).err(), Some(ImportRefusal::Malformed));
    let mut bad = slot(0, 0, "bad");
    bad.allowed_methods = vec!["not_a_method".to_string()].into();
    let bad = (TAG_SLOT, serde_json::to_string(&bad).unwrap());
    assert_eq!(outcome(&[header(1), master(0, 1), bad]).err(), Some(ImportRefusal::InvalidSlot));
}

#[test]
fn the_shared_checks_refuse_in_todays_order() {
    // Nothing to restore: no pairings and no bridge secret.
    let staged = outcome(&[header(1), master(0, 0)]).unwrap();
    assert_eq!(plan_restore(staged, &device(1)).err(), Some(ImportRefusal::NothingToRestore));
    // The same identity twice.
    let staged = outcome(&[header(2), master(0, 1), slot_record(0, 0), master(0, 1), slot_record(0, 1)]).unwrap();
    assert_eq!(plan_restore(staged, &device(1)).err(), Some(ImportRefusal::DuplicateIdentity));
    // No identity on this board, though there are pairings (unmatched ones
    // count towards that, as they always did).
    let staged = outcome(&[header(1), master(5, 1), slot_record(5, 0)]).unwrap();
    assert_eq!(plan_restore(staged, &device(1)).err(), Some(ImportRefusal::NoMatchingIdentity));
    // An unmatched identity beside a matched one is validated, then dropped.
    let staged = outcome(&[header(2), master(5, 1), slot_record(5, 0), master(0, 1), slot_record(0, 0)]).unwrap();
    let plan = plan_restore(staged, &device(1)).unwrap();
    assert_eq!(plan.restores.len(), 1);
    assert_eq!(plan.restores[0].0, 0);
    assert_eq!(plan.restore_slots, 1);

    // The one-frame path refuses in the order it always did.
    let json = |masters: &str, bridge: &str| {
        format!(r#"{{"created_at":0,"device_id":"","bridge_secret":"{bridge}","masters":[{masters}]}}"#).into_bytes()
    };
    assert_eq!(stage_one_frame_import(b"nope").err(), Some(ImportRefusal::Malformed));
    let empty_master = format!(r#"{{"slot":0,"label":"a","mode":1,"pubkey":"{}","connection_slots":[]}}"#, hex_encode(&master_key(0)));
    assert_eq!(stage_one_frame_import(&json(&empty_master, "")).err(), Some(ImportRefusal::NothingToRestore));
    let too_many: Vec<String> = (0..33).map(|i| serde_json::to_string(&slot(0, i % 32, "x")).unwrap()).collect();
    let big = format!(
        r#"{{"slot":0,"label":"a","mode":1,"pubkey":"{}","connection_slots":[{}]}}"#,
        hex_encode(&master_key(0)),
        too_many.join(",")
    );
    assert_eq!(stage_one_frame_import(&json(&big, "")).err(), Some(ImportRefusal::TooManySlots));
}

#[test]
fn the_card_is_asked_for_exactly_when_the_restore_changes_something() {
    // `replaces`: the engine's answer for a device identity, true when its
    // table holds pairings or could not be read (quarantined).
    let nothing = |_: u8| false;
    let everything = |_: u8| true;
    // Pairings to write: the restore card.
    let plan = plan_restore(outcome(&[header(1), master(0, 1), slot_record(0, 0)]).unwrap(), &device(1)).unwrap();
    assert_eq!(plan.prompt(nothing).as_deref(), Some("Restore 1 slots?\nRenew app consent"));
    // A matched identity with no pairings in the backup is emptied when the
    // board's table holds pairings or is quarantined: a card that says so.
    let staged = |bridge: &str| {
        outcome(&[
            (TAG_HEADER, format!(r#"{{"v":1,"bridge_secret":"{bridge}","masters":1}}"#)),
            master(0, 0),
        ])
        .unwrap()
    };
    let plan = plan_restore(staged(&"ab".repeat(32)), &device(1)).unwrap(); // pragma: allow-secret
    assert_eq!(plan.restores.len(), 1);
    assert!(plan.restores[0].1.is_empty());
    assert_eq!(plan.emptied(everything), 1);
    assert_eq!(plan.prompt(everything).as_deref(), Some("Empty 1 identity?\nbackup holds no slots"));
    // Only a bridge secret, and an empty, readable table: no restore card
    // (the secret has its own), and the caller writes no table.
    assert_eq!(plan.emptied(nothing), 0);
    assert_eq!(plan.prompt(nothing), None);
    // Pairings for one identity, none for another that holds some: both.
    let plan =
        plan_restore(outcome(&[header(2), master(0, 1), slot_record(0, 0), master(1, 0)]).unwrap(), &device(2)).unwrap();
    assert_eq!(plan.prompt(|m| m == 1).as_deref(), Some("Restore 1 slots?\nand empty 1 identity"));
    assert_eq!(plan.prompt(everything).as_deref(), Some("Restore 1 slots?\nand empty 1 identity"));
    // Identity 0 gets pairings: replaced, not emptied.
    assert_eq!(plan.prompt(|m| m == 0).as_deref(), Some("Restore 1 slots?\nRenew app consent"));
    // The words, plural and at their widest (ui-preview checks the fit).
    assert_eq!(restore_card(0, 0, 0), None);
    assert_eq!(restore_card(256, 8, 0).as_deref(), Some("Restore 256 slots?\nand empty 8 identities"));
    assert_eq!(restore_card(0, 8, 0).as_deref(), Some("Empty 8 identities?\nbackup holds no slots"));
}

/// The review's trigger, on both paths: identity 0 quarantined, a backup of
/// `{"bridge_secret":"x"}` and identity 0 with no pairings. A secret that
/// does not decode is no secret, so there is nothing to restore; with one
/// that does, the quarantined identity is emptied under its card.
#[test]
fn a_quarantined_identity_raises_the_card_and_a_secret_that_does_not_decode_is_none() {
    let quarantined = |m: u8| m == 0;
    let key0 = hex_encode(&master_key(0));
    let one_frame = |bridge: &str, slots: &str| {
        format!(
            r#"{{"created_at":0,"device_id":"","bridge_secret":"{bridge}","masters":[{{"slot":0,"label":"","mode":1,"pubkey":"{key0}","connection_slots":[{slots}]}}]}}"#
        )
    };
    let streamed = |bridge: &str, slots: usize| {
        let mut recs = vec![(TAG_HEADER, format!(r#"{{"v":1,"bridge_secret":"{bridge}","masters":1}}"#)), master(0, slots)];
        recs.extend((0..slots).map(|i| slot_record(0, i as u8)));
        outcome(&recs)
    };
    let good = "ab".repeat(32); // pragma: allow-secret
    let short = "ab".repeat(31); // pragma: allow-secret
    let long = "ab".repeat(33); // pragma: allow-secret
    let not_hex = "zz".repeat(32);
    for bad in ["x", short.as_str(), long.as_str(), not_hex.as_str()] {
        let refused = Some(ImportRefusal::NothingToRestore);
        assert_eq!(streamed(bad, 0).and_then(|s| plan_restore(s, &device(1))).err(), refused, "{bad}");
        assert_eq!(stage_one_frame_import(one_frame(bad, "").as_bytes()).err(), refused, "{bad}");
        // With pairings the restore goes ahead as before, without the secret.
        let plan = plan_restore(streamed(bad, 1).unwrap(), &device(1)).unwrap();
        assert!(plan.bridge_secret.is_empty());
        assert_eq!(plan.restore_slots, 1);
    }
    let streamed_plan = plan_restore(streamed(&good, 0).unwrap(), &device(1)).unwrap();
    let one_frame_plan =
        plan_restore(stage_one_frame_import(one_frame(&good, "").as_bytes()).unwrap(), &device(1)).unwrap();
    for plan in [streamed_plan, one_frame_plan] {
        assert_eq!(plan.bridge_secret.as_str(), good);
        assert_eq!(plan.prompt(quarantined).as_deref(), Some("Empty 1 identity?\nbackup holds no slots"));
        assert_eq!(crate::backup::bridge_secret_bytes(&plan.bridge_secret).map(|b| *b), Some([0xab; 32]));
    }
}

/// The board's heap check has a largest block as well as a total: a record
/// whose parse needs a block the heap cannot give is refused low memory
/// before it is parsed, and a header naming more identities than a file is
/// read with is malformed, as the one-frame file is.
#[test]
fn a_record_needs_its_block_and_a_header_its_identity_cap() {
    struct NoBlock;
    impl HeapRoom for NoBlock {
        fn room_for(&self, _: usize) -> bool {
            true
        }
        fn block_for(&self, bytes: usize) -> bool {
            bytes < 4_000
        }
    }
    let (stream, manifest) = stream_of(&[header(1), master(0, 1), slot_record(0, 0)]);
    assert!(send(&stream, manifest, 10_000, &NoBlock).is_ok());
    let json = serde_json::to_string(&slot(0, 0, "a")).unwrap();
    let long = (TAG_SLOT, json.replacen(r#""label":"a""#, &format!(r#""label":"{}""#, "a".repeat(3_000)), 1));
    let (stream, manifest) = stream_of(&[header(1), master(0, 1), long]);
    assert_eq!(send(&stream, manifest, 10_000, &NoBlock).err(), Some(ImportRefusal::LowMemory));

    let cap = crate::backup::MAX_BACKUP_IDENTITIES;
    let mut recs = vec![header(cap)];
    recs.extend((0..cap).map(|m| master(m as u8, 0)));
    let (stream, manifest) = stream_of(&recs);
    assert!(send(&stream, manifest, 100_000, &Plenty).is_ok());
    let mut recs = vec![header(cap + 1)];
    recs.extend((0..=cap).map(|m| master(m as u8, 0)));
    let (stream, manifest) = stream_of(&recs);
    assert_eq!(send(&stream, manifest, 100_000, &Plenty).err(), Some(ImportRefusal::Malformed));
}

/// A one-frame file's lists are read to their caps: an identity past a
/// board's table is still code 3 (its pairings all read, so one that does
/// not parse is code 1 as before), and a file past four times a board's
/// identities is code 1.
#[test]
fn a_one_frame_file_is_read_to_its_caps_with_todays_codes() {
    let key = hex_encode(&master_key(0));
    let file = |slots: &[String]| {
        format!(
            r#"{{"created_at":0,"device_id":"","bridge_secret":"","masters":[{{"slot":0,"label":"","mode":1,"pubkey":"{key}","connection_slots":[{}]}}]}}"#,
            slots.join(",")
        )
    };
    let slots: Vec<String> = (0..40u8).map(|i| serde_json::to_string(&slot(0, i % 32, "a")).unwrap()).collect();
    assert_eq!(stage_one_frame_import(file(&slots[..33]).as_bytes()).err(), Some(ImportRefusal::TooManySlots));
    assert_eq!(stage_one_frame_import(file(&slots).as_bytes()).err(), Some(ImportRefusal::TooManySlots));
    let mut broken = slots.clone();
    broken[38] = "{}".to_string();
    assert_eq!(stage_one_frame_import(file(&broken).as_bytes()).err(), Some(ImportRefusal::Malformed));
    assert!(stage_one_frame_import(file(&slots[..1]).as_bytes()).is_ok());

    let masters = |n: usize| {
        let m = r#"{"slot":0,"label":"","mode":0,"pubkey":"","connection_slots":[]}"#;
        format!(r#"{{"created_at":0,"device_id":"","bridge_secret":"","masters":[{}]}}"#, vec![m; n].join(","))
    };
    let cap = crate::backup::MAX_BACKUP_IDENTITIES;
    assert_eq!(stage_one_frame_import(masters(cap).as_bytes()).err(), Some(ImportRefusal::NothingToRestore));
    assert_eq!(stage_one_frame_import(masters(cap + 1).as_bytes()).err(), Some(ImportRefusal::Malformed));
}

#[test]
fn an_inventory_record_is_read_leniently_and_dropped() {
    for hostile in ["42", "null", "\"x\"", "{\"a\":1}", "[1,2]", "[[[[1]]]]"] {
        let staged = outcome(&[header(1), master(0, 1), slot_record(0, 0), (TAG_INVENTORY, hostile.to_string())]).unwrap();
        assert_eq!(staged.inventory.entries, 0, "{hostile}");
        assert_eq!(staged.masters[0].connection_slots.len(), 1);
    }
    let entries = serde_json::to_string(&inventory(4)).unwrap();
    let staged = outcome(&[header(1), master(0, 0), (TAG_INVENTORY, entries)]).unwrap();
    assert_eq!(staged.inventory.entries, 4);
    // A field given twice counts as its last value, as the reader before
    // this one (through `serde_json::Value`) kept it.
    let entry = serde_json::to_string(&inventory(1)[0]).unwrap();
    let twice = entry.replacen('{', r#"{"state":"wibble","amount_msat":"x","#, 1);
    let staged = outcome(&[header(1), master(0, 0), (TAG_INVENTORY, format!("[{twice}]"))]).unwrap();
    assert_eq!((staged.inventory.entries, staged.inventory.malformed, staged.inventory.unreadable_field), (1, 0, false));
    // And of the wrong type, last, it is unreadable.
    let wrong = entry.replacen('}', r#","amount_msat":"x"}"#, 1);
    let staged = outcome(&[header(1), master(0, 0), (TAG_INVENTORY, format!("[{wrong}]"))]).unwrap();
    assert!(staged.inventory.unreadable_field);
    // The header's count is read as the one-frame field is: garbage is 0.
    for (count, want) in [("3", 3), ("\"four\"", 0), ("-1", 0), ("4294967296", 0)] {
        let h = (TAG_HEADER, format!(r#"{{"v":1,"bridge_secret":"","masters":1,"note_inventory_unreadable":{count}}}"#));
        let staged = outcome(&[h, master(0, 1), slot_record(0, 0)]).unwrap();
        assert_eq!(staged.inventory.unreadable_notes, want, "{count}");
    }
}

#[test]
fn running_short_of_heap_anywhere_is_low_memory_and_leaves_nothing() {
    let b = board(&[2, 2]);
    let (stream, manifest) = import_stream(&payload_of(&b)).unwrap();
    // How many times a whole transfer asks.
    struct Count(Cell<usize>);
    impl HeapRoom for Count {
        fn room_for(&self, _: usize) -> bool {
            self.0.set(self.0.get() + 1);
            true
        }
    }
    let count = Count(Cell::new(0));
    send(&stream, manifest, 600, &count).unwrap().finish().unwrap();
    let asks = count.0.get();
    assert!(asks > 6);
    for allowed in 0..asks {
        let result = send(&stream, manifest, 600, &Until(Cell::new(allowed))).and_then(ImportStager::finish);
        assert_eq!(result.err(), Some(ImportRefusal::LowMemory), "room for {allowed} of {asks} asks");
    }
    // BEGIN asks for about half the declared bytes plus the reserve.
    assert_eq!(import_admission_bytes(40_000), 20_000 + IMPORT_ADMISSION_RESERVE);
}

#[test]
fn the_import_host_stream_carries_every_identity_and_an_inventory_when_given() {
    let b = board(&[2, 1]);
    let payload = payload_of(&b);
    let (stream, manifest) = import_stream(&payload).unwrap();
    assert_eq!(usize::from(manifest.records), 1 + 2 + 2 + 1 + 1);
    let tags: Vec<u8> = records(&stream).map(|r| r.unwrap().0).collect();
    assert_eq!(tags, b"HMSSMSI");
    let mut without = payload.clone();
    without.note_inventory = None;
    let (stream, _) = import_stream(&without).unwrap();
    assert_eq!(records(&stream).map(|r| r.unwrap().0).collect::<Vec<_>>(), b"HMSSMS");
}

#[test]
fn chunk_ranges_hold_whole_records_within_the_budget() {
    let b = board(&[5, 5]);
    let (stream, _) = import_stream(&payload_of(&b)).unwrap();
    for budget in [1, 200, 1_000, 3_072, 100_000] {
        let chunks = chunk_ranges(&stream, budget);
        let mut at = 0;
        let mut next = 0u16;
        for (from, range) in &chunks {
            assert_eq!(range.start, at);
            assert_eq!(*from, next);
            let n = records(&stream[range.clone()]).map(Result::unwrap).count();
            assert!(range.len() <= budget || n == 1);
            at = range.end;
            next += n as u16;
        }
        assert_eq!(at, stream.len());
    }
}

// ---- sessions ----

fn begin_payload(manifest: &Manifest) -> Vec<u8> {
    encode_import_begin(manifest).to_vec()
}

#[test]
fn a_session_serves_only_its_own_id_and_ends_on_a_new_request_or_idle() {
    let b = board(&[2]);
    let masters = b.masters();
    let v = view(&b, &masters);
    let (manifest, _) = export_manifest(&v).unwrap();
    let mut s: StreamSessions<u32> = StreamSessions::new();
    s.start_export(SESSION, manifest, 42, 1_000);
    // Another id: unknown, and the session is untouched.
    assert!(matches!(s.chunk_request(&encode_chunk_request(&[8; 8], 0)), ChunkAsk::Unknown));
    match s.chunk_request(&encode_chunk_request(&SESSION, 0)) {
        ChunkAsk::Serve { from: 0, session, manifest: m, data } => {
            assert_eq!((session, m, *data), (SESSION, manifest, 42));
        }
        _ => panic!("served"),
    }
    s.served(0, 1_200);
    // Idle for under 30 s from the last chunk served: still open.
    assert!(!s.expire(1_200 + SESSION_IDLE_MS - 1));
    assert!(s.expire(1_200 + SESSION_IDLE_MS));
    assert!(matches!(s.chunk_request(&encode_chunk_request(&SESSION, 0)), ChunkAsk::Unknown));

    // A stale export session after a new export request: the old id is gone.
    s.start_export(SESSION, manifest, 1, 0);
    s.end();
    s.start_export([9; 8], manifest, 2, 0);
    assert!(matches!(s.chunk_request(&encode_chunk_request(&SESSION, 0)), ChunkAsk::Unknown));
    // The end of the stream hands the data back and ends the session.
    assert!(matches!(s.chunk_request(&encode_chunk_request(&[9; 8], END_OF_STREAM)), ChunkAsk::End(2)));
    assert!(s.is_idle());

    // An import BEGIN replaces an export.
    s.start_export(SESSION, manifest, 3, 0);
    let (stream, im) = import_stream(&payload_of(&b)).unwrap();
    assert!(matches!(s.begin_import(&begin_payload(&im), [5; 8], &Plenty, 0), ImportReply::Ack(_)));
    assert!(matches!(s.chunk_request(&encode_chunk_request(&SESSION, 0)), ChunkAsk::Unknown));
    assert!(s.import_open());
    let _ = stream;
}

#[test]
fn an_import_session_binds_its_chunks_and_commits_once() {
    let b = board(&[3]);
    let (stream, manifest) = import_stream(&payload_of(&b)).unwrap();
    let mut s: StreamSessions<()> = StreamSessions::new();
    let ImportReply::Ack(ack) = s.begin_import(&begin_payload(&manifest), [1; 8], &Plenty, 0) else { panic!() };
    assert_eq!(decode_import_ack(&ack), Some(([1; 8], 0, IMPORT_BUDGET)));
    let chunks = chunk_ranges(&stream, usize::from(IMPORT_BUDGET));
    for (from, range) in &chunks {
        // A chunk of the same records under another session id (a second
        // transfer, a replay): unknown, and this session is untouched.
        assert_eq!(s.import_chunk(&encode_import_chunk(&[2; 8], *from, &stream[range.clone()]), &Plenty, 1), ImportReply::Unknown);
        assert!(matches!(s.import_chunk(&encode_import_chunk(&[1; 8], *from, &stream[range.clone()]), &Plenty, 1), ImportReply::Ack(_)));
    }
    assert!(matches!(s.commit(&[2; 8]), CommitReply::Unknown));
    assert!(matches!(s.commit(&[1; 8]), CommitReply::Staged(_)));
    // Twice: the session is gone.
    assert!(matches!(s.commit(&[1; 8]), CommitReply::Unknown));
    assert!(s.is_idle());

    // A refused chunk ends the session; a later chunk is unknown.
    let ImportReply::Ack(_) = s.begin_import(&begin_payload(&manifest), [3; 8], &Plenty, 0) else { panic!() };
    let mut junk = Vec::new();
    push_record(&mut junk, b'X', b"{}");
    assert_eq!(s.import_chunk(&encode_import_chunk(&[3; 8], 0, &junk), &Plenty, 1), ImportReply::Refused(ImportRefusal::Malformed));
    assert!(s.is_idle());
    // A BEGIN the heap cannot take is refused and opens nothing.
    assert_eq!(s.begin_import(&begin_payload(&manifest), [4; 8], &Until(Cell::new(0)), 0), ImportReply::Refused(ImportRefusal::LowMemory));
    assert!(s.is_idle());
    // An incomplete transfer committed: refused, session over.
    let ImportReply::Ack(_) = s.begin_import(&begin_payload(&manifest), [6; 8], &Plenty, 0) else { panic!() };
    assert!(matches!(s.commit(&[6; 8]), CommitReply::Refused(ImportRefusal::TransferIncomplete)));
    assert!(s.is_idle());
}

#[test]
fn only_progress_keeps_a_session_open_and_nothing_keeps_it_past_its_cap() {
    let b = board(&[6]);
    let (stream, manifest) = import_stream(&payload_of(&b)).unwrap();
    let chunks = chunk_ranges(&stream, 400);
    assert!(chunks.len() >= 3);
    let id = [1; 8];
    let chunk = |i: usize| encode_import_chunk(&id, chunks[i].0, &stream[chunks[i].1.clone()]);
    let mut s: StreamSessions<()> = StreamSessions::new();

    // A chunk sent from anywhere but the cursor, an empty one, or another
    // session's: answered, and none of them progress.
    let _ = s.begin_import(&begin_payload(&manifest), id, &Plenty, 0);
    let t = SESSION_IDLE_MS - 1;
    assert_eq!(s.import_chunk(&encode_import_chunk(&id, 5, &[]), &Plenty, t), ImportReply::Ack(encode_import_ack(&id, 0, IMPORT_BUDGET)));
    assert!(matches!(s.import_chunk(&encode_import_chunk(&id, 0, &[]), &Plenty, t), ImportReply::Ack(_)));
    assert_eq!(s.import_chunk(&encode_import_chunk(&[2; 8], 0, &[]), &Plenty, t), ImportReply::Unknown);
    assert!(!s.commit_deferred(&[2; 8], t));
    assert!(s.expire(SESSION_IDLE_MS));

    // A chunk that moves the cursor is progress; the same chunk again is not.
    let _ = s.begin_import(&begin_payload(&manifest), id, &Plenty, 0);
    assert!(matches!(s.import_chunk(&chunk(0), &Plenty, 20_000), ImportReply::Ack(_)));
    assert!(matches!(s.import_chunk(&chunk(0), &Plenty, 45_000), ImportReply::Ack(_)));
    assert!(!s.expire(20_000 + SESSION_IDLE_MS - 1));
    assert!(s.expire(20_000 + SESSION_IDLE_MS));

    // A COMMIT refused under a relay card keeps the staging, though no
    // longer than the cap from BEGIN.
    let _ = s.begin_import(&begin_payload(&manifest), id, &Plenty, 0);
    let mut t = 0;
    while t + 20_000 < SESSION_MAX_MS {
        t += 20_000;
        assert!(s.commit_deferred(&id, t));
        assert!(!s.expire(t), "{t}");
    }
    assert!(!s.expire(SESSION_MAX_MS - 1));
    assert!(s.expire(SESSION_MAX_MS));
    assert!(!s.commit_deferred(&id, SESSION_MAX_MS));

    // Export: a chunk served is progress only when it starts further on.
    let (em, _) = export_manifest(&view(&b, &b.masters())).unwrap();
    s.start_export(SESSION, em, (), 0);
    s.served(0, 10_000);
    s.served(0, 25_000);
    assert!(!s.expire(10_000 + SESSION_IDLE_MS - 1));
    assert!(s.expire(10_000 + SESSION_IDLE_MS));
    s.start_export(SESSION, em, (), 0);
    let mut t = 0;
    for from in 0u16.. {
        t += 20_000;
        if t >= SESSION_MAX_MS {
            break;
        }
        s.served(from, t);
        assert!(!s.expire(t));
    }
    assert!(s.expire(SESSION_MAX_MS));
    let _ = (stream, chunks);
}

/// The bench driver's library (`scripts/lib/backup-stream.mjs`) is tested
/// against this codec's own bytes (`common/tests/fixtures/backup-stream.json`,
/// beside the other fixtures the Node bench library reads): an export stream
/// walked in small chunks, its manifest and the v1 payload it rebuilds to,
/// and the import stream and chunks a host sends for that payload. Regenerate with
/// `HEARTWOOD_WRITE_FIXTURES=1` after a deliberate wire change.
#[test]
fn the_script_fixture_is_this_codecs_output() {
    const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/backup-stream.json");
    const BUDGET: usize = 600;
    let b = board(&[3, 1]);
    let masters = b.masters();
    let v = view(&b, &masters);
    let (manifest, largest) = export_manifest(&v).unwrap();
    let mut chunks = Vec::new();
    let mut from = 0u16;
    while from != END_OF_STREAM {
        let chunk = encode_export_chunk(&v, &SESSION, from, BUDGET, largest).unwrap();
        from = decode_export_chunk(&chunk).unwrap().2;
        chunks.push(hex_encode(&chunk));
    }
    let begin = ExportBegin { version: STREAM_VERSION, session: SESSION, manifest, budget: BUDGET as u16 };
    let payload = payload_of(&b);
    let (import, import_manifest) = import_stream(&payload).unwrap();
    let import_chunks: Vec<serde_json::Value> = chunk_ranges(&import, usize::from(IMPORT_BUDGET))
        .into_iter()
        .map(|(from, range)| serde_json::json!({ "from": from, "payload": hex_encode(&encode_import_chunk(&SESSION, from, &import[range])) }))
        .collect();
    let manifest_json = |m: &Manifest| serde_json::json!({ "records": m.records, "bytes": m.bytes, "sha256": hex_encode(&m.sha256) });
    let fixture = serde_json::json!({
        "note": "Generated by common/src/backup_stream_tests.rs; dummy keys only.",
        "export": {
            "begin": hex_encode(&begin.encode()),
            "manifest": manifest_json(&manifest),
            "chunks": chunks,
            // As a string, so the fields keep the order the firmware writes.
            "payload_json": serde_json::to_string(&payload).unwrap(),
        },
        "import": {
            "begin": hex_encode(&encode_import_begin(&import_manifest)),
            "manifest": manifest_json(&import_manifest),
            "stream": hex_encode(&import),
            "chunks": import_chunks,
            "ack": hex_encode(&encode_import_ack(&SESSION, 2, IMPORT_BUDGET)),
        },
    });
    let text = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    if std::env::var_os("HEARTWOOD_WRITE_FIXTURES").is_some() {
        std::fs::write(PATH, &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(PATH).expect("common/tests/fixtures/backup-stream.json");
    assert_eq!(on_disk, text, "the script fixture is stale: regenerate it with HEARTWOOD_WRITE_FIXTURES=1");
}

// ---- stream version 2: the persona registry ----

/// A test master's stored secret (tree mode): what its personas derive from.
fn secret_of(m: u8) -> [u8; 32] {
    [m.wrapping_add(0x31); 32] // pragma: allow-secret
}

/// A registry entry as the board would hold it: derived for real.
fn persona(m: u8, purpose: &str, index: u32, name: Option<&str>) -> (String, u32, Option<String>, [u8; 32]) {
    let root = crate::derive::persona_root(&secret_of(m), true).unwrap();
    let id = crate::derive::derive(&root, purpose, index).unwrap();
    assert_eq!(id.index, index);
    (purpose.to_string(), index, name.map(str::to_string), id.public_key)
}

type Registry = Vec<Vec<(String, u32, Option<String>, [u8; 32])>>;

fn registry(per_master: &[u8]) -> Registry {
    per_master
        .iter()
        .enumerate()
        .map(|(m, &n)| {
            (0..n)
                .map(|i| {
                    let name = format!("p{i}");
                    persona(m as u8, &format!("nostr:persona:{name}"), 0, (i % 2 == 0).then_some(name.as_str()))
                })
                .collect()
        })
        .collect()
}

fn export_personas(r: &Registry) -> Vec<Vec<crate::backup::ExportPersona<'_>>> {
    r.iter()
        .map(|list| {
            list.iter()
                .map(|(purpose, index, name, pubkey)| crate::backup::ExportPersona {
                    purpose,
                    index: *index,
                    name: name.as_deref(),
                    pubkey: *pubkey,
                })
                .collect()
        })
        .collect()
}

impl Board {
    fn masters_v2<'a>(&'a self, personas: &'a [Vec<crate::backup::ExportPersona<'a>>]) -> Vec<ExportMaster<'a>> {
        let mut masters = self.masters();
        for (m, master) in masters.iter_mut().enumerate() {
            master.personas = personas.get(m).map_or(&[], Vec::as_slice);
        }
        masters
    }
}

fn view_v2<'a>(b: &'a Board, masters: &'a [ExportMaster<'a>], unreadable: u32) -> ExportView<'a> {
    ExportView { stream_version: STREAM_VERSION_PERSONAS, personas_unreadable: unreadable, ..view(b, masters) }
}

fn derives(slot: u8, p: &StagedPersona) -> bool {
    let root = crate::derive::persona_root(&secret_of(slot), true).unwrap();
    crate::derive::derives_to(&root, &p.purpose, p.index, &p.pubkey)
}

/// Send a version 2 stream with BEGIN's persona count.
fn send_v2(stream: &[u8], manifest: Manifest, personas: u16, room: &dyn HeapRoom) -> Result<ImportStager, ImportRefusal> {
    let begin = decode_import_begin(&encode_import_begin_v2(&manifest, personas))?;
    let mut stager = ImportStager::begin(begin, room)?;
    for (from, range) in chunk_ranges(stream, 600) {
        stager.push_chunk(from, &stream[range], room)?;
    }
    Ok(stager)
}

#[test]
fn a_version_2_export_carries_the_registry_and_version_1_is_unchanged() {
    let b = board(&[2, 0, 1]);
    let r = registry(&[3, 1, 0]);
    let ps = export_personas(&r);
    let masters = b.masters_v2(&ps);
    // Version 1 of the same board writes no persona: the very bytes it wrote
    // before personas existed.
    let plain = b.masters();
    let v1_with = view(&b, &masters);
    let v1_without = view(&b, &plain);
    assert_eq!(export_manifest(&v1_with).unwrap(), export_manifest(&v1_without).unwrap());
    assert_eq!(walk(&v1_with, 600).0, walk(&v1_without, 600).0);
    assert!(!records(&walk(&v1_with, 600).0).any(|r| r.unwrap().0 == TAG_PERSONA));
    // The one-frame JSON ignores the stream version altogether.
    let v2 = view_v2(&b, &masters, 5);
    assert_eq!(encode_export(&v2, export_len(&v2).unwrap()).unwrap(), encode_export(&v1_without, export_len(&v1_without).unwrap()).unwrap());

    use ExportItem::*;
    let items: Vec<_> = (0..export_record_count(&v2)).map(|n| export_item(&v2, n).unwrap()).collect();
    assert_eq!(
        items,
        [
            Header, Master(0), Persona(0, 0), Persona(0, 1), Persona(0, 2), Slot(0, 0), Slot(0, 1),
            Master(1), Persona(1, 0), Master(2), Slot(2, 0), Inventory
        ]
    );
    let (manifest, _) = export_manifest(&v2).unwrap();
    for budget in [1, 600, usize::from(EXPORT_BUDGET)] {
        let (stream, _) = walk(&v2, budget);
        // BEGIN's version decides: read as version 1 the header is wrong.
        assert_eq!(assemble_export(&stream, &manifest, STREAM_VERSION).err(), Some(StreamFormatError::Malformed("header version")));
        let rebuilt = assemble_export(&stream, &manifest, STREAM_VERSION_PERSONAS).unwrap();
        assert_eq!(rebuilt.persona_registry_unreadable, 5);
        for (m, master) in rebuilt.masters.iter().enumerate() {
            let want: Vec<crate::backup::BackupPersona> = r[m]
                .iter()
                .map(|(purpose, index, name, pubkey)| crate::backup::BackupPersona {
                    purpose: purpose.clone(),
                    index: *index,
                    name: name.clone(),
                    pubkey: hex_encode(pubkey),
                })
                .collect();
            assert_eq!(master.personas, Some(crate::backup::PersonaList::Entries(want)), "identity {m}");
        }
        // The file: the v1 payload with each identity's list beside its
        // pairings, read back by the lenient reader as it was written.
        let file = serde_json::to_string(&rebuilt).unwrap();
        assert!(file.contains(r#""personas":[{"purpose":"nostr:persona:p0","index":0,"name":"p0","pubkey":""#));
        assert!(file.contains(r#""persona_registry_unreadable":5"#));
        let back: BackupPayload = serde_json::from_str(&file).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), file);
        // And without its personas it is the version 1 file.
        let (stripped, dropped) = rebuilt.without_personas();
        assert_eq!(dropped, 4);
        let v1 = assemble_export(&walk(&v1_without, budget).0, &export_manifest(&v1_without).unwrap().0, STREAM_VERSION).unwrap();
        assert_eq!(serde_json::to_string(&stripped).unwrap(), serde_json::to_string(&v1).unwrap());
    }
    // No unreadable entries: the header says nothing of them.
    let v2 = view_v2(&b, &masters, 0);
    let (stream, _) = walk(&v2, 8_192);
    let (_, header) = records(&stream).next().unwrap().unwrap();
    assert!(!core::str::from_utf8(header).unwrap().contains("personas_unreadable"));
}

#[test]
fn a_version_2_import_stages_the_registry_and_plans_only_what_the_board_lacks() {
    let b = board(&[1, 1]);
    let r = registry(&[3, 2]);
    let ps = export_personas(&r);
    let masters = b.masters_v2(&ps);
    let v = view_v2(&b, &masters, 1);
    let (manifest, _) = export_manifest(&v).unwrap();
    let payload = assemble_export(&walk(&v, 8_192).0, &manifest, STREAM_VERSION_PERSONAS).unwrap();

    let (stream, im, count) = import_stream_for(&payload, STREAM_VERSION_PERSONAS).unwrap();
    assert_eq!(count, 5);
    assert_eq!(records(&stream).filter(|r| r.unwrap().0 == TAG_PERSONA).count(), 5);
    // Its persona records are the board's, byte for byte.
    let personas_of = |s: &[u8]| -> Vec<Vec<u8>> {
        records(s).map(Result::unwrap).filter(|r| r.0 == TAG_PERSONA).map(|r| r.1.to_vec()).collect()
    };
    assert_eq!(personas_of(&stream), personas_of(&walk(&v, 8_192).0));
    let staged = send_v2(&stream, im, count, &Plenty).unwrap().finish().unwrap();
    assert_eq!(staged.personas_unreadable, 1);
    assert_eq!(staged.masters[0].personas.len(), 3);
    assert_eq!(staged.masters[0].personas[0].pubkey, r[0][0].3);
    assert_eq!(staged.masters[0].personas[1].name, None);

    // The board serves identity 0's first persona already, and only
    // identity 0 is here: two additions, the board's own entry kept.
    let mut plan = plan_restore(staged, &device(1)).unwrap();
    let held = r[0][0].3;
    plan.plan_personas(|k| *k == held, 64).unwrap();
    assert_eq!(plan.additions.len(), 2);
    assert!(plan.additions.iter().all(|(slot, p)| *slot == 0 && p.pubkey != held));
    // The served one stays carried, for the check after the hold.
    assert_eq!(plan.personas.iter().map(|(_, l)| l.len()).sum::<usize>(), 1);
    assert_eq!(plan.prompt(|_| false).as_deref(), Some("Restore 1 slots?\nand add 2 personas"));
    assert!(plan.writes_tables(|_| false));
    assert_eq!(plan.verify_personas(derives), Ok(()));

    // Room for one only: refused, code 13.
    let staged = send_v2(&stream, im, count, &Plenty).unwrap().finish().unwrap();
    let mut plan = plan_restore(staged, &device(2)).unwrap();
    assert_eq!(plan.plan_personas(|_| false, 4), Err(ImportRefusal::PersonaRoom));
    // A persona that does not re-derive under the board's identity (the
    // same identity provisioned in another mode): the plan before the card
    // derives nothing, so the card is raised as for a good file; the check
    // after the hold refuses the whole restore, code 12.
    let staged = send_v2(&stream, im, count, &Plenty).unwrap().finish().unwrap();
    let mut plan = plan_restore(staged, &device(2)).unwrap();
    let bunker = |slot: u8, p: &StagedPersona| {
        let root = crate::derive::persona_root(&secret_of(slot), false).unwrap();
        crate::derive::derives_to(&root, &p.purpose, p.index, &p.pubkey)
    };
    let mut derived = 0;
    plan.plan_personas(|_| false, 64).unwrap();
    assert!(plan.prompt(|_| false).is_some(), "the card is raised whatever the keys");
    assert_eq!(derived, 0);
    assert_eq!(
        plan.verify_personas(|slot, p| {
            derived += 1;
            bunker(slot, p)
        }),
        Err(ImportRefusal::PersonaMismatch)
    );
    // Every carried persona is checked, the board's own ones too, as a
    // locked identity is refused rather than skipped.
    let staged = send_v2(&stream, im, count, &Plenty).unwrap().finish().unwrap();
    let mut plan = plan_restore(staged, &device(2)).unwrap();
    plan.plan_personas(|_| true, 64).unwrap();
    assert!(plan.additions.is_empty());
    assert_eq!(plan.verify_personas(|_, _| false), Err(ImportRefusal::PersonaMismatch));
    assert_eq!(ImportRefusal::PersonaMismatch as u8, 12);
    assert_eq!(ImportRefusal::PersonaRoom as u8, 13);
}

/// Review item 8: an entry registered before purposes were validated
/// (2026-04-10) is not written to an export, as the firmware's
/// `export_personas` and `registry_counts` filter it, but counted unreadable,
/// so the rest of the export still restores. Written, it would refuse.
#[test]
fn an_entry_from_before_purpose_validation_is_exported_as_unreadable() {
    let b = board(&[1]);
    let mut r = registry(&[2]);
    let legacy = [("nostr:persona:a|b", None), ("   ", None), ("nostr:persona:fine", Some(""))];
    for (i, (purpose, name)) in legacy.iter().enumerate() {
        r[0].push((purpose.to_string(), 0, name.map(str::to_string), [0x40 + i as u8; 32]));
    }
    // As the firmware filters it.
    let kept: Registry = r
        .iter()
        .map(|list| list.iter().filter(|(p, _, n, _)| crate::backup::exportable_persona(p, n.as_deref())).cloned().collect())
        .collect();
    let unreadable = (r[0].len() - kept[0].len()) as u32;
    assert_eq!(unreadable, 3);
    let ps = export_personas(&kept);
    let masters = b.masters_v2(&ps);
    let v = view_v2(&b, &masters, unreadable);
    let (manifest, _) = export_manifest(&v).unwrap();
    let payload = assemble_export(&walk(&v, 8_192).0, &manifest, STREAM_VERSION_PERSONAS).unwrap();
    assert_eq!(payload.persona_registry_unreadable, 3);
    let (stream, im, count) = import_stream_for(&payload, STREAM_VERSION_PERSONAS).unwrap();
    assert_eq!(count, 2);
    let staged = send_v2(&stream, im, count, &Plenty).unwrap().finish().unwrap();
    assert_eq!(staged.masters[0].personas.len(), 2);

    // Written as they are, the export would not come back.
    let ps = export_personas(&r);
    let masters = b.masters_v2(&ps);
    let v = view_v2(&b, &masters, 0);
    let back = export_manifest(&v).ok().and_then(|(manifest, _)| {
        let payload = assemble_export(&walk(&v, 8_192).0, &manifest, STREAM_VERSION_PERSONAS).ok()?;
        let (stream, im, count) = import_stream_for(&payload, STREAM_VERSION_PERSONAS).ok()?;
        send_v2(&stream, im, count, &Plenty).ok()?.finish().ok()
    });
    assert!(back.is_none(), "an unvalidated purpose refuses the whole restore");
}

#[test]
fn personas_alone_are_a_restore_and_count_towards_matching() {
    let b = board(&[0]);
    let r = registry(&[2]);
    let ps = export_personas(&r);
    let masters = b.masters_v2(&ps);
    let mut v = view_v2(&b, &masters, 0);
    v.bridge_secret = "";
    let (manifest, _) = export_manifest(&v).unwrap();
    let payload = assemble_export(&walk(&v, 8_192).0, &manifest, STREAM_VERSION_PERSONAS).unwrap();
    let (stream, im, count) = import_stream_for(&payload, STREAM_VERSION_PERSONAS).unwrap();
    let stage = || send_v2(&stream, im, count, &Plenty).unwrap().finish().unwrap();
    let mut plan = plan_restore(stage(), &device(1)).unwrap();
    plan.plan_personas(|_| false, 64).unwrap();
    assert_eq!(plan.verify_personas(derives), Ok(()));
    assert_eq!(plan.prompt(|_| false).as_deref(), Some("Add 2 personas?\nbackup holds no slots"));
    assert!(!plan.writes_tables(|_| false), "only personas: no table is written");
    assert_eq!(plan.prompt(|_| true).as_deref(), Some("Empty 1 identity?\nand add 2 personas"));
    // All already held: nothing to do, so no card and nothing written.
    let mut plan = plan_restore(stage(), &device(1)).unwrap();
    plan.plan_personas(|_| true, 0).unwrap();
    assert_eq!(plan.prompt(|_| false), None);
    // No identity of this board: refused as before.
    assert_eq!(plan_restore(stage(), &[(0, [9; 32])]).err(), Some(ImportRefusal::NoMatchingIdentity));
}

fn persona_record(m: u8, purpose: &str, index: u32, name: Option<&str>) -> (u8, String) {
    let (purpose, index, name, key) = persona(m, purpose, index, name);
    let name = name.map(|n| format!(r#","name":"{n}""#)).unwrap_or_default();
    (TAG_PERSONA, format!(r#"{{"purpose":"{purpose}","index":{index}{name},"pubkey":"{}"}}"#, hex_encode(&key)))
}

fn header_v2(masters: u32) -> (u8, String) {
    (TAG_HEADER, format!(r#"{{"v":2,"bridge_secret":"","masters":{masters}}}"#))
}

fn master_v2(m: u8, personas: usize, slots: usize) -> (u8, String) {
    (
        TAG_MASTER,
        format!(r#"{{"slot":{m},"pubkey":"{}","personas":{personas},"slots":{slots}}}"#, hex_encode(&master_key(m))),
    )
}

/// Stage `recs` as a version 2 stream declaring `declared` personas.
fn outcome_v2(recs: &[(u8, String)], declared: u16) -> Result<StagedImport, ImportRefusal> {
    let (stream, manifest) = stream_of(recs);
    send_v2(&stream, manifest, declared, &Plenty)?.finish()
}

#[test]
fn every_persona_record_out_of_place_or_out_of_bounds_is_malformed() {
    let p = |name: &str| persona_record(0, &format!("nostr:persona:{name}"), 0, Some(name));
    let ok = [header_v2(1), master_v2(0, 2, 1), p("a"), p("b"), slot_record(0, 0)];
    assert_eq!(outcome_v2(&ok, 2).unwrap().masters[0].personas.len(), 2);
    let raw = |json: &str| (TAG_PERSONA, json.to_string());
    let key = hex_encode(&r_key());
    fn r_key() -> [u8; 32] {
        [0xab; 32]
    }
    let long_purpose = format!("nostr:persona:{}", "x".repeat(115));
    assert_eq!(long_purpose.len(), 129);
    let cases: Vec<(Vec<(u8, String)>, u16)> = vec![
        (vec![header_v2(1), master_v2(0, 1, 0)], 1),                          // fewer than M said
        (vec![header_v2(1), master_v2(0, 1, 1), slot_record(0, 0), p("a")], 1), // after the slots
        (vec![header_v2(1), p("a"), master_v2(0, 0, 0)], 1),                    // before its identity
        (vec![header_v2(1), master_v2(0, 1, 0), p("a"), p("b")], 2),            // more than M said
        (vec![header_v2(1), master_v2(0, 2, 0), p("a"), p("b")], 1),            // more than BEGIN said
        (vec![header_v2(1), master_v2(0, 1, 0), p("a")], 2),                    // fewer than BEGIN said
        (vec![header_v2(1), master_v2(0, 2, 0), p("a"), p("a")], 2),            // one key twice
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","index":0,"pubkey":"{}"}}"#, hex_encode(&master_key(0))))], 1), // an identity's key
        (vec![header(1), master_v2(0, 1, 0), p("a")], 1),                       // a version 1 header
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","index":0,"pubkey":"{}"}}"#, key.to_uppercase()))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","index":0,"pubkey":"{}"}}"#, &key[..62]))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"a|b","index":0,"pubkey":"{key}"}}"#))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"","index":0,"pubkey":"{key}"}}"#))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"  ","index":0,"pubkey":"{key}"}}"#))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"{long_purpose}","index":0,"pubkey":"{key}"}}"#))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","index":0,"name":"","pubkey":"{key}"}}"#))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","index":0,"name":"{}","pubkey":"{key}"}}"#, "n".repeat(65)))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","index":4294967296,"pubkey":"{key}"}}"#))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","pubkey":"{key}"}}"#))], 1),
        (vec![header_v2(1), master_v2(0, 1, 0), raw("[]")], 1),
        // Longer than any writer makes: refused before it is parsed.
        (vec![header_v2(1), master_v2(0, 1, 0), raw(&format!(r#"{{"purpose":"x","index":0,"pubkey":"{key}","pad":"{}"}}"#, " ".repeat(MAX_PERSONA_RECORD)))], 1),
    ];
    for (case, declared) in cases {
        assert_eq!(outcome_v2(&case, declared).err(), Some(ImportRefusal::Malformed), "{case:?} / {declared}");
    }
    // Unknown fields are skipped, and escapes read as what they spell.
    let escaped = raw(&format!(r#"{{"purpose":"nostr:persona:a","index":0,"later":[1,2],"pubkey":"{}"}}"#, hex_encode(&persona(0, "nostr:persona:a", 0, None).3)));
    let staged = outcome_v2(&[header_v2(1), master_v2(0, 1, 0), escaped], 1).unwrap();
    assert_eq!(staged.masters[0].personas[0].purpose, "nostr:persona:a");
    // The largest a writer makes fits under the record cap.
    let widest = format!(
        r#"{{"purpose":"{}","index":4294967295,"name":"{}","pubkey":"{key}"}}"#,
        "\\u0001".repeat(crate::persona_pack::MAX_PURPOSE_LEN),
        "\\u0001".repeat(crate::persona_pack::MAX_NAME_LEN)
    );
    assert!(RECORD_HEADER + widest.len() <= MAX_PERSONA_RECORD, "{}", widest.len());
    // A version 1 stream ignores an M's persona count, as beta.45 did, and
    // still refuses any P.
    assert!(outcome(&[header(1), master_v2(0, 3, 1), slot_record(0, 0)]).is_ok());
}

#[test]
fn a_version_2_begin_declares_its_personas_and_admission_prices_them() {
    let manifest = Manifest { records: 9, bytes: 1234, sha256: [3; 32] };
    let wire = encode_import_begin_v2(&manifest, 5);
    assert_eq!(wire.len(), IMPORT_BEGIN_V2_LEN);
    assert_eq!(wire.len(), 41);
    assert_eq!(decode_import_begin(&wire), Ok(ImportBegin { version: 2, manifest, personas: 5 }));
    // The version and the length go together.
    assert_eq!(decode_import_begin(&wire[..39]), Err(ImportRefusal::Malformed));
    let mut v1_long = wire;
    v1_long[0] = STREAM_VERSION;
    assert_eq!(decode_import_begin(&v1_long), Err(ImportRefusal::Malformed));
    // No more personas than records leave room for, or than any registry.
    assert!(decode_import_begin(&encode_import_begin_v2(&manifest, 7)).is_ok());
    assert_eq!(decode_import_begin(&encode_import_begin_v2(&manifest, 8)), Err(ImportRefusal::Malformed));
    let big = Manifest { records: 200, bytes: 60_000, sha256: [3; 32] };
    assert!(decode_import_begin(&encode_import_begin_v2(&big, 64)).is_ok());
    assert_eq!(decode_import_begin(&encode_import_begin_v2(&big, 65)), Err(ImportRefusal::Malformed));
    // A version 2 BEGIN with no personas asks what version 1 asks.
    assert_eq!(import_admission_bytes_for(46_000, 0), import_admission_bytes(46_000));
    assert_eq!(import_admission_bytes_for(46_000, 64), import_admission_bytes(46_000) + 64 * STAGED_PERSONA_EXTRA);
    // A board short of that refuses at BEGIN.
    struct Below(usize);
    impl HeapRoom for Below {
        fn room_for(&self, bytes: usize) -> bool {
            bytes < self.0
        }
    }
    let room = Below(import_admission_bytes_for(big.bytes, 64));
    assert!(ImportStager::begin(ImportBegin { version: 2, manifest: big, personas: 63 }, &room).is_ok());
    assert!(matches!(ImportStager::begin(ImportBegin { version: 2, manifest: big, personas: 64 }, &room), Err(ImportRefusal::LowMemory)));
}

#[test]
fn a_host_never_sends_more_personas_than_a_registry_holds() {
    let b = board(&[0, 0]);
    let r = registry(&[33, 32]);
    let ps = export_personas(&r);
    let masters = b.masters_v2(&ps);
    let mut payload = payload_of(&b);
    for (m, master) in payload.masters.iter_mut().enumerate() {
        master.personas = Some(crate::backup::PersonaList::Entries(
            masters[m]
                .personas
                .iter()
                .map(|p| crate::backup::BackupPersona {
                    purpose: p.purpose.into(),
                    index: p.index,
                    name: p.name.map(Into::into),
                    pubkey: hex_encode(&p.pubkey),
                })
                .collect(),
        ));
    }
    assert_eq!(import_stream_for(&payload, STREAM_VERSION_PERSONAS).err(), Some(ExportStreamError::TooManyPersonas));
    // Version 1 never writes them, so it is not refused.
    assert!(import_stream_for(&payload, STREAM_VERSION).is_ok());
    payload.masters[0].personas = None;
    assert_eq!(import_stream_for(&payload, STREAM_VERSION_PERSONAS).unwrap().2, 32);
}

#[test]
fn the_restore_card_names_the_personas_in_the_designs_words() {
    let cases: [((usize, usize, usize), Option<&str>); 9] = [
        ((0, 0, 0), None),
        ((3, 0, 0), Some("Restore 3 slots?\nRenew app consent")),
        ((3, 2, 0), Some("Restore 3 slots?\nand empty 2 identities")),
        ((3, 0, 4), Some("Restore 3 slots?\nand add 4 personas")),
        ((3, 2, 4), Some("Restore 3 slots?\n+4 personas, empty 2")),
        ((0, 2, 0), Some("Empty 2 identities?\nbackup holds no slots")),
        ((0, 2, 4), Some("Empty 2 identities?\nand add 4 personas")),
        ((0, 0, 4), Some("Add 4 personas?\nbackup holds no slots")),
        ((1, 1, 1), Some("Restore 1 slots?\n+1 persona, empty 1")),
    ];
    for ((n, m, k), want) in cases {
        assert_eq!(restore_card(n, m, k).as_deref(), want, "{n} {m} {k}");
    }
    assert_eq!(restore_card(0, 0, 1).as_deref(), Some("Add 1 persona?\nbackup holds no slots"));
}

#[test]
fn the_export_summary_counts_personas_only_in_version_2() {
    use crate::backup::export_summary;
    // Version 1: exactly the lines the firmware drew before.
    assert_eq!(export_summary(3, 50, None, 0, 0), "3 masters/50 slots");
    assert_eq!(export_summary(3, 50, None, 4, 0), "3m 50sl 4nt+amt/mint");
    assert_eq!(export_summary(3, 50, None, 4, 2), "3m 50sl 4nt 2 UNREAD");
    // Version 2.
    assert_eq!(export_summary(3, 50, Some(15), 4, 0), "3m 50sl 15p 4nt+amt/mint");
    assert_eq!(export_summary(3, 50, Some(15), 0, 0), "3m 50sl 15p");
    assert_eq!(export_summary(3, 50, Some(15), 4, 3), "3m 50sl 15p 4nt 3 UNREAD");
    assert_eq!(export_summary(8, 256, Some(64), 16, 0), "8m 256sl 64p 16nt");
    assert_eq!(export_summary(8, 256, Some(64), 16, 3), "8m 256sl 64p 3 UNREAD");
    assert_eq!(export_summary(8, 256, Some(64), 0, 99), "8m 256sl 64p 99 UNREAD");
    assert_eq!(export_summary(8, 256, Some(64), 16, 1000), "8m 256sl 64p 99+ UNREAD");
    for masters in [0, 8, 255] {
        for slots in [0, 256, 9999] {
            for personas in [None, Some(0), Some(64)] {
                for notes in [0, 16] {
                    for unread in [0, 99, 1000, u32::MAX] {
                        let line = export_summary(masters, slots, personas, notes, unread);
                        if masters <= 8 && slots <= 256 {
                            match personas {
                                Some(_) => assert!(line.len() <= 24, "{line}"),
                                None if unread <= 99 => assert!(line.len() <= 25, "{line}"),
                                None => {}
                            }
                        }
                        if unread > 0 && personas.is_some() {
                            assert!(line.contains("UNREAD"), "{line}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn a_file_reads_personas_leniently_and_the_one_frame_import_never_sees_them() {
    let b = board(&[1]);
    let key0 = hex_encode(&master_key(0));
    let good = format!(r#"{{"purpose":"nostr:persona:a","index":0,"name":"a","pubkey":"{}"}}"#, hex_encode(&[0x42; 32]));
    let file = |personas: &str| {
        let mut v: serde_json::Value = serde_json::from_str(&serde_json::to_string(&payload_of(&b)).unwrap()).unwrap();
        let personas: serde_json::Value = serde_json::from_str(personas).unwrap();
        v["masters"][0]["personas"] = personas;
        v["persona_registry_unreadable"] = serde_json::json!(2);
        serde_json::to_string(&v).unwrap()
    };
    let read = |personas: &str| serde_json::from_str::<BackupPayload>(&file(personas)).unwrap();
    let p = read(&format!("[{good}]"));
    assert_eq!(p.masters[0].personas.as_ref().unwrap().entries().len(), 1);
    assert_eq!(p.persona_registry_unreadable, 2);
    let too_many = format!("[{}]", (0..65).map(|_| good.clone()).collect::<Vec<_>>().join(","));
    let bad_key = format!(r#"[{{"purpose":"x","index":0,"pubkey":"{key0}X"}}]"#);
    for shape in [
        "7", "\"x\"", "{}", "true", "[1]", r#"[{"purpose":"x"}]"#, r#"[{"purpose":"x","index":-1,"pubkey":"00"}]"#,
        r#"[{"purpose":"a|b","index":0,"pubkey":"4242424242424242424242424242424242424242424242424242424242424242"}]"#, // dummy fill, not a key; pragma: allow-secret
        &bad_key, &too_many,
    ] {
        let p = read(shape);
        assert_eq!(p.masters[0].personas, Some(crate::backup::PersonaList::Unreadable), "{shape}");
        // The pairings are read as ever.
        assert_eq!(p.masters[0].connection_slots.len(), 1, "{shape}");
    }
    // An absent or null list is no list.
    assert_eq!(read("null").masters[0].personas, None);
    assert!(serde_json::from_str::<BackupPayload>(&serde_json::to_string(&payload_of(&b)).unwrap()).unwrap().masters[0].personas.is_none());
    // The one-frame import of the file is the import of the file without
    // them: no persona staged, same answer.
    let with = stage_one_frame_import(file(&format!("[{good}]")).as_bytes()).unwrap();
    assert!(with.masters.iter().all(|m| m.personas.is_empty()));
    assert_eq!(with.personas_unreadable, 0);
    let without = stage_one_frame_import(serde_json::to_string(&payload_of(&b)).unwrap().as_bytes()).unwrap();
    assert_eq!(format!("{:?}", with.masters[0].connection_slots.len()), format!("{:?}", without.masters[0].connection_slots.len()));
    assert_eq!(stage_one_frame_import(file(&too_many).as_bytes()).is_ok(), true);
}

/// The version 2 fixture for `scripts/lib/backup-stream.mjs`, as
/// [`the_script_fixture_is_this_codecs_output`] is for version 1.
#[test]
fn the_version_2_script_fixture_is_this_codecs_output() {
    const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/backup-stream-v2.json");
    const BUDGET: usize = 600;
    let b = board(&[2, 1]);
    let r = registry(&[3, 1]);
    let ps = export_personas(&r);
    let masters = b.masters_v2(&ps);
    let v = view_v2(&b, &masters, 1);
    let (manifest, largest) = export_manifest(&v).unwrap();
    let mut chunks = Vec::new();
    let mut from = 0u16;
    while from != END_OF_STREAM {
        let chunk = encode_export_chunk(&v, &SESSION, from, BUDGET, largest).unwrap();
        from = decode_export_chunk(&chunk).unwrap().2;
        chunks.push(hex_encode(&chunk));
    }
    let begin = ExportBegin { version: STREAM_VERSION_PERSONAS, session: SESSION, manifest, budget: BUDGET as u16 };
    let (stream, _) = walk(&v, BUDGET);
    let payload = assemble_export(&stream, &manifest, STREAM_VERSION_PERSONAS).unwrap();
    let (import, import_manifest, personas) = import_stream_for(&payload, STREAM_VERSION_PERSONAS).unwrap();
    let import_chunks: Vec<serde_json::Value> = chunk_ranges(&import, usize::from(IMPORT_BUDGET))
        .into_iter()
        .map(|(from, range)| serde_json::json!({ "from": from, "payload": hex_encode(&encode_import_chunk(&SESSION, from, &import[range])) }))
        .collect();
    let manifest_json = |m: &Manifest| serde_json::json!({ "records": m.records, "bytes": m.bytes, "sha256": hex_encode(&m.sha256) });
    let (v1_payload, _) = payload.without_personas();
    let (v1_import, v1_manifest) = import_stream(&v1_payload).unwrap();
    let fixture = serde_json::json!({
        "note": "Generated by common/src/backup_stream_tests.rs; dummy keys only.",
        "export": {
            "begin": hex_encode(&begin.encode()),
            "manifest": manifest_json(&manifest),
            "chunks": chunks,
            "payload_json": serde_json::to_string(&payload).unwrap(),
        },
        "import": {
            "personas": personas,
            "begin": hex_encode(&encode_import_begin_v2(&import_manifest, personas)),
            "manifest": manifest_json(&import_manifest),
            "stream": hex_encode(&import),
            "chunks": import_chunks,
        },
        "import_v1": {
            "payload_json": serde_json::to_string(&v1_payload).unwrap(),
            "begin": hex_encode(&encode_import_begin(&v1_manifest)),
            "stream": hex_encode(&v1_import),
        },
    });
    let text = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    if std::env::var_os("HEARTWOOD_WRITE_FIXTURES").is_some() {
        std::fs::write(PATH, &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(PATH).expect("common/tests/fixtures/backup-stream-v2.json");
    assert_eq!(on_disk, text, "the v2 script fixture is stale: regenerate it with HEARTWOOD_WRITE_FIXTURES=1");
}
