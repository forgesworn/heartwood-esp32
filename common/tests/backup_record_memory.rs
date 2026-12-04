//! What one hostile record costs the board to parse.
//!
//! A streamed import asks the heap for twice a record's length before it
//! parses it (`backup_stream::ImportStager`), and serde's allocations while
//! parsing are infallible. That ask only covers the parse if the parse cannot
//! allocate out of proportion to the record. Until 2026-12 it could: a list
//! was read into a `Vec` of any length (`""` is two bytes of JSON and a
//! 24-byte `String`, `0` one byte and a `u64`), and the lenient inventory and
//! count went through `serde_json::Value` (a whole `Value` for every `0`). A
//! review measured single allocations of 131 KB to 1 MB from records of about
//! 30 KB. Each case here is one of those records, or the same shape one level
//! down (a pairing's `g4` policy, its client keys) or in a one-frame import,
//! and each must now cost no single allocation larger than a few KB.
//!
//! Its own test binary, with one test, so the counting allocator sees only
//! the parse under measurement.
#![cfg(feature = "nip46")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use heartwood_common::backup::{stage_one_frame_import, BackupMaster, ImportRefusal, MAX_BACKUP_IDENTITIES};
use heartwood_common::policy::{ConnectSlot, MAX_CONNECT_SLOTS};
use heartwood_common::backup_stream::{ImportBegin, STREAM_VERSION, push_record, records, HeapRoom, ImportStager, Manifest};
use sha2::{Digest, Sha256};

struct Counting;
static LARGEST: AtomicUsize = AtomicUsize::new(0);
static ASKED: AtomicUsize = AtomicUsize::new(0);
static BLOCK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), SeqCst);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LARGEST.fetch_max(new_size, SeqCst);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Records every room ask and grants it, so the parse is reached.
struct Room;
impl HeapRoom for Room {
    fn room_for(&self, bytes: usize) -> bool {
        ASKED.fetch_max(bytes, SeqCst);
        true
    }
    fn block_for(&self, bytes: usize) -> bool {
        BLOCK.fetch_max(bytes, SeqCst);
        true
    }
}

/// Above anything a refused record should cost: the largest allocation the
/// fixed parts of a parse make (an error message, a bounded list of 32
/// strings, the stager's own reservations) is well under this.
const CEILING: usize = 4 * 1024;

/// Stage every record but the last, then measure the last one alone. Each
/// hostile record is refused, which is the point: refused within its ask.
fn streamed(label: &str, recs: &[(u8, String)]) {
    streamed_within(label, recs, CEILING)
}

/// As [`streamed`], within `bound`, and never past the one block the
/// board was asked for.
fn streamed_within(label: &str, recs: &[(u8, String)], bound: usize) {
    let mut stream = Vec::new();
    for (tag, body) in recs {
        push_record(&mut stream, *tag, body.as_bytes());
    }
    let manifest = Manifest {
        records: records(&stream).count() as u16,
        bytes: stream.len() as u32,
        sha256: Sha256::digest(&stream).into(),
    };
    let mut stager = ImportStager::begin(ImportBegin::v1(manifest), &Room).unwrap();
    let (last, before) = recs.split_last().unwrap();
    let mut prefix = Vec::new();
    for (tag, body) in before {
        push_record(&mut prefix, *tag, body.as_bytes());
    }
    if !prefix.is_empty() {
        stager.push_chunk(0, &prefix, &Room).unwrap();
    }
    let mut chunk = Vec::new();
    push_record(&mut chunk, last.0, last.1.as_bytes());
    ASKED.store(0, SeqCst);
    BLOCK.store(0, SeqCst);
    LARGEST.store(0, SeqCst);
    let outcome = stager.push_chunk(before.len() as u16, &chunk, &Room);
    let (largest, asked, block) = (LARGEST.load(SeqCst), ASKED.load(SeqCst), BLOCK.load(SeqCst));
    println!("{label}: record {} B, ask {asked} B, block {block} B, largest allocation {largest} B, {outcome:?}", last.1.len());
    assert!(last.1.len() > 25_000, "{label}: the record is the size the review used");
    assert!(largest <= bound, "{label}: one allocation of {largest} B for a {} B record", last.1.len());
    assert!(largest <= asked && largest <= block, "{label}: more than the room asked for");
    drop(stager);
}

fn many(item: &str, n: usize) -> String {
    vec![item; n].join(",")
}

#[test]
fn a_hostile_record_costs_no_more_than_its_own_size() {
    let secret = "11".repeat(32); // pragma: allow-secret
    let header = r#"{"v":1,"bridge_secret":"","masters":1}"#.to_string();
    let master = format!(r#"{{"slot":0,"pubkey":"{}","slots":1}}"#, "aa".repeat(32));
    let slot = |field: &str| format!(r#"{{"slot_index":0,"label":"","secret":"{secret}",{field}}}"#);
    let pairing = |field: &str| [(b'H', header.clone()), (b'M', master.clone()), (b'S', slot(field))];

    // The review's four.
    streamed("S allowed_methods, empty strings", &pairing(&format!(r#""allowed_methods":[{}]"#, many(r#""""#, 10_000))));
    streamed("S allowed_kinds, zeros", &pairing(&format!(r#""allowed_kinds":[{}]"#, many("0", 15_000))));
    let no_masters = r#"{"v":1,"bridge_secret":"","masters":0}"#.to_string();
    streamed("I, an array of zeros", &[(b'H', no_masters.clone()), (b'I', format!("[{}]", many("0", 15_000)))]);
    streamed(
        "H, the unreadable count as an array",
        &[(
            b'H',
            format!(r#"{{"v":1,"bridge_secret":"","masters":0,"note_inventory_unreadable":[{}]}}"#, many("0", 15_000)),
        )],
    );
    // The same lists one level down, and the client keys.
    streamed(
        "S g4 policy methods, empty strings",
        &pairing(&format!(r#""g4":{{"v":1,"p":[[{}],[],0,null],"g":"","h":""}}"#, many(r#""""#, 10_000))),
    );
    streamed(
        "S g4 policy kinds, zeros",
        &pairing(&format!(r#""g4":{{"v":1,"p":[[],[{}],0,null],"g":"","h":""}}"#, many("0", 15_000))),
    );
    streamed("S authorized_pubkeys, empty strings", &pairing(&format!(r#""authorized_pubkeys":[{}]"#, many(r#""""#, 10_000))));
    // An inventory whose entries are objects that are not entries, and one
    // of nested arrays: read to the end, kept as nothing.
    streamed("I, empty objects", &[(b'H', no_masters.clone()), (b'I', format!("[{}]", many("{}", 12_000)))]);
    streamed("I, nested arrays", &[(b'H', no_masters), (b'I', format!("[{}]", many("[[0]]", 5_000)))]);

    // One long string is one allocation of its length (serde's scratch
    // buffer too, when it holds escapes): the board asks for a block of
    // twice the record first, which these stay inside.
    for (what, text) in [("plain", "a".repeat(30_000)), ("escaped", "\\u0001".repeat(5_000))] {
        let record = format!(r#"{{"slot_index":0,"label":"{text}","secret":"{secret}"}}"#);
        let recs = [(b'H', header.clone()), (b'M', master.clone()), (b'S', record)];
        streamed_within(&format!("S, a 30 KB {what} label"), &recs, 64 * 1024);
    }

    // The one-frame import shares the readers: the same lists in its file.
    let key = "aa".repeat(32);
    let file = |slot_field: &str, extra: &str| {
        format!(
            r#"{{"created_at":0,"device_id":"","bridge_secret":"","masters":[{{"slot":0,"label":"","mode":1,"pubkey":"{key}","connection_slots":[{}]}}]{extra}}}"#,
            slot(slot_field)
        )
    };
    for (label, json) in [
        ("one frame, allowed_kinds", file(&format!(r#""allowed_kinds":[{}]"#, many("0", 15_000)), "")),
        ("one frame, inventory", file(r#""label2":0"#, &format!(r#","note_inventory":[{}]"#, many("0", 15_000)))),
        ("one frame, count", file(r#""label2":0"#, &format!(r#","note_inventory_unreadable":[{}]"#, many("0", 15_000)))),
    ] {
        LARGEST.store(0, SeqCst);
        let outcome = stage_one_frame_import(json.as_bytes()).map(|_| ());
        let largest = LARGEST.load(SeqCst);
        println!("{label}: file {} B, largest allocation {largest} B, {outcome:?}", json.len());
        assert!(largest <= CEILING, "{label}: one allocation of {largest} B");
        // The over-long list is refused; the lenient fields are read as
        // nothing and the pairing goes on to its own checks.
        if label.ends_with("allowed_kinds") {
            assert_eq!(outcome, Err(ImportRefusal::Malformed));
        } else {
            assert_ne!(outcome, Err(ImportRefusal::Malformed), "{label}");
        }
    }

    // The one-frame file's own lists: an identity's pairings are kept to a
    // board's table (the rest read, wiped and refused with code 3, as
    // before), identities to four times a board's eight (past that, code 1).
    let one = format!(r#"{{"slot_index":0,"label":"","secret":"{secret}"}}"#);
    let n = 32_000 / (one.len() + 1);
    let many_slots = format!(
        r#"{{"created_at":0,"device_id":"","bridge_secret":"","masters":[{{"slot":0,"label":"","mode":1,"pubkey":"{key}","connection_slots":[{}]}}]}}"#,
        many(&one, n)
    );
    let empty_master = r#"{"slot":0,"label":"","mode":0,"pubkey":"","connection_slots":[]}"#;
    let k = 32_000 / (empty_master.len() + 1);
    let many_masters = format!(r#"{{"created_at":0,"device_id":"","bridge_secret":"","masters":[{}]}}"#, many(empty_master, k));
    let table = usize::from(MAX_CONNECT_SLOTS) * core::mem::size_of::<ConnectSlot>();
    let identities = MAX_BACKUP_IDENTITIES * core::mem::size_of::<BackupMaster>();
    for (label, json, bound, want) in [
        (format!("one frame, {n} minimal pairings"), many_slots, table, ImportRefusal::TooManySlots),
        (format!("one frame, {k} empty identities"), many_masters, identities, ImportRefusal::Malformed),
    ] {
        LARGEST.store(0, SeqCst);
        let outcome = stage_one_frame_import(json.as_bytes()).map(|_| ());
        let largest = LARGEST.load(SeqCst);
        println!("{label}: file {} B, largest allocation {largest} B (a full table {table} B), {outcome:?}", json.len());
        assert!(json.len() > 30_000, "{label}");
        assert!(largest <= bound, "{label}: one allocation of {largest} B");
        assert_eq!(outcome, Err(want), "{label}");
    }
}
