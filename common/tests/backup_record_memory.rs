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

use heartwood_common::backup::{stage_one_frame_import, ImportRefusal};
use heartwood_common::backup_stream::{push_record, records, HeapRoom, ImportStager, Manifest};
use sha2::{Digest, Sha256};

struct Counting;
static LARGEST: AtomicUsize = AtomicUsize::new(0);
static ASKED: AtomicUsize = AtomicUsize::new(0);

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
}

/// Above anything a refused record should cost: the largest allocation the
/// fixed parts of a parse make (an error message, a bounded list of 32
/// strings, the stager's own reservations) is well under this.
const CEILING: usize = 4 * 1024;

/// Stage every record but the last, then measure the last one alone. Each
/// hostile record is refused, which is the point: refused within its ask.
fn streamed(label: &str, recs: &[(u8, String)]) {
    let mut stream = Vec::new();
    for (tag, body) in recs {
        push_record(&mut stream, *tag, body.as_bytes());
    }
    let manifest = Manifest {
        records: records(&stream).count() as u16,
        bytes: stream.len() as u32,
        sha256: Sha256::digest(&stream).into(),
    };
    let mut stager = ImportStager::begin(manifest, &Room).unwrap();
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
    LARGEST.store(0, SeqCst);
    let outcome = stager.push_chunk(before.len() as u16, &chunk, &Room);
    let (largest, asked) = (LARGEST.load(SeqCst), ASKED.load(SeqCst));
    println!("{label}: record {} B, ask {asked} B, largest allocation {largest} B, {outcome:?}", last.1.len());
    assert!(last.1.len() > 25_000, "{label}: the record is the size the review used");
    assert!(largest <= CEILING, "{label}: one allocation of {largest} B for a {} B record", last.1.len());
    assert!(largest <= asked, "{label}: more than the room asked for");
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
}
