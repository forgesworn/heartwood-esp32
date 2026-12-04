//! Heap and size cost of carrying the persona registry in a backup, modelled
//! for the design in `docs/2026-12-04-persona-registry-backup-design.md`.
//!
//! No persona record codec exists yet, so this measures the design's model
//! with the real pieces it would use: `persona_pack`'s chunk codec (the
//! registry's on-flash format), `derive` (the check-value re-derivation),
//! `backup_stream::push_record` (the record framing) and `serde_json` (the
//! record body). The figures are ADDITIVE to `backup_memory.rs`'s, which
//! measure the built record stream without personas (#325); they are not a
//! measurement of a built persona stream.
//!
//! Measured, for the family target (three identities, 15 personas) and for
//! the largest registry a board holds (64 personas, every string at its cap
//! and every byte one JSON escapes six-fold):
//!
//! * the bytes a `P` record and the `M` record's new count add to the stream;
//! * the export: one `P` record written through a reusable scratch buffer, as
//!   `export_manifest` writes every record;
//! * the import: every `P` record parsed and staged, held beside the staged
//!   pairing tables until the apply;
//! * the check before the card: every staged persona re-derived from its
//!   identity's secret and compared with the record's pubkey;
//! * the apply: the registry's tail chunk read, the new entries appended and
//!   each touched chunk encoded, one chunk at a time;
//! * the in-RAM registry (`loaded_personas`) the apply grows.
//!
//! Its own test binary, with one test, so the counting allocator sees only
//! the code under measurement. Host figures are 64-bit; on the ESP32 a
//! `String` or `Vec` header is 12 bytes, not 24, and the ESP-IDF heap adds a
//! header to every block, which this does not count.
#![cfg(all(feature = "nip46", feature = "std"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use heartwood_common::backup_stream::{push_record, IMPORT_BUDGET, MAX_RECORD, RECORD_HEADER, TAG_PERSONAS_RESERVED};
use heartwood_common::derive;
use heartwood_common::hex::{hex_decode, hex_encode};
use heartwood_common::persona_pack::{
    chunk_index, chunk_offset, decode_chunk, encode_chunk, PackedPersona, CHUNK_CAPACITY, MAX_CHUNKS, MAX_NAME_LEN,
    MAX_PURPOSE_LEN,
};
use heartwood_common::policy::json_string_len;
use serde::{Deserialize, Serialize};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

fn note_growth(bytes: usize, single: usize) {
    let now = CURRENT.fetch_add(bytes, SeqCst) + bytes;
    PEAK.fetch_max(now, SeqCst);
    LARGEST.fetch_max(single, SeqCst);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            note_growth(layout.size(), layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), SeqCst);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            // A move briefly holds both blocks: count the new one first.
            note_growth(new_size, new_size);
            CURRENT.fetch_sub(layout.size(), SeqCst);
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[derive(Clone, Copy)]
struct Cost {
    peak: usize,
    largest: usize,
}

/// Most bytes `f` held at once above where it started, and its largest
/// single allocation.
fn measure<T>(f: impl FnOnce() -> T) -> (T, Cost) {
    let base = CURRENT.load(SeqCst);
    PEAK.store(base, SeqCst);
    LARGEST.store(0, SeqCst);
    let out = f();
    let cost = Cost { peak: PEAK.load(SeqCst) - base, largest: LARGEST.load(SeqCst) };
    (out, cost)
}

/// Bytes `f`'s result holds, net of everything it freed.
fn held<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = CURRENT.load(SeqCst);
    let out = f();
    (out, CURRENT.load(SeqCst) - before)
}

// ---- the modelled record ----

/// A `P` record's body as the design writes it: the derivation input
/// (`purpose`, `index`), the owner's label when there is one, and the
/// pubkey as a check value. No `master_slot` (the record follows its
/// identity's `M`) and nothing secret.
#[derive(Serialize)]
struct PersonaOut<'a> {
    purpose: &'a str,
    index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    pubkey: String,
}

#[derive(Deserialize)]
struct PersonaIn {
    purpose: String,
    index: u32,
    #[serde(default)]
    name: Option<String>,
    pubkey: String,
}

fn write_record(p: &PackedPersona, out: &mut Vec<u8>) {
    let body = serde_json::to_vec(&PersonaOut {
        purpose: &p.purpose,
        index: p.index,
        name: p.name.as_deref(),
        pubkey: hex_encode(&p.pubkey),
    })
    .unwrap();
    push_record(out, TAG_PERSONAS_RESERVED, &body);
}

/// The export's way: one scratch buffer, the record written into it, its
/// length taken, the buffer cleared for the next.
fn write_record_into_scratch(p: &PackedPersona, scratch: &mut Vec<u8>) -> usize {
    scratch.clear();
    scratch.extend_from_slice(&[TAG_PERSONAS_RESERVED, 0, 0]);
    serde_json::to_writer(
        &mut *scratch,
        &PersonaOut { purpose: &p.purpose, index: p.index, name: p.name.as_deref(), pubkey: hex_encode(&p.pubkey) },
    )
    .unwrap();
    scratch.len()
}

// ---- fixtures ----

const FAMILY_NAMES: [(&str, Option<&str>); 5] = [
    ("natural-person", None),
    ("persona", Some("Everyday")),
    ("dependant-1-np", Some("Tom")),
    ("dependant-2-np", Some("Lucy")),
    ("work", Some("Work account")),
];

fn master_secret(m: u8) -> [u8; 32] {
    let mut s = [0x40 + m; 32];
    s[0] = 0x11;
    s
}

/// Five personas on each of three identities, derived for real, as
/// `heartwood_derive_persona` registers them (`nostr:persona:<name>`, index 0).
fn family() -> Vec<(u8, Vec<PackedPersona>)> {
    (0..3u8)
        .map(|m| {
            let root = derive::create_tree_root(&master_secret(m)).unwrap();
            let personas = FAMILY_NAMES
                .iter()
                .map(|(name, label)| {
                    let purpose = format!("nostr:persona:{name}");
                    let id = derive::derive(&root, &purpose, 0).unwrap();
                    PackedPersona {
                        master_slot: m,
                        index: id.index,
                        pubkey: id.public_key,
                        purpose,
                        name: label.map(str::to_string),
                    }
                })
                .collect();
            (m, personas)
        })
        .collect()
}

/// The largest registry a board holds: 64 entries (T-Display), every purpose
/// and name at its stored cap and made of a byte JSON escapes as `\u00XX`.
/// The purpose of `heartwood_derive` and the label of
/// `heartwood_rename_persona` are not character-checked, so this is a
/// registry the firmware can hold, not only a hostile file.
fn worst() -> Vec<PackedPersona> {
    (0..64u8)
        .map(|n| PackedPersona {
            master_slot: n % 8,
            index: u32::MAX,
            pubkey: [n; 32],
            purpose: "\u{1}".repeat(MAX_PURPOSE_LEN),
            name: Some("\u{1}".repeat(MAX_NAME_LEN)),
        })
        .collect()
}

/// Stage every record of `stream` as the importer would: parse, bound,
/// decode the key, push onto a list reserved at the declared count.
fn stage(stream: &[u8], declared: usize) -> Vec<PackedPersona> {
    let mut staged: Vec<PackedPersona> = Vec::new();
    staged.try_reserve_exact(declared).unwrap();
    let mut rest = stream;
    while !rest.is_empty() {
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        let body = &rest[RECORD_HEADER..RECORD_HEADER + len];
        rest = &rest[RECORD_HEADER + len..];
        let p: PersonaIn = serde_json::from_slice(body).unwrap();
        assert!(p.purpose.len() <= MAX_PURPOSE_LEN && p.name.as_deref().map_or(0, str::len) <= MAX_NAME_LEN);
        let key: [u8; 32] = hex_decode(&p.pubkey).unwrap().try_into().unwrap();
        staged.push(PackedPersona { master_slot: 0, index: p.index, pubkey: key, purpose: p.purpose, name: p.name });
    }
    staged
}

/// The check before the card: each staged persona re-derived under its
/// identity and compared with the record's pubkey. Returns how many match.
fn verify(staged: &[(u8, &PackedPersona)]) -> usize {
    staged
        .iter()
        .filter(|(m, p)| {
            let root = derive::create_tree_root(&master_secret(*m)).unwrap();
            derive::derive(&root, &p.purpose, p.index).map(|id| id.public_key == p.pubkey).unwrap_or(false)
        })
        .count()
}

/// The registry as stored: chunks of 16, `count` entries in all.
fn stored_chunks(entries: &[PackedPersona]) -> Vec<Vec<u8>> {
    entries.chunks(CHUNK_CAPACITY).map(|c| encode_chunk(c).unwrap()).collect()
}

/// The apply's append: from the tail chunk on, each touched chunk read (an
/// absent one is empty), cut at the old count, filled with the additions and
/// encoded, one chunk at a time. The design's commit point (`pcnt`) is one
/// byte and not modelled. Returns the encoded chunks it would write.
fn append(stored: &[Vec<u8>], count: usize, additions: &[PackedPersona]) -> Vec<usize> {
    let mut written = Vec::new();
    let mut next = 0usize;
    let mut at = count;
    while next < additions.len() {
        let chunk = chunk_index(at as u8) as usize;
        let mut entries = match stored.get(chunk) {
            Some(bytes) => decode_chunk(bytes).unwrap(),
            None => Vec::new(),
        };
        entries.truncate(chunk_offset(at as u8));
        while entries.len() < CHUNK_CAPACITY && next < additions.len() {
            entries.push(additions[next].clone());
            next += 1;
            at += 1;
        }
        let encoded = encode_chunk(&entries).unwrap();
        written.push(encoded.len());
    }
    written
}

#[test]
fn persona_registry_backup_costs() {
    let family = family();
    let all: Vec<PackedPersona> = family.iter().flat_map(|(_, p)| p.iter().cloned()).collect();
    assert_eq!(all.len(), 15);
    let worst = worst();
    assert_eq!(worst.len(), usize::from(MAX_CHUNKS) * CHUNK_CAPACITY);

    // ---- sizes ----
    let mut stream = Vec::new();
    let mut record_lens = Vec::new();
    for p in &all {
        let before = stream.len();
        write_record(p, &mut stream);
        record_lens.push(stream.len() - before);
    }
    let family_p_bytes = stream.len();
    // `"personas":5,` in each identity's `M`.
    let m_delta = r#","personas":5"#.len();
    let family_delta = family_p_bytes + 3 * m_delta;
    let mut worst_one = Vec::new();
    write_record(&worst[0], &mut worst_one);
    let worst_floor = RECORD_HEADER
        + json_string_len(&worst[0].purpose)
        + json_string_len(worst[0].name.as_deref().unwrap())
        + 64;
    assert!(worst_one.len() >= worst_floor, "the escaped floor is a floor");
    assert!(worst_one.len() <= usize::from(IMPORT_BUDGET), "a worst-case P record fits one import chunk");
    assert!(worst_one.len() <= MAX_RECORD);
    // A whole identity's registry as one record instead, at its worst.
    let per_identity_worst = 2 + 64 * (worst_one.len() - RECORD_HEADER + 1) + RECORD_HEADER;
    let mut worst_stream = Vec::new();
    for p in &worst {
        write_record(p, &mut worst_stream);
    }

    // ---- export: one record at a time through one scratch buffer ----
    let (_, export_typical) = measure(|| {
        let mut scratch: Vec<u8> = Vec::new();
        let mut total = 0;
        for p in &all {
            total += write_record_into_scratch(p, &mut scratch);
        }
        total
    });
    let (_, export_worst) = measure(|| {
        let mut scratch: Vec<u8> = Vec::new();
        let mut total = 0;
        for p in &worst {
            total += write_record_into_scratch(p, &mut scratch);
        }
        total
    });

    // ---- import: staged personas, held until the apply ----
    let mut per_master_streams = Vec::new();
    for (_, personas) in &family {
        let mut s = Vec::new();
        for p in personas {
            write_record(p, &mut s);
        }
        per_master_streams.push(s);
    }
    let ((staged_family, stage_cost), staged_family_held) = held(|| {
        measure(|| per_master_streams.iter().map(|s| stage(s, 5)).collect::<Vec<_>>())
    });
    let ((staged_worst, stage_worst_cost), staged_worst_held) =
        held(|| measure(|| stage(&worst_stream, worst.len())));
    assert_eq!(staged_worst.len(), 64);

    // ---- the check before the card ----
    let pairs: Vec<(u8, &PackedPersona)> = staged_family
        .iter()
        .enumerate()
        .flat_map(|(m, list)| list.iter().map(move |p| (m as u8, p)))
        .collect();
    let (matched, verify_cost) = measure(|| verify(&pairs));
    assert_eq!(matched, 15, "every family persona re-derives to its check value");
    // A wrong identity (as after a re-provision in another mode) fails it.
    let wrong: Vec<(u8, &PackedPersona)> = pairs.iter().map(|(m, p)| ((m + 1) % 3, *p)).collect();
    assert_eq!(verify(&wrong), 0);

    // ---- apply: append onto the registry as stored ----
    let empty: Vec<Vec<u8>> = Vec::new();
    let (written_empty, apply_empty) = measure(|| append(&empty, 0, &all));
    // 49 already registered (other personas), so the 15 cross into chunk 3.
    let existing: Vec<PackedPersona> = (0..49u8)
        .map(|n| PackedPersona {
            master_slot: 0,
            index: u32::from(n),
            pubkey: [n ^ 0x5a; 32],
            purpose: format!("nostr:persona:other-{n}"),
            name: None,
        })
        .collect();
    let stored_49 = stored_chunks(&existing);
    let (written_49, apply_49) = measure(|| append(&stored_49, 49, &all));
    let (written_worst, apply_worst) = measure(|| append(&empty, 0, &worst));

    // ---- the in-RAM registry the apply grows ----
    let (ram_family, ram_family_held) = held(|| all.clone());
    let (ram_worst, ram_worst_held) = held(|| worst.clone());

    println!("\nPersona registry in a backup (modelled; host 64-bit; additive to backup_memory.rs)");
    println!("| Figure | Family (3 identities, 15 personas) | Worst (64, every string at its cap) |");
    println!("| --- | ---: | ---: |");
    println!(
        "| P record bytes (min / max) | {} / {} | {} |",
        record_lens.iter().min().unwrap(),
        record_lens.iter().max().unwrap(),
        worst_one.len()
    );
    println!("| Stream bytes added (P records + M counts) | {} | {} |", family_delta, worst_stream.len() + 8 * m_delta);
    println!("| Export: record through scratch, peak / largest | {} / {} | {} / {} |", export_typical.peak, export_typical.largest, export_worst.peak, export_worst.largest);
    println!("| Import: staging peak / largest | {} / {} | {} / {} |", stage_cost.peak, stage_cost.largest, stage_worst_cost.peak, stage_worst_cost.largest);
    println!("| Import: staged personas held to the apply | {} | {} |", staged_family_held, staged_worst_held);
    println!("| Check before the card (re-derive all), peak / largest | {} / {} | - |", verify_cost.peak, verify_cost.largest);
    println!(
        "| Apply onto an empty registry, peak / largest (chunks written: bytes) | {} / {} ({:?}) | {} / {} ({:?}) |",
        apply_empty.peak, apply_empty.largest, written_empty, apply_worst.peak, apply_worst.largest, written_worst
    );
    println!("| Apply onto 49 registered, peak / largest (chunks written: bytes) | {} / {} ({:?}) | - |", apply_49.peak, apply_49.largest, written_49);
    println!("| In-RAM registry growth | {} | {} |", ram_family_held, ram_worst_held);
    println!("| One identity's registry as ONE record, worst bytes | - | {} (MAX_RECORD {}) |", per_identity_worst, MAX_RECORD);
    println!("| Worst P record escaped floor | - | {} (import budget {}) |", worst_floor, IMPORT_BUDGET);

    // Loose ceilings, so a change to the codec that moves these is noticed.
    assert!(family_delta < 3_000, "family stream delta {family_delta}");
    assert!(export_worst.peak < 4_096, "export record scratch {}", export_worst.peak);
    assert!(staged_family_held < 4_096, "family staging {staged_family_held}");
    assert!(staged_worst_held < 24_576, "worst staging {staged_worst_held}");
    assert!(apply_worst.peak < 16_384, "worst apply {}", apply_worst.peak);
    assert!(apply_49.largest <= 4_096, "one chunk at a time {}", apply_49.largest);
    drop((ram_family, ram_worst, staged_family, staged_worst));
}
