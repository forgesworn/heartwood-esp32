//! Heap and size cost of carrying the persona registry in a backup (stream
//! version 2, `docs/2026-12-04-persona-registry-backup-design.md`), measured
//! on the built codec: `backup_stream`'s `P` record writer and reader, the
//! version 2 stager and its admission, `backup::plan_restore` and
//! `RestorePlan::plan_personas` and `verify_personas` with the real derivation, and
//! `stage_one_frame_import` (which must not see personas at all).
//!
//! The admission check is the point. BEGIN asks the heap for
//! `import_admission_bytes_for(bytes, personas)`, and the staged import is
//! held from BEGIN to the card, so for every case here the stager's peak,
//! counted by this allocator from BEGIN to the end of `finish`, must be
//! under it. Version 1's `bytes / 2 + 4096` is printed beside it: a staged
//! persona takes more than half its record, which is the risk the persona
//! count in BEGIN exists to price.
//!
//! The apply is modelled with `persona_pack`'s chunk codec, as before it was
//! built, because the built apply (`firmware/src/personas.rs`) runs over the
//! mock NVS in `firmware_policy_host_tests.rs`, not in this binary.
//!
//! Its own test binary, with one test, so the counting allocator sees only
//! the code under measurement. Host figures are 64-bit; on the ESP32 a
//! `String` or `Vec` header is 12 bytes, not 24, and the ESP-IDF heap adds a
//! header to every block, which the admission allows for
//! (`backup::STAGED_BLOCK_HEADER`) and this allocator does not count.
#![cfg(all(feature = "nip46", feature = "std"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use heartwood_common::backup::{
    plan_restore, stage_one_frame_import, BackupMaster, BackupPayload, BackupPersona, PersonaList, StagedPersona,
};
use heartwood_common::backup_stream::{
    chunk_ranges, decode_import_begin, encode_import_begin_v2, import_admission_bytes, import_admission_bytes_for,
    import_stream_for, records, HeapRoom, ImportStager, IMPORT_BUDGET, MAX_PERSONA_RECORD, RECORD_HEADER,
    STREAM_VERSION_PERSONAS, TAG_PERSONA,
};
use heartwood_common::derive;
use heartwood_common::hex::hex_encode;
use heartwood_common::persona_pack::{
    chunk_index, chunk_offset, decode_chunk, encode_chunk, PackedPersona, CHUNK_CAPACITY, MAX_NAME_LEN,
    MAX_PURPOSE_LEN,
};
use heartwood_common::policy::{
    authorize_pubkey_on_unique_slot, grant_slot_signing, migrate_client_grants, ConnectSlot, CONNECT_SAFE_METHODS,
};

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

struct Plenty;
impl HeapRoom for Plenty {
    fn room_for(&self, _: usize) -> bool {
        true
    }
}

// ---- fixtures (every key a byte pattern, never a real credential) ----

fn key(seed: u8, salt: u8) -> [u8; 32] {
    let mut k = [seed; 32];
    k[0] = salt;
    k[31] = seed.wrapping_mul(31).wrapping_add(salt);
    k
}

fn master_secret(m: u8) -> [u8; 32] {
    let mut s = [0x40 + m; 32]; // pragma: allow-secret
    s[0] = 0x11;
    s
}

fn master_pubkey(m: u8) -> [u8; 32] {
    derive::public_key_xonly(&master_secret(m)).unwrap()
}

/// A pairing as the board makes one (safe methods, a key bound, signing
/// granted), labelled to the family's typical length.
fn slot(master: u8, index: u8) -> ConnectSlot {
    let b = master.wrapping_mul(32).wrapping_add(index);
    let json = serde_json::json!([{
        "slot_index": index,
        "label": format!("Family app {index}"),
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

const FAMILY_NAMES: [(&str, Option<&str>); 5] = [
    ("natural-person", None),
    ("persona", Some("Everyday")),
    ("dependant-1-np", Some("Tom")),
    ("dependant-2-np", Some("Lucy")),
    ("work", Some("Work account")),
];

/// Five personas on identity `m`, derived for real, as
/// `heartwood_derive_persona` registers them (`nostr:persona:<name>`, index 0).
fn family_personas(m: u8) -> Vec<BackupPersona> {
    let root = derive::persona_root(&master_secret(m), true).unwrap();
    FAMILY_NAMES
        .iter()
        .map(|(name, label)| {
            let purpose = format!("nostr:persona:{name}");
            let id = derive::derive(&root, &purpose, 0).unwrap();
            BackupPersona { purpose, index: id.index, name: label.map(str::to_string), pubkey: hex_encode(&id.public_key) }
        })
        .collect()
}

/// `n` personas whose every string is `fill` repeated to its cap (`fill` one
/// JSON escapes six-fold makes the longest record a writer makes; a plain
/// one makes the one that stages to the largest share of its record).
fn capped_personas(n: usize, fill: &str, salt: u8) -> Vec<BackupPersona> {
    (0..n)
        .map(|i| BackupPersona {
            purpose: fill.repeat(MAX_PURPOSE_LEN),
            index: u32::MAX,
            name: Some(fill.repeat(MAX_NAME_LEN)),
            pubkey: hex_encode(&key(i as u8, salt)),
        })
        .collect()
}

/// `n` personas at the shortest record: purpose `x`, no label.
fn minimal_personas(n: usize) -> Vec<BackupPersona> {
    (0..n)
        .map(|i| BackupPersona { purpose: "x".into(), index: 0, name: None, pubkey: hex_encode(&key(i as u8, 0x77)) })
        .collect()
}

fn payload(identities: Vec<(Vec<BackupPersona>, u8)>) -> BackupPayload {
    BackupPayload {
        created_at: 0,
        device_id: "cd".repeat(32),
        masters: identities
            .into_iter()
            .enumerate()
            .map(|(m, (personas, slots))| BackupMaster {
                slot: m as u8,
                label: format!("Identity {m}"),
                mode: 1,
                derivation_version: 1,
                pubkey: hex_encode(&master_pubkey(m as u8)),
                connection_slots: (0..slots).map(|i| slot(m as u8, i)).collect(),
                personas: Some(PersonaList::Entries(personas)),
            })
            .collect(),
        bridge_secret: String::new(),
        note_inventory: None,
        note_inventory_unreadable: 0,
        persona_registry_unreadable: 0,
    }
}

struct Staged {
    name: &'static str,
    bytes: u32,
    personas: u16,
    persona_bytes: usize,
    peak: Cost,
    held: usize,
    admission: usize,
    admission_v1: usize,
}

/// Stage `p` as a version 2 import, from BEGIN to `finish`, and measure it.
fn stage(name: &'static str, p: &BackupPayload) -> (heartwood_common::backup::StagedImport, Staged) {
    let (stream, manifest, personas) = import_stream_for(p, STREAM_VERSION_PERSONAS).unwrap();
    let begin_frame = encode_import_begin_v2(&manifest, personas);
    let chunks = chunk_ranges(&stream, usize::from(IMPORT_BUDGET));
    let persona_bytes: usize =
        records(&stream).map(Result::unwrap).filter(|r| r.0 == TAG_PERSONA).map(|r| RECORD_HEADER + r.1.len()).sum();
    let ((staged, peak), held_bytes) = held(|| {
        measure(|| {
            let begin = decode_import_begin(&begin_frame).unwrap();
            let mut stager = ImportStager::begin(begin, &Plenty).unwrap();
            for (from, range) in &chunks {
                stager.push_chunk(*from, &stream[range.clone()], &Plenty).unwrap();
            }
            stager.finish().unwrap()
        })
    });
    let figures = Staged {
        name,
        bytes: manifest.bytes,
        personas,
        persona_bytes,
        peak,
        held: held_bytes,
        admission: import_admission_bytes_for(manifest.bytes, personas),
        admission_v1: import_admission_bytes(manifest.bytes),
    };
    (staged, figures)
}

/// The apply's append, modelled: from the tail chunk on, each touched chunk
/// read (an absent one is empty), cut at the old count, filled and encoded,
/// one chunk at a time. Returns the encoded chunk lengths it would write.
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
        written.push(encode_chunk(&entries).unwrap().len());
    }
    written
}

#[test]
fn persona_registry_backup_costs() {
    // ---- the import: staged peak against admission ----
    let family = payload((0..3).map(|m| (family_personas(m), [17, 17, 16][m as usize])).collect());
    let cases = [
        ("family: 3 ids, 17/17/16 slots, 15 personas", family.clone()),
        ("family personas, no slots", payload((0..3).map(|m| (family_personas(m), 0)).collect())),
        ("64 minimal personas", payload(vec![(minimal_personas(64), 0)])),
        ("64 at the caps, plain", payload(vec![(capped_personas(64, "p", 0x31), 0)])),
        ("64 at the caps, escaped", payload(vec![(capped_personas(64, "\u{1}", 0x32), 0)])),
        ("64 plain caps + 32 slots", payload(vec![(capped_personas(64, "p", 0x33), 32)])),
        ("32 slots, no personas", payload(vec![(Vec::new(), 32)])),
    ];
    println!("\nStream version 2 import, staged from BEGIN to finish (host 64-bit)");
    println!("| Case | Stream bytes | P records (bytes) | Staging peak / largest | Held to the card | Admission v2 | v1 formula |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    let mut family_staged = None;
    for (name, p) in &cases {
        let (staged, f) = stage(name, p);
        println!(
            "| {} | {} | {} ({}) | {} / {} | {} | {} | {} |",
            f.name, f.bytes, f.personas, f.persona_bytes, f.peak.peak, f.peak.largest, f.held, f.admission, f.admission_v1
        );
        assert!(f.peak.peak <= f.admission, "{}: staging peak {} over admission {}", f.name, f.peak.peak, f.admission);
        // The largest block is a list reserved at its declared count (a
        // table of 32 pairings, or 64 personas), never a record's parse.
        let lists = (32 * core::mem::size_of::<ConnectSlot>()).max(64 * core::mem::size_of::<StagedPersona>());
        assert!(f.peak.largest <= lists.max(2 * MAX_PERSONA_RECORD), "{}: largest block {}", f.name, f.peak.largest);
        if f.personas == 0 {
            assert_eq!(f.admission, f.admission_v1, "no personas: version 1's admission");
        }
        if *name == "family: 3 ids, 17/17/16 slots, 15 personas" {
            family_staged = Some(staged);
        }
    }
    // The flagged risk, measured: personas staged to their full share of a
    // record would not have fitted version 1's formula on its own.
    let (_, plain) = stage("plain", &payload(vec![(capped_personas(64, "p", 0x34), 0)]));
    let persona_share = (plain.held as f64) / (plain.persona_bytes as f64);
    println!("Staged persona heap per P record byte (plain caps): {persona_share:.2}");
    assert!(persona_share > 0.5, "personas stage to more than half their records");

    // ---- the check before the card, with the real derivation ----
    let staged = family_staged.unwrap();
    let device: Vec<(u8, [u8; 32])> = (0..3).map(|m| (m, master_pubkey(m))).collect();
    let ((), check) = measure(|| {
        let mut plan = plan_restore(staged, &device).unwrap();
        let derives = |slot: u8, p: &StagedPersona| {
            let root = derive::persona_root(&master_secret(slot), true).unwrap();
            derive::derives_to(&root, &p.purpose, p.index, &p.pubkey)
        };
        plan.plan_personas(|_| false, 64).unwrap();
        plan.verify_personas(derives).unwrap();
        assert_eq!(plan.additions.len(), 15);
    });
    // The same at the registry's largest: 64 derived personas at the cap
    // lengths (one identity), all to add.
    let root = derive::persona_root(&master_secret(0), true).unwrap();
    let wide: Vec<BackupPersona> = (0..64u8)
        .map(|n| {
            let mut purpose = format!("nostr:persona:{n:02}-");
            purpose.push_str(&"p".repeat(MAX_PURPOSE_LEN - purpose.len()));
            let id = derive::derive(&root, &purpose, 0).unwrap();
            BackupPersona { purpose, index: id.index, name: Some("n".repeat(MAX_NAME_LEN)), pubkey: hex_encode(&id.public_key) }
        })
        .collect();
    drop(root);
    let (staged_64, _) = stage("64 derived", &payload(vec![(wide, 0)]));
    let ((), check_64) = measure(|| {
        let mut plan = plan_restore(staged_64, &device).unwrap();
        let derives = |slot: u8, p: &StagedPersona| {
            let root = derive::persona_root(&master_secret(slot), true).unwrap();
            derive::derives_to(&root, &p.purpose, p.index, &p.pubkey)
        };
        plan.plan_personas(|_| false, 64).unwrap();
        plan.verify_personas(derives).unwrap();
        assert_eq!(plan.additions.len(), 64);
    });

    // ---- refusals ----
    // An over-long P record is refused before it is parsed or asked for.
    let mut long = family.clone();
    if let Some(PersonaList::Entries(list)) = long.masters[0].personas.as_mut() {
        list[0].purpose = "q".repeat(MAX_PURPOSE_LEN + 1);
    }
    let (stream, manifest, personas) = {
        // Written by hand: the host's writer only writes what a board reads.
        let mut ok = family.clone();
        ok.masters.truncate(1);
        import_stream_for(&ok, STREAM_VERSION_PERSONAS).unwrap()
    };
    let begin_frame = encode_import_begin_v2(&manifest, personas);
    // Records H and M, then a P made too long by padding, built beforehand.
    let mut chunk = Vec::new();
    let mut recs = records(&stream);
    for _ in 0..2 {
        let (tag, body) = recs.next().unwrap().unwrap();
        heartwood_common::backup_stream::push_record(&mut chunk, tag, body);
    }
    let pad = format!(r#"{{"purpose":"x","index":0,"pubkey":"{}","pad":"{}"}}"#, "ab".repeat(32), " ".repeat(MAX_PERSONA_RECORD));
    heartwood_common::backup_stream::push_record(&mut chunk, TAG_PERSONA, pad.as_bytes());
    let (refused, refusal) = measure(|| {
        let mut stager = ImportStager::begin(decode_import_begin(&begin_frame).unwrap(), &Plenty).unwrap();
        stager.push_chunk(0, &chunk, &Plenty).map(|_| ())
    });
    assert!(refused.is_err());

    // A one-frame import of a file carrying personas: they are skipped
    // unread, so the staging costs what the file without them costs.
    let one_frame_with = serde_json::to_vec(&family).unwrap();
    let (one_frame_plain, _) = family.without_personas();
    let one_frame_without = serde_json::to_vec(&one_frame_plain).unwrap();
    let (with, with_cost) = measure(|| stage_one_frame_import(&one_frame_with).map(|s| s.masters.len()));
    let (without, without_cost) = measure(|| stage_one_frame_import(&one_frame_without).map(|s| s.masters.len()));
    assert_eq!(with.unwrap(), without.unwrap());
    // serde_json skips a nested value with a small stack of its own (its
    // `scratch`, 8 bytes at first, reused): that is all the lists cost.
    assert!(
        with_cost.peak <= without_cost.peak + 64,
        "a one-frame import allocates nothing for personas: {} vs {}",
        with_cost.peak,
        without_cost.peak
    );
    let mut many = family.clone();
    for m in &mut many.masters {
        m.personas = Some(PersonaList::Entries(capped_personas(64, "\u{1}", 0x35)));
    }
    let one_frame_many = serde_json::to_vec(&many).unwrap();
    let (_, many_cost) = measure(|| stage_one_frame_import(&one_frame_many).map(|s| s.masters.len()));
    assert_eq!(many_cost.peak, with_cost.peak, "the lists' size changes nothing");

    // ---- the apply, modelled: append onto the registry as stored ----
    let all: Vec<PackedPersona> = (0..3u8)
        .flat_map(|m| {
            family_personas(m).into_iter().map(move |p| PackedPersona {
                master_slot: m,
                index: p.index,
                pubkey: heartwood_common::hex::hex_decode(&p.pubkey).unwrap().try_into().unwrap(),
                purpose: p.purpose,
                name: p.name,
            })
        })
        .collect();
    let worst: Vec<PackedPersona> = (0..64u8)
        .map(|n| PackedPersona {
            master_slot: n % 8,
            index: u32::MAX,
            pubkey: [n; 32],
            purpose: "\u{1}".repeat(MAX_PURPOSE_LEN),
            name: Some("\u{1}".repeat(MAX_NAME_LEN)),
        })
        .collect();
    let existing: Vec<PackedPersona> = (0..49u8)
        .map(|n| PackedPersona {
            master_slot: 0,
            index: u32::from(n),
            pubkey: [n ^ 0x5a; 32],
            purpose: format!("nostr:persona:other-{n}"),
            name: None,
        })
        .collect();
    let stored_49: Vec<Vec<u8>> = existing.chunks(CHUNK_CAPACITY).map(|c| encode_chunk(c).unwrap()).collect();
    let (written_49, apply_49) = measure(|| append(&stored_49, 49, &all));
    let (written_worst, apply_worst) = measure(|| append(&[], 0, &worst));

    println!("Check before the card (plan + re-derive 15), peak / largest: {} / {}", check.peak, check.largest);
    println!("Check before the card (plan + re-derive 64 at the caps), peak / largest: {} / {}", check_64.peak, check_64.largest);
    println!("Over-long P record refused after H and M, peak: {}", refusal.peak);
    println!(
        "One-frame import of the family file, without / with 15 / with 192 escaped personas, peak: {} / {} / {}",
        without_cost.peak, with_cost.peak, many_cost.peak
    );
    println!("Apply (model) onto 49 registered, peak / largest: {} / {} ({written_49:?})", apply_49.peak, apply_49.largest);
    println!("Apply (model) of 64 worst, peak / largest: {} / {} ({written_worst:?})", apply_worst.peak, apply_worst.largest);

    // Loose ceilings, so a change that moves these is noticed.
    assert!(check.peak < 8_192, "check {}", check.peak);
    assert!(check_64.peak < 24_576, "check of 64 {}", check_64.peak);
    // Identity 0's table (17 pairings) and personas (5) reserved at their
    // declared counts, then the long record refused unparsed.
    let reserved = 17 * core::mem::size_of::<ConnectSlot>() + 5 * core::mem::size_of::<StagedPersona>();
    assert!(refusal.peak < reserved + 1_024, "refusal {} against {reserved} reserved", refusal.peak);
    assert!(apply_worst.peak < 16_384, "worst apply {}", apply_worst.peak);
    assert!(apply_49.largest <= 4_096, "one chunk at a time {}", apply_49.largest);
    drop(long);
}
