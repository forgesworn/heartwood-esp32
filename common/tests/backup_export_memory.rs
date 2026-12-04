//! Heap an oversized backup export costs to refuse, and a fitting one to send.
//!
//! The family target (three identities, 17/17/16 apps, each bound to a
//! persona) does not fit the export's one frame. Phase C first refused it
//! only after building the whole JSON: the backup-chunks design measured a
//! 149 KB peak with one 64 KB block on the host for that, more than a
//! T-Display has free, and a failed allocation there resets the board rather
//! than refusing. The firmware now counts the export (`backup::export_len` over
//! a redacted `ExportView` that borrows every table) and refuses before the
//! card, and a fitting export is written once into a buffer reserved
//! fallibly at the counted length plus its frame (`backup::encode_export`).
//!
//! The fixture is the family fixture of the backup-chunks design's
//! measurement (`common/tests/backup_memory.rs` at 7886778), copied as it
//! stands so the two measure the same tables.
//!
//! What it measures is the two common calls, `export_len` and
//! `encode_export`, over views built here. The firmware glue around them in
//! `firmware/src/backup.rs` `handle_export` (reading the tables, the bridge
//! secret's placeholder, the device id, the frame write) is modelled by hand
//! in `count_before_the_card` and the encode step, not run: a change to that
//! glue is not caught here.
//!
//! Its own test binary, with one test, so the counting allocator sees only the
//! code under measurement. Host figures are 64-bit.
#![cfg(all(feature = "nip46", feature = "std"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use heartwood_common::backup::{
    encode_export, export_fits_one_frame, export_len, BackupMaster, BackupPayload, ExportMaster, ExportView,
    NoteInventory, NoteInventoryEntry,
};
use heartwood_common::client_grants::GrantSnapshot;
use heartwood_common::hex::hex_encode;
use heartwood_common::owner_pairing::strip_owner_names;
use heartwood_common::policy::{identity_tag, ConnectSlot};
use heartwood_common::types::{FRAME_OVERHEAD, MAX_PAYLOAD_SIZE};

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
            note_growth(new_size, new_size);
            CURRENT.fetch_sub(layout.size(), SeqCst);
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Most bytes `f` held at once above where it started, and its largest
/// single allocation.
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    let base = CURRENT.load(SeqCst);
    PEAK.store(base, SeqCst);
    LARGEST.store(0, SeqCst);
    let out = f();
    (out, PEAK.load(SeqCst) - base, LARGEST.load(SeqCst))
}

// ---- the family fixture (backup_memory.rs at 7886778) ----

fn key(seed: u8, salt: u8) -> [u8; 32] {
    let mut k = [seed; 32];
    k[0] = salt;
    k[31] = seed.wrapping_mul(31).wrapping_add(salt);
    k
}

const LABELS: [&str; 6] = ["nostrudel desktop", "Amethyst phone", "Coracle", "Primal web", "signet-app", "Wordle clone"];

/// A family app's methods: signing, the identity list, encryption both ways.
const METHODS: &[&str] = &[
    "sign_event", "heartwood_list_identities", "get_public_key", "nip04_encrypt", "nip04_decrypt",
    "nip44_encrypt", "nip44_decrypt",
];

/// A family pairing: a strict policy, bound to one of the master's five
/// personas, and approved for a second (`list_clients_memory.rs`'s
/// `typical_slot`, with the personas shared across a master's apps).
fn family_slot(master: u8, index: u8) -> ConnectSlot {
    let b = master.wrapping_mul(32).wrapping_add(index);
    let persona = |n: u8| key(master, 0xa0 + n % 5);
    let client = key(b, 0xc1);
    let bound = persona(index);
    let extra = persona(index + 1);
    let mut slot = ConnectSlot {
        slot_index: index,
        label: format!("{} {index}", LABELS[index as usize % LABELS.len()]),
        secret: key(b, 0x5e),
        current_pubkey: Some(client),
        allowed_methods: METHODS.iter().map(|m| m.to_string()).collect(),
        allowed_kinds: vec![0, 1, 3, 4, 5, 6, 7, 1059, 1111, 9734, 10002, 30023],
        auto_approve: true,
        signing_approved: true,
        strict_permissions: true,
        authorized_pubkeys: vec![client],
        escalate: false,
        petition_on_deny: false,
        audit_child_wrap: false,
        guardian_notice_wrap: false,
        bound_identity: Some(hex_encode(&bound)),
        approved_identities: String::from_utf8(identity_tag(&extra).to_vec()).unwrap(),
        was_bound: true,
        client_grants: None,
    };
    let mut grants = GrantSnapshot::from_legacy(&slot).expect("family legacy grants");
    grants.approve(&client, &extra).expect("family approval");
    slot.client_grants = Some(grants);
    // An extended slot keeps its approvals in the grant snapshot only
    // (`validate_slot_table`), as the board stores it.
    slot.approved_identities.clear();
    slot
}

fn tables(per_master: &[u8]) -> Vec<Vec<ConnectSlot>> {
    per_master
        .iter()
        .enumerate()
        .map(|(m, &n)| (0..n).map(|i| family_slot(m as u8, i)).collect())
        .collect()
}

/// Four notes, as a family locker might hold: entries are about 200 bytes.
fn inventory() -> Vec<NoteInventoryEntry> {
    (0..4u8)
        .map(|n| NoteInventoryEntry {
            id: format!("a1b2c3{n:02x}"),
            commitment: hex_encode(&key(n, 0x11)),
            state: "confirmed".to_string(),
            amount_msat: 21_000,
            host: "mint.example/withdraw".to_string(),
            key_index: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        })
        .collect()
}

const DEVICE_ID: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"; // dummy fill, not a key; pragma: allow-secret
const BRIDGE: &str = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"; // dummy fill, not a key; pragma: allow-secret

fn master_pubkey(m: usize) -> String {
    hex_encode(&key(m as u8, 0xaa))
}

// ---- the export, as `firmware/src/backup.rs::handle_export` writes it ----

struct Meta {
    label: String,
    pubkey: String,
}

fn metadata(n: usize) -> Vec<Meta> {
    (0..n).map(|m| Meta { label: format!("Identity {m}"), pubkey: master_pubkey(m) }).collect()
}

fn masters<'a>(meta: &'a [Meta], tables: &'a [Vec<ConnectSlot>]) -> Vec<ExportMaster<'a>> {
    meta.iter()
        .zip(tables)
        .enumerate()
        .map(|(m, (meta, table))| ExportMaster {
            personas: &[],
            slot: m as u8,
            label: &meta.label,
            mode: 1,
            derivation_version: 1,
            pubkey: &meta.pubkey,
            table,
        })
        .collect()
}

/// The count before the card: the masters borrowing their tables, the
/// bridge secret and its fingerprint as placeholders, every slot secret
/// zeroed.
fn count_before_the_card(meta: &[Meta], tables: &[Vec<ConnectSlot>], inventory: &[NoteInventoryEntry]) -> usize {
    let masters = masters(meta, tables);
    let placeholder = "0".repeat(64);
    export_len(&ExportView {
        stream_version: heartwood_common::backup_stream::STREAM_VERSION,
        personas_unreadable: 0,
        device_id: &placeholder,
        masters: &masters,
        bridge_secret: &placeholder,
        note_inventory: inventory,
        note_inventory_unreadable: 0,
        redacted: true,
    })
    .unwrap()
}

/// What phase C's first refusal built: every table cloned, the whole JSON.
fn built_whole(meta: &[Meta], tables: &[Vec<ConnectSlot>], inventory: &[NoteInventoryEntry]) -> usize {
    let masters = meta
        .iter()
        .zip(tables)
        .enumerate()
        .map(|(m, (meta, t))| BackupMaster {
            personas: None,
            slot: m as u8,
            label: meta.label.clone(),
            mode: 1,
            derivation_version: 1,
            pubkey: meta.pubkey.clone(),
            connection_slots: {
                let mut slots = t.to_vec();
                for slot in &mut slots {
                    strip_owner_names(&mut slot.allowed_methods);
                }
                slots
            },
        })
        .collect();
    let payload = BackupPayload {
        persona_registry_unreadable: 0,
        created_at: 0,
        device_id: DEVICE_ID.to_string(),
        masters,
        bridge_secret: BRIDGE.to_string(),
        note_inventory: Some(NoteInventory::Entries(inventory.to_vec())),
        note_inventory_unreadable: 0,
    };
    serde_json::to_vec(&payload).unwrap().len()
}

#[test]
fn an_oversized_export_is_refused_for_a_few_kilobytes_and_a_fitting_one_sent_in_one_block() {
    let inventory = inventory();

    // The family target: refused, counted with almost nothing allocated.
    let family = tables(&[17, 17, 16]);
    let meta = metadata(3);
    let (counted, count_peak, count_largest) = measure(|| count_before_the_card(&meta, &family, &inventory));
    let (whole, whole_peak, whole_largest) = measure(|| built_whole(&meta, &family, &inventory));
    // The count stops once the frame is passed: a lower bound, past it.
    assert!(counted <= whole && counted > MAX_PAYLOAD_SIZE, "count {counted}, export {whole}");
    assert!(!export_fits_one_frame(counted), "the family target does not fit: {counted}");
    println!(
        "family 17/17/16: export {whole} B; refusing it by count peaks at {count_peak} B (largest {count_largest} B), \
         building it whole peaked at {whole_peak} B (largest {whole_largest} B)"
    );
    assert!(count_peak < 8 * 1024, "refusal peak {count_peak}");

    // A stored label longer than the frame (older firmware wrote any
    // length) is refused without ever being written out.
    let mut long = tables(&[1, 0, 0]);
    long[0][0].label = "x".repeat(40_000);
    let (counted, long_peak, _) = measure(|| count_before_the_card(&meta, &long, &inventory));
    assert!(!export_fits_one_frame(counted));
    assert!(long_peak < 8 * 1024, "a long stored label is counted, not copied: {long_peak}");
    println!("one stored 40,000-byte label: refused by count at a {long_peak} B peak");

    // Nor one of 20,000 control bytes: under the frame in raw bytes, but six
    // bytes each once escaped, so its floor is 120 KB and it is refused on
    // that floor, never written into the scratch buffer.
    let mut control = tables(&[1, 0, 0]);
    control[0][0].label = "\u{1}".repeat(20_000);
    let (counted, control_peak, _) = measure(|| count_before_the_card(&meta, &control, &inventory));
    assert!(!export_fits_one_frame(counted));
    assert!(control_peak < 8 * 1024, "a control-byte label is counted, not copied: {control_peak}");
    println!("one stored label of 20,000 control bytes: refused by count at a {control_peak} B peak");

    // The largest family export that fits: one block, at its length and
    // the frame's overhead, and a slot's copy at most beside it.
    let n = (1..=17u8).take_while(|&n| export_fits_one_frame(count_before_the_card(&meta, &tables(&[n, n, n]), &inventory))).last().unwrap();
    let fits = tables(&[n, n, n]);
    let counted = count_before_the_card(&meta, &fits, &inventory);
    let masters = masters(&meta, &fits);
    let view = ExportView {
        stream_version: heartwood_common::backup_stream::STREAM_VERSION,
        personas_unreadable: 0,
        device_id: DEVICE_ID,
        masters: &masters,
        bridge_secret: BRIDGE,
        note_inventory: &inventory,
        note_inventory_unreadable: 0,
        redacted: false,
    };
    let (encoded, encode_peak, encode_largest) = measure(|| encode_export(&view, counted).unwrap());
    assert_eq!(encoded.len(), counted);
    println!(
        "family {n}/{n}/{n} ({} apps): export {counted} B; encoding peaks at {encode_peak} B, largest block {encode_largest} B",
        3 * n as usize
    );
    assert_eq!(encode_largest, counted + FRAME_OVERHEAD);
    assert!(encode_peak <= counted + FRAME_OVERHEAD + 2 * 1024, "encode peak {encode_peak}");
}
