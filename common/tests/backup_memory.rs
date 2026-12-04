//! Heap cost of a backup export and import, today and as a record stream.
//!
//! The family target is one T-Display (classic ESP32, no PSRAM) holding three
//! identities and about 50 app pairings. The backup export (frame 0x51) and
//! import (0x52) are one frame of plaintext `BackupPayload` JSON each; the
//! encrypted envelope is made and opened by the host. This measures, with a
//! counting allocator:
//!
//! * the export as `firmware/src/backup.rs::handle_export` builds it: every
//!   table cloned through `exported_slots`, the payload serialised with
//!   `serde_json::to_vec`, and the frame copy `write_frame` makes;
//! * the import as `handle_import` runs it: the frame payload, the parsed
//!   payload, the sanitised tables, a rollback snapshot cloned per master and
//!   the new table cloned into the engine, one record encoded per save;
//! * the record stream as built (`backup_stream.rs`, frames 0x68 to 0x6E):
//!   the export's BEGIN (the manifest of the redacted view before the card
//!   and of the real one after it) and every chunk as a request asks for it
//!   (`serve_export_chunk`: the stream counted and hashed again, then one
//!   chunk buffer); the import's BEGIN, each chunk as its own frame payload,
//!   COMMIT, the shared checks (`plan_restore`) and the apply by move; and
//!   the import refused part way, by a short transfer (code 10) and by the
//!   board running out of room on its last ask (code 11).
//!
//! The stream is also checked for what it promises: an export walked chunk by
//! chunk reassembles (`assemble_export`, which checks the SHA-256 manifest
//! first) into the same v1 JSON value the one-frame export makes, a streamed
//! import leaves the same tables as today's, and a refused one none at all.
//!
//! Its own test binary, with one test, so the counting allocator sees only the
//! code under measurement. Host figures are 64-bit; on the ESP32 pointers and
//! vector headers are half the size, the text and key bytes the same, and the
//! ESP-IDF heap adds a header to every block, which this does not count.
#![cfg(all(feature = "nip46", feature = "std"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};


use heartwood_common::backup::{
    inspect_imported_inventory, plan_restore, BackupMaster, BackupPayload, ExportMaster,
    ExportView, ImportRefusal, NoteInventory, NoteInventoryEntry,
};
use heartwood_common::backup_stream::{ImportBegin, STREAM_VERSION, 
    assemble_export, chunk_ranges, decode_export_chunk, encode_import_begin, encode_import_chunk, export_manifest,
    import_stream, records, serve_export_chunk, CommitReply, HeapRoom, ImportReply, ImportStager, Manifest, SessionId,
    ExportStreamError, StreamSessions, END_OF_STREAM, EXPORT_BUDGET, EXPORT_CHUNK_HEADER, IMPORT_BUDGET, IMPORT_CHUNK_HEADER,
};
use heartwood_common::client_grants::GrantSnapshot;
use heartwood_common::hex::hex_encode;
use heartwood_common::owner_pairing::strip_owner_names;
use heartwood_common::pairing_record;
use heartwood_common::policy::{
    authorize_pubkey_on_unique_slot, grant_slot_signing, identity_tag, migrate_client_grants,
    record_client_identity, remove_ambiguous_pubkeys, sanitise_imported_slot, ConnectSlot,
    CONNECT_SAFE_METHODS, EXACT_POLICY_METHODS,
};
use heartwood_common::types::FRAME_OVERHEAD;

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

// ---- fixtures ----

fn key(seed: u8, salt: u8) -> [u8; 32] {
    let mut k = [seed; 32];
    k[0] = salt;
    k[31] = seed.wrapping_mul(31).wrapping_add(salt);
    k
}

const LABELS: [&str; 6] = ["nostrudel desktop", "Amethyst phone", "Coracle", "Primal web", "signet-app", "Wordle clone"];

/// A pairing as the board makes one (`pairing_heap.rs`'s `make_typical`, and
/// `firmware_policy_host_tests`' `add_typical_pairing_to`): safe methods, a
/// key bound, signing granted on the first press, one identity approved.
fn board_slot(master: u8, index: u8) -> ConnectSlot {
    let b = master.wrapping_mul(32).wrapping_add(index);
    let json = serde_json::json!([{
        "slot_index": index,
        "label": format!("{} {index}", LABELS[index as usize % LABELS.len()]),
        "secret": hex_encode(&key(b, 0x5e)),
        "allowed_methods": CONNECT_SAFE_METHODS,
        "auto_approve": true,
    }]);
    let mut table: Vec<ConnectSlot> = serde_json::from_value(json).unwrap();
    migrate_client_grants(&mut table).unwrap();
    let client = hex_encode(&key(b, 0xc1));
    assert!(authorize_pubkey_on_unique_slot(&mut table, index, &client));
    let mut slot = table.pop().unwrap();
    grant_slot_signing(&mut slot);
    assert!(record_client_identity(&mut slot, &client, &[0x99; 32]));
    slot
}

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

/// The largest slot the caps allow (`list_clients_memory.rs`'s `max_slot`,
/// with every method an exact policy may name, `EXACT_POLICY_METHODS`, since
/// an import refuses any other).
fn max_slot(master: u8, index: u8) -> ConnectSlot {
    let b = master.wrapping_mul(32).wrapping_add(index);
    let clients: Vec<[u8; 32]> = (0..8).map(|i| key(b, 0xc0 + i)).collect();
    let identities: Vec<[u8; 32]> = (0..16).map(|i| key(b, 0xa0 + i)).collect();
    let tags: String = identities
        .iter()
        .map(|id| String::from_utf8(identity_tag(id).to_vec()).unwrap())
        .collect();
    let mut slot = ConnectSlot {
        slot_index: index,
        label: format!("{:-<64}", format!("App number {index} with a long label ")),
        secret: key(b, 0x5e),
        current_pubkey: Some(clients[0]),
        allowed_methods: EXACT_POLICY_METHODS.iter().map(|m| m.to_string()).collect(),
        allowed_kinds: (0..64).map(|i| 30_000 + i).collect(),
        auto_approve: true,
        signing_approved: true,
        strict_permissions: true,
        authorized_pubkeys: clients.clone(),
        escalate: true,
        petition_on_deny: true,
        audit_child_wrap: true,
        guardian_notice_wrap: true,
        bound_identity: Some(hex_encode(&identities[0])),
        approved_identities: tags,
        was_bound: true,
        client_grants: None,
    };
    let mut grants = GrantSnapshot::from_legacy(&slot).expect("max legacy grants");
    for n in 0..16 {
        grants.approve(&clients[n % clients.len()], &identities[n]).expect("max approval");
    }
    slot.client_grants = Some(grants);
    slot.approved_identities.clear();
    slot
}

fn tables(per_master: &[u8], make: fn(u8, u8) -> ConnectSlot) -> Vec<Vec<ConnectSlot>> {
    per_master
        .iter()
        .enumerate()
        .map(|(m, &n)| (0..n).map(|i| make(m as u8, i)).collect())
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

const DEVICE_ID: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"; // pragma: allow-secret
const BRIDGE: &str = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"; // pragma: allow-secret

fn master_pubkey(m: usize) -> String {
    hex_encode(&key(m as u8, 0xaa))
}

fn exported(table: &[ConnectSlot]) -> Vec<ConnectSlot> {
    let mut slots = table.to_vec();
    for slot in &mut slots {
        strip_owner_names(&mut slot.allowed_methods);
    }
    slots
}

// ---- today: one frame each way ----

/// `handle_export` from the approval on: masters and their exported slots
/// collected, the payload serialised, and `write_frame`'s copy of it into the
/// frame (`frame::build_frame` reserves payload plus overhead and copies),
/// modelled past the frame limit as if it were not there.
fn current_export(tables: &[Vec<ConnectSlot>]) -> Vec<u8> {
    let json = current_export_json(tables);
    let mut frame = Vec::with_capacity(json.len() + FRAME_OVERHEAD);
    frame.extend_from_slice(&json);
    drop(frame);
    json
}

/// The same up to `serde_json::to_vec`, where phase C's refusal of an export
/// over one frame branches off: no frame copy is made on that path.
fn current_export_json(tables: &[Vec<ConnectSlot>]) -> Vec<u8> {
    let masters = tables
        .iter()
        .enumerate()
        .map(|(m, t)| BackupMaster {
            personas: None,
            slot: m as u8,
            label: format!("Identity {m}"),
            mode: 1,
            derivation_version: 1,
            pubkey: master_pubkey(m),
            connection_slots: exported(t),
        })
        .collect();
    let payload = BackupPayload {
        persona_registry_unreadable: 0,
        created_at: 0,
        device_id: DEVICE_ID.to_string(),
        masters,
        bridge_secret: BRIDGE.to_string(),
        note_inventory: Some(NoteInventory::Entries(inventory())),
        note_inventory_unreadable: 0,
    };
    serde_json::to_vec(&payload).unwrap()
}

/// `handle_import` on the plaintext a host sends (the matched masters, the
/// inventory stripped, as Sapwood sends it), over `engine`, the tables the
/// board already holds. The frame payload stays alive for the whole handler
/// (main.rs scrubs it after the handler returns).
fn current_import(engine: &mut [Vec<ConnectSlot>], json: &[u8]) {
    let payload_bytes = json.to_vec();
    let backup: BackupPayload = serde_json::from_slice(&payload_bytes).unwrap();
    let _ = inspect_imported_inventory(&backup);
    let mut masters = backup.masters;
    for bm in &mut masters {
        for slot in &mut bm.connection_slots {
            sanitise_imported_slot(slot).unwrap();
        }
    }
    for bm in &mut masters {
        remove_ambiguous_pubkeys(&mut bm.connection_slots);
        migrate_client_grants(&mut bm.connection_slots).unwrap();
    }
    let mut snapshots = Vec::new();
    for (i, bm) in masters.iter().enumerate() {
        snapshots.push(engine[i].clone());
        engine[i].clear();
        engine[i].extend(bm.connection_slots.iter().cloned());
        let record = pairing_record::encode(&engine[i], usize::MAX).ok().expect("encodes");
        drop(record);
    }
    drop(snapshots);
    drop(masters);
    drop(payload_bytes);
}

/// The plaintext a host sends to import `tables`: the one-frame export with
/// the inventory stripped (`importBackup` in Sapwood's `backup.ts`).
fn import_json(tables: &[Vec<ConnectSlot>]) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(&current_export(tables)).unwrap();
    let obj = v.as_object_mut().unwrap();
    obj.remove("note_inventory");
    obj.remove("note_inventory_unreadable");
    serde_json::to_vec(&v).unwrap()
}

// ---- the record stream, as built (`backup_stream.rs`) ----

/// What the board exports, as it holds it: its tables, its inventory.
struct Board<'a> {
    tables: &'a [Vec<ConnectSlot>],
    labels: Vec<String>,
    pubkeys: Vec<String>,
    inventory: Vec<NoteInventoryEntry>,
}

impl Board<'_> {
    fn new(tables: &[Vec<ConnectSlot>]) -> Board<'_> {
        Board {
            tables,
            labels: (0..tables.len()).map(|m| format!("Identity {m}")).collect(),
            pubkeys: (0..tables.len()).map(master_pubkey).collect(),
            inventory: inventory(),
        }
    }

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

fn view<'a>(masters: &'a [ExportMaster<'a>], inventory: &'a [NoteInventoryEntry], redacted: bool) -> ExportView<'a> {
    ExportView {
        stream_version: heartwood_common::backup_stream::STREAM_VERSION,
        personas_unreadable: 0,
        device_id: DEVICE_ID,
        masters,
        bridge_secret: BRIDGE,
        note_inventory: inventory,
        note_inventory_unreadable: 0,
        redacted,
    }
}

const SESSION: SessionId = [0x5a; 8];

/// The board's export from the hold on: the manifest of the redacted view
/// (before the card) and the real one (after it), then every chunk served
/// as a request asks for it (the stream counted and hashed again, then the
/// chunk written), each dropped once sent. Peaks of the BEGIN and of the
/// worst chunk, the chunk count, and the stream the host received.
fn board_export(board: &Board<'_>) -> (Cost, Cost, usize, Vec<u8>, Manifest) {
    let masters = board.masters();
    let ((manifest, _), begin) = measure(|| {
        let _ = export_manifest(&view(&masters, &board.inventory, true)).unwrap();
        export_manifest(&view(&masters, &board.inventory, false)).unwrap()
    });
    let mut worst = Cost { peak: 0, largest: 0 };
    let mut stream = Vec::new();
    let mut from = 0u16;
    let mut chunks = 0;
    loop {
        let v = view(&masters, &board.inventory, false);
        let (chunk, cost) = measure(|| serve_export_chunk(&v, &SESSION, &manifest, from).unwrap());
        worst.peak = worst.peak.max(cost.peak);
        worst.largest = worst.largest.max(cost.largest);
        chunks += 1;
        let (_, _, next, recs) = decode_export_chunk(&chunk).unwrap();
        stream.extend_from_slice(recs);
        if next == END_OF_STREAM {
            break;
        }
        from = next;
    }
    (begin, worst, chunks, stream, manifest)
}

struct Plenty;
impl HeapRoom for Plenty {
    fn room_for(&self, _: usize) -> bool {
        true
    }
}

/// Room for the first `n` asks only: the board running short part way.
struct Until(std::cell::Cell<usize>);
impl HeapRoom for Until {
    fn room_for(&self, _: usize) -> bool {
        let left = self.0.get();
        self.0.set(left.saturating_sub(1));
        left > 0
    }
}

fn device_masters(n: usize) -> Vec<(u8, [u8; 32])> {
    (0..n).map(|m| (m as u8, key(m as u8, 0xaa))).collect()
}

enum Ending {
    /// Every chunk, then COMMIT, the shared checks, and the apply.
    Apply,
    /// Every chunk but the last, then COMMIT: refused 10.
    Truncated,
    /// The board runs out of room on its last ask: refused 11.
    OutOfMemory(usize),
}

/// The board's side of an import: BEGIN, each chunk arriving as its own
/// frame payload (read_frame's allocation, scrubbed and dropped once its
/// records are staged), COMMIT, `plan_restore`, then the apply by move as
/// `PolicyEngine::apply_backup_restore` does it, the old tables kept for
/// rollback until the last save and each new one encoded as its record.
fn board_import(engine: &mut [Vec<ConnectSlot>], stream: &[u8], manifest: Manifest, ending: &Ending) -> Option<ImportRefusal> {
    let mut sessions: StreamSessions<()> = StreamSessions::new();
    let out_of_memory;
    let room: &dyn HeapRoom = match ending {
        Ending::OutOfMemory(asks) => {
            out_of_memory = Until(std::cell::Cell::new(*asks));
            &out_of_memory
        }
        _ => &Plenty,
    };
    let begin = encode_import_begin(&manifest).to_vec();
    match sessions.begin_import(&begin, SESSION, room, 0) {
        ImportReply::Ack(_) => {}
        ImportReply::Refused(code) => return Some(code),
        ImportReply::Unknown => panic!("BEGIN is never unknown"),
    }
    let chunks = chunk_ranges(stream, usize::from(IMPORT_BUDGET));
    let send = if matches!(ending, Ending::Truncated) { chunks.len() - 1 } else { chunks.len() };
    for (from, range) in &chunks[..send] {
        let mut frame = encode_import_chunk(&SESSION, *from, &stream[range.clone()]);
        let reply = sessions.import_chunk(&frame, room, 1);
        frame.iter_mut().for_each(|b| *b = 0);
        drop(frame);
        match reply {
            ImportReply::Ack(_) => {}
            ImportReply::Refused(code) => return Some(code),
            ImportReply::Unknown => panic!("the session is live"),
        }
    }
    let staged = match sessions.commit(&SESSION) {
        CommitReply::Staged(staged) => staged,
        CommitReply::Refused(code) => return Some(code),
        CommitReply::Unknown => panic!("the session is live"),
    };
    let plan = match plan_restore(staged, &device_masters(engine.len())) {
        Ok(plan) => plan,
        Err(code) => return Some(code),
    };
    // The hold would be here. Then apply by move.
    let mut rollback = Vec::new();
    for (device_slot, table) in plan.restores {
        let i = usize::from(device_slot);
        rollback.push(std::mem::replace(&mut engine[i], table.into_vec()));
        let record = pairing_record::encode(&engine[i], usize::MAX).ok().expect("encodes");
        drop(record);
    }
    drop(rollback);
    None
}

/// How many times a whole import asks the board for room.
fn room_asks(stream: &[u8], manifest: Manifest, tables: usize) -> usize {
    struct Count(std::cell::Cell<usize>);
    impl HeapRoom for Count {
        fn room_for(&self, _: usize) -> bool {
            self.0.set(self.0.get() + 1);
            true
        }
    }
    let count = Count(std::cell::Cell::new(0));
    let mut sessions: StreamSessions<()> = StreamSessions::new();
    let _ = sessions.begin_import(&encode_import_begin(&manifest), SESSION, &count, 0);
    for (from, range) in chunk_ranges(stream, usize::from(IMPORT_BUDGET)) {
        let _ = sessions.import_chunk(&encode_import_chunk(&SESSION, from, &stream[range]), &count, 1);
    }
    let _ = tables;
    count.0.get()
}

// ---- the measurement ----

struct Case {
    name: &'static str,
    per_master: &'static [u8],
    make: fn(u8, u8) -> ConnectSlot,
}

const CASES: &[Case] = &[
    Case { name: "board 32 on one", per_master: &[32], make: board_slot },
    Case { name: "board 17/17/16 (family)", per_master: &[17, 17, 16], make: board_slot },
    Case { name: "board 32/32/32", per_master: &[32, 32, 32], make: board_slot },
    Case { name: "persona 17/17/16 (family)", per_master: &[17, 17, 16], make: family_slot },
    Case { name: "persona 32/32/32", per_master: &[32, 32, 32], make: family_slot },
    Case { name: "max-cap 32 on one", per_master: &[32], make: max_slot },
];

#[test]
fn backup_heap_cost() {
    println!(
        "{:<26} {:>4} {:>6} {:>6} {:>6} | {:>7} {:>7} | {:>7} {:>7} {:>7} | {:>6} {:>6} {:>3} | {:>6} {:>7} {:>7} {:>7} {:>7}",
        "case", "apps", "held", "record", "v1JSON",
        "exp pk", "exp big",
        "imp emp", "imp ful", "imp big",
        "begin", "chunk", "chk",
        "staged", "stg emp", "stg ful", "refuse", "oom",
    );
    for case in CASES {
        let apps: usize = case.per_master.iter().map(|&n| n as usize).sum();

        // What the tables hold, and their compact records, for scale.
        let (live, held_bytes) = held(|| tables(case.per_master, case.make));
        let record_bytes: usize = live
            .iter()
            .map(|t| match pairing_record::encode(t, usize::MAX) {
                Ok(r) => r.len(),
                Err(pairing_record::EncodeError::Invalid(e)) => panic!("{}: invalid table: {e}", case.name),
                Err(pairing_record::EncodeError::Unrepresentable(e)) => panic!("{}: unrepresentable: {e}", case.name),
                Err(_) => panic!("{}: does not encode", case.name),
            })
            .sum();

        // Today's export.
        let (json, export) = measure(|| current_export(&live));
        let (refused, refusal) = measure(|| current_export_json(&live));
        assert_eq!(refused, json);
        drop(refused);
        let v1: serde_json::Value = serde_json::from_slice(&json).unwrap();

        // Today's import, onto empty tables and over full ones.
        let wire = import_json(&live);
        let mut empty: Vec<Vec<ConnectSlot>> = vec![Vec::new(); live.len()];
        let ((), import_empty) = measure(|| current_import(&mut empty, &wire));
        let mut full = live.clone();
        let ((), import_full) = measure(|| current_import(&mut full, &wire));
        drop(empty);
        drop(full);

        // The record stream: the board's export, BEGIN then chunk by chunk.
        let board = Board::new(&live);
        let (begin, chunk, chunk_count, stream, manifest) = board_export(&board);
        // And the host's reassembly is the v1 payload, value for value.
        let rebuilt = assemble_export(&stream, &manifest, STREAM_VERSION).expect("the stream checks out");
        assert_eq!(serde_json::to_value(&rebuilt).unwrap(), v1, "{}: the record stream rebuilds the v1 payload", case.name);
        let largest_record = records(&stream).map(|r| r.unwrap().1.len() + 3).max().unwrap();

        // The record stream: the board's import, staged then applied.
        let payload: BackupPayload = serde_json::from_slice(&wire).unwrap();
        let (import_records, import_manifest) = import_stream(&payload).unwrap();
        let mut empty: Vec<Vec<ConnectSlot>> = vec![Vec::new(); live.len()];
        let (refused, stage_empty) = measure(|| board_import(&mut empty, &import_records, import_manifest, &Ending::Apply));
        assert_eq!(refused, None);
        let mut today: Vec<Vec<ConnectSlot>> = vec![Vec::new(); live.len()];
        current_import(&mut today, &wire);
        for (a, b) in empty.iter().zip(&today) {
            assert!(pairing_record::tables_identical(a, b), "{}: the same tables either way", case.name);
        }
        let mut full = live.clone();
        let (refused, stage_full) = measure(|| board_import(&mut full, &import_records, import_manifest, &Ending::Apply));
        assert_eq!(refused, None);

        // A transfer cut short, and one the board runs out of room for on
        // its last ask: refused, the tables untouched.
        let mut untouched = live.clone();
        let (refused, truncated) = measure(|| board_import(&mut untouched, &import_records, import_manifest, &Ending::Truncated));
        assert_eq!(refused, Some(ImportRefusal::TransferIncomplete));
        let asks = room_asks(&import_records, import_manifest, live.len());
        let (refused, oom) = measure(|| board_import(&mut untouched, &import_records, import_manifest, &Ending::OutOfMemory(asks - 1)));
        assert_eq!(refused, Some(ImportRefusal::LowMemory));
        for (a, b) in untouched.iter().zip(&live) {
            assert!(pairing_record::tables_identical(a, b), "{}: a refused import changed a table", case.name);
        }

        // Staged tables alone, as the stream stages them: what COMMIT must
        // find room for.
        let (staged_only, staged_bytes) = held(|| {
            let mut stager = ImportStager::begin(ImportBegin::v1(import_manifest), &Plenty).unwrap();
            for (from, range) in chunk_ranges(&import_records, usize::from(IMPORT_BUDGET)) {
                stager.push_chunk(from, &import_records[range], &Plenty).unwrap();
            }
            stager.finish().unwrap()
        });
        drop(staged_only);

        println!(
            "{:<26} {:>4} {:>6} {:>6} {:>6} | {:>7} {:>7} | {:>7} {:>7} {:>7} | {:>6} {:>6} {:>3} | {:>6} {:>7} {:>7} {:>7} {:>7}",
            case.name, apps, held_bytes, record_bytes, json.len(),
            export.peak, export.largest,
            import_empty.peak, import_full.peak, import_full.largest,
            begin.peak, chunk.peak, chunk_count,
            staged_bytes, stage_empty.peak, stage_full.peak, truncated.peak, oom.peak,
        );
        println!(
            "{:<26} streamed export: largest record {} B, chunk largest block {} B; \
             streamed import largest block {} B (onto empty) / {} B (over full)",
            "", largest_record, chunk.largest, stage_empty.largest, stage_full.largest,
        );
        println!(
            "{:<26} today's export up to the one-frame refusal (no frame copy): peak {} B, largest {} B",
            "", refusal.peak, refusal.largest,
        );

        // Ceilings. Today's export holds the JSON, its frame copy and a
        // clone of every table at once; the record stream holds one chunk.
        assert!(export.peak >= 2 * json.len(), "{}: export {} for {} B", case.name, export.peak, json.len());
        // BEGIN: one scratch record, the redacted pass's copy of the slot
        // being written, and the serialiser's transients.
        assert!(begin.peak <= 4 * largest_record + 2048, "{}: BEGIN {} over its bound", case.name, begin.peak);
        // A chunk: its buffer, plus the record being written (a slot clone
        // and the serialiser's transients, about twice its JSON) in the
        // scratch buffer, which the manifest pass before it also reused.
        let budget = usize::from(EXPORT_BUDGET);
        let bound = EXPORT_CHUNK_HEADER + budget.max(largest_record) + FRAME_OVERHEAD + 2 * largest_record + 2048;
        assert!(chunk.peak <= bound, "{}: chunked export {} over {bound}", case.name, chunk.peak);
        // The staged import holds the new tables and one chunk at a time.
        // Over full tables the old ones move into the rollback list rather
        // than being cloned, so the peak is the same either way.
        let bound = staged_bytes + 2 * (IMPORT_CHUNK_HEADER + usize::from(IMPORT_BUDGET) + FRAME_OVERHEAD) + record_bytes + 8 * 1024;
        assert!(stage_empty.peak <= bound, "{}: staged import {} over {bound}", case.name, stage_empty.peak);
        assert!(stage_full.peak <= bound, "{}: staged import over full {} over {bound}", case.name, stage_full.peak);
        assert!(stage_full.peak < import_full.peak, "{}: staging beats today's import", case.name);
        // A refusal costs no more than the restore it refused.
        assert!(truncated.peak <= stage_full.peak, "{}: refusal {} over the import", case.name, truncated.peak);
        assert!(oom.peak <= stage_full.peak, "{}: low memory {} over the import", case.name, oom.peak);
    }

    // A label of control bytes stored before phase C's cap (20,000 of
    // them, six bytes each once escaped) is refused by name on its escaped
    // floor before the card, never written into the scratch buffer first.
    // In this test rather than its own, since the counter is global.
    let mut live = tables(&[2], board_slot);
    live[0][1].label = "\u{1}".repeat(20_000);
    let board = Board::new(&live);
    let masters = board.masters();
    let (refused, cost) = measure(|| export_manifest(&view(&masters, &board.inventory, true)));
    assert!(matches!(refused, Err(ExportStreamError::RecordTooLarge { master_slot: 0, slot_index: Some(_) })));
    println!("control-byte label refused before the card: peak {} B", cost.peak);
    assert!(cost.peak < 5 * 1024, "control-byte label: peak {} B", cost.peak);
}
