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
//! * the record stream of `docs/2026-12-04-chunked-backup-design.md`, as a
//!   model: one chunk buffer for the export, and for the import one chunk
//!   frame at a time plus the staged tables, applied by move. The model is
//!   here, not in `src`, because the design is not decided; when it is built,
//!   point this file at the real codec and keep the ceilings.
//!
//! The model is also checked for what it promises: an export walked chunk by
//! chunk reassembles into the same v1 JSON value the one-frame export makes,
//! and its SHA-256 manifest matches the bytes sent.
//!
//! Its own test binary, with one test, so the counting allocator sees only the
//! code under measurement. Host figures are 64-bit; on the ESP32 pointers and
//! vector headers are half the size, the text and key bytes the same, and the
//! ESP-IDF heap adds a header to every block, which this does not count.
#![cfg(all(feature = "nip46", feature = "std"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use heartwood_common::backup::{
    inspect_imported_inventory, BackupMaster, BackupPayload, NoteInventory, NoteInventoryEntry,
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

const DEVICE_ID: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const BRIDGE: &str = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef";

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
            slot: m as u8,
            label: format!("Identity {m}"),
            mode: 1,
            derivation_version: 1,
            pubkey: master_pubkey(m),
            connection_slots: exported(t),
        })
        .collect();
    let payload = BackupPayload {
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

// ---- the design's record stream (a model) ----
//
// A record is `[tag u8][len u16 BE][len bytes of JSON]`. An export is
// `H`, then per master `M` followed by its `S` records, then `I`; an import
// is the same without `I`. A chunk is whole records, filled to a budget; the
// first record of a chunk may pass the budget, never the frame limit.

const TAG_HEADER: u8 = b'H';
const TAG_MASTER: u8 = b'M';
const TAG_SLOT: u8 = b'S';
const TAG_INVENTORY: u8 = b'I';
/// Session id (8), from (2), next (2) ahead of a chunk's records.
const CHUNK_HEADER: usize = 12;

#[derive(Serialize)]
struct HeaderRecord<'a> {
    v: u8,
    created_at: u64,
    device_id: &'a str,
    bridge_secret: &'a str,
    masters: u8,
    #[serde(default, skip_serializing_if = "is_zero")]
    note_inventory_unreadable: u32,
}

#[derive(Serialize)]
struct MasterRecord<'a> {
    slot: u8,
    label: &'a str,
    mode: u8,
    derivation_version: u8,
    pubkey: &'a str,
    slots: u8,
}

/// The owned form the board stages on import.
#[derive(Deserialize)]
struct MasterIn {
    #[allow(dead_code)]
    slot: u8,
    pubkey: String,
    slots: u8,
}

#[derive(Deserialize)]
struct HeaderIn {
    v: u8,
    bridge_secret: String,
    masters: u8,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Hashing<'a>(&'a mut Sha256);

impl Write for Hashing<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What the board exports, as it holds it: its tables, its inventory.
struct Board<'a> {
    tables: &'a [Vec<ConnectSlot>],
    labels: Vec<String>,
    pubkeys: Vec<String>,
    inventory: Vec<NoteInventoryEntry>,
}

enum Item {
    Header,
    Master(usize),
    Slot(usize, usize),
    Inventory,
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

    fn records(&self) -> usize {
        2 + self.tables.iter().map(|t| 1 + t.len()).sum::<usize>()
    }

    /// Record `n`, found by walking the table lengths: no index is kept.
    fn item(&self, mut n: usize) -> Option<Item> {
        if n == 0 {
            return Some(Item::Header);
        }
        n -= 1;
        for (m, t) in self.tables.iter().enumerate() {
            if n == 0 {
                return Some(Item::Master(m));
            }
            if n <= t.len() {
                return Some(Item::Slot(m, n - 1));
            }
            n -= 1 + t.len();
        }
        (n == 0).then_some(Item::Inventory)
    }

    fn write_body<W: Write>(&self, item: &Item, w: W) -> (u8, serde_json::Result<()>) {
        match *item {
            Item::Header => (
                TAG_HEADER,
                serde_json::to_writer(
                    w,
                    &HeaderRecord {
                        v: 1,
                        created_at: 0,
                        device_id: DEVICE_ID,
                        bridge_secret: BRIDGE,
                        masters: self.tables.len() as u8,
                        note_inventory_unreadable: 0,
                    },
                ),
            ),
            Item::Master(m) => (
                TAG_MASTER,
                serde_json::to_writer(
                    w,
                    &MasterRecord {
                        slot: m as u8,
                        label: &self.labels[m],
                        mode: 1,
                        derivation_version: 1,
                        pubkey: &self.pubkeys[m],
                        slots: self.tables[m].len() as u8,
                    },
                ),
            ),
            Item::Slot(m, s) => {
                // One slot at a time, as `exported_slots` treats them all.
                let mut slot = self.tables[m][s].clone();
                strip_owner_names(&mut slot.allowed_methods);
                (TAG_SLOT, serde_json::to_writer(w, &slot))
            }
            Item::Inventory => (TAG_INVENTORY, serde_json::to_writer(w, &self.inventory)),
        }
    }

    fn body_len(&self, item: &Item) -> usize {
        let mut c = Counter(0);
        self.write_body(item, &mut c).1.unwrap();
        c.0
    }

    /// BEGIN's manifest: records, bytes, SHA-256, from a counting pass and a
    /// hashing pass per record and no buffer.
    fn manifest(&self) -> (usize, usize, [u8; 32]) {
        let mut hasher = Sha256::new();
        let mut total = 0;
        for n in 0..self.records() {
            let item = self.item(n).unwrap();
            let len = self.body_len(&item);
            let (tag, _) = self.write_body(&item, Counter(0));
            hasher.update([tag]);
            hasher.update((len as u16).to_be_bytes());
            self.write_body(&item, Hashing(&mut hasher)).1.unwrap();
            total += 3 + len;
        }
        (self.records(), total, hasher.finalize().into())
    }

    /// One chunk from record `from`, in one buffer reserved up front at the
    /// budget (more only for a first record past it). Returns the chunk and
    /// the next record, `None` at the end.
    fn chunk(&self, from: usize, budget: usize) -> (Vec<u8>, Option<usize>) {
        let first_len = self.item(from).map(|i| self.body_len(&i)).unwrap_or(0);
        let mut buf = Vec::new();
        buf.try_reserve_exact(CHUNK_HEADER + budget.max(3 + first_len) + FRAME_OVERHEAD)
            .expect("one buffer");
        buf.extend_from_slice(&[0u8; CHUNK_HEADER]);
        let mut n = from;
        while let Some(item) = self.item(n) {
            let len = self.body_len(&item);
            if n != from && buf.len() - CHUNK_HEADER + 3 + len > budget {
                break;
            }
            assert!(3 + len + CHUNK_HEADER <= MAX_PAYLOAD_SIZE, "a record fits one frame");
            let (tag, _) = self.write_body(&item, Counter(0));
            buf.push(tag);
            buf.extend_from_slice(&(len as u16).to_be_bytes());
            self.write_body(&item, &mut buf).1.unwrap();
            n += 1;
        }
        let next = (n < self.records()).then_some(n);
        (buf, next)
    }
}

fn records_of(chunk: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut p = &chunk[CHUNK_HEADER..];
    while !p.is_empty() {
        let len = u16::from_be_bytes([p[1], p[2]]) as usize;
        out.push((p[0], &p[3..3 + len]));
        p = &p[3 + len..];
    }
    out
}

/// The host's side of an export: walk the chunks, check the manifest, and
/// build the v1 payload JSON a file is sealed over. Returns the largest chunk.
fn walk_export(board: &Board<'_>, budget: usize) -> (serde_json::Value, usize, usize) {
    let (records, total, digest) = board.manifest();
    let mut stream = Vec::new();
    let mut largest = 0;
    let mut chunks = 0;
    let mut from = Some(0);
    while let Some(f) = from {
        let (chunk, next) = board.chunk(f, budget);
        largest = largest.max(chunk.len());
        chunks += 1;
        assert!(next.map_or(true, |n| n > f), "the walk advances");
        stream.extend_from_slice(&chunk[CHUNK_HEADER..]);
        from = next;
    }
    assert_eq!(stream.len(), total);
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&stream)), digest);
    let parsed = records_of(&[&[0u8; CHUNK_HEADER][..], &stream].concat())
        .into_iter()
        .map(|(t, b)| (t, serde_json::from_slice::<serde_json::Value>(b).unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(parsed.len(), records);
    let mut v = serde_json::Map::new();
    let mut masters: Vec<serde_json::Value> = Vec::new();
    let mut header = serde_json::Value::Null;
    let mut inventory = serde_json::Value::Null;
    for (tag, body) in parsed {
        match tag {
            TAG_HEADER => header = body,
            TAG_MASTER => {
                let mut m = body.as_object().unwrap().clone();
                m.remove("slots");
                m.insert("connection_slots".into(), serde_json::Value::Array(Vec::new()));
                masters.push(serde_json::Value::Object(m));
            }
            TAG_SLOT => masters.last_mut().unwrap()["connection_slots"].as_array_mut().unwrap().push(body),
            TAG_INVENTORY => inventory = body,
            _ => panic!("unknown record"),
        }
    }
    v.insert("created_at".into(), header["created_at"].clone());
    v.insert("device_id".into(), header["device_id"].clone());
    v.insert("masters".into(), serde_json::Value::Array(masters));
    v.insert("bridge_secret".into(), header["bridge_secret"].clone());
    v.insert("note_inventory".into(), inventory);
    (serde_json::Value::Object(v), largest, chunks)
}

/// The host's side of an import: the v1 payload it decrypted, as chunks of
/// records (no inventory), and the manifest it declares at BEGIN.
fn import_chunks(json: &[u8], budget: usize) -> (Vec<Vec<u8>>, usize, [u8; 32]) {
    let payload: BackupPayload = serde_json::from_slice(json).unwrap();
    let mut records: Vec<(u8, Vec<u8>)> = Vec::new();
    records.push((
        TAG_HEADER,
        serde_json::to_vec(&serde_json::json!({
            "v": 1, "bridge_secret": payload.bridge_secret, "masters": payload.masters.len(),
        }))
        .unwrap(),
    ));
    for m in &payload.masters {
        records.push((
            TAG_MASTER,
            serde_json::to_vec(&MasterRecord {
                slot: m.slot,
                label: &m.label,
                mode: m.mode,
                derivation_version: m.derivation_version,
                pubkey: &m.pubkey,
                slots: m.connection_slots.len() as u8,
            })
            .unwrap(),
        ));
        for s in &m.connection_slots {
            records.push((TAG_SLOT, serde_json::to_vec(s).unwrap()));
        }
    }
    let mut chunks = Vec::new();
    let mut hasher = Sha256::new();
    let mut current = vec![0u8; CHUNK_HEADER];
    for (tag, body) in &records {
        let mut rec = vec![*tag];
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(body);
        hasher.update(&rec);
        if current.len() > CHUNK_HEADER && current.len() - CHUNK_HEADER + rec.len() > budget {
            chunks.push(std::mem::replace(&mut current, vec![0u8; CHUNK_HEADER]));
        }
        current.extend_from_slice(&rec);
    }
    chunks.push(current);
    (chunks, records.len(), hasher.finalize().into())
}

/// The board's side of an import: each chunk arrives as its own frame
/// payload (read_frame's allocation), its records are parsed one at a time
/// and staged; at COMMIT the manifest is checked, every staged table
/// sanitised and migrated, and the tables applied by move, the old ones kept
/// for rollback until the last save.
fn staged_import(engine: &mut [Vec<ConnectSlot>], chunks: &[Vec<u8>], records: usize, digest: [u8; 32]) {
    let mut staged: Vec<(String, Vec<ConnectSlot>)> = Vec::new();
    let mut bridge = String::new();
    let mut hasher = Sha256::new();
    let mut seen = 0;
    for chunk in chunks {
        let frame = chunk.clone();
        for (tag, body) in records_of(&frame) {
            hasher.update([tag]);
            hasher.update((body.len() as u16).to_be_bytes());
            hasher.update(body);
            seen += 1;
            match tag {
                TAG_HEADER => {
                    let h: HeaderIn = serde_json::from_slice(body).unwrap();
                    assert_eq!(h.v, 1);
                    staged.reserve_exact(h.masters as usize);
                    bridge = h.bridge_secret;
                }
                TAG_MASTER => {
                    let m: MasterIn = serde_json::from_slice(body).unwrap();
                    let mut slots = Vec::new();
                    slots.try_reserve_exact(m.slots as usize).expect("staging room");
                    staged.push((m.pubkey, slots));
                }
                TAG_SLOT => {
                    let mut slot: ConnectSlot = serde_json::from_slice(body).unwrap();
                    sanitise_imported_slot(&mut slot).unwrap();
                    staged.last_mut().unwrap().1.push(slot);
                }
                _ => panic!("unknown record"),
            }
        }
        drop(frame);
    }
    assert_eq!(seen, records);
    assert_eq!(<[u8; 32]>::from(hasher.finalize()), digest, "COMMIT checks the manifest first");
    for (_, slots) in &mut staged {
        remove_ambiguous_pubkeys(slots);
        migrate_client_grants(slots).unwrap();
    }
    // The hold would be here. Then apply by move.
    let mut rollback = Vec::new();
    for (i, (_, slots)) in staged.into_iter().enumerate() {
        rollback.push(std::mem::replace(&mut engine[i], slots));
        let record = pairing_record::encode(&engine[i], usize::MAX).ok().expect("encodes");
        drop(record);
    }
    drop(rollback);
    drop(bridge);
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

const BUDGETS: [usize; 2] = [4_096, 8_192];
/// Import chunks: under the 4,096-byte UART receive ring (`board.rs`), and
/// the export's budget for comparison.
const IMPORT_BUDGETS: [usize; 2] = [3_072, 8_192];

#[test]
fn backup_heap_cost() {
    println!(
        "{:<26} {:>4} {:>6} {:>6} {:>6} | {:>7} {:>7} | {:>7} {:>7} {:>7} | {:>5} {:>5} {:>3} | {:>6} {:>7} {:>7}",
        "case", "apps", "held", "record", "v1JSON",
        "exp pk", "exp big",
        "imp emp", "imp ful", "imp big",
        "4K pk", "8K pk", "chk",
        "staged", "stg emp", "stg ful",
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

        // The record stream: export, one chunk at a time.
        let board = Board::new(&live);
        let mut export_peaks = Vec::new();
        let mut chunk_count = 0;
        for budget in BUDGETS {
            let (chunks, cost) = measure(|| {
                // The board's share only: the manifest pass, then one chunk
                // at a time, each dropped once it is written.
                let _ = board.manifest();
                let mut from = Some(0);
                let mut chunks = 0;
                while let Some(f) = from {
                    let (c, next) = board.chunk(f, budget);
                    chunks += 1;
                    drop(c);
                    from = next;
                }
                chunks
            });
            export_peaks.push(cost.peak);
            if budget == 8_192 {
                chunk_count = chunks;
            }
        }
        // And the host's reassembly is the v1 payload, value for value.
        let (rebuilt, _, _) = walk_export(&board, 8_192);
        assert_eq!(rebuilt, v1, "{}: the record stream rebuilds the v1 payload", case.name);

        // The record stream: import, staged then applied.
        let mut import_costs = Vec::new();
        for budget in IMPORT_BUDGETS {
            let (chunks, records, digest) = import_chunks(&wire, budget);
            let mut empty: Vec<Vec<ConnectSlot>> = vec![Vec::new(); live.len()];
            let ((), stage_empty) = measure(|| staged_import(&mut empty, &chunks, records, digest));
            let mut today: Vec<Vec<ConnectSlot>> = vec![Vec::new(); live.len()];
            current_import(&mut today, &wire);
            for (a, b) in empty.iter().zip(&today) {
                assert!(pairing_record::tables_identical(a, b), "{}: the same tables either way", case.name);
            }
            let mut full = live.clone();
            let ((), stage_full) = measure(|| staged_import(&mut full, &chunks, records, digest));
            import_costs.push((stage_empty, stage_full));
        }
        let (stage_empty, stage_full) = import_costs[1];
        let (small_empty, small_full) = import_costs[0];

        // Staged tables alone: what COMMIT must find room for.
        let (staged_only, staged_bytes) = held(|| {
            let payload: BackupPayload = serde_json::from_slice(&wire).unwrap();
            let mut out: Vec<Vec<ConnectSlot>> = Vec::new();
            for m in payload.masters {
                let mut t = Vec::with_capacity(m.connection_slots.len());
                for mut s in m.connection_slots {
                    sanitise_imported_slot(&mut s).unwrap();
                    t.push(s);
                }
                out.push(t);
            }
            out
        });
        drop(staged_only);

        println!(
            "{:<26} {:>4} {:>6} {:>6} {:>6} | {:>7} {:>7} | {:>7} {:>7} {:>7} | {:>5} {:>5} {:>3} | {:>6} {:>7} {:>7}",
            case.name, apps, held_bytes, record_bytes, json.len(),
            export.peak, export.largest,
            import_empty.peak, import_full.peak, import_full.largest,
            export_peaks[0], export_peaks[1], chunk_count,
            staged_bytes, stage_empty.peak, stage_full.peak,
        );
        println!(
            "{:<26} staged import, 8K chunks: largest single allocation {} B (onto empty) / {} B (over full); \
             3K chunks: peak {} / {} B, largest {} B",
            "", stage_empty.largest, stage_full.largest, small_empty.peak, small_full.peak, small_empty.largest,
        );
        println!(
            "{:<26} today's export up to the one-frame refusal (no frame copy): peak {} B, largest {} B",
            "", refusal.peak, refusal.largest,
        );

        // Ceilings. Today's export holds the JSON, its frame copy and a
        // clone of every table at once; the record stream holds one chunk.
        assert!(export.peak >= 2 * json.len(), "{}: export {} for {} B", case.name, export.peak, json.len());
        for (i, budget) in BUDGETS.iter().enumerate() {
            let largest_record = 3 + (0..board.records())
                .map(|n| board.body_len(&board.item(n).unwrap()))
                .max()
                .unwrap();
            // One chunk buffer, plus the record being written: its slot
            // clone and the serialiser's transients, about twice its JSON.
            let bound = CHUNK_HEADER + (*budget).max(largest_record) + FRAME_OVERHEAD + 2 * largest_record + 2048;
            assert!(export_peaks[i] <= bound, "{}: chunked export {} over {bound}", case.name, export_peaks[i]);
        }
        // The staged import holds the new tables and one chunk at a time.
        // Over full tables the old ones move into the rollback list rather
        // than being cloned, so the peak is the same either way.
        let bound = staged_bytes + 2 * (CHUNK_HEADER + 8_192 + FRAME_OVERHEAD) + record_bytes + 8 * 1024;
        assert!(stage_empty.peak <= bound, "{}: staged import {} over {bound}", case.name, stage_empty.peak);
        assert!(stage_full.peak <= bound, "{}: staged import over full {} over {bound}", case.name, stage_full.peak);
        assert!(stage_full.peak < import_full.peak, "{}: staging beats today's import", case.name);
        assert!(small_full.peak <= stage_full.peak, "{}: smaller chunks never cost more", case.name);
    }
}
