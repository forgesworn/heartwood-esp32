//! Heap each pairing holds in RAM.
//!
//! Every master's pairing table is held in RAM at once (the firmware's
//! `PolicyEngine`), and the T-Display has no PSRAM: about 105 KB free with
//! one relay session. This measures what a table of typical pairings holds,
//! three ways:
//!
//! * clone: an exact copy of the table, as the 2026-12-04 measurement took it
//!   (every vector at its exact length);
//! * decoded: the table as the boot reads it from its compact record;
//! * live: the table as pairing builds it, one slot pushed at a time, every
//!   key bound and method granted by the same calls the firmware makes.
//!
//! Its own test binary, with one test, so the counting allocator sees only the
//! code under measurement. Host figures are 64-bit; on the ESP32 pointers and
//! vector headers are half the size, the text and key bytes the same.
#![cfg(feature = "nip46")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use heartwood_common::hex::hex_encode;
use heartwood_common::policy::{
    authorize_pubkey_on_unique_slot, grant_slot_signing, migrate_client_grants, record_client_identity, ConnectSlot,
    CONNECT_SAFE_METHODS,
};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            CURRENT.fetch_add(layout.size(), SeqCst);
            ALLOCS.fetch_add(1, SeqCst);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), SeqCst);
        ALLOCS.fetch_sub(1, SeqCst);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            CURRENT.fetch_add(new_size, SeqCst);
            CURRENT.fetch_sub(layout.size(), SeqCst);
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Bytes and live allocations `f`'s result holds, net of everything it freed.
fn held<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    let (bytes, blocks) = (CURRENT.load(SeqCst), ALLOCS.load(SeqCst));
    let out = f();
    (out, CURRENT.load(SeqCst) - bytes, ALLOCS.load(SeqCst) - blocks)
}

fn key(n: u8) -> String {
    let mut b = [0x5a; 32];
    b[0] = n;
    hex_encode(&b)
}

fn secret(n: u8) -> String {
    let mut b = [0xa5; 32];
    b[0] = n;
    hex_encode(&b)
}

const LABELS: [&str; 6] = ["nostrudel desktop", "Amethyst phone", "Coracle", "Primal web", "signet-app", "Wordle clone"];

/// One new pairing as `create_slot` makes it: safe methods, auto-approve, an
/// empty grant snapshot.
fn fresh(index: u8) -> ConnectSlot {
    let json = serde_json::json!([{
        "slot_index": index,
        "label": LABELS[index as usize % LABELS.len()],
        "secret": secret(index),
        "allowed_methods": CONNECT_SAFE_METHODS,
        "auto_approve": true,
    }]);
    let mut t: Vec<ConnectSlot> = serde_json::from_value(json).unwrap();
    migrate_client_grants(&mut t).unwrap();
    t.pop().unwrap()
}

/// A typical app, as the board makes one: a key bound, signing granted on the
/// first press, one identity approved.
fn make_typical(table: &mut Vec<ConnectSlot>, index: u8) {
    table.push(fresh(index));
    let client = key(0x40 + index);
    assert!(authorize_pubkey_on_unique_slot(table, index, &client));
    let slot = table.iter_mut().find(|s| s.slot_index == index).unwrap();
    grant_slot_signing(slot);
    assert!(record_client_identity(slot, &client, &[0x80 + index; 32]));
}

fn live(n: u8) -> Vec<ConnectSlot> {
    let mut t = Vec::new();
    for i in 0..n {
        make_typical(&mut t, i);
    }
    t
}

struct Figures {
    clone: (usize, usize),
    decoded: (usize, usize),
    live: (usize, usize),
}

fn measure(n: u8) -> Figures {
    let table = live(n);
    let (copy, clone_bytes, clone_blocks) = held(|| table.clone());
    drop(copy);
    let record = heartwood_common::pairing_record::encode(&table, usize::MAX).ok().expect("a typical table encodes");
    let (decoded, dec_bytes, dec_blocks) = held(|| heartwood_common::pairing_record::decode(&record).ok().expect("its record decodes"));
    assert!(heartwood_common::pairing_record::tables_identical(&decoded, &table));
    drop(decoded);
    drop(table);
    let (built, live_bytes, live_blocks) = held(|| live(n));
    drop(built);
    Figures { clone: (clone_bytes, clone_blocks), decoded: (dec_bytes, dec_blocks), live: (live_bytes, live_blocks) }
}

#[test]
fn heap_held_per_pairing() {
    let struct_size = core::mem::size_of::<ConnectSlot>();
    println!("size_of::<ConnectSlot>() = {struct_size} B (host, 64-bit)");
    let mut per_app = Vec::new();
    for n in [1u8, 6, 16] {
        let f = measure(n);
        let n = n as usize;
        println!(
            "{n:>2} typical apps: clone {} B / {} blocks ({} B, {:.1} blocks per app); \
             decoded {} B / {} blocks ({} B per app); live {} B / {} blocks ({} B per app)",
            f.clone.0, f.clone.1, f.clone.0 / n, f.clone.1 as f64 / n as f64,
            f.decoded.0, f.decoded.1, f.decoded.0 / n,
            f.live.0, f.live.1, f.live.0 / n,
        );
        per_app.push((n, f));
    }
    let (_, sixteen) = per_app.iter().find(|(n, _)| *n == 16).unwrap();
    let per = sixteen.clone.0 / 16;
    println!("50 typical apps (clone figure): about {} B", per * 50);

    // Ceilings, host 64-bit, per typical app in a table of sixteen. Each step
    // of the in-RAM change lowers them; a regression fails here.
    assert!(sixteen.clone.0 / 16 <= CLONE_BYTES_PER_APP, "clone bytes per app {}", sixteen.clone.0 / 16);
    assert!(sixteen.clone.1 <= CLONE_BLOCKS_SIXTEEN, "clone blocks for sixteen {}", sixteen.clone.1);
    assert!(sixteen.decoded.0 / 16 <= DECODED_BYTES_PER_APP, "decoded bytes per app {}", sixteen.decoded.0 / 16);
    assert!(sixteen.live.0 / 16 <= LIVE_BYTES_PER_APP, "live bytes per app {}", sixteen.live.0 / 16);
    assert!(struct_size <= STRUCT_BYTES, "size_of::<ConnectSlot>() {struct_size}");
}

// Before the change (phase A head): 836 B and 225 blocks (14.1 per app),
// 836 B decoded, 1,004 B live, a 320-byte struct.
// Methods as a MethodSet: 616 B and 113 blocks (7.1 per app), 616 B decoded,
// 688 B live, the struct unchanged.
// Keys and secret as bytes: 448 B and 65 blocks (4.1 per app), 448 B decoded,
// 448 B live. The struct grows to 336 B: the secret and current key are
// inline (32 and 33 bytes) where a `String` header was 24, and each saves a
// 64-byte block.
const CLONE_BYTES_PER_APP: usize = 448;
const CLONE_BLOCKS_SIXTEEN: usize = 65;
const DECODED_BYTES_PER_APP: usize = 448;
const LIVE_BYTES_PER_APP: usize = 448;
const STRUCT_BYTES: usize = 336;
