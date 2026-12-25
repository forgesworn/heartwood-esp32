//! Heap cost of taking a large NIP-46 request in, against the estimate the
//! firmware refuses on.
//!
//! A bench report from a real board had events of 174 and 240 `["x", <hex>]`
//! tags time out while small ones signed. The byte ceilings those requests
//! were under had been measured with one long text, and the same bytes spent
//! on short tags cost almost three times the memory.
//!
//! Each request here goes through the same steps the signer takes, from
//! `parse_request` to a built reply, under a counting allocator.
//! `request_cost` must never come out below what was measured, whatever the
//! shape, and must stay close enough above it on ordinary events to be worth
//! using.
//!
//! The allocator charges each block as ESP-IDF's heap does (a 4-byte header,
//! rounding to 4, a 12-byte floor). Counts are kept per thread, so the tests
//! can run side by side. Host sizes are 64-bit; `the_limits_in_the_docs` works
//! the figures out for the ESP32's. The binary also builds for wasm32, whose
//! type sizes are the ESP32's, and passes there.
#![cfg(all(feature = "nip46", feature = "nip44"))]

use std::alloc::{GlobalAlloc, Layout as Block, System};
use std::cell::Cell;

use heartwood_common::nip44;
use heartwood_common::nip46::{self, SignedEvent};
use heartwood_common::request_cost::{
    self, relay_event_cost, relay_event_cost_on, request_cost, request_cost_on, Cost, Heap, Layout,
};
use heartwood_common::ws_inbound::{next_frame, Inbound, IDLE_CAPACITY, READ_CHUNK};
use serde_json::{json, Value};

struct Counting;

thread_local! {
    static CURRENT: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn charged(size: usize) -> usize {
    size.next_multiple_of(4).max(12) + 4
}

fn took(size: usize) {
    let now = CURRENT.get().wrapping_add(charged(size));
    CURRENT.set(now);
    // Wrapping, because a thread may free what another allocated.
    if (now.wrapping_sub(PEAK.get()) as isize) > 0 {
        PEAK.set(now);
    }
    LARGEST.set(LARGEST.get().max(size));
}

fn gave(size: usize) {
    CURRENT.set(CURRENT.get().wrapping_sub(charged(size)));
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, block: Block) -> *mut u8 {
        let p = unsafe { System.alloc(block) };
        if !p.is_null() {
            took(block.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, block: Block) {
        unsafe { System.dealloc(ptr, block) };
        gave(block.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, block: Block, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, block, new_size) };
        if !p.is_null() {
            // A move briefly holds both blocks.
            took(new_size);
            gave(block.size());
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn measure<T>(f: impl FnOnce() -> T) -> (T, Cost) {
    let start = CURRENT.get();
    // Put back after, so that one measurement can hold others.
    let (peak, largest) = (PEAK.replace(start), LARGEST.replace(0));
    let out = f();
    let cost = Cost { peak: PEAK.get().wrapping_sub(start), largest: LARGEST.get() };
    PEAK.set(PEAK.get().max(peak));
    LARGEST.set(LARGEST.get().max(largest));
    (out, cost)
}

/// Filler the length of a key or an event id. Made up for this test.
const HEX: &str = "3f9a01c47be25d8890ab12cd34ef5678990a1b2c3d4e5f60718293a4b5c6d7e8"; // pragma: allow-secret
const COMPACT: &str = "sign_event_compact";

fn tags(n: usize) -> Value {
    json!(vec![json!(["x", HEX]); n])
}

fn event(kind: u64, tags: Value, content: &str) -> Value {
    json!({"created_at": 1_794_000_000u64, "kind": kind, "tags": tags, "content": content})
}

fn request(method: &str, params: Value) -> String {
    json!({"id": "5f0c1c9e-req", "method": method, "params": params}).to_string()
}

/// `method` asking for `event`, as an object or as NIP-46's string.
fn sign(method: &str, event: &Value, object: bool) -> String {
    let event = if object { event.clone() } else { Value::String(event.to_string()) };
    request(method, json!([event]))
}

/// What the signer does with a request once it is decrypted: the relay's
/// reads of it before dispatch, the handler's parse, the id, and the reply.
fn serve(json: &str) {
    let Ok(mut request) = nip46::parse_request(json.as_bytes()) else {
        return;
    };
    let request_id = request.id.clone();
    if !request.method.starts_with("sign_event") {
        // `metadata_name` copies or parses a connect's params.
        for param in &request.params {
            let _metadata = match param {
                Value::String(text) => serde_json::from_str::<Value>(text).ok(),
                other => Some(other.clone()),
            };
        }
        return;
    }
    // The audit drafts, taken before dispatch.
    if nip46::unsigned_event_text_len(&request.params) <= 2_048 {
        nip46::unsigned_event_preview(&request.params, 80);
    }
    nip46::unsigned_event_kind(&request.params);
    nip46::unsigned_event_is_login_challenge(&request.params);
    let params = std::mem::take(&mut request.params);
    let Ok(event) = nip46::parse_unsigned_event_owned(params) else {
        return;
    };
    nip46::event_display_summary(&event, 50);
    let id = nip46::compute_event_id_hex(&event);
    let signed = SignedEvent {
        id,
        pubkey: HEX.to_string(),
        created_at: event.created_at,
        kind: event.kind,
        tags: event.tags,
        content: event.content,
        sig: HEX.repeat(2),
    };
    let reply = if request.method == COMPACT {
        nip46::build_sign_response_compact(&request_id, &signed)
    } else {
        nip46::build_sign_response(&request_id, &signed)
    };
    // Read back for the slot's grant and the audit records.
    let reply = reply.unwrap();
    assert!(nip46::response_succeeded(&reply));
    assert_eq!(nip46::response_error(&reply), None);
}

/// Fails unless the estimate covers the measured cost; gives back both.
fn covered(name: &str, json: &str) -> (Cost, Cost) {
    let ((), used) = measure(|| serve(json));
    let (estimate, scanning) = measure(|| request_cost(json));
    println!("{name:<44} {:>6} B: used {used:?}, estimate {estimate:?}", json.len());
    assert_eq!(scanning.peak, 0, "{name}: the estimate itself must not allocate");
    assert!(estimate.peak >= used.peak, "{name}: used {used:?}, estimate {estimate:?}");
    assert!(estimate.largest >= used.largest, "{name}: used {used:?}, estimate {estimate:?}");
    (used, estimate)
}

#[test]
fn ordinary_events_never_cost_more_than_the_estimate() {
    let shapes = [
        ("174 tags", event(30_000, tags(174), "")),
        ("240 tags", event(30_000, tags(240), "")),
        ("one long text", event(1, json!([]), &"a".repeat(18_432))),
        ("one tag of 4,000 short strings", event(1, json!([vec!["a"; 4_000]]), "")),
        ("2,500 tags of one short string", event(1, json!(vec![["a"]; 2_500]), "")),
        ("escaped content", event(1, json!([]), &"line \"one\"\n\\\u{1}".repeat(800))),
        ("escaped content and tags", event(1, tags(80), &"\n".repeat(4_000))),
        ("content of JSON", event(30_078, json!([]), &json!({"a": tags(100)}).to_string())),
        ("a login event with many tags", event(22_242, tags(170), "")),
        ("non-Latin text", event(1, json!([]), &"雪".repeat(5_000))),
        ("small", event(1, json!([["t", "nostr"]]), "hello")),
    ];
    for (name, event) in &shapes {
        for object in [true, false] {
            for method in [COMPACT, "sign_event"] {
                let form = if object { "object" } else { "string" };
                let name = format!("{name}, {form}, {method}");
                let (used, estimate) = covered(&name, &sign(method, event, object));
                // Close enough to be worth having. A login event is charged
                // for a copy only some of its readers make.
                assert!(
                    estimate.peak <= used.peak * 8 / 5 + 4_096,
                    "{name}: used {used:?}, estimate {estimate:?}"
                );
            }
        }
    }
}

#[test]
fn many_tags_cost_far_more_than_their_bytes() {
    // Why the byte ceiling is not enough on its own.
    let many = sign(COMPACT, &event(30_000, tags(240), ""), true);
    let text = sign(COMPACT, &event(1, json!([]), &"a".repeat(many.len() - 130)), true);
    let ((), many_used) = measure(|| serve(&many));
    let ((), text_used) = measure(|| serve(&text));
    assert!(many_used.peak > text_used.peak * 2, "{many_used:?} against {text_used:?}");
}

#[test]
fn hostile_shapes_never_cost_more_than_the_estimate() {
    let repeat = |unit: &str, n: usize| vec![unit; n].join(",");
    let raw = |method: &str, params: &str| {
        format!(r#"{{"id":"1","method":"{method}","params":[{params}]}}"#)
    };
    let string = |text: &str| Value::String(text.to_string()).to_string();
    let sign_tags = |inner: &str| format!(r#"{{"created_at":1,"kind":1,"tags":[{inner}],"content":""}}"#);

    let maps = repeat(r#"{"a":1}"#, 1_500);
    let empties = repeat(r#"[""]"#, 3_000);
    let wide: String = (0..1_200).map(|i| format!(r#""{i}":0,"#)).collect::<String>() + r#""z":0"#;
    let nested = format!("{}0{}", r#"{"a":[1,"#.repeat(6), "]}".repeat(6));
    for (name, json) in [
        ("a crowd of maps", raw("sign_event", &maps)),
        ("a crowd of maps for another method", raw("connect", &maps)),
        ("one wide map", raw("connect", &format!("{{{wide}}}"))),
        ("a crowd of nested containers", raw("connect", &repeat(&nested, 180))),
        ("empty arrays", raw("sign_event", &repeat("[]", 4_000))),
        ("empty-string tags, object", raw(COMPACT, &sign_tags(&empties))),
        ("empty-string tags, string", raw("sign_event", &string(&sign_tags(&empties)))),
        ("content of maps, for its label", sign("sign_event", &event(1, json!([]), &format!(r#"{{"a":[{}]}}"#, repeat(r#"{"a":1}"#, 250))), true)),
        ("maps in a string", raw("connect", &string(&format!("[{maps}]")))),
        ("maps in a string, spelt with \\u", raw(
            "connect",
            &string(&format!("[{}]", repeat(r#"{"a":1}"#, 700))).replace("{\\\"", "\\u007b\\u0022"),
        )),
        ("deep nesting in a string", raw("sign_event", &string(&format!(r#"{{"x":{}"#, "[".repeat(12_000))))),
        ("deep nesting", raw("sign_event", &"[".repeat(12_000))),
        ("two events, the second dearer", raw(
            "sign_event",
            &format!("{},{}", string(&sign_tags("")), string(&sign_tags(&repeat(r#"["a"]"#, 900)))),
        )),
        ("a repeated params key", format!(
            r#"{{"id":"1","method":"sign_event","params":[{{}}],"params":[{}]}}"#,
            string(&sign_tags(&repeat(r#"["a"]"#, 900)))
        )),
        ("cut short", raw("sign_event", &maps)[..9_000].to_string()),
        ("cut short in a string", raw("sign_event", &string(&sign_tags(&empties)))[..9_000].to_string()),
        ("text after the end", raw("sign_event", &maps) + "]]}}[[[\"x"),
    ] {
        covered(name, &json);
    }
}

#[test]
fn encrypt_and_decrypt_never_cost_more_than_the_estimate() {
    let (key, nonce) = ([7u8; 32], [9u8; 32]);
    let text = "a message, \"quoted\" ".repeat(400);
    let sealed = nip44::encrypt(&key, &text, &nonce).unwrap();
    let encrypt = request("nip44_encrypt", json!([HEX, text]));
    let decrypt = request("nip44_decrypt", json!([HEX, sealed]));

    let ((), used) = measure(|| {
        let request = nip46::parse_request(encrypt.as_bytes()).unwrap();
        let sealed = nip44::encrypt(&key, request.params[1].as_str().unwrap(), &nonce).unwrap();
        nip46::build_result_response(&request.id, &sealed).unwrap();
    });
    assert!(request_cost(&encrypt).peak >= used.peak, "{used:?}");

    // To the plaintext: the reply's size depends on it, and is checked again
    // when it is known.
    let ((), used) = measure(|| {
        let request = nip46::parse_request(decrypt.as_bytes()).unwrap();
        nip44::decrypt(&key, request.params[1].as_str().unwrap()).unwrap();
    });
    assert!(request_cost(&decrypt).peak >= used.peak, "{used:?}");
}

fn wire(plaintext: &str) -> String {
    let content = nip44::encrypt(&[7; 32], plaintext, &[9; 32]).unwrap();
    json!(["EVENT", "hw", {
        "id": HEX, "pubkey": HEX, "created_at": 1_794_000_000u64, "kind": 24_133,
        "tags": [["p", HEX]], "content": content, "sig": HEX.repeat(2),
    }])
    .to_string()
}

#[test]
fn a_relay_event_never_costs_more_than_the_estimate() {
    let tag_flood = |tag: &str, n: usize| {
        wire("x").replace("[[\"p\"", &format!("[{},[\"p\"", vec![tag; n].join(",")))
    };
    for (name, raw) in [
        ("174-tag request", wire(&sign(COMPACT, &event(1, tags(174), ""), true))),
        ("240-tag request", wire(&sign(COMPACT, &event(1, tags(240), ""), true))),
        ("slashes escaped", wire(&"x".repeat(9_000)).replace('/', "\\/")),
        ("6,000 empty tags", tag_flood("[\"\"]", 6_000)),
        ("9,000 tags of nothing", tag_flood("[]", 9_000)),
    ] {
        let (parsed, used) =
            measure(|| serde_json::from_slice::<nip46::RelayEventMessage>(raw.as_bytes()));
        parsed.unwrap();
        let estimate = relay_event_cost(raw.as_bytes()).unwrap();
        println!("{name:<24} {:>6} B: used {used:?}, estimate {estimate:?}", raw.len());
        assert!(estimate.peak >= used.peak, "{name}: used {used:?}, estimate {estimate:?}");
        assert!(estimate.largest >= used.largest, "{name}: used {used:?}, estimate {estimate:?}");
    }
}

#[test]
fn a_decrypted_request_takes_no_second_copy() {
    let text = "y".repeat(17_731);
    let sealed = nip44::encrypt(&[7; 32], &text, &[9; 32]).unwrap();
    let estimate = request_cost::decrypt_cost(sealed.len());
    let (plain, used) = measure(|| nip44::decrypt_owned(&[7; 32], sealed).unwrap());
    assert_eq!(plain, text);
    println!("decrypt: used {used:?}, estimate {estimate:?}");
    assert!(used.peak <= estimate.peak && used.largest <= estimate.largest);
    assert!(used.peak < text.len() * 5 / 4, "no second copy of the text: {used:?}");
}

/// Whether a board idling with `free` bytes, a `largest` block among them,
/// takes a request all the way through the relay path's checks. Sizes are
/// the ESP32's.
fn board_signs(json: &str, free: usize, largest: usize) -> bool {
    let raw = wire(json);
    let content = nip44::encoded_len(json.len()).unwrap();
    let decoded = request_cost::decrypt_cost(content);
    let after = |held: usize| {
        let free = free.saturating_sub(held);
        Heap { free, largest: largest.min(free) }
    };
    let buffer = raw.len() + 4 + READ_CHUNK;
    after(0).fits(Cost::block(buffer))
        && after(buffer).fits(relay_event_cost_on(raw.as_bytes(), &Layout::ESP32).unwrap())
        && after(content).fits(decoded)
        && after(decoded.peak).fits(request_cost_on(json, &Layout::ESP32))
}

/// Most `["x", <hex>]` tags signed on that board, within the byte ceiling.
fn most_tags(method: &str, object: bool, ceiling: usize, free: usize, largest: usize) -> usize {
    (0..400)
        .take_while(|&n| {
            let json = sign(method, &event(30_000, tags(n), ""), object);
            json.len() <= ceiling && board_signs(&json, free, largest)
        })
        .last()
        .unwrap_or(0)
}

/// Tags signed on boards idling with this much heap, largest block second.
/// These are the figures in docs/BENCH-2026-08-06-message-sizes.md.
#[test]
fn the_limits_in_the_docs() {
    let (standard, large) = (12_288 + 512, 18_432 + 512);
    let table = [
        // Measured on a V4 with both relay sessions up.
        (188_000, 92_000),
        (130_000, 60_000),
        (100_000, 48_000),
        (85_000, 40_000),
        (70_000, 32_000),
        // About what a T-Display settles at.
        (63_000, 32_000),
        (45_000, 32_000),
    ]
    .map(|(free, largest)| {
        let row = [
            most_tags(COMPACT, true, large, free, largest),
            most_tags("sign_event", true, standard, free, largest),
            most_tags("sign_event", false, standard, free, largest),
        ];
        println!("free {free:>7} largest {largest:>6}: object+compact, object, string {row:?}");
        row
    });
    assert_eq!(
        table,
        [
            [257, 173, 164],
            [257, 173, 164],
            [253, 173, 164],
            [202, 173, 164],
            [152, 152, 157],
            [129, 129, 131],
            [79, 79, 79],
        ]
    );
}

/// Reads one frame the way the relay loop does, `READ_CHUNK` bytes at a time.
fn receive(stream: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (mut rx, mut skip) = (Vec::with_capacity(IDLE_CAPACITY), 0);
    let mut reads = stream.chunks(READ_CHUNK);
    loop {
        match next_frame(&mut rx, &mut skip, 32_768, &mut |_| true).unwrap() {
            Inbound::Frame { payload, .. } => return (payload, rx),
            Inbound::Incomplete => rx.extend_from_slice(reads.next().unwrap()),
            other => panic!("{other:?}"),
        }
    }
}

/// The two sizes in the bench report, from the first byte of the frame to the
/// decrypted request. The frame and the ciphertext parsed out of it are the
/// only two copies held at once, and no block is larger than the frame. A
/// doubling read buffer, a copied frame and a separate plaintext, all held
/// together, took five times the frame's length.
#[test]
fn a_large_request_is_taken_in_on_two_copies() {
    for n in [174, 240] {
        let json = sign(COMPACT, &event(30_000, tags(n), ""), true);
        let raw = wire(&json);
        let mut stream = vec![0x81, 126];
        stream.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        stream.extend_from_slice(raw.as_bytes());
        let (plain, used) = measure(|| {
            let (payload, _rx) = receive(&stream);
            let event = serde_json::from_slice::<nip46::RelayEventMessage>(&payload).unwrap().2;
            drop(payload);
            nip44::decrypt_owned(&[7; 32], event.content).unwrap()
        });
        assert_eq!(plain, json);
        println!("{n} tags, {} B on the wire: {used:?}", raw.len());
        assert!(used.peak < raw.len() * 9 / 4, "{used:?}");
        assert!(used.largest <= raw.len() + 4 + READ_CHUNK, "{used:?}");
    }
}
