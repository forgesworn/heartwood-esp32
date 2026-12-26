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
#![cfg(all(feature = "nip46", feature = "nip44", feature = "nip04"))]

use std::alloc::{GlobalAlloc, Layout as Block, System};
use std::cell::Cell;

use heartwood_common::nip04;
use heartwood_common::nip44;
use heartwood_common::nip46::{self, SignedEvent};
use heartwood_common::request_cost::{
    self, completion_cost, relay_event_cost, relay_event_cost_on, request_cost, request_cost_on,
    seal_cost, Cost, Heap, Layout,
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
    if let Ok(request) = nip46::parse_request(json.as_bytes()) {
        complete(request);
    }
}

/// The part of [`serve`] after the request is parsed, which a parked one goes
/// through later.
fn complete(mut request: nip46::Nip46Request) {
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
    if let Ok(request) = nip46::parse_request(json.as_bytes()) {
        let ((), used) = measure(|| complete(request));
        let left = completion_cost(json);
        assert!(left.peak >= used.peak, "{name}, once parsed: used {used:?}, estimate {left:?}");
        assert!(left.largest >= used.largest, "{name}, once parsed: used {used:?}, estimate {left:?}");
    }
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
        ("app data with a label", event(30_078, json!([]), r#"{"a":{"b":{"c":{"d":1}}},"name":"Shelf"}"#)),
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

/// The four encrypt and decrypt methods, to a built reply.
#[test]
fn encrypt_and_decrypt_never_cost_more_than_the_estimate() {
    let key = [7u8; 32];
    // Each side of a padding step, and up to the byte ceiling.
    for len in [1, 200, 4_097, 8_192, 8_193, 12_000] {
        let text = "a".repeat(len);
        for method in ["nip44_encrypt", "nip44_decrypt", "nip04_encrypt", "nip04_decrypt"] {
            let work = |payload: &str| match method {
                "nip44_encrypt" => nip44::encrypt(&key, payload, &[9; 32]).unwrap(),
                "nip44_decrypt" => nip44::decrypt(&key, payload).unwrap(),
                "nip04_encrypt" => nip04::encrypt(&key, payload, &[9; 16]).unwrap(),
                _ => nip04::decrypt(&key, payload).unwrap(),
            };
            let payload = match method {
                "nip44_decrypt" => nip44::encrypt(&key, &text, &[9; 32]).unwrap(),
                "nip04_decrypt" => nip04::encrypt(&key, &text, &[9; 16]).unwrap(),
                _ => text.clone(),
            };
            let json = request(method, json!([HEX, payload]));
            let finish = |request: nip46::Nip46Request| {
                let result = work(request.params[1].as_str().unwrap());
                nip46::build_result_response(&request.id, &result).unwrap();
            };
            let name = format!("{method} of {len}");
            let ((), used) = measure(|| finish(nip46::parse_request(json.as_bytes()).unwrap()));
            let estimate = request_cost(&json);
            println!("{name:<24} used {used:?}, estimate {estimate:?}");
            assert!(estimate.peak >= used.peak, "{name}: used {used:?}, estimate {estimate:?}");
            assert!(estimate.largest >= used.largest, "{name}: used {used:?}, estimate {estimate:?}");
            assert!(estimate.peak <= used.peak * 5 / 4 + 4_096, "{name}: used {used:?}, estimate {estimate:?}");

            if method.ends_with("decrypt") {
                let (_, used) = measure(|| work(&payload));
                let once = request_cost::decrypt_cost(payload.len()).peak + 64;
                assert!(used.peak <= once, "{name} holds a second copy: {used:?}, {once}");
            }

            // Again for the work alone, as the handler asks after a wait.
            let parsed = nip46::parse_request(json.as_bytes()).unwrap();
            let ((), used) = measure(|| finish(parsed));
            let left = completion_cost(&json);
            assert!(left.peak >= used.peak, "{name}, once parsed: used {used:?}, estimate {left:?}");
        }
    }
}

/// The last step of every reply: padded in its own buffer and encoded beside
/// it. `response_transportable` asks the heap for this.
#[test]
fn sealing_a_reply_never_costs_more_than_the_estimate() {
    let signed = sign("sign_event", &event(30_000, tags(170), ""), true);
    for len in [1, 32, 600, 4_097, 8_193, signed.len(), 13_188, 16_385, 20_000] {
        // A buffer with nothing to spare, as the replies are built.
        let reply = "r".repeat(len);
        assert_eq!(reply.capacity(), len);
        let (sealed, used) = measure(|| nip44::encrypt_owned(&[7; 32], reply, &[9; 32]).unwrap());
        let estimate = seal_cost(len).unwrap();
        println!("sealing {len:>6} B: used {used:?}, estimate {estimate:?}");
        assert_eq!(sealed.len(), nip44::encoded_len(len).unwrap());
        assert!(estimate.peak >= used.peak, "{len}: used {used:?}, estimate {estimate:?}");
        assert!(estimate.largest >= used.largest, "{len}: used {used:?}, estimate {estimate:?}");
    }
    assert_eq!(seal_cost(0), None);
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

/// Events that arrive inside other events. Each layer is sealed by whoever
/// sent it, so its size and shape are known only once it has been decrypted.
#[cfg(feature = "k256-backend")]
mod nested {
    use super::*;
    use heartwood_common::hex::hex_encode;
    use heartwood_common::nip46::UnsignedEvent;
    use heartwood_common::{nip59, note_wrap};

    fn key(seed: u8) -> ([u8; 32], [u8; 32]) {
        let sk = k256::schnorr::SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
        ([seed; 32], sk.verifying_key().to_bytes().into())
    }

    fn sign(secret: &[u8; 32], hash: &[u8; 32]) -> Result<[u8; 64], &'static str> {
        let sk = k256::schnorr::SigningKey::from_bytes(secret.into()).map_err(|_| "bad key")?;
        Ok(sk.sign_raw(hash, &[0; 32]).map_err(|_| "sign failed")?.to_bytes())
    }

    fn sealed(rumor: &UnsignedEvent) -> SignedEvent {
        let (ephemeral, ephemeral_pk) = key(0x33);
        let times = nip59::WrapTimes { seal_created_at: 1, wrap_created_at: 2 };
        nip59::gift_wrap(
            rumor, &key(0x11).0, &key(0x22).1, &ephemeral, &ephemeral_pk, times, None,
            &[1; 32], &[2; 32], &sign,
        )
        .unwrap()
    }

    fn note() -> UnsignedEvent {
        note_wrap::build_note_rumor(
            &hex_encode(&key(0x11).1), &key(0x22).1, &[0xcd; 32], "mint.example/w", 4_200, 1_700_000_000,
        )
    }

    fn flood(tag: &[&str], n: usize) -> UnsignedEvent {
        let tag: Vec<String> = tag.iter().map(|s| s.to_string()).collect();
        UnsignedEvent { tags: vec![tag; n], ..note() }
    }

    fn text(kind: u64, content: String) -> UnsignedEvent {
        UnsignedEvent { kind, content, ..note() }
    }

    /// The same wrap with a seal whose own tags are the flood.
    fn sealed_with_tags(n: usize) -> SignedEvent {
        let conv = |a: &[u8; 32], b: &[u8; 32]| nip44::get_conversation_key(a, b).unwrap();
        let event = |secret: u8, kind: u64, tags: Vec<Vec<String>>, content: String| {
            let (secret, public) = key(secret);
            let unsigned =
                UnsignedEvent { pubkey: hex_encode(&public), created_at: 1, kind, tags, content };
            let id = nip46::compute_event_id(&unsigned);
            json!({
                "id": hex_encode(&id), "pubkey": unsigned.pubkey, "created_at": 1, "kind": kind,
                "tags": unsigned.tags, "content": unsigned.content,
                "sig": hex_encode(&sign(&secret, &id).unwrap()),
            })
        };
        let to = key(0x22).1;
        let inner = nip44::encrypt(&conv(&[0x11; 32], &to), "{}", &[1; 32]).unwrap();
        let seal = event(0x11, 13, vec![vec![String::new()]; n], inner).to_string();
        let outer = nip44::encrypt(&conv(&[0x33; 32], &to), &seal, &[2; 32]).unwrap();
        serde_json::from_value(event(0x33, 1_059, vec![], outer)).unwrap()
    }

    fn wraps() -> Vec<(&'static str, SignedEvent)> {
        let lnurl = {
            let url = format!("https://mint.example/w?k1={}&x={}", "ab".repeat(32), "y".repeat(5_000));
            bech32::encode::<bech32::NoChecksum>(bech32::Hrp::parse("lnurl").unwrap(), url.as_bytes()).unwrap()
        };
        vec![
            ("a note", sealed(&note())),
            ("2,500 empty tags", sealed(&flood(&[""], 2_500))),
            ("4,000 tags of nothing", sealed(&flood(&[], 4_000))),
            ("150 hex tags", sealed(&flood(&["x", HEX], 150))),
            ("a long text", sealed(&text(14, "word ".repeat(2_700)))),
            ("a long text of quotes", sealed(&text(14, "\"".repeat(6_000)))),
            ("a long lnurl", sealed(&text(14, lnurl))),
            ("a long note URL", sealed(&text(14, format!("lnurlw://mint.example/w?k1={}", "ab".repeat(6_000))))),
            ("a seal of 2,500 empty tags", sealed_with_tags(2_500)),
        ]
    }

    /// Each step stays inside what was asked for just before it. Work no
    /// larger than `ALWAYS_FITS` is never asked about.
    #[test]
    fn every_layer_is_asked_for_before_it_is_opened() {
        for (name, wrap) in wraps() {
            let mut asked = Cost { peak: request_cost::ALWAYS_FITS, largest: request_cost::ALWAYS_FITS };
            let (mut from, mut steps) = (CURRENT.get(), 0);
            let before = from;
            let mut worst = from;
            let mut close = |next: Cost, steps: usize| {
                let used = Cost { peak: PEAK.get().wrapping_sub(from), largest: LARGEST.get() };
                let room = Cost {
                    peak: asked.peak.max(request_cost::ALWAYS_FITS),
                    largest: asked.largest.max(request_cost::ALWAYS_FITS),
                };
                worst = worst.max(PEAK.get());
                assert!(used.peak <= room.peak, "{name}, step {steps}: used {used:?}, asked {asked:?}");
                assert!(used.largest <= room.largest, "{name}, step {steps}: used {used:?}, asked {asked:?}");
                asked = next;
                from = CURRENT.get();
                PEAK.set(from);
                LARGEST.set(0);
            };
            PEAK.set(before);
            LARGEST.set(0);
            let opened = nip59::unwrap(&wrap, &[0x22; 32], |cost| {
                close(cost, steps);
                steps += 1;
                true
            });
            if let Ok(opened) = &opened {
                let _ = note_wrap::open_note_rumor(&opened.rumor, &[0x22; 32]);
            }
            close(Cost::default(), steps);
            let wire = json!(["EVENT", "hw", wrap]).to_string().len();
            println!("{name:<28} {wire:>6} B on the wire: {steps} steps, {} in all", worst - before);
            assert!(wire < 32_768, "{name} would never arrive");
            assert!(steps >= 3, "{name}: {steps} steps");
        }
    }

    #[test]
    fn a_step_that_does_not_fit_ends_it() {
        let wrap = sealed(&note());
        for refused in 0..4 {
            let mut asked = 0;
            let opened = nip59::unwrap(&wrap, &[0x22; 32], |_| {
                asked += 1;
                asked != refused + 1
            });
            assert_eq!(opened.err(), Some(nip59::NO_ROOM));
            assert_eq!(asked, refused + 1);
        }
    }

    #[test]
    fn a_flood_of_tags_is_dropped_on_a_heap_that_opens_a_note() {
        let heap = Heap { free: 100_000, largest: 48_000 };
        for (name, wrap) in wraps() {
            let start = CURRENT.get();
            let now = |cost: Cost| {
                let used = CURRENT.get().wrapping_sub(start);
                Heap { free: heap.free.saturating_sub(used), ..heap }.fits(cost)
            };
            let opened = nip59::unwrap(&wrap, &[0x22; 32], now).map(|_| ()).err();
            match name {
                "a note" | "150 hex tags" => assert_eq!(opened, None, "{name}"),
                _ if name.ends_with("empty tags") || name.ends_with("nothing") => {
                    assert_eq!(opened, Some(nip59::NO_ROOM), "{name}")
                }
                _ => {}
            }
        }
    }

    /// The longest text a phone's delivery is read at. An operator's is 64.
    #[test]
    fn a_real_delivery_fits_whatever_the_heap() {
        let sealed = nip44::encrypt(&[7; 32], &"d".repeat(256), &[9; 32]).unwrap();
        let none = Heap { free: 0, largest: 0 };
        assert!(none.fits(request_cost::decrypt_cost(sealed.len())));
        assert!(!Heap { free: 30_000, largest: 20_000 }.fits(request_cost::decrypt_cost(23_200)));
    }

    #[test]
    fn a_kept_event_is_weighed_with_its_tags() {
        for (name, wrap) in wraps() {
            let Ok(opened) = nip59::unwrap(&wrap, &[0x22; 32], |_| true) else { continue };
            let whole = opened.rumor.content.clone();
            let (before, tags) = (CURRENT.get(), opened.rumor.tags.len());
            let rumor = opened.into_rumor();
            assert_eq!((rumor.content.as_str(), rumor.tags.len()), (whole.as_str(), tags));
            assert!(CURRENT.get() <= before, "{name} was copied");
            let weight = request_cost::held_by_event(&rumor);
            let held = CURRENT.get();
            drop(rumor);
            let freed = held.wrapping_sub(CURRENT.get());
            assert!(weight >= freed && weight <= freed * 3 / 2 + 64, "{name}: {weight}, freed {freed}");
        }
    }
}

#[test]
fn a_relays_own_message_never_costs_more_than_the_estimate() {
    use heartwood_common::relay_auth::{parse_challenge, parse_closed, parse_ok};
    for (name, raw) in [
        ("an OK", json!(["OK", HEX, true, ""]).to_string()),
        ("a long NOTICE", json!(["NOTICE", "n".repeat(20_000)]).to_string()),
        ("a long CLOSED", json!(["CLOSED", "s".repeat(9_000), "m".repeat(9_000)]).to_string()),
        ("a long CLOSED, escaped", json!(["CLOSED", "hw", "\n".repeat(9_000)]).to_string()),
        ("arrays", format!(r#"["OK",{}]"#, vec!["[]"; 9_000].join(","))),
        ("maps", format!(r#"["AUTH",{}]"#, vec![r#"{"a":1}"#; 3_000].join(","))),
    ] {
        let estimate = request_cost::relay_message_cost(raw.as_bytes()).unwrap();
        let (_, used) = measure(|| {
            let bytes = raw.as_bytes();
            (parse_challenge(bytes), parse_ok(bytes), parse_closed(bytes))
        });
        println!("{name:<24} {:>6} B: used {used:?}, estimate {estimate:?}", raw.len());
        assert!(estimate.peak >= used.peak, "{name}: used {used:?}, estimate {estimate:?}");
        assert!(estimate.largest >= used.largest, "{name}: used {used:?}, estimate {estimate:?}");
    }
    let nested = "[".repeat(200);
    assert_eq!(request_cost::relay_message_cost(nested.as_bytes()), None);
}
