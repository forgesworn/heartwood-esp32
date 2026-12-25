//! What a request will cost to parse, worked out before anything parses it.
//!
//! A byte ceiling does not bound memory. An event with one long text costs
//! about its own size to parse; the same bytes spent on 240 short tags cost
//! almost three times that, in a thousand small blocks, because every tag is
//! a `Vec` of `Value`s and every element a `String`. A hostile request does
//! far worse: `[{"a":1},{"a":1}]` costs a whole map node per nine bytes. On a
//! no-PSRAM board a failed Rust allocation is an abort, so the signer
//! restarts and the client hears nothing.
//!
//! So the raw bytes are read once, without parsing and without allocating,
//! and turned into two figures: the most heap the request can need above what
//! is already in use, and the largest single block in it. [`Heap::fits`]
//! compares those with the heap as it is now. `nip46::request_ceiling` still
//! applies; this is a second limit beside it, not a replacement.
//!
//! The figures are upper bounds on the code they describe
//! (`nip46::parse_request`, `parse_unsigned_event_owned`, the full reply), not
//! exact counts. `common/tests/request_memory.rs` holds them to that with a
//! counting allocator. If one of those code paths starts to allocate more,
//! that test is what should fail.

use alloc::string::String;
use core::mem::size_of;

use serde_json::Value;

use crate::nip46::{self, MAX_JSON_DEPTH, SIGN_EVENT_COMPACT_METHOD};

/// Free heap that must remain after the work a [`Cost`] describes. The WiFi
/// stack, lwIP and mbedTLS allocate from the same heap on their own tasks
/// while a request is handled; a TLS record alone can take 16 KB.
pub const WORKING_MARGIN: usize = 16_384;

/// Slack on the largest block, so a small allocation that lands in it first
/// does not spoil the fit.
pub const BLOCK_MARGIN: usize = 1_024;

/// Work this small is never refused on memory. A board this short of heap
/// must still answer its operator, and refusing costs about as much.
pub const ALWAYS_FITS: usize = 4_096;

/// What closing the second configured relay session can be expected to give
/// back, at most. Measured at about 21 KB on a V4; the firmware's own comment
/// allows 40 to 50 KB. Used only to decide whether closing it could help.
pub const SECOND_SESSION_HEAP: usize = 50_000;

/// The refusal for a request over its byte ceiling.
pub const TOO_LARGE_ERROR: &str = "request is too large for this signer";

/// The refusal for a request the ceiling allows but the heap cannot hold at
/// the moment. It starts with [`TOO_LARGE_ERROR`], so a client that looks for
/// that text still finds it.
pub const LOW_MEMORY_ERROR: &str = "request is too large for this signer's free memory";

/// The parts of a request's handling whose size does not follow the
/// request's: the copied id, a signature and event id in hex, a compact reply.
const SMALL_PARTS: Cost = Cost { peak: 1_024, largest: 1_024 };

/// Heap needed above what is already in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cost {
    /// Most bytes in use at once.
    pub peak: usize,
    /// Largest single block.
    pub largest: usize,
}

impl Cost {
    /// One allocation of `len` bytes.
    pub fn block(len: usize) -> Self {
        Self { peak: block(len), largest: len }
    }

    /// Both held at once.
    fn beside(self, other: Self) -> Self {
        Self {
            peak: self.peak.saturating_add(other.peak),
            largest: self.largest.max(other.largest),
        }
    }

    /// Whichever is worse, for work done one after the other.
    fn max(self, other: Self) -> Self {
        Self {
            peak: self.peak.max(other.peak),
            largest: self.largest.max(other.largest),
        }
    }
}

/// The heap as it is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heap {
    pub free: usize,
    pub largest: usize,
}

/// What to do about work of a known cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    Fits,
    /// It does not fit, but might once the redundant relay session is closed.
    /// Close it and look again.
    CloseSecondary,
    Refuse,
}

impl Heap {
    /// Whether work of this cost can go ahead with [`WORKING_MARGIN`] to
    /// spare.
    pub fn fits(&self, cost: Cost) -> bool {
        cost.peak <= ALWAYS_FITS
            || (self.free >= cost.peak.saturating_add(WORKING_MARGIN)
                && self.largest >= cost.largest.saturating_add(BLOCK_MARGIN))
    }

    /// [`Heap::fits`], or whether giving up the second relay session is worth
    /// trying first. It is not when even that could not free enough: anyone
    /// can send this board a huge event, and it must not cost a session for
    /// nothing.
    pub fn room_for(&self, cost: Cost, has_secondary: bool) -> Room {
        if self.fits(cost) {
            Room::Fits
        } else if has_secondary
            && self.free.saturating_add(SECOND_SESSION_HEAP)
                >= cost.peak.saturating_add(WORKING_MARGIN)
        {
            Room::CloseSecondary
        } else {
            Room::Refuse
        }
    }
}

/// Why a decrypted request may not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Over the byte ceiling its encoding is allowed.
    TooLarge,
    /// Within the ceiling, but the heap cannot hold the work now.
    LowMemory,
}

impl Refusal {
    pub fn message(self) -> &'static str {
        match self {
            Self::TooLarge => TOO_LARGE_ERROR,
            Self::LowMemory => LOW_MEMORY_ERROR,
        }
    }
}

/// Whether a request may be parsed: the byte ceiling first, then the heap.
///
/// Every transport asks this and nothing else, so none of them can miss one
/// of the two limits. `ceiling` is `nip46::request_ceiling` plus the
/// allowance for the envelope.
pub fn admit_request(json: &str, ceiling: usize, heap: Heap) -> Result<(), Refusal> {
    if json.len() > ceiling {
        return Err(Refusal::TooLarge);
    }
    if !heap.fits(request_cost(json)) {
        return Err(Refusal::LowMemory);
    }
    Ok(())
}

/// The error reply for a request [`admit_request`] refused, on the request's
/// own id. `None` when the id cannot be read for certain without parsing.
pub fn refusal_response(json: &str, refusal: Refusal) -> Option<String> {
    let id = nip46::scan_request_id(json)?;
    nip46::build_error_response(id, -3, refusal.message()).ok()
}

/// What `nip44::decrypt_owned` allocates for `len` base64 characters: the
/// decoded payload, which then becomes the plaintext in place.
pub fn decrypt_cost(len: usize) -> Cost {
    Cost::block((len / 4 + 1).saturating_mul(3))
}

/// Sizes of the types a parse is made of. `NATIVE` is what the code really
/// uses; `ESP32` lets a 64-bit host work out a board's figures.
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    /// `serde_json::Value`.
    pub value: usize,
    /// `String`, and `Vec` of anything.
    pub string: usize,
    pub pointer: usize,
}

impl Layout {
    pub const NATIVE: Self = Self {
        value: size_of::<Value>(),
        string: size_of::<String>(),
        pointer: size_of::<usize>(),
    };
    pub const ESP32: Self = Self { value: 24, string: 12, pointer: 4 };

    /// One node of the `BTreeMap<String, Value>` behind a JSON object: 11
    /// keys, 11 values, a parent pointer and two `u16`s, and 12 child
    /// pointers in an internal node. Every node is charged as an internal
    /// one, plus 8 for alignment.
    fn node(&self) -> usize {
        11 * (self.string + self.value) + 13 * self.pointer + 4 + 8
    }

    /// Most nodes a map of `entries` can have: every node but the root holds
    /// at least 5.
    fn nodes(entries: usize) -> usize {
        match entries {
            0 => 0,
            n => (n - 1) / 5 + 1,
        }
    }
}

// The board figures quoted in the docs assume these.
#[cfg(target_pointer_width = "32")]
const _: () = assert!(
    Layout::NATIVE.value <= Layout::ESP32.value && Layout::NATIVE.string <= Layout::ESP32.string
);

/// Heap a `len`-byte allocation takes: the allocator's header and rounding
/// are 8 bytes at most on ESP-IDF's TLSF heap, with a 16-byte floor. For the
/// thousand small blocks of a many-tag event that is several KB.
fn block(len: usize) -> usize {
    match len {
        0 => 0,
        n => n.saturating_add(8).max(16),
    }
}

/// One way of materialising a document's arrays.
#[derive(Debug, Clone, Copy, Default)]
struct Arrays {
    held: usize,
    /// The old buffer, still held while the biggest array moves to its last.
    growth: usize,
    largest: usize,
}

impl Arrays {
    /// A `Vec` grown one push at a time: 4 elements, then doubling.
    fn add(&mut self, entries: usize, element: usize) {
        if entries == 0 {
            return;
        }
        let bytes = entries.max(4).next_power_of_two().saturating_mul(element);
        self.held = self.held.saturating_add(block(bytes));
        self.growth = self.growth.max(block(bytes / 2));
        self.largest = self.largest.max(bytes);
    }
}

/// What one JSON document would cost, in the two shapes the signer builds.
#[derive(Debug, Clone, Copy, Default)]
struct Document {
    len: usize,
    /// Every string, copied out once.
    text: usize,
    longest: usize,
    /// Longest string holding an escape: serde_json copies such a string
    /// through a scratch buffer that grows by doubling and is never given
    /// back before the parse ends.
    longest_escaped: usize,
    quotes: usize,
    escapes: usize,
    /// As a `Value` tree: arrays of `Value`, and `nodes` of map.
    tree: Arrays,
    nodes: usize,
    /// As typed fields: arrays of `String` or of `Vec`.
    typed: Arrays,
    longest_array: usize,
    /// The number 22242 appears outside a string: this may be a login event,
    /// whose tags are copied once more to look for a code.
    login: bool,
}

impl Document {
    /// The strings, the arrays, and whatever the parse held only on its way:
    /// the old buffer of a growing array, and the scratch buffer.
    fn parsed(&self, held: usize, arrays: &Arrays) -> Parsed {
        let held = held.saturating_add(self.text).saturating_add(arrays.held);
        let scratch = Cost::block(self.longest_escaped.saturating_mul(2));
        Parsed {
            held,
            cost: Cost {
                peak: held.saturating_add(arrays.growth).saturating_add(scratch.peak),
                largest: self.longest.max(arrays.largest).max(scratch.largest),
            },
        }
    }

    /// Parsed into a `Value`.
    fn as_tree(&self, layout: &Layout) -> Parsed {
        let nodes = self.nodes.saturating_mul(block(layout.node()));
        let mut parsed = self.parsed(nodes, &self.tree);
        if self.nodes > 0 {
            parsed.cost.largest = parsed.cost.largest.max(layout.node());
        }
        parsed
    }

    /// Parsed into a struct whose only collections are of strings, as an
    /// event's are. Objects cost nothing: their fields are the struct's.
    fn as_typed(&self) -> Parsed {
        self.parsed(0, &self.typed)
    }

    /// The reply that carries this event back whole, as a JSON string inside
    /// JSON: every quote and escape is escaped once more.
    fn full_reply(&self) -> usize {
        self.len
            .saturating_add(self.quotes)
            .saturating_add(self.escapes.saturating_mul(2))
            .saturating_add(1_024)
    }
}

/// What parsing a document costs, and what of it stays allocated afterwards.
#[derive(Debug, Clone, Copy)]
struct Parsed {
    cost: Cost,
    held: usize,
}

impl Parsed {
    /// More work, done while the parsed document is held.
    fn then(self, next: Cost) -> Cost {
        self.cost.max(Cost {
            peak: self.held.saturating_add(next.peak),
            largest: next.largest,
        })
    }
}

/// Reads a JSON document a byte at a time and adds up what it would cost.
///
/// It follows brackets and strings as serde_json does. On a malformed
/// document the two part company only after the point where the real parse
/// stops, and nothing here is ever taken back off, so the figure still covers
/// what the parse allocated on the way to its error.
struct Scan<'l> {
    layout: &'l Layout,
    doc: Document,
    /// Commas seen, whether anything was, and whether it is an object, for
    /// each container open now.
    open: [(usize, bool, bool); MAX_JSON_DEPTH],
    depth: usize,
    too_deep: bool,
    /// Inside a string: whether it holds an escape, and its length without
    /// the backslashes, which is never less than its length unescaped.
    string: Option<(usize, bool)>,
    after_backslash: bool,
    number: u32,
}

impl<'l> Scan<'l> {
    fn new(layout: &'l Layout) -> Self {
        Self {
            layout,
            doc: Document::default(),
            open: [(0, false, false); MAX_JSON_DEPTH],
            depth: 0,
            too_deep: false,
            string: None,
            after_backslash: false,
            number: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        self.doc.len += 1;
        if let Some((len, escaped)) = self.string.as_mut() {
            if self.after_backslash {
                self.after_backslash = false;
            } else if byte == b'"' {
                self.doc.quotes += 1;
                self.end_string();
                return;
            } else if byte == b'\\' {
                self.after_backslash = true;
                self.doc.escapes += 1;
                *escaped = true;
                return;
            }
            *len += 1;
            return;
        }
        if byte.is_ascii_digit() {
            self.number = self.number.saturating_mul(10).saturating_add(u32::from(byte - b'0'));
        } else {
            self.end_number();
        }
        match byte {
            b'"' => {
                self.doc.quotes += 1;
                self.string = Some((0, false));
                self.mark();
            }
            b'[' | b'{' => {
                self.mark();
                if self.depth == MAX_JSON_DEPTH {
                    self.too_deep = true;
                    return;
                }
                self.open[self.depth] = (0, false, byte == b'{');
                self.depth += 1;
            }
            b']' | b'}' => self.close(),
            b',' => {
                if let Some(open) = self.current() {
                    open.0 += 1;
                }
            }
            _ if byte.is_ascii_whitespace() => {}
            _ => self.mark(),
        }
    }

    fn current(&mut self) -> Option<&mut (usize, bool, bool)> {
        self.depth.checked_sub(1).map(|top| &mut self.open[top])
    }

    fn mark(&mut self) {
        if let Some(open) = self.current() {
            open.1 = true;
        }
    }

    fn end_number(&mut self) {
        self.doc.login |= u64::from(self.number) == crate::policy::LOGIN_EVENT_KIND;
        self.number = 0;
    }

    fn end_string(&mut self) {
        let Some((len, escaped)) = self.string.take() else {
            return;
        };
        self.doc.text = self.doc.text.saturating_add(block(len));
        self.doc.longest = self.doc.longest.max(len);
        if escaped {
            self.doc.longest_escaped = self.doc.longest_escaped.max(len);
        }
    }

    fn close(&mut self) {
        let Some(&mut (commas, any, object)) = self.current() else {
            return;
        };
        self.depth -= 1;
        let entries = if any || commas > 0 { commas + 1 } else { 0 };
        if object {
            self.doc.nodes = self.doc.nodes.saturating_add(Layout::nodes(entries));
        } else {
            self.doc.tree.add(entries, self.layout.value);
            self.doc.typed.add(entries, self.layout.string);
            self.doc.longest_array = self.doc.longest_array.max(entries);
        }
    }

    /// The totals, or `None` when nesting passed [`MAX_JSON_DEPTH`]. Whatever
    /// a truncated document left open is closed first.
    fn finish(mut self) -> Option<Document> {
        self.end_number();
        self.end_string();
        while self.depth > 0 {
            self.close();
        }
        (!self.too_deep).then_some(self.doc)
    }
}

/// Undoes one layer of JSON string escaping, a byte at a time.
///
/// Only ASCII matters to the scan it feeds, so any other `\u` escape comes
/// out as three filler bytes, the most a code unit takes in UTF-8.
#[derive(Default)]
struct Unescape {
    after_backslash: bool,
    /// Hex digits still to come of a `\u` escape, and their value so far.
    hex: u8,
    code: u32,
}

impl Unescape {
    fn push(&mut self, byte: u8, scan: &mut Scan<'_>) {
        if self.hex > 0 {
            self.code = self.code * 16 + (byte as char).to_digit(16).unwrap_or(0);
            self.hex -= 1;
            if self.hex == 0 {
                match u8::try_from(self.code) {
                    Ok(ascii) if ascii.is_ascii() => scan.push(ascii),
                    _ => (0..3).for_each(|_| scan.push(b'x')),
                }
            }
        } else if self.after_backslash {
            self.after_backslash = false;
            match byte {
                b'u' => (self.hex, self.code) = (4, 0),
                b'n' => scan.push(b'\n'),
                b't' => scan.push(b'\t'),
                b'r' => scan.push(b'\r'),
                b'b' => scan.push(0x08),
                b'f' => scan.push(0x0c),
                other => scan.push(other),
            }
        } else if byte == b'\\' {
            self.after_backslash = true;
        } else {
            scan.push(byte);
        }
    }
}

fn scan(json: &[u8], layout: &Layout) -> Option<Document> {
    let mut scan = Scan::new(layout);
    json.iter().for_each(|&byte| scan.push(byte));
    scan.finish()
}

/// The costliest document carried as a string anywhere in `json`.
///
/// A stringified event is one. Every string is read as if it might be,
/// because telling which one the parser will take as `params[0]` is exactly
/// what a request with odd or repeated keys can get wrong.
fn costliest_string(json: &str, layout: &Layout, cost: impl Fn(&Document) -> Cost) -> Cost {
    let mut worst = Cost::default();
    let mut inner: Option<(Scan<'_>, Unescape)> = None;
    let mut after_backslash = false;
    let mut finish = |scan: Scan<'_>| {
        let len = scan.doc.len;
        worst = worst.max(match scan.finish() {
            Some(doc) => cost(&doc),
            // Refused before it is parsed, except that reading an event's
            // kind first can walk the nesting on a scratch buffer no longer
            // than the string, grown by doubling.
            None => Cost::block(len).beside(Cost::block(len.saturating_mul(2))),
        });
    };
    for &byte in json.as_bytes() {
        let Some((scan, unescape)) = inner.as_mut() else {
            if byte == b'"' {
                inner = Some((Scan::new(layout), Unescape::default()));
            }
            continue;
        };
        if !after_backslash && byte == b'"' {
            if let Some((scan, _)) = inner.take() {
                finish(scan);
            }
            continue;
        }
        after_backslash = !after_backslash && byte == b'\\';
        unescape.push(byte, scan);
    }
    if let Some((scan, _)) = inner {
        finish(scan);
    }
    worst
}

/// The most heap a decrypted NIP-46 request can need, from the moment before
/// `nip46::parse_request` to a built reply, above the request text itself.
///
/// Anything it cannot place for certain (a repeated or escaped `method`, a
/// `params` it cannot find) is charged as the dearest thing it could be.
pub fn request_cost(json: &str) -> Cost {
    request_cost_on(json, &Layout::NATIVE)
}

/// [`request_cost`] with the type sizes of another target.
pub fn request_cost_on(json: &str, layout: &Layout) -> Cost {
    // Too deep: `parse_request` refuses it before allocating.
    let Some(envelope) = scan(json.as_bytes(), layout) else {
        return SMALL_PARTS;
    };
    let tree = envelope.as_tree(layout);
    let payload = Cost::block(envelope.longest);
    let work = match nip46::scan_method(json) {
        // The payload is an opaque string, decoded into a shorter one.
        Some("nip44_decrypt" | "nip04_decrypt") => tree.then(payload),
        // Padded beside its ciphertext, or the ciphertext beside the reply.
        Some("nip44_encrypt" | "nip04_encrypt") => {
            tree.then(payload.beside(Cost::block(envelope.longest.saturating_mul(2))))
        }
        Some("sign_event") => sign_cost(json, layout, &envelope, false),
        Some(SIGN_EVENT_COMPACT_METHOD) => sign_cost(json, layout, &envelope, true),
        // Another method may copy an object param, or parse a string one into
        // a tree of its own (a connect's metadata). A method that cannot be
        // read for certain may be any of these.
        _ => {
            let string = costliest_string(json, layout, |doc| doc.as_tree(layout).cost);
            tree.then(tree.cost.max(string)).max(sign_cost(json, layout, &envelope, false))
        }
    };
    work.beside(SMALL_PARTS)
}

/// A `sign_event`: the envelope's tree, then the event built out of it, then
/// the reply.
fn sign_cost(json: &str, layout: &Layout, envelope: &Document, compact: bool) -> Cost {
    let tree = envelope.as_tree(layout);
    // Parsed beside whatever is held, then replied to once that has gone.
    let signed = |doc: &Document| {
        let reply = if compact { 0 } else { doc.full_reply() };
        doc.as_typed().then(Cost::block(reply))
    };
    // As an object, the strings move from the tree to the event, so only the
    // new tag arrays are extra. A login event's tags are copied as well.
    let tags = Cost::block(envelope.longest_array.saturating_mul(layout.string));
    let mut worst = tree.then(tags.beside(tags)).max(signed(envelope));
    if envelope.login {
        worst = worst.max(tree.then(envelope.as_typed().cost));
    }
    if nip46::params_first_is_object(json) {
        return worst;
    }
    // As a string, the event is parsed a second time out of the tree's copy.
    worst.max(costliest_string(json, layout, |doc| {
        tree.then(doc.as_typed().cost).max(signed(doc))
    }))
}

/// What deserialising a relay's `["EVENT", sub, event]` message allocates,
/// above the message itself. `None` when it nests deeper than any event does.
///
/// Anyone can address an event to this board, and this parse comes before the
/// signature check: 32 KB of `[""],` is six thousand tags, and more than any
/// board's whole heap.
pub fn relay_event_cost(raw: &[u8]) -> Option<Cost> {
    relay_event_cost_on(raw, &Layout::NATIVE)
}

/// [`relay_event_cost`] with the type sizes of another target.
pub fn relay_event_cost_on(raw: &[u8], layout: &Layout) -> Option<Cost> {
    scan(raw, layout).map(|doc| doc.as_typed().cost)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    const CEILING: usize = 18_944;

    fn tagged(method: &str, tags: usize) -> String {
        let hex = "3f".repeat(32);
        let tags = alloc::vec![format!(r#"["x","{hex}"]"#); tags].join(",");
        format!(
            r#"{{"id":"7c1","method":"{method}","params":[{{"created_at":1794000000,"kind":30000,"tags":[{tags}],"content":""}}]}}"#
        )
    }

    fn heap(free: usize) -> Heap {
        Heap { free, largest: free / 2 }
    }

    #[test]
    fn a_request_over_its_ceiling_is_too_large_whatever_the_heap() {
        let json = tagged(SIGN_EVENT_COMPACT_METHOD, 300);
        assert!(json.len() > CEILING);
        assert_eq!(admit_request(&json, CEILING, heap(usize::MAX)), Err(Refusal::TooLarge));
    }

    #[test]
    fn many_tags_are_refused_on_a_heap_that_takes_the_same_bytes_of_text() {
        let tags = tagged(SIGN_EVENT_COMPACT_METHOD, 240);
        let text = format!(
            r#"{{"id":"7c1","method":"sign_event_compact","params":[{{"created_at":1794000000,"kind":1,"tags":[],"content":"{}"}}]}}"#,
            "a".repeat(tags.len() - 120)
        );
        assert!(text.len() >= tags.len() - 20 && tags.len() < CEILING);
        let between = heap(request_cost(&text).peak.max(24_000) * 2 + WORKING_MARGIN);
        assert_eq!(admit_request(&text, CEILING, between), Ok(()));
        assert_eq!(admit_request(&tags, CEILING, between), Err(Refusal::LowMemory));
        assert_eq!(admit_request(&tags, CEILING, heap(400_000)), Ok(()));
    }

    #[test]
    fn one_large_block_is_refused_when_only_fragments_are_free() {
        let cost = Cost::block(20_000);
        let free = 200_000;
        assert!(Heap { free, largest: 21_024 }.fits(cost));
        assert!(!Heap { free, largest: 21_023 }.fits(cost));
        let exact = cost.peak + WORKING_MARGIN;
        assert!(Heap { free: exact, largest: exact }.fits(cost));
        assert!(!Heap { free: exact - 1, largest: exact - 1 }.fits(cost));
    }

    #[test]
    fn small_requests_are_admitted_on_any_heap() {
        for method in ["ping", "connect", "get_public_key", "heartwood_owner_status"] {
            let json = format!(r#"{{"id":"1","method":"{method}","params":["{}","s"]}}"#, "ab".repeat(32));
            assert_eq!(admit_request(&json, CEILING, heap(0)), Ok(()), "{method}");
        }
    }

    #[test]
    fn the_secondary_is_given_up_only_when_that_could_be_enough() {
        let cost = Cost::block(60_000);
        let need = cost.peak + WORKING_MARGIN;
        let heap = |free| Heap { free, largest: free };
        assert_eq!(heap(need).room_for(cost, true), Room::Fits);
        assert_eq!(heap(need - 1).room_for(cost, true), Room::CloseSecondary);
        assert_eq!(heap(need - 1).room_for(cost, false), Room::Refuse);
        assert_eq!(heap(need - SECOND_SESSION_HEAP).room_for(cost, true), Room::CloseSecondary);
        assert_eq!(heap(need - SECOND_SESSION_HEAP - 1).room_for(cost, true), Room::Refuse);
        // Enough in total, but no block for it: closing a session may join
        // some up.
        let split = Heap { free: 200_000, largest: 40_000 };
        assert_eq!(split.room_for(cost, true), Room::CloseSecondary);
    }

    #[test]
    fn a_refusal_carries_the_requests_own_id() {
        // An event object with an id of its own, ahead of the request's.
        let json = r#"{ "method" : "sign_event", "params" : [{"id":"event","kind":1}], "id" : "req-9" }"#;
        for refusal in [Refusal::TooLarge, Refusal::LowMemory] {
            let reply = refusal_response(json, refusal).unwrap();
            let reply: nip46::Nip46Response = serde_json::from_str(&reply).unwrap();
            assert_eq!(reply.id, "req-9");
            assert!(reply.error.unwrap().starts_with(TOO_LARGE_ERROR));
        }
        assert_eq!(refusal_response(r#"{"method":"sign_event"}"#, Refusal::TooLarge), None);
        assert_eq!(refusal_response(r#"{"id":"a","id":"b"}"#, Refusal::TooLarge), None);
        let long = format!(r#"{{"id":"{}"}}"#, "x".repeat(9_000));
        assert_eq!(refusal_response(&long, Refusal::LowMemory), None);
    }

    #[test]
    fn an_escaped_or_repeated_method_is_never_cheaper() {
        let plain = tagged("sign_event_compact", 100);
        for odd in [
            plain.replace("\"method\"", "\"m\\u0065thod\""),
            plain.replace("\"params\"", "\"method\":\"ping\",\"params\""),
            plain.replace("sign_event_compact", "sign\\u005fevent"),
        ] {
            assert_ne!(odd, plain);
            assert!(request_cost(&odd).peak >= request_cost(&plain).peak, "{}", &odd[..80]);
        }
    }

    #[test]
    fn an_event_nested_past_the_limit_is_not_read() {
        let deep = format!(r#"["EVENT","hw",{{"x":{}"#, "[".repeat(30_000));
        assert_eq!(relay_event_cost(deep.as_bytes()), None);
        assert!(relay_event_cost(br#"["EVENT","hw",{"tags":[["p","ab"]]}]"#).is_some());
    }

    #[test]
    fn a_low_heap_board_still_reads_a_picture_from_its_operator() {
        // The largest management event, about 17 KB, on a board with no
        // PSRAM: 63 KB free with a 32 KB block, less the message itself.
        let event = format!(
            r#"["EVENT","hw",{{"id":"{0}","pubkey":"{0}","created_at":1,"kind":24134,"tags":[["p","{0}"]],"content":"{1}","sig":"{0}{0}"}}]"#,
            "ab".repeat(32),
            "A".repeat(16_472)
        );
        let left = Heap { free: 63_000 - event.len() - 1_024, largest: 32_000 };
        assert!(left.fits(relay_event_cost(event.as_bytes()).unwrap()));
    }
}
