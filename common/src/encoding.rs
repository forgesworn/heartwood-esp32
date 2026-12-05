// common/src/encoding.rs
//
// bech32 npub encoding. Matches heartwood-core byte-for-byte.
#[allow(unused_imports)]
use alloc::{format, string::{String, ToString}, vec, vec::Vec};


use bech32::{Bech32, Bech32m, Hrp};
use bech32::primitives::decode::CheckedHrpstring;

// The 21,000 msat certificate from lnurlcash-conformance v0.19.0 vectors/part2.json.
#[cfg(test)]
pub(crate) const TIMED_CS1_VECTOR: &str = "cs210n17v95u7kcnwlkqrq5he48c9c27tut9dtfh5uq7vcxhy8lyfylzrnr0rnpfjk7flud5lxyskpx0rs6f5f85z84euydww4fmtz0qehds2spddyayqql743jj";

/// Encode a 32-byte public key as a Nostr `npub1...` bech32 string.
pub fn encode_npub(public_key: &[u8; 32]) -> String {
    let hrp = Hrp::parse("npub").expect("valid hrp");
    bech32::encode::<Bech32>(hrp, public_key).expect("valid encoding")
}

/// Decode a Nostr `npub1...` string to its 32-byte public key. Strict: a
/// bech32 checksum (not bech32m), the `npub` prefix, a single case, zero
/// padding and exactly 32 bytes, so no two strings name one key. Surrounding
/// whitespace is not accepted.
pub fn decode_npub(value: &str) -> Option<[u8; 32]> {
    let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32>(value).ok()?;
    if checked.hrp() != Hrp::parse("npub").ok()? {
        return None;
    }
    checked.validate_segwit_padding().ok()?;
    let bytes: Vec<u8> = checked.byte_iter().collect();
    bytes.try_into().ok()
}

// ---- LUD-25 Part 2 ----
//
// Four bech32m strings, each a fixed payload: `cp1` a note's x-only output
// key Q, `ck1` its key-path spend (Q then a 64-byte BIP-340 signature, the
// note's bearer credential), `cs1` a mint's 65-byte signature, followed by
// a 4-byte signing time on current mints. Its hrp carries the amount as a
// BOLT11 suffix (`cs210n1...` certifies 21,000 msat). The fourth, `cx1`,
// is a watch-only key: since LUD-26 a share's chain
// code then compressed point (65 bytes), before it a whole branch's x-only
// key then chain code (64 bytes), told apart by length.
// Graded against lnurlcash-conformance's `part2.json`.
//
// Strict on the way in, as BIP-350 and the reference mint are: a bech32 (not
// bech32m) checksum, a mixed-case string or a payload of the wrong length is
// not that type. `ck1`, `cs1` and `cx1` are longer than BIP-173's 90
// characters, which LUD-25 deliberately does not adopt; the generic encoder
// here allows them and the segwit one would not.

fn encode_fixed(hrp: &str, bytes: &[u8]) -> String {
    bech32::encode::<Bech32m>(Hrp::parse(hrp).expect("valid hrp"), bytes).expect("valid encoding")
}

// One body for every payload length, so each fixed type costs the firmware
// a length check rather than its own copy of the decoder.
#[inline(never)]
fn decode_payload(hrp: &str, value: &str) -> Option<Vec<u8>> {
    let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32m>(value.trim()).ok()?;
    if checked.hrp() != Hrp::parse(hrp).ok()? {
        return None;
    }
    // BIP-173's padding rule, which is not only segwit's: at most four
    // leftover bits, all zero. Without it two strings would name one key.
    checked.validate_segwit_padding().ok()?;
    Some(checked.byte_iter().collect())
}

fn decode_fixed<const N: usize>(hrp: &str, value: &str) -> Option<[u8; N]> {
    decode_payload(hrp, value)?.try_into().ok()
}

pub fn encode_cp1(pubkey_x_only: &[u8; 32]) -> String {
    encode_fixed("cp", pubkey_x_only)
}

pub fn decode_cp1(value: &str) -> Option<[u8; 32]> {
    decode_fixed::<32>("cp", value)
}

/// `ck1`: the note's output key then its key-path signature, 96 bytes.
pub fn encode_ck1(spend: &[u8; 96]) -> String {
    encode_fixed("ck", spend)
}

pub fn decode_ck1(value: &str) -> Option<[u8; 96]> {
    decode_fixed::<96>("ck", value)
}

/// Decode a legacy mint certificate, whose payload is only the signature.
pub fn decode_cs1(value: &str) -> Option<[u8; 65]> {
    let (checked, _) = checked_cs1(value)?;
    let bytes: Vec<u8> = checked.byte_iter().collect();
    bytes.try_into().ok()
}

/// Accept legacy and timed certificates in the locker. The wallet verifies
/// the signature and compares the amount.
pub(crate) fn is_cs1(value: &str) -> bool {
    let Some((checked, has_amount)) = checked_cs1(value) else { return false };
    let mut bytes = checked.byte_iter();
    match bytes.len() {
        65 => true,
        69 => has_amount && matches!(bytes.nth(64), Some(0..=3)),
        _ => false,
    }
}

fn checked_cs1(value: &str) -> Option<(CheckedHrpstring<'_>, bool)> {
    let checked = CheckedHrpstring::new::<Bech32m>(value.trim()).ok()?;
    let hrp = checked.hrp();
    let suffix = hrp.as_str().strip_prefix("cs")?;
    if !(suffix.is_empty() || bolt11_amount_suffix(suffix)) {
        return None;
    }
    checked.validate_segwit_padding().ok()?;
    Some((checked, !suffix.is_empty()))
}

/// BOLT11's amount: digits without a leading zero, then at most one of the
/// `m`, `u`, `n` or `p` multipliers.
fn bolt11_amount_suffix(suffix: &str) -> bool {
    let digits = suffix.strip_suffix(['m', 'u', 'n', 'p']).unwrap_or(suffix);
    !digits.is_empty() && !digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit())
}

/// The superseded whole-branch `cx1`: x-only key then chain code, 64 bytes.
/// Read to recognise a branch a name was registered with before LUD-26;
/// never handed out any more.
pub fn encode_cx1(pubkey_x_only: &[u8; 32], chain_code: &[u8; 32]) -> String {
    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(pubkey_x_only);
    bytes[32..].copy_from_slice(chain_code);
    encode_fixed("cx", &bytes)
}

pub fn decode_cx1(value: &str) -> Option<([u8; 32], [u8; 32])> {
    let bytes = decode_fixed::<64>("cx", value)?;
    let mut pubkey = [0u8; 32];
    let mut chain_code = [0u8; 32];
    pubkey.copy_from_slice(&bytes[..32]);
    chain_code.copy_from_slice(&bytes[32..]);
    Some((pubkey, chain_code))
}

/// LUD-26's `cx1`: a share's BIP-32 extended public key, chain code then the
/// compressed point, 65 bytes and 113 characters (BIP-32's own order, the
/// reverse of the superseded shape above).
pub fn encode_share_cx1(chain_code: &[u8; 32], point: &[u8; 33]) -> String {
    let mut bytes = [0u8; 65];
    bytes[..32].copy_from_slice(chain_code);
    bytes[32..].copy_from_slice(point);
    encode_fixed("cx", &bytes)
}

/// A share `cx1` as (chain code, compressed point). The point's prefix must
/// be 02 or 03; whether it is on the curve is not checked here, since the
/// one use this device has for a `cx1` is to compare it with one of its own.
pub fn decode_share_cx1(value: &str) -> Option<([u8; 32], [u8; 33])> {
    let bytes = decode_fixed::<65>("cx", value)?;
    if !matches!(bytes[32], 0x02 | 0x03) {
        return None;
    }
    let mut chain_code = [0u8; 32];
    let mut point = [0u8; 33];
    chain_code.copy_from_slice(&bytes[..32]);
    point.copy_from_slice(&bytes[32..]);
    Some((chain_code, point))
}

/// Short, OLED-safe label for a signing client that supplied no name: the
/// first 12 characters of its npub plus an ASCII ".." marker (the OLED font
/// has no Unicode ellipsis). Self-asserted client names take priority
/// upstream; this is only the anonymous fallback, and it identifies — it
/// does not authenticate.
pub fn client_fallback_label(public_key: &[u8; 32]) -> String {
    let npub = encode_npub(public_key);
    format!("{}..", &npub[..12])
}

/// Characters an identity label may take on a card. With a space and
/// [`short_npub`]'s 15 an identity line fits the narrowest panel's 25
/// small-font columns.
pub const IDENTITY_LABEL_CHARS: usize = 9;

/// A short, OLED-safe npub for approval cards: `npub1` plus the first eight
/// data characters and an ASCII `..`.
pub fn short_npub(public_key: &[u8; 32]) -> String {
    let npub = encode_npub(public_key);
    format!("{}..", &npub[..13])
}

/// The label an approval card gives an identity, at most
/// [`IDENTITY_LABEL_CHARS`] printable ASCII characters.
///
/// `name` is a registered persona's name, or the served identity's label.
/// Otherwise the purpose's last `:` segment stands in. An identity that is not
/// in the persona registry (`registered == false`, a child a context derives)
/// is marked with a leading `?` and, when its index is not 0, keeps a `#index`
/// suffix through truncation, so two children of one purpose never read the
/// same. A label that comes out empty falls back to the first eight npub data
/// characters (after `npub1`). A display aid only: the npub identifies.
pub fn identity_label(
    name: Option<&str>,
    purpose: Option<&str>,
    index: u32,
    registered: bool,
    public_key: &[u8; 32],
) -> String {
    let base = name
        .filter(|name| !name.is_empty())
        .or_else(|| purpose.map(|purpose| purpose.rsplit(':').next().unwrap_or(purpose)))
        .unwrap_or("");
    let clean = |text: &str, room: usize| -> String {
        text.chars()
            .map(|ch| if ch.is_ascii_graphic() { ch } else { '_' })
            .take(room)
            .collect()
    };
    let unregistered = !registered && purpose.is_some();
    let suffix = if unregistered && index != 0 { format!("#{index}") } else { String::new() };
    let prefix = if unregistered { "?" } else { "" };
    let room = IDENTITY_LABEL_CHARS.saturating_sub(prefix.len() + suffix.len());
    let body = clean(base, room);
    if body.is_empty() {
        let npub = encode_npub(public_key);
        return format!("{prefix}{}", &npub[5..13]);
    }
    format!("{prefix}{body}{suffix}")
}

/// The card line naming an identity: its label, then its short npub.
pub fn identity_card_line(label: &str, public_key: &[u8; 32]) -> String {
    format!("{label} {}", short_npub(public_key))
}

/// Columns an approval card heading may take: the narrowest panel's header
/// font. `SIGN AS ` plus a 12-character label and `?` fills it exactly.
pub const HEADING_CHARS: usize = 21;

/// An approval card heading: `prefix`, a space, the label cut by characters to
/// whatever the prefix leaves of [`HEADING_CHARS`], and `?`. The prefixes in
/// use are `SIGN AS` (actions of the served identity), `ALLOW AS` (let this
/// app act as an identity), `NPUB AS` (disclose one derived pubkey) and
/// `LIST IDS FOR` (let this app read the identity list).
pub fn card_heading(prefix: &str, label: &str) -> String {
    let room = HEADING_CHARS.saturating_sub(prefix.len() + 2);
    let label: String = label.chars().take(room).collect();
    format!("{prefix} {label}?")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_heading_fits_the_header_for_every_prefix() {
        assert_eq!(card_heading("SIGN AS", "Alice"), "SIGN AS Alice?");
        // The historical 12-character served label still fits SIGN AS exactly.
        assert_eq!(card_heading("SIGN AS", "abcdefghijklmnop"), "SIGN AS abcdefghijkl?");
        assert_eq!(card_heading("ALLOW AS", "natural-p"), "ALLOW AS natural-p?");
        assert_eq!(card_heading("NPUB AS", "natural-p"), "NPUB AS natural-p?");
        assert_eq!(card_heading("LIST IDS FOR", "Bark browser"), "LIST IDS FOR Bark br?");
        for prefix in ["SIGN AS", "ALLOW AS", "NPUB AS", "LIST IDS FOR"] {
            let heading = card_heading(prefix, "a-very-long-identity-label");
            assert!(heading.chars().count() <= HEADING_CHARS, "{heading}");
            // Every identity label fits whole.
            let label = "?abcdefgh";
            assert!(card_heading(prefix, label).contains(label) || prefix == "LIST IDS FOR");
        }
        // Cut by characters, never mid-codepoint.
        assert_eq!(card_heading("SIGN AS", "ééééééééééééé"), "SIGN AS éééééééééééé?");
    }

    #[test]
    fn identity_labels_mark_unregistered_children_and_fall_back_to_the_npub() {
        let pubkey = [0x42u8; 32];
        let npub = encode_npub(&pubkey);
        assert_eq!(short_npub(&pubkey), format!("{}..", &npub[..13]));
        assert_eq!(short_npub(&pubkey).len(), 15);

        // Registered persona: its name, else its purpose tail.
        assert_eq!(identity_label(Some("Dad"), Some("nostr:persona:dad"), 0, true, &pubkey), "Dad");
        assert_eq!(identity_label(None, Some("nostr:persona:natural-person"), 0, true, &pubkey), "natural-p");
        // Served identity with no registry entry: its label.
        assert_eq!(identity_label(Some("Heartwood"), None, 0, true, &pubkey), "Heartwood");
        // Unregistered child: marked, index kept through truncation.
        assert_eq!(identity_label(None, Some("nostr:persona:natural-person"), 0, false, &pubkey), "?natural-");
        assert_eq!(identity_label(None, Some("nostr:persona:natural-person"), 3, false, &pubkey), "?natura#3");
        assert_eq!(identity_label(None, Some("social"), 12, false, &pubkey), "?socia#12");
        // Non-ASCII and spaces never reach the card.
        assert_eq!(identity_label(Some("Dad's phone é"), None, 0, true, &pubkey), "Dad's_pho");
        // Empty: eight npub data characters, still marked when unregistered.
        assert_eq!(identity_label(Some(""), None, 0, true, &pubkey), &npub[5..13]);
        assert_eq!(identity_label(None, Some(""), 0, false, &pubkey), format!("?{}", &npub[5..13]));
        for label in [
            identity_label(None, Some("nostr:persona:natural-person"), 4_000_000_000, false, &pubkey),
            identity_label(Some("a-very-long-name"), None, 0, true, &pubkey),
        ] {
            assert!(label.chars().count() <= IDENTITY_LABEL_CHARS, "{label}");
            assert!(label.is_ascii());
        }

        let line = identity_card_line("natural-p", &pubkey);
        assert_eq!(line, format!("natural-p {}", short_npub(&pubkey)));
        assert!(line.len() <= 25);
    }

    #[test]
    fn decode_npub_round_trips_and_is_strict() {
        let pubkey = [0x5au8; 32];
        let npub = encode_npub(&pubkey);
        assert_eq!(decode_npub(&npub), Some(pubkey));
        // All-uppercase is the same bech32 string; mixed case is not.
        assert_eq!(decode_npub(&npub.to_uppercase()), Some(pubkey));
        let mut mixed = npub.clone();
        mixed.replace_range(5..6, &npub[5..6].to_uppercase());
        assert_eq!(decode_npub(&mixed), None);
        // Wrong prefix, bad checksum, bech32m, wrong length, whitespace.
        let nsec = bech32::encode::<Bech32>(Hrp::parse("nsec").unwrap(), &pubkey).unwrap();
        assert_eq!(decode_npub(&nsec), None);
        let mut broken = npub.clone();
        let last = if broken.ends_with('q') { "p" } else { "q" };
        broken.replace_range(broken.len() - 1.., last);
        assert_eq!(decode_npub(&broken), None);
        let m = bech32::encode::<Bech32m>(Hrp::parse("npub").unwrap(), &pubkey).unwrap();
        assert_eq!(decode_npub(&m), None);
        let short = bech32::encode::<Bech32>(Hrp::parse("npub").unwrap(), &pubkey[..31]).unwrap();
        assert_eq!(decode_npub(&short), None);
        assert_eq!(decode_npub(&format!(" {npub}")), None);
        assert_eq!(decode_npub(""), None);
    }

    #[test]
    fn test_encode_npub_structure() {
        let pubkey = [0u8; 32];
        let npub = encode_npub(&pubkey);
        assert!(npub.starts_with("npub1"));
        assert_eq!(npub.len(), 63);
    }

    #[test]
    fn client_fallback_label_is_truncated_ascii_npub() {
        let pubkey = [0x7eu8; 32];
        let label = client_fallback_label(&pubkey);
        let full = encode_npub(&pubkey);
        assert_eq!(label, format!("{}..", &full[..12]));
        assert!(label.starts_with("npub1"));
        assert_eq!(label.len(), 14);
        assert!(label.is_ascii());
    }

    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        let bytes = crate::hex::hex_decode(text).expect("hex");
        bytes.try_into().expect("length")
    }

    // lnurlcash-kit test/vectors/part2.json, read from the fixture rather than
    // pasted here: the first branch, its first note and the first certificate.
    fn part2() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/fixtures/lud25-part2.json")).unwrap()
    }

    fn text<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
        value[key].as_str().unwrap_or_else(|| panic!("{key} missing"))
    }

    #[test]
    fn part2_strings_match_the_kit() {
        let vectors = part2();
        let branch = &vectors["branches"][0];
        let note = &branch["notes"][0];
        let pk = unhex::<32>(text(note, "notePubkey"));
        assert_eq!(encode_cp1(&pk), text(note, "cp1"));
        assert_eq!(decode_cp1(text(note, "cp1")), Some(pk));

        let mut spend = [0u8; 96];
        spend[..32].copy_from_slice(&pk);
        spend[32..].copy_from_slice(&unhex::<64>(text(note, "keyPathSignature")));
        assert_eq!(encode_ck1(&spend), text(note, "ck1"));
        assert_eq!(decode_ck1(text(note, "ck1")), Some(spend));

        // every certificate, each hrp carrying its own amount
        for cert in vectors["certificates"].as_array().expect("certificates") {
            assert_eq!(decode_cs1(text(cert, "cs1")), Some(unhex(text(cert, "signature"))));
        }

        let pubkey = unhex::<32>(text(branch, "branchPubkey"));
        let chain = unhex::<32>(text(branch, "chainCode"));
        assert_eq!(encode_cx1(&pubkey, &chain), text(branch, "cx1"));
        assert_eq!(decode_cx1(text(branch, "cx1")), Some((pubkey, chain)));
    }

    #[test]
    fn timed_certificates_require_an_amount_and_a_valid_recovery_id() {
        assert!(is_cs1(TIMED_CS1_VECTOR));
        assert_eq!(decode_cs1(TIMED_CS1_VECTOR), None);
        let (checked, _) = checked_cs1(TIMED_CS1_VECTOR).unwrap();
        let mut payload: Vec<_> = checked.byte_iter().collect();
        assert!(!is_cs1(&encode_fixed("cs", &payload)));
        assert!(!is_cs1(&encode_fixed("cs210n", &payload[..68])));
        payload[64] = 4;
        assert!(!is_cs1(&encode_fixed("cs210n", &payload)));
    }

    #[test]
    fn lud26_share_cx1s_match_the_vectors() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/lud26-part2.json")).unwrap();
        for branch in vectors["branches"].as_array().expect("branches") {
            for account in branch["accounts"].as_array().expect("accounts") {
                for share in account["shares"].as_array().expect("shares") {
                    let chain = unhex::<32>(text(share, "chainCode"));
                    let point = unhex::<33>(text(share, "sharePubkey"));
                    let cx1 = text(share, "cx1");
                    assert_eq!(cx1.len(), 113);
                    assert_eq!(encode_share_cx1(&chain, &point), cx1);
                    assert_eq!(decode_share_cx1(cx1), Some((chain, point)));
                    // a share is never read as the superseded shape
                    assert_eq!(decode_cx1(cx1), None);
                }
            }
        }
        let mut seen = 0;
        for case in vectors["valid"].as_array().unwrap().iter().chain(vectors["invalid"].as_array().unwrap()) {
            if text(case, "type") != "cx1" {
                continue;
            }
            seen += 1;
            let value = text(case, "value");
            let why = text(case, "why");
            match case.get("bytes").and_then(|b| b.as_str()) {
                // valid: the uppercase spelling decodes to the same bytes
                Some(bytes) => {
                    let (chain, point) = decode_share_cx1(value).expect(why);
                    let mut both = chain.to_vec();
                    both.extend_from_slice(&point);
                    assert_eq!(crate::hex::hex_encode(&both), bytes, "{why}");
                }
                None if why.contains("not on the curve") => {
                    // shape only here; no point off the curve is ever one of
                    // this device's shares, which is where it is refused
                    assert!(decode_share_cx1(value).is_some(), "{why}");
                }
                None => assert_eq!(decode_share_cx1(value), None, "{why}"),
            }
        }
        assert_eq!(seen, 5);
    }

    #[test]
    fn part2_strings_are_read_strictly() {
        let vectors = part2();
        let note = &vectors["branches"][0]["notes"][0];
        let cp1 = text(note, "cp1");
        // all uppercase is the same string (BIP-350)
        assert_eq!(decode_cp1(&cp1.to_uppercase()), Some(unhex(text(note, "notePubkey"))));
        // and each of part2.json's invalid cases is refused
        for bad in [
            "ck1k5hqh8wd88kazd70fdnef5xj54038jd2j6q8sw2dfy2ev5d45qhs89dv0n", // wrong hrp
            "cp1k5hqh8wd88kazd70fdnef5xj54038jd2j6q8sw2dfy2ev5d45qhsq3mc027", // 33 bytes
            "cp1k5hqh8wd88kazd70fdnef5xj54038jd2j6q8sw2dfy2ev5d45qhsg6nv0s", // bech32 checksum
            "cp1k5hqh8wd88kazd70fdnef5xj54038jd2j6q8sw2dfy2ev5d45qhsaxrq2q", // corrupted
            "cp1k5hqh8wD88KAZD70Fdnef5xj54038jd2j6q8sw2dfy2ev5d45qhsaxrq2j", // mixed case
        ] {
            assert_eq!(decode_cp1(bad), None, "{bad}");
        }
        assert_eq!(decode_ck1(cp1), None, "a cp1 is not a ck1");
        // a certificate's amount suffix is BOLT11's shape or nothing
        let cs1 = text(&vectors["certificates"][0], "cs1");
        assert!(cs1.starts_with("cs10n1"), "{cs1}");
        assert_eq!(decode_cs1(cp1), None, "a cp1 is not a cs1");
        assert!(bolt11_amount_suffix("10n") && bolt11_amount_suffix("210n") && bolt11_amount_suffix("5"));
        for bad in ["", "0n", "010n", "n", "10x", "10nn", "1.5n"] {
            assert!(!bolt11_amount_suffix(bad), "{bad}");
        }
        assert_eq!(
            decode_cx1("cx1k5hqh8wd88kazd70fdnef5xj54038jd2j6q8sw2dfy2ev5d45qhsnvwp55"),
            None,
            "32 bytes is not a cx1"
        );
    }
}
