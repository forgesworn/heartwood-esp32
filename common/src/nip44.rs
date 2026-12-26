// common/src/nip44.rs
//
// NIP-44 v2 — conversation key derivation, encryption, and decryption.
//
// Protocol:
//   1. Derive a conversation key via ECDH + HKDF-SHA256.
//   2. For each message, derive per-message keys via HKDF-expand with the
//      conversation key as PRK and a 32-byte random nonce as info (→ 76 bytes).
//   3. Encrypt with ChaCha20 (12-byte nonce from HKDF output).
//   4. Authenticate with HMAC-SHA256.
//   5. Base64-encode the output.
//
// Wire format (before base64):
//   version(1) || nonce(32) || ciphertext(N) || hmac(32)
//
// where version = 0x02 for NIP-44 v2.
//
// Both k256 and secp256k1 backends are supported (same cfg pattern as
// derive.rs).  Tests run against the k256 backend.
#[allow(unused_imports)]
use alloc::{format, string::{String, ToString}, vec, vec::Vec};


use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chacha20::{
    cipher::{KeyIvInit, StreamCipher},
    ChaCha20,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// NIP-44 v2 version byte.
const VERSION: u8 = 0x02;

/// Longest legitimate NIP-44 v2 payload, in base64 characters. The spec caps
/// plaintext at 65535 bytes, which pads to 65536 and wraps to a 65603-byte
/// wire payload (version 1 + nonce 32 + length prefix 2 + padded message +
/// HMAC 32), or 87472 base64 chars — the value `encoded_len(65_535)` returns.
/// `decrypt` refuses anything longer BEFORE decoding, so an oversized input
/// never reaches an allocation.
const MAX_CIPHERTEXT_B64_LEN: usize = 87_472;

// ---------------------------------------------------------------------------
// Conversation key
// ---------------------------------------------------------------------------

/// Derive a 32-byte conversation key from our secret key and a peer's x-only
/// public key (32 bytes, no prefix).
///
/// Computes ECDH to obtain the shared point's x-coordinate, then applies
/// HKDF-SHA256 with salt `"nip44-v2"` to derive the conversation key.
pub fn get_conversation_key(
    our_secret: &[u8; 32],
    peer_pubkey: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    let shared_x = ecdh_shared_x(our_secret, peer_pubkey)?;
    conversation_key_from_shared_x(&shared_x)
}

/// Internal: HKDF-extract that takes a shared x-coordinate → conversation key.
///
/// Per NIP-44 v2: `hkdf_extract(sha256, shared_x, "nip44-v2")`.
/// This is extract only — no expand step.
fn conversation_key_from_shared_x(shared_x: &[u8; 32]) -> Result<[u8; 32], &'static str> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(b"nip44-v2"), shared_x);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    Ok(out)
}

// ---------------------------------------------------------------------------
// ECDH backends
// ---------------------------------------------------------------------------

/// Compute the x-coordinate of the ECDH shared point.
/// `peer_pubkey` is the x-only (32-byte) public key; we add an even-y prefix
/// to make it a compressed SEC1 point.
#[cfg(feature = "k256-backend")]
fn ecdh_shared_x(
    our_secret: &[u8; 32],
    peer_pubkey: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    use k256::{
        ecdh::diffie_hellman,
        elliptic_curve::{sec1::FromSec1Point, CurveArithmetic},
        Sec1Point, SecretKey,
    };

    let sk = SecretKey::from_slice(our_secret).map_err(|_| "invalid secret key")?;

    let mut compressed = [0u8; 33];
    compressed[0] = 0x02; // even-y prefix
    compressed[1..].copy_from_slice(peer_pubkey);
    let encoded = Sec1Point::from_bytes(&compressed)
        .map_err(|_| "invalid peer pubkey encoding")?;

    let pk = Option::<<k256::Secp256k1 as CurveArithmetic>::AffinePoint>::from(
        k256::AffinePoint::from_sec1_point(&encoded),
    )
    .ok_or("invalid peer pubkey point")?;

    let shared = diffie_hellman(sk.to_nonzero_scalar(), &pk);
    let raw = shared.raw_secret_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(raw.as_ref());
    Ok(out)
}

#[cfg(feature = "secp256k1-backend")]
fn ecdh_shared_x(
    our_secret: &[u8; 32],
    peer_pubkey: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    use secp256k1::{ecdh::shared_secret_point, PublicKey, SecretKey};

    let sk = SecretKey::from_slice(our_secret).map_err(|_| "invalid secret key")?;

    let mut full_pk_bytes = [0u8; 33];
    full_pk_bytes[0] = 0x02; // even-y prefix
    full_pk_bytes[1..].copy_from_slice(peer_pubkey);
    let pk = PublicKey::from_slice(&full_pk_bytes).map_err(|_| "invalid peer pubkey")?;

    let shared_point = shared_secret_point(&pk, &sk);
    let mut out = [0u8; 32];
    out.copy_from_slice(&shared_point[..32]);
    Ok(out)
}

/// On the Ledger backend the multiplication runs on the secure element
/// (`cx_ecdh`, x-coordinate mode); the even-y lift of the peer key happens in
/// `derive::backend::lift_x_even` via the OS modular-arithmetic syscalls.
#[cfg(feature = "ledger-backend")]
fn ecdh_shared_x(
    our_secret: &[u8; 32],
    peer_pubkey: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    crate::derive::backend::ecdh_x(our_secret, peer_pubkey)
}

// ---------------------------------------------------------------------------
// Padding
// ---------------------------------------------------------------------------

/// Pad plaintext for encryption per NIP-44 v2.
///
/// Format: 2-byte big-endian length || plaintext || zero bytes.
/// Total length = 2 + calc_padded_len(msg_len).
/// The 2-byte length prefix is outside the padded message block.
fn pad(plaintext: &str) -> Result<Vec<u8>, &'static str> {
    let msg = plaintext.as_bytes();
    let msg_len = msg.len();
    if msg_len == 0 {
        return Err("plaintext must not be empty");
    }
    if msg_len > 65535 {
        return Err("plaintext too long (max 65535 bytes)");
    }

    let padded_msg_len = calc_padded_len(msg_len);
    let total_len = 2 + padded_msg_len;

    // Keep room for the wire header and HMAC so encryption can turn this same
    // allocation into the payload instead of allocating a second full buffer.
    let mut buf = Vec::with_capacity(total_len.saturating_add(65));
    buf.resize(total_len, 0);
    buf[0] = ((msg_len >> 8) & 0xff) as u8;
    buf[1] = (msg_len & 0xff) as u8;
    buf[2..2 + msg_len].copy_from_slice(msg);
    // remaining bytes are zero (already zeroed)
    Ok(buf)
}

/// Consume an owned plaintext String and turn its allocation into the padded
/// message buffer. This is the bounded-memory path used by hardware signers.
fn pad_owned(plaintext: String) -> Result<Vec<u8>, &'static str> {
    let msg_len = plaintext.len();
    if msg_len == 0 {
        return Err("plaintext must not be empty");
    }
    if msg_len > 65535 {
        return Err("plaintext too long (max 65535 bytes)");
    }

    let total_len = 2 + calc_padded_len(msg_len);
    let mut buf = plaintext.into_bytes();
    // Exact: `reserve` would double a reply that is already large.
    buf.reserve_exact(total_len.saturating_add(65).saturating_sub(msg_len));
    buf.resize(total_len, 0);
    buf.copy_within(0..msg_len, 2);
    buf[0] = ((msg_len >> 8) & 0xff) as u8;
    buf[1] = (msg_len & 0xff) as u8;
    Ok(buf)
}

/// Calculate padded message length per NIP-44 v2.
///
/// Spec (https://github.com/nostr-protocol/nips/blob/master/44.md):
///
/// ```python
/// def calc_padded_len(unpadded_len):
///     next_power = 1 << (math.floor(math.log2(unpadded_len - 1)) + 1)
///     chunk = 32 if next_power <= 256 else next_power / 8
///     return 32 if unpadded_len <= 32 else chunk * ((unpadded_len - 1) // chunk + 1)
/// ```
///
/// The previous implementation of this function computed the chunk size as
/// `1 << (floor(log2(msg_len - 1)) - 4)`, which is correct ONLY when the
/// next power of two exceeds 256. For every message between 33 and 256 bytes
/// of plaintext the chunk size needs to be 32, not the smaller value the old
/// formula produced. The net effect was that our NIP-44 v2 ciphertexts were
/// padded to a different length than any spec-compliant decrypter expects,
/// so nostr-tools, applesauce, and any other strict NIP-44 v2 implementation
/// would throw "invalid padding" on every response from the device that was
/// larger than 32 bytes of plaintext -- which is essentially every NIP-46
/// response, including `connect` ack, `get_public_key`, and `sign_event`.
/// Clients silently dropped these events, leaving callers to hang forever
/// waiting for a reply they had already received but could not read.
fn calc_padded_len(msg_len: usize) -> usize {
    if msg_len <= 32 {
        return 32;
    }
    // next_power = 1 << (floor(log2(msg_len - 1)) + 1)
    // = the smallest power of two strictly greater than msg_len - 1
    // = 1 << (total_bits - leading_zeros((msg_len - 1) as usize))
    let next_power: usize = 1usize << (usize::BITS - (msg_len - 1).leading_zeros()) as usize;
    let chunk: usize = if next_power <= 256 { 32 } else { next_power / 8 };
    chunk * ((msg_len - 1) / chunk + 1)
}

/// Capacity a plaintext buffer needs for [`encrypt_owned`] to pad, encrypt
/// and frame it without moving: the two-byte length prefix and the padded
/// plaintext, then version, nonce and HMAC (65). A caller that builds the
/// plaintext itself can reserve this up front, so encryption reuses that one
/// allocation instead of copying it into a larger block.
pub fn owned_capacity(msg_len: usize) -> Option<usize> {
    if msg_len == 0 || msg_len > 65_535 {
        return None;
    }
    Some(2 + calc_padded_len(msg_len) + 65)
}

/// Exact base64 wire length for a NIP-44 v2 plaintext of `msg_len` bytes.
///
/// Hardware transports use this before encryption to decide whether the next
/// single output allocation fits the current heap. The wire bytes are version
/// (1), nonce (32), padded plaintext with its two-byte length prefix, and HMAC
/// (32), followed by standard padded base64 encoding.
pub fn encoded_len(msg_len: usize) -> Option<usize> {
    if msg_len == 0 || msg_len > 65_535 {
        return None;
    }
    let wire_len = calc_padded_len(msg_len).checked_add(67)?;
    wire_len.checked_add(2)?.checked_div(3)?.checked_mul(4)
}

/// Remove NIP-44 padding and return the original plaintext string.
///
/// Deliberately more lenient than the strict spec reading: a zero `msg_len`
/// is accepted and the trailing padding length is not re-verified against
/// `calc_padded_len`. Both are craftable only by the conversation-key holder
/// (the HMAC has already verified by the time this runs), who can encrypt
/// anything anyway — so this is an interop/robustness choice against
/// misbehaving but authenticated peers, not a security boundary.
fn unpad(data: &[u8]) -> Result<&str, &'static str> {
    if data.len() < 2 {
        return Err("padded data too short");
    }
    let msg_len = ((data[0] as usize) << 8) | (data[1] as usize);
    if 2 + msg_len > data.len() {
        return Err("declared length exceeds data");
    }
    core::str::from_utf8(&data[2..2 + msg_len]).map_err(|_| "invalid UTF-8 in plaintext")
}


// ---------------------------------------------------------------------------
// Message key derivation
// ---------------------------------------------------------------------------

/// Derive per-message keys from the conversation key and a 32-byte nonce.
///
/// Uses HKDF-expand only (conversation key is already the PRK from the
/// extract step during conversation key derivation). The nonce is the info
/// parameter, producing 76 bytes: chacha_key(32) + chacha_nonce(12) + hmac_key(32).
///
/// The HKDF output and the derived keys are `Zeroizing`: they are full message
/// keys and must not linger in freed stack/heap after the encrypt/decrypt call
/// that produced them.
fn derive_message_keys(
    conversation_key: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 12], Zeroizing<[u8; 32]>), &'static str> {
    let hk = Hkdf::<Sha256>::from_prk(conversation_key)
        .map_err(|_| "HKDF from_prk failed")?;
    let mut okm = Zeroizing::new([0u8; 76]);
    hk.expand(nonce.as_slice(), okm.as_mut_slice())
        .map_err(|_| "HKDF expand (message keys) failed")?;

    let mut chacha_key = Zeroizing::new([0u8; 32]);
    // The ChaCha nonce is not key material (it is safe to transmit), so it
    // stays a plain array; the two keys are wrapped.
    let mut chacha_nonce = [0u8; 12];
    let mut hmac_key = Zeroizing::new([0u8; 32]);

    chacha_key.copy_from_slice(&okm[..32]);
    chacha_nonce.copy_from_slice(&okm[32..44]);
    hmac_key.copy_from_slice(&okm[44..76]);

    Ok((chacha_key, chacha_nonce, hmac_key))
}

// ---------------------------------------------------------------------------
// Encrypt
// ---------------------------------------------------------------------------

/// Encrypt `plaintext` under `conversation_key` using the supplied `nonce`.
///
/// The caller is responsible for providing a cryptographically random 32-byte
/// nonce for each message.  Nonce reuse under the same conversation key is
/// catastrophic — it fully reveals both plaintexts.
///
/// Returns a base64-encoded string in NIP-44 v2 wire format.
pub fn encrypt(
    conversation_key: &[u8; 32],
    plaintext: &str,
    nonce: &[u8; 32],
) -> Result<String, &'static str> {
    encrypt_padded(conversation_key, pad(plaintext)?, nonce)
}

/// Encrypt an owned plaintext while reusing its allocation for NIP-44
/// padding. This avoids retaining the response String beside another padded
/// copy during large NIP-46 response publication.
pub fn encrypt_owned(
    conversation_key: &[u8; 32],
    plaintext: String,
    nonce: &[u8; 32],
) -> Result<String, &'static str> {
    encrypt_padded(conversation_key, pad_owned(plaintext)?, nonce)
}

fn encrypt_padded(
    conversation_key: &[u8; 32],
    mut ciphertext: Vec<u8>,
    nonce: &[u8; 32],
) -> Result<String, &'static str> {
    let (chacha_key, chacha_nonce, hmac_key) = derive_message_keys(conversation_key, nonce)?;

    // Encrypt padded plaintext in-place with ChaCha20.
    let mut cipher = ChaCha20::new(
        chacha_key.as_slice().into(),
        chacha_nonce.as_slice().into(),
    );
    cipher.apply_keystream(&mut ciphertext);

    // HMAC-SHA256 over nonce || ciphertext (version byte excluded per NIP-44).
    let mut mac = HmacSha256::new_from_slice(hmac_key.as_slice())
        .map_err(|_| "HMAC init failed")?;
    mac.update(nonce);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    // Turn the padded ciphertext allocation into the wire payload in place:
    // version(1) || nonce(32) || ciphertext(N) || hmac(32).
    let ciphertext_len = ciphertext.len();
    ciphertext.resize(ciphertext_len + 65, 0);
    ciphertext.copy_within(0..ciphertext_len, 33);
    ciphertext[0] = VERSION;
    ciphertext[1..33].copy_from_slice(nonce);
    ciphertext[33 + ciphertext_len..].copy_from_slice(&tag);

    Ok(BASE64.encode(&ciphertext))
}

// ---------------------------------------------------------------------------
// Decrypt
// ---------------------------------------------------------------------------

/// Decrypt a NIP-44 v2 ciphertext produced by [`encrypt`].
///
/// Verifies the HMAC before decrypting (encrypt-then-MAC).
/// Returns an error on any verification or format failure.
pub fn decrypt(
    conversation_key: &[u8; 32],
    ciphertext_b64: &str,
) -> Result<String, &'static str> {
    open_payload(conversation_key, decode_payload(ciphertext_b64)?)
}

/// [`decrypt`] for a ciphertext the caller is finished with: it is released
/// as soon as it has been decoded, so a large request is never held as
/// base64 beside its own plaintext.
pub fn decrypt_owned(
    conversation_key: &[u8; 32],
    ciphertext_b64: String,
) -> Result<String, &'static str> {
    let payload = decode_payload(&ciphertext_b64)?;
    drop(ciphertext_b64);
    open_payload(conversation_key, payload)
}

fn decode_payload(ciphertext_b64: &str) -> Result<Vec<u8>, &'static str> {
    // Refuse over-length input before the decode allocates for it: anything
    // past the spec maximum can never be a valid payload, and both transports
    // already cap at 32 KB, so this is defence in depth.
    if ciphertext_b64.len() > MAX_CIPHERTEXT_B64_LEN {
        return Err("ciphertext too long");
    }
    BASE64
        .decode(ciphertext_b64.trim())
        .map_err(|_| "invalid base64")
}

/// Verify and decrypt a decoded payload, whose allocation becomes the
/// plaintext String.
fn open_payload(
    conversation_key: &[u8; 32],
    mut payload: Vec<u8>,
) -> Result<String, &'static str> {
    // Minimum: version(1) + nonce(32) + padded_content(32) + hmac(32) = 97.
    // The strict spec minimum is 99 (a 1-byte message pads to 34 content
    // bytes); accepting 97-98 is deliberate leniency towards authenticated
    // peers, as with `unpad` — only the conversation-key holder can produce
    // such a payload, and it fails safely at unpad rather than at a boundary.
    if payload.len() < 97 {
        return Err("ciphertext too short");
    }

    // Check version byte.
    if payload[0] != VERSION {
        return Err("unsupported NIP-44 version");
    }

    // Split payload: version(1) || nonce(32) || ciphertext(N) || hmac(32)
    let nonce_bytes: [u8; 32] = payload[1..33]
        .try_into()
        .map_err(|_| "nonce extraction failed")?;
    let hmac_offset = payload.len() - 32;
    let received_tag = &payload[hmac_offset..];

    let (chacha_key, chacha_nonce, hmac_key) =
        derive_message_keys(conversation_key, &nonce_bytes)?;

    // Verify MAC over nonce || ciphertext (version byte excluded per NIP-44).
    let mut mac = HmacSha256::new_from_slice(hmac_key.as_slice())
        .map_err(|_| "HMAC init failed")?;
    mac.update(&payload[1..hmac_offset]); // nonce || ciphertext (skip version byte)
    mac.verify_slice(received_tag)
        .map_err(|_| "HMAC verification failed")?;

    // Decrypt the ciphertext region of the decoded payload in place. Keeping a
    // second full padded Vec here used to make inbound large sign_event
    // requests peak before the signing code even ran.
    let plaintext_padded = &mut payload[33..hmac_offset];
    let mut cipher = ChaCha20::new(
        chacha_key.as_slice().into(),
        chacha_nonce.as_slice().into(),
    );
    cipher.apply_keystream(plaintext_padded);

    // Unpad, then move the text to the front of the same allocation rather
    // than copying it out beside it.
    let text_len = unpad(plaintext_padded)?.len();
    let text_start = 33 + 2;
    payload.copy_within(text_start..text_start + text_len, 0);
    payload.truncate(text_len);
    String::from_utf8(payload).map_err(|_| "invalid UTF-8 in plaintext")
}

// ---------------------------------------------------------------------------
// Deterministic (synthetic) nonce
// ---------------------------------------------------------------------------

/// A deterministic 32-byte NIP-44 nonce, derived from the signing secret instead
/// of a hardware RNG:
///
/// ```text
/// synthetic_nonce = HMAC-SHA256(secret; "heartwood-nip44-nonce-v1" || peer_pk || plaintext)
/// ```
///
/// This exists for radio-off signers that have no trustworthy entropy source —
/// e.g. the ESP8266, whose `WDEV_RAND` register (0x3FF20E44) is only well-seeded
/// while the RF/Wi-Fi hardware is active. A repeated NIP-44 nonce under the same
/// conversation key is catastrophic, so the nonce is synthesised to be:
///
/// - **keyed by the signing secret** → unpredictable to anyone without the key;
/// - **bound to the peer and the message** → the nonce changes whenever either
///   `peer_pk` or `plaintext` differs, so two *different* messages never share a
///   nonce. An identical `(peer_pk, plaintext)` re-encrypts to the same
///   ciphertext, which leaks nothing new (it is the same plaintext).
///
/// Schnorr signing needs no RNG either (BIP-340 with `aux_rand = 0`), so no part
/// of the security-critical path depends on an unreliable hardware RNG.
///
/// `peer_pk` is treated as opaque bytes — this function does no curve validation
/// (the caller pairs it with [`get_conversation_key`], which does).
pub fn synthetic_nonce(secret: &[u8; 32], peer_pk: &[u8; 32], plaintext: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(b"heartwood-nip44-nonce-v1");
    mac.update(peer_pk);
    mac.update(plaintext.as_bytes());
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&mac.finalize().into_bytes());
    nonce
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_owned_answers_exactly_as_decrypt_does() {
        let key = [7u8; 32];
        for text in ["a".to_string(), "雪\n".repeat(40), "x".repeat(17_731), "y".repeat(65_535)] {
            let sealed = encrypt(&key, &text, &[9u8; 32]).unwrap();
            assert_eq!(decrypt(&key, &sealed).unwrap(), text);
            assert_eq!(decrypt_owned(&key, sealed.clone()).unwrap(), text);
            let mut bent = sealed.into_bytes();
            bent[60] = if bent[60] == b'A' { b'B' } else { b'A' };
            let bent = String::from_utf8(bent).unwrap();
            assert_eq!(decrypt(&key, &bent), Err("HMAC verification failed"));
            assert_eq!(decrypt_owned(&key, bent), Err("HMAC verification failed"));
        }
        for bad in ["", "AAAA", "not base64!"] {
            assert_eq!(decrypt_owned(&key, bad.to_string()), decrypt(&key, bad));
            assert!(decrypt(&key, bad).is_err());
        }
    }

    // A pair of valid secp256k1 secrets and their corresponding pubkeys.
    // Generated via crate::derive::backend::pubkey_from_secret.
    fn alice_secret() -> [u8; 32] {
        [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
        ]
    }

    fn bob_secret() -> [u8; 32] {
        [
            0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5, 0x06, 0x17,
            0x28, 0x39, 0x4a, 0x5b, 0x6c, 0x7d, 0x8e, 0x9f,
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
            0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x01,
        ]
    }

    /// Derive the x-only public key for a given secret using the crate backend.
    fn pubkey_for(secret: &[u8; 32]) -> [u8; 32] {
        crate::derive::backend::pubkey_from_secret(secret).expect("test secret should be valid")
    }

    fn fixed_nonce() -> [u8; 32] {
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ]
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // ---- synthetic_nonce: deterministic NIP-44 nonce for radio-off signers ----

    #[test]
    fn synthetic_nonce_is_deterministic() {
        let secret = alice_secret();
        let peer = [0x22u8; 32];
        assert_eq!(
            synthetic_nonce(&secret, &peer, "gm"),
            synthetic_nonce(&secret, &peer, "gm"),
            "same (secret, peer, plaintext) must yield the same nonce",
        );
    }

    #[test]
    fn synthetic_nonce_binds_all_three_inputs() {
        // peer_pk is opaque to the function, so raw byte arrays suffice here.
        let secret = alice_secret();
        let peer = [0x22u8; 32];
        let base = synthetic_nonce(&secret, &peer, "gm");

        assert_ne!(
            base,
            synthetic_nonce(&bob_secret(), &peer, "gm"),
            "nonce must change when the signing secret changes",
        );
        assert_ne!(
            base,
            synthetic_nonce(&secret, &[0x33u8; 32], "gm"),
            "nonce must change when the peer changes",
        );
        assert_ne!(
            base,
            synthetic_nonce(&secret, &peer, "gn"),
            "nonce must change when the plaintext changes",
        );
    }

    #[test]
    fn synthetic_nonce_distinct_plaintexts_never_collide() {
        // THE security property: distinct messages to the same peer, under the
        // same key, must never share a nonce — NIP-44 nonce reuse is catastrophic.
        let secret = alice_secret();
        let peer = [0x22u8; 32];
        let messages = ["a", "b", "gm", "gm ", " gm", "hello world", "héllo"];
        let mut seen: Vec<[u8; 32]> = Vec::new();
        for m in messages {
            let n = synthetic_nonce(&secret, &peer, m);
            assert!(!seen.contains(&n), "nonce collision across distinct plaintexts at {m:?}");
            seen.push(n);
        }
    }

    #[test]
    fn synthetic_nonce_round_trips_through_nip44() {
        // End-to-end: a ciphertext sealed with the synthetic nonce decrypts back.
        let alice_sk = alice_secret();
        let bob_pk = pubkey_for(&bob_secret());
        let ck = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let plaintext = "the quick brown fox";
        let nonce = synthetic_nonce(&alice_sk, &bob_pk, plaintext);
        let ciphertext = encrypt(&ck, plaintext, &nonce).unwrap();
        assert_eq!(decrypt(&ck, &ciphertext).unwrap(), plaintext);
    }

    #[test]
    fn synthetic_nonce_known_answer() {
        // Frozen vector — fixed inputs (no key derivation, backend-independent) so
        // a refactor that alters the tag string or field order is caught here.
        // secret = alice_secret(), peer = [0x11; 32], plaintext = "gm".
        let nonce = synthetic_nonce(&alice_secret(), &[0x11u8; 32], "gm");
        assert_eq!(
            hex(&nonce),
            "c94912708371ed7f7d1fe5245e31626f5659cd1a2eb99ae8d0b721834b5b812e",
            "synthetic_nonce construction changed — update only if intentional",
        );
    }

    // ------------------------------------------------------------------

    #[test]
    fn test_pad_unpad_roundtrip() {
        let msg = "Hello, Nostr!";
        let padded = pad(msg).unwrap();
        let result = unpad(&padded).unwrap();
        assert_eq!(result, msg);
    }

    #[test]
    fn test_pad_length_minimum() {
        // Short messages must pad to 2 (length prefix) + 32 (min padded len) = 34.
        let padded = pad("hi").unwrap();
        assert_eq!(padded.len(), 34, "padded length should be 2 + 32");
    }

    #[test]
    fn test_pad_empty_rejected() {
        // NIP-44 does not allow empty plaintext.
        assert!(pad("").is_err(), "empty plaintext must be rejected");
    }

    #[test]
    fn test_calc_padded_len() {
        // Test vectors computed from the NIP-44 v2 reference formula:
        //   next_power = 1 << (floor(log2(len-1)) + 1)
        //   chunk = 32 if next_power <= 256 else next_power / 8
        //   result = chunk * ((len-1) // chunk + 1)  (with the <=32 short-circuit)
        //
        // Cross-verified against nostr-tools' calcPaddedLen() in
        // nostr-tools/lib/esm/nip44.js. An earlier version of this file
        // asserted `calc_padded_len(33) == 34` and `calc_padded_len(65) == 68`
        // -- both wrong. That bug shipped in firmware and silently broke
        // NIP-46 responses >32 bytes for every compliant NIP-44 v2 client,
        // including nostr-tools, bark, bray, and nostrudel (discovered
        // 2026-04-05 during end-to-end testing).
        assert_eq!(calc_padded_len(1), 32);
        assert_eq!(calc_padded_len(16), 32);
        assert_eq!(calc_padded_len(32), 32);
        assert_eq!(calc_padded_len(33), 64);
        assert_eq!(calc_padded_len(64), 64);
        assert_eq!(calc_padded_len(65), 96);
        assert_eq!(calc_padded_len(96), 96);
        assert_eq!(calc_padded_len(97), 128);
        assert_eq!(calc_padded_len(100), 128);
        assert_eq!(calc_padded_len(128), 128);
        assert_eq!(calc_padded_len(129), 160);
        assert_eq!(calc_padded_len(256), 256);
        assert_eq!(calc_padded_len(257), 320);
        assert_eq!(calc_padded_len(320), 320);
        assert_eq!(calc_padded_len(512), 512);
        assert_eq!(calc_padded_len(513), 640);
        assert_eq!(calc_padded_len(600), 640);
        assert_eq!(calc_padded_len(1000), 1024);
        assert_eq!(calc_padded_len(1024), 1024);
        assert_eq!(calc_padded_len(1025), 1280);
    }

    #[test]
    fn encoded_length_tracks_padding_steps_and_wire_overhead() {
        assert_eq!(encoded_len(1), Some(132));
        assert_eq!(encoded_len(20_480), Some(27_396));
        assert_eq!(encoded_len(20_481), Some(32_860));
        assert_eq!(encoded_len(0), None);
        assert_eq!(encoded_len(65_536), None);
    }

    #[test]
    fn test_conversation_key_deterministic() {
        let alice_sk = alice_secret();
        let bob_pk = pubkey_for(&bob_secret());

        let key1 = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let key2 = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        assert_eq!(key1, key2, "conversation key must be deterministic");
    }

    #[test]
    fn test_conversation_key_symmetric() {
        // Alice's view: ECDH(alice_sk, bob_pk) should equal Bob's view: ECDH(bob_sk, alice_pk)
        let alice_sk = alice_secret();
        let bob_sk = bob_secret();
        let alice_pk = pubkey_for(&alice_sk);
        let bob_pk = pubkey_for(&bob_sk);

        let key_alice = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let key_bob = get_conversation_key(&bob_sk, &alice_pk).unwrap();

        assert_eq!(
            key_alice, key_bob,
            "ECDH must be symmetric: Alice and Bob must derive the same conversation key"
        );
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let alice_sk = alice_secret();
        let bob_sk = bob_secret();
        let bob_pk = pubkey_for(&bob_sk);
        let alice_pk = pubkey_for(&alice_sk);

        let conv_key_alice = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let conv_key_bob = get_conversation_key(&bob_sk, &alice_pk).unwrap();
        assert_eq!(conv_key_alice, conv_key_bob);

        let nonce = fixed_nonce();
        let plaintext = "This is a secret message for Bob.";

        let encrypted = encrypt(&conv_key_alice, plaintext, &nonce).unwrap();
        let decrypted = decrypt(&conv_key_bob, &encrypted).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn a_plaintext_reserved_to_owned_capacity_is_padded_and_framed_in_place() {
        for n in [1usize, 32, 33, 257, 5_194, 6_596, 65_535] {
            let mut plaintext = String::with_capacity(owned_capacity(n).unwrap());
            plaintext.extend(core::iter::repeat('x').take(n));
            let ptr = plaintext.as_ptr();
            let padded = pad_owned(plaintext).unwrap();
            assert_eq!(padded.as_ptr(), ptr, "padding moved a {n} B plaintext");
            // encrypt_padded then grows it by the 65-byte frame; room is there.
            assert!(padded.capacity() >= padded.len() + 65, "{n} B");
        }
        assert_eq!(owned_capacity(0), None);
        assert_eq!(owned_capacity(65_536), None);
    }

    #[test]
    fn owned_encrypt_matches_borrowed_encrypt_for_large_terminal_content() {
        let alice = alice_secret();
        let bob = pubkey_for(&bob_secret());
        let key = get_conversation_key(&alice, &bob).unwrap();
        let plaintext = format!("\u{001b}[38;5;208mDONKEY\u{001b}[0m\n{}", "art".repeat(5_000));
        let expected = encrypt(&key, &plaintext, &fixed_nonce()).unwrap();

        assert_eq!(
            encrypt_owned(&key, plaintext, &fixed_nonce()).unwrap(),
            expected
        );
    }

    #[test]
    fn test_encrypt_empty_string_rejected() {
        let alice_sk = alice_secret();
        let bob_pk = pubkey_for(&bob_secret());
        let conv_key = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let nonce = fixed_nonce();

        assert!(encrypt(&conv_key, "", &nonce).is_err(), "empty plaintext must be rejected");
    }

    #[test]
    fn test_encrypt_is_deterministic_with_same_nonce() {
        let alice_sk = alice_secret();
        let bob_pk = pubkey_for(&bob_secret());
        let conv_key = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let nonce = fixed_nonce();
        let msg = "deterministic test";

        let enc1 = encrypt(&conv_key, msg, &nonce).unwrap();
        let enc2 = encrypt(&conv_key, msg, &nonce).unwrap();
        assert_eq!(enc1, enc2);
    }

    #[test]
    fn test_decrypt_wrong_key_fails() {
        let alice_sk = alice_secret();
        let bob_pk = pubkey_for(&bob_secret());
        let conv_key = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let nonce = fixed_nonce();

        let encrypted = encrypt(&conv_key, "secret", &nonce).unwrap();

        // Use a different conversation key — derived from a different pair.
        let wrong_key: [u8; 32] = [0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                                   0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                                   0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef,
                                   0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef];
        let result = decrypt(&wrong_key, &encrypted);
        assert!(result.is_err(), "decryption with wrong key must fail");
    }

    #[test]
    fn test_decrypt_invalid_base64_fails() {
        let conv_key = [0u8; 32];
        let result = decrypt(&conv_key, "not!valid!base64!!!");
        assert!(result.is_err(), "invalid base64 must return an error");
    }

    #[test]
    fn test_decrypt_too_short_fails() {
        let conv_key = [0u8; 32];
        // Base64 of only 10 bytes — well below the 97-byte minimum.
        let short = BASE64.encode(&[0u8; 10]);
        let result = decrypt(&conv_key, &short);
        assert!(result.is_err(), "too-short ciphertext must return an error");
    }

    #[test]
    fn test_decrypt_overlong_ciphertext_rejected_before_decoding() {
        let conv_key = [0u8; 32];
        // One character past the spec maximum (plaintext 65535 → wire 65603 →
        // 87472 base64 chars) must be refused by the length gate, not decoded.
        let overlong = "A".repeat(MAX_CIPHERTEXT_B64_LEN + 1);
        assert_eq!(decrypt(&conv_key, &overlong), Err("ciphertext too long"));
        // The maximum itself passes the length gate and fails later (this one
        // is not a real payload, so the version byte rejects it).
        let at_max = "A".repeat(MAX_CIPHERTEXT_B64_LEN);
        let err = decrypt(&conv_key, &at_max).unwrap_err();
        assert_ne!(err, "ciphertext too long", "max-length payload must reach the decoder");
        // The gate constant must agree with the encoder's own arithmetic.
        assert_eq!(encoded_len(65_535), Some(MAX_CIPHERTEXT_B64_LEN));
    }

    #[test]
    fn test_decrypt_wrong_version_fails() {
        let alice_sk = alice_secret();
        let bob_pk = pubkey_for(&bob_secret());
        let conv_key = get_conversation_key(&alice_sk, &bob_pk).unwrap();
        let nonce = fixed_nonce();

        let encrypted = encrypt(&conv_key, "test", &nonce).unwrap();
        let mut raw = BASE64.decode(&encrypted).unwrap();
        raw[0] = 0x01; // alter the version byte
        let tampered = BASE64.encode(&raw);

        let result = decrypt(&conv_key, &tampered);
        assert!(result.is_err(), "wrong version byte must return an error");
    }

    // ------------------------------------------------------------------
    // Official NIP-44 test vectors from paulmillr/nip44
    // https://github.com/paulmillr/nip44/blob/main/nip44.vectors.json
    // ------------------------------------------------------------------

    fn hex_to_32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn test_official_conversation_key_vector_0() {
        // Vector 0 from v2.valid.get_conversation_key
        let sec1 = hex_to_32("315e59ff51cb9209768cf7da80791ddcaae56ac9775eb25b6dee1234bc5d2268");
        let pub2 = hex_to_32("c2f9d9948dc8c7c38321e4b85c8558872eafa0641cd269db76848a6073e69133");
        let expected = hex_to_32("3dfef0ce2a4d80a25e7a328accf73448ef67096f65f79588e358d9a0eb9013f1");

        let result = get_conversation_key(&sec1, &pub2).unwrap();
        assert_eq!(result, expected, "conversation key must match official vector 0");
    }

    #[test]
    fn test_official_conversation_key_vector_1() {
        // Vector 1 from v2.valid.get_conversation_key
        let sec1 = hex_to_32("a1e37752c9fdc1273be53f68c5f74be7c8905728e8de75800b94262f9497c86e");
        let pub2 = hex_to_32("03bb7947065dde12ba991ea045132581d0954f042c84e06d8c00066e23c1a800");
        let expected = hex_to_32("4d14f36e81b8452128da64fe6f1eae873baae2f444b02c950b90e43553f2178b");

        let result = get_conversation_key(&sec1, &pub2).unwrap();
        assert_eq!(result, expected, "conversation key must match official vector 1");
    }

    #[test]
    fn test_official_conversation_key_vector_2() {
        // Vector 2 from v2.valid.get_conversation_key
        let sec1 = hex_to_32("98a5902fd67518a0c900f0fb62158f278f94a21d6f9d33d30cd3091195500311");
        let pub2 = hex_to_32("aae65c15f98e5e677b5050de82e3aba47a6fe49b3dab7863cf35d9478ba9f7d1");
        let expected = hex_to_32("9c00b769d5f54d02bf175b7284a1cbd28b6911b06cda6666b2243561ac96bad7");

        let result = get_conversation_key(&sec1, &pub2).unwrap();
        assert_eq!(result, expected, "conversation key must match official vector 2");
    }

    #[test]
    fn conversation_key_rejects_an_invalid_x_only_peer() {
        // 2^256-1 is outside secp256k1's field, so it cannot be lifted to a
        // curve point. Management pairing validates this before mutating a
        // slot or dialling an app relay.
        assert!(get_conversation_key(&alice_secret(), &[0xff; 32]).is_err());
    }

    #[test]
    fn test_official_encrypt_decrypt_vector_0() {
        // Vector 0 from v2.valid.encrypt_decrypt
        let conv_key = hex_to_32("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d");
        let nonce = hex_to_32("0000000000000000000000000000000000000000000000000000000000000001");
        let plaintext = "a";
        let expected_payload = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb";

        let encrypted = encrypt(&conv_key, plaintext, &nonce).unwrap();
        assert_eq!(encrypted, expected_payload, "encrypted payload must match official vector 0");

        let decrypted = decrypt(&conv_key, expected_payload).unwrap();
        assert_eq!(decrypted, plaintext, "decrypted plaintext must match official vector 0");
    }

    #[test]
    fn test_official_encrypt_decrypt_vector_1() {
        // Vector 1 from v2.valid.encrypt_decrypt (Unicode content)
        let conv_key = hex_to_32("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d");
        let nonce = hex_to_32("f00000000000000000000000000000f00000000000000000000000000000000f");
        let plaintext = "🍕🫃";
        let expected_payload = "AvAAAAAAAAAAAAAAAAAAAPAAAAAAAAAAAAAAAAAAAAAPSKSK6is9ngkX2+cSq85Th16oRTISAOfhStnixqZziKMDvB0QQzgFZdjLTPicCJaV8nDITO+QfaQ61+KbWQIOO2Yj";

        let encrypted = encrypt(&conv_key, plaintext, &nonce).unwrap();
        assert_eq!(encrypted, expected_payload, "encrypted payload must match official vector 1");

        let decrypted = decrypt(&conv_key, expected_payload).unwrap();
        assert_eq!(decrypted, plaintext, "decrypted plaintext must match official vector 1");
    }
}

// Mathematical evidence only: no new production allocation or ECDH API.
#[cfg(all(test, feature = "cash"))]
#[path = "fresh_r_vectors.rs"]
mod fresh_r_vectors;
