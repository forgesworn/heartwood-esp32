//! Operator-approved moves of USB management (`usb_move_v1`).
//!
//! USB management belongs to whoever holds the bridge secret. By default a
//! new host replaces it with `SET_BRIDGE_SECRET` and a 2-second button hold,
//! so anyone holding an unlocked board can take management over. An owner who
//! wants more can turn on "require the operator key": the button-only path is
//! then refused once a secret exists, and a move needs `USB_MOVE`, which
//! carries a BIP-340 signature by the board's operator key (`op_mgmt`) over a
//! one-time device challenge, plus the same button hold.
//!
//! Changing the setting itself needs the operator signature too, in both
//! directions, so a thief cannot switch it off first, and nobody without the
//! operator phrase can switch it on and strand the owner.
//!
//! This module is the pure part (wire layout, signed digests, the gate); the
//! firmware supplies the challenge, the signature check and the button.

use sha2::{Digest, Sha256};

/// Capability listed in FIRMWARE_INFO when the firmware speaks these frames.
pub const USB_MOVE_CAPABILITY: &str = "usb_move_v1";

/// FIRMWARE_INFO key: whether a move currently needs the operator key.
pub const REQUIRES_OPERATOR_KEY: &str = "usb_move_requires_operator";

/// NVS key holding the setting (one byte, 1 = on). Absent means off.
pub const NVS_KEY: &str = "usb_move_op";

/// NACK reason when the button-only path is refused by the setting.
pub const OPERATOR_REQUIRED: &[u8] = b"operator approval required";

/// Domain separation for the two signed messages. A signature for one can
/// never be replayed as the other, or as any other operator signature.
pub const MOVE_DOMAIN: &[u8] = b"heartwood/usb-move/v1\0";
pub const SETTING_DOMAIN: &[u8] = b"heartwood/usb-move-setting/v1\0";

/// `USB_MOVE` payload: new bridge secret (32) then signature (64).
pub const MOVE_PAYLOAD_LEN: usize = 96;
/// `USB_MOVE_SETTING` payload: on (1 byte, 0 or 1) then signature (64).
pub const SETTING_PAYLOAD_LEN: usize = 65;
/// `USB_MOVE_CHALLENGE_RESP` payload: flags (1), challenge (32), operator (32).
pub const CHALLENGE_REPLY_LEN: usize = 65;

/// Flag bits in the challenge reply.
pub const FLAG_REQUIRED: u8 = 0x01;
pub const FLAG_HAS_OPERATOR: u8 = 0x02;

/// The digest the operator signs to approve installing `new_secret`. The
/// secret is hashed first, so the digest commits to it without the signed
/// material having to carry it in the clear.
pub fn move_digest(challenge: &[u8; 32], new_secret: &[u8; 32]) -> [u8; 32] {
    let secret_hash = Sha256::digest(new_secret);
    let mut h = Sha256::new();
    h.update(MOVE_DOMAIN);
    h.update(challenge);
    h.update(secret_hash);
    h.finalize().into()
}

/// The digest the operator signs to set "require the operator key" to `on`.
pub fn setting_digest(challenge: &[u8; 32], on: bool) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SETTING_DOMAIN);
    h.update(challenge);
    h.update([on as u8]);
    h.finalize().into()
}

/// A parsed `USB_MOVE` request.
pub struct MoveRequest {
    pub secret: [u8; 32],
    pub signature: [u8; 64],
}

pub fn parse_move(payload: &[u8]) -> Result<MoveRequest, &'static str> {
    if payload.len() != MOVE_PAYLOAD_LEN {
        return Err("invalid usb move request");
    }
    let mut secret = [0u8; 32];
    let mut signature = [0u8; 64];
    secret.copy_from_slice(&payload[..32]);
    signature.copy_from_slice(&payload[32..]);
    Ok(MoveRequest { secret, signature })
}

/// A parsed `USB_MOVE_SETTING` request.
pub struct SettingRequest {
    pub on: bool,
    pub signature: [u8; 64],
}

pub fn parse_setting(payload: &[u8]) -> Result<SettingRequest, &'static str> {
    if payload.len() != SETTING_PAYLOAD_LEN {
        return Err("invalid usb move setting");
    }
    let on = match payload[0] {
        0 => false,
        1 => true,
        _ => return Err("invalid usb move setting"),
    };
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&payload[1..]);
    Ok(SettingRequest { on, signature })
}

/// The challenge reply: what the host needs to build and sign a request.
/// `operator` is `None` when the board has no operator configured (the
/// radio-off tier set up without one); the operator path is then unavailable.
pub fn encode_challenge_reply(required: bool, challenge: &[u8; 32], operator: Option<&[u8; 32]>) -> [u8; CHALLENGE_REPLY_LEN] {
    let mut out = [0u8; CHALLENGE_REPLY_LEN];
    out[0] = (if required { FLAG_REQUIRED } else { 0 }) | (if operator.is_some() { FLAG_HAS_OPERATOR } else { 0 });
    out[1..33].copy_from_slice(challenge);
    if let Some(op) = operator {
        out[33..].copy_from_slice(op);
    }
    out
}

/// Whether the button-only `SET_BRIDGE_SECRET` (and a backup restore's
/// bridge secret) may replace the stored secret. Setting the first secret on
/// a board that has none is always allowed: there is no manager to protect,
/// and a factory reset gets there anyway.
pub fn plain_replacement_allowed(requires_operator: bool, secret_exists: bool) -> bool {
    !(requires_operator && secret_exists)
}

/// NACK reason when a USB frame would change the operator while the setting
/// is on. Without this, a holder could install their own operator with a
/// button hold (SET_OPERATOR, or a SET_NET_CONFIG carrying a new `op_mgmt`)
/// and then sign a move with it.
pub const OPERATOR_CHANGE_LOCKED: &[u8] = b"operator change locked: turn off the operator requirement first";

/// Whether a USB frame may change (replace, add or remove) the operator.
/// Keeping the same operator is always allowed. An owner rotating the
/// operator turns the setting off with the old key first.
pub fn operator_change_allowed(requires_operator: bool, changes_operator: bool) -> bool {
    !(requires_operator && changes_operator)
}

/// Decode the persisted setting. Anything but exactly `[1]` is off, so a
/// missing or damaged record never locks the owner out of the button path.
pub fn setting_from_nvs(stored: Option<&[u8]>) -> bool {
    matches!(stored, Some([1]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHALLENGE: [u8; 32] = [7u8; 32];
    const SECRET: [u8; 32] = [9u8; 32];

    #[test]
    fn move_digest_commits_to_challenge_and_secret() {
        let d = move_digest(&CHALLENGE, &SECRET);
        assert_ne!(d, move_digest(&[8u8; 32], &SECRET));
        assert_ne!(d, move_digest(&CHALLENGE, &[1u8; 32]));
        assert_eq!(d, move_digest(&CHALLENGE, &SECRET));
    }

    #[test]
    fn the_two_digests_never_collide() {
        assert_ne!(setting_digest(&CHALLENGE, true), setting_digest(&CHALLENGE, false));
        assert_ne!(setting_digest(&CHALLENGE, true), move_digest(&CHALLENGE, &SECRET));
    }

    #[test]
    fn digests_match_the_host_vector() {
        // Pinned so Sapwood's TypeScript (usb-move.test.ts) computes the same bytes.
        assert_eq!(
            crate::hex::hex_encode(&move_digest(&CHALLENGE, &SECRET)),
            MOVE_VECTOR,
        );
        assert_eq!(
            crate::hex::hex_encode(&setting_digest(&CHALLENGE, true)),
            SETTING_VECTOR,
        );
    }

    #[test]
    fn parses_a_move_and_rejects_other_lengths() {
        let mut p = [0u8; 96];
        p[..32].copy_from_slice(&SECRET);
        p[32] = 0xAA;
        let m = parse_move(&p).unwrap();
        assert_eq!(m.secret, SECRET);
        assert_eq!(m.signature[0], 0xAA);
        assert!(parse_move(&p[..95]).is_err());
        assert!(parse_move(&[0u8; 97]).is_err());
    }

    #[test]
    fn parses_a_setting_and_rejects_other_values() {
        let mut p = [0u8; 65];
        p[0] = 1;
        assert!(parse_setting(&p).unwrap().on);
        p[0] = 0;
        assert!(!parse_setting(&p).unwrap().on);
        p[0] = 2;
        assert!(parse_setting(&p).is_err());
        assert!(parse_setting(&p[..64]).is_err());
    }

    #[test]
    fn challenge_reply_layout() {
        let op = [3u8; 32];
        let r = encode_challenge_reply(true, &CHALLENGE, Some(&op));
        assert_eq!(r[0], FLAG_REQUIRED | FLAG_HAS_OPERATOR);
        assert_eq!(&r[1..33], &CHALLENGE);
        assert_eq!(&r[33..], &op);
        let r = encode_challenge_reply(false, &CHALLENGE, None);
        assert_eq!(r[0], 0);
        assert_eq!(&r[33..], &[0u8; 32]);
    }

    #[test]
    fn the_gate_only_blocks_a_replacement_when_required() {
        assert!(plain_replacement_allowed(false, true));
        assert!(plain_replacement_allowed(false, false));
        assert!(plain_replacement_allowed(true, false));
        assert!(!plain_replacement_allowed(true, true));
    }

    #[test]
    fn the_operator_cannot_be_swapped_under_the_setting() {
        assert!(operator_change_allowed(false, true));
        assert!(operator_change_allowed(true, false));
        assert!(!operator_change_allowed(true, true));
    }

    #[test]
    fn a_damaged_record_reads_as_off() {
        assert!(setting_from_nvs(Some(&[1])));
        assert!(!setting_from_nvs(Some(&[0])));
        assert!(!setting_from_nvs(Some(&[1, 1])));
        assert!(!setting_from_nvs(Some(&[2])));
        assert!(!setting_from_nvs(None));
    }

    const MOVE_VECTOR: &str = "8dfb3cddd895a9e82e42da1b9a5a647173f532e6741716e0c32f07c838f52c45"; // pragma: allow-secret
    const SETTING_VECTOR: &str = "93ce8d9915210e1034a374518f7ede44d36eed8b4e49b613136f427d59e0ba68"; // pragma: allow-secret
}
