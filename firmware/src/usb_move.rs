// firmware/src/usb_move.rs
//
// Operator-approved moves of USB management (usb_move_v1). The pure part
// (wire layout, signed digests, the gate) is heartwood_common::usb_move; this
// is the glue: the device challenge, the operator signature check, the
// button, and NVS.
//
// The challenge is the device-scope management challenge the relay channel
// uses (management_challenge), so one operator authority has one replay
// boundary. A verified request consumes it before the button card goes up,
// so a captured signature is never good for a second card.

use esp_idf_svc::nvs::{EspNvs, NvsDefault};

use heartwood_common::types::{FRAME_TYPE_ACK, FRAME_TYPE_NACK, FRAME_TYPE_USB_MOVE_CHALLENGE_RESP};
use heartwood_common::usb_move;

use crate::management_challenge::{self, EntropySource, Scope};
use crate::nvs::ReplaceBlob;
use crate::policy::PolicyEngine;
use crate::protocol;
use crate::serial::SerialPort;

/// Button window for both cards. These are driven from a browser, so the
/// owner may be looking at the wrong screen when the countdown starts; host
/// timeouts (Sapwood 60 s) stay above it.
const APPROVAL_SECS: u32 = 45;

fn entropy(radio_active: bool) -> EntropySource {
    if radio_active {
        EntropySource::RadioActive
    } else {
        EntropySource::RadioOff
    }
}

/// Whether "require the operator key to move USB management" is on.
pub fn requires_operator(nvs: &EspNvs<NvsDefault>) -> bool {
    let mut buf = [0u8; 4];
    usb_move::setting_from_nvs(nvs.get_blob(usb_move::NVS_KEY, &mut buf).ok().flatten())
}

/// The board's operator (`op_mgmt`), when one is configured.
fn operator(nvs: &EspNvs<NvsDefault>) -> Option<[u8; 32]> {
    let raw = crate::net_config_store::read_net_config(nvs)?;
    heartwood_common::net_config::parse_net_config(&raw).ok()?.op_mgmt_pubkey()
}

/// 0x72 — what an operator-approved request needs. No session required: the
/// challenge and the operator are not secret, and nothing changes.
pub fn handle_challenge(usb: &mut SerialPort<'_>, nvs: &mut EspNvs<NvsDefault>, radio_active: bool) {
    let challenge = match management_challenge::current(nvs, entropy(radio_active)) {
        Ok(c) => c,
        Err(e) => {
            log::error!("USB move: challenge unavailable: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, b"challenge unavailable");
            return;
        }
    };
    let op = operator(nvs);
    let reply = usb_move::encode_challenge_reply(requires_operator(nvs), &challenge, op.as_ref());
    protocol::write_frame(usb, FRAME_TYPE_USB_MOVE_CHALLENGE_RESP, &reply);
}

/// Check `signature` by the operator over `digest(challenge)`, then consume
/// the challenge. Returns the NACK reason on failure.
fn verify_and_consume(
    nvs: &mut EspNvs<NvsDefault>,
    radio_active: bool,
    signature: &[u8; 64],
    digest: impl Fn(&[u8; 32]) -> [u8; 32],
) -> Result<(), &'static [u8]> {
    let op = operator(nvs).ok_or(&b"no operator configured"[..])?;
    let source = entropy(radio_active);
    let challenge = management_challenge::current(nvs, source).map_err(|e| {
        log::error!("USB move: challenge unavailable: {e}");
        &b"challenge unavailable"[..]
    })?;
    if crate::sign::verify_signature(&op, &digest(&challenge), signature).is_err() {
        log::warn!("USB move: operator signature did not verify");
        return Err(&b"operator signature invalid"[..]);
    }
    management_challenge::rotate_scoped(nvs, Scope::Device, &challenge, source).map_err(|e| {
        log::error!("USB move: challenge not consumed: {e}");
        &b"challenge persistence failed"[..]
    })?;
    Ok(())
}

fn approved(display: &mut crate::oled::Display<'_>, buttons: &crate::button::Buttons<'_>, title: &str) -> bool {
    matches!(
        crate::approval::run_approval_loop(display, buttons, u64::from(APPROVAL_SECS), |d, remaining| {
            crate::oled::show_change_approval(d, title, remaining, APPROVAL_SECS);
        }),
        crate::approval::ApprovalResult::Approved
    )
}

/// 0x74 — install a new bridge secret on the operator's signature and a
/// button hold. Works whatever the setting, and also while a bridge is
/// authenticated: the operator outranks a bridge session, which it ends.
pub fn handle_move(
    usb: &mut SerialPort<'_>,
    payload: &[u8],
    nvs: &mut EspNvs<NvsDefault>,
    policy_engine: &mut PolicyEngine,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    radio_active: bool,
) {
    let mut req = match usb_move::parse_move(payload) {
        Ok(r) => r,
        Err(why) => {
            protocol::write_frame(usb, FRAME_TYPE_NACK, why.as_bytes());
            return;
        }
    };
    let mut secret = req.secret;
    zeroize::Zeroize::zeroize(&mut req.secret);
    let checked = verify_and_consume(nvs, radio_active, &req.signature, |c| usb_move::move_digest(c, &secret));
    if let Err(why) = checked {
        zeroize::Zeroize::zeroize(&mut secret);
        protocol::write_frame(usb, FRAME_TYPE_NACK, why);
        return;
    }
    if !approved(display, buttons, "Move USB\nmanager?") {
        log::info!("USB move denied by user");
        zeroize::Zeroize::zeroize(&mut secret);
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"denied");
        return;
    }
    let written = crate::session::write_bridge_secret(nvs, &secret);
    zeroize::Zeroize::zeroize(&mut secret);
    match written {
        Ok(()) => {
            // The previous manager's session, if any, ends with its secret.
            policy_engine.bridge_authenticated = false;
            log::info!("USB management moved (operator approved)");
            crate::oled::show_change_done(display, "USB manager moved", "Operator approved");
            esp_idf_hal::delay::FreeRtos::delay_ms(1500);
            protocol::write_frame(usb, FRAME_TYPE_ACK, &[]);
        }
        Err(e) => {
            log::error!("USB move: {e}");
            protocol::write_frame(usb, FRAME_TYPE_NACK, b"storage failed");
        }
    }
}

/// 0x75 — turn "require the operator key to move USB management" on or off,
/// on the operator's signature and a button hold, in both directions.
pub fn handle_setting(
    usb: &mut SerialPort<'_>,
    payload: &[u8],
    nvs: &mut EspNvs<NvsDefault>,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    radio_active: bool,
) {
    let req = match usb_move::parse_setting(payload) {
        Ok(r) => r,
        Err(why) => {
            protocol::write_frame(usb, FRAME_TYPE_NACK, why.as_bytes());
            return;
        }
    };
    let on = req.on;
    if let Err(why) = verify_and_consume(nvs, radio_active, &req.signature, |c| usb_move::setting_digest(c, on)) {
        protocol::write_frame(usb, FRAME_TYPE_NACK, why);
        return;
    }
    let title = if on { "Require operator\nto move USB?" } else { "Allow button-only\nUSB move?" };
    if !approved(display, buttons, title) {
        log::info!("USB move setting denied by user");
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"denied");
        return;
    }
    if nvs.replace_blob(usb_move::NVS_KEY, &[on as u8]).is_err() || requires_operator(nvs) != on {
        log::error!("USB move setting: write or read-back failed");
        protocol::write_frame(usb, FRAME_TYPE_NACK, b"storage failed");
        return;
    }
    log::info!("USB move now requires the operator key: {on}");
    let done = if on { "Operator required" } else { "Button-only move" };
    crate::oled::show_change_done(display, done, "USB management");
    esp_idf_hal::delay::FreeRtos::delay_ms(1500);
    protocol::write_frame(usb, FRAME_TYPE_ACK, &[]);
}
