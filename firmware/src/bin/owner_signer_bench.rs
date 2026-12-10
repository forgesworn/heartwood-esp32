//! Reversible Heltec V4 fixture for exact note review with a public test key.

// The bench uses only a subset of these components. In particular it never
// opens NVS or enters the shipping firmware's provision, OTA or network paths.
#![allow(dead_code)]

#[path = "../bigtext.rs"]
mod bigtext;
#[path = "../board.rs"]
mod board;
#[path = "../button.rs"]
mod button;
#[path = "../card_hold.rs"]
mod card_hold;
#[path = "../cat_sprites.rs"]
mod cat_sprites;
#[path = "../display_flip.rs"]
mod display_flip;
#[path = "../layout.rs"]
mod layout;
#[path = "../network_screen.rs"]
mod network_screen;
#[path = "../nvs.rs"]
mod nvs;
#[path = "../nvs_stats.rs"]
mod nvs_stats;
#[path = "../oled.rs"]
mod oled;
#[path = "../palette.rs"]
mod palette;
#[path = "../protocol.rs"]
mod protocol;
#[path = "../serial.rs"]
mod serial;
#[path = "../wdt.rs"]
mod wdt;

use std::time::{Duration, Instant};

use embedded_graphics::mono_font::{ascii::FONT_4X6, ascii::FONT_5X7, MonoTextStyle};
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle};
use embedded_graphics::text::{Baseline, Text};
use esp_idf_hal::delay::FreeRtos;
use esp_idf_hal::peripherals::Peripherals;
use heartwood_common::button_arm::ButtonArm;
use heartwood_common::derive::public_key_xonly;
use heartwood_common::encoding::encode_npub;
use heartwood_common::nip46::UnsignedEvent;
use heartwood_common::ota_sign::{ota_pubkey_from_seed, sign_ota_digest};
use heartwood_common::recovery_words::create_nsec_recovery_words;
use heartwood_common::types::{
    FRAME_TYPE_FIRMWARE_INFO, FRAME_TYPE_FIRMWARE_INFO_RESPONSE, FRAME_TYPE_NACK,
    FRAME_TYPE_NIP46_REQUEST, FRAME_TYPE_NIP46_RESPONSE,
};
use heartwood_owner_signer::{Approved, FirmwareImage, Prompt, VirtualSigner, TARGET};

const INFO: &[u8] = br#"{"board":"heltec-v4","fixture":"owner-signer-note-v1"}"#;
const REVIEW_TIMEOUT: Duration = Duration::from_secs(30);

fn main() {
    esp_idf_svc::sys::link_patches();
    wdt::init();
    let board::Hw {
        mut display,
        mut serial,
        buttons,
        modem: _modem,
    } = board::bringup(Peripherals::take().expect("peripherals"));
    let mut signer = fixture();
    show_idle(&mut display);

    loop {
        wdt::feed();
        let Some(frame) = protocol::try_read_frame(&mut serial, 500) else {
            continue;
        };
        match frame.frame_type {
            FRAME_TYPE_FIRMWARE_INFO => {
                protocol::write_frame(&mut serial, FRAME_TYPE_FIRMWARE_INFO_RESPONSE, INFO);
            }
            FRAME_TYPE_NIP46_REQUEST => {
                let result = review_note(&mut signer, &mut display, &buttons, &frame.payload);
                // Every outcome consumes the pending review before another request.
                signer.dismiss();
                show_idle(&mut display);
                match result {
                    Ok(response) => protocol::write_nip46_response(
                        &mut serial,
                        FRAME_TYPE_NIP46_RESPONSE,
                        response,
                    ),
                    Err(reason) => protocol::write_frame(&mut serial, FRAME_TYPE_NACK, reason),
                }
            }
            _ => protocol::write_frame(&mut serial, FRAME_TYPE_NACK, b"note fixture only"),
        }
    }
}

fn fixture() -> VirtualSigner {
    // The model checks its own fixture bytes. The board boots under the
    // existing reversible bootloader, with no hardware secure boot involved.
    let owner_seed = [11; 32];
    let bytes = b"Heltec note review fixture".to_vec();
    let digest = FirmwareImage::digest(1, &bytes);
    let image = FirmwareImage {
        version: 1,
        bytes,
        signature: sign_ota_digest(&owner_seed, TARGET, &digest),
    };
    let mut signer = VirtualSigner::provision(ota_pubkey_from_seed(&owner_seed), image);
    signer.boot().expect("model fixture boot");
    let mut secret = [0; 32];
    secret[31] = 1; // Public test scalar, never loaded from the device.
    let npub = encode_npub(&public_key_xonly(&secret).expect("test key"));
    let words = create_nsec_recovery_words(&secret, false).expect("test recovery words");
    signer.restore(&words, "", &npub).expect("fixture identity");
    signer
}

fn review_note(
    signer: &mut VirtualSigner,
    display: &mut oled::Display<'_>,
    buttons: &button::Buttons<'_>,
    request: &[u8],
) -> Result<String, &'static [u8]> {
    signer
        .usb()
        .request(request)
        .map_err(|_| &b"invalid note"[..])?;
    let Some(Prompt::Sign { event, event_id }) = signer.prompt() else {
        return Err(b"no note to review");
    };
    draw_note(display, event).map_err(|_| &b"display failed"[..])?;
    signer.set_visible_digest(Some(event_id));

    let start = Instant::now();
    let mut arm = ButtonArm::default();
    let mut hold_started = None;
    while start.elapsed() < REVIEW_TIMEOUT {
        wdt::feed();
        let elapsed = start.elapsed().as_millis() as u64;
        let down = buttons.a.is_low();
        if arm.settled_up(elapsed, down) {
            signer.button(false).map_err(|_| &b"review failed"[..])?;
        }
        if down && arm.armed() {
            let since = *hold_started.get_or_insert(elapsed);
            if elapsed - since >= u64::from(card_hold::CARD_HOLD_MS) {
                return match signer.button(true) {
                    Ok(Some(Approved::SignResponse(response))) => Ok(response),
                    _ => Err(b"review failed"),
                };
            }
        } else {
            hold_started = None;
        }
        FreeRtos::delay_ms(10);
    }
    Err(b"review timed out")
}

fn draw_note(
    display: &mut oled::Display<'_>,
    event: &UnsignedEvent,
) -> Result<(), oled::MonoError> {
    display.clear_buffer();
    let heading = format!("NOTE {}B - HOLD PRG", event.content.len());
    let note_style = MonoTextStyle::new(&FONT_5X7, palette::FG);
    let detail_style = MonoTextStyle::new(&FONT_4X6, palette::FG);
    let _ = Text::with_baseline(&heading, Point::zero(), note_style, Baseline::Top).draw(display);
    // The parser guarantees printable ASCII and at most 80 bytes. Four rows
    // of 20 keep the complete note visible at once, including its byte count.
    for (row, chunk) in event.content.as_bytes().chunks(20).enumerate() {
        let line = std::str::from_utf8(chunk).expect("ASCII note");
        let _ = Text::with_baseline(
            line,
            Point::new(0, 8 + 8 * row as i32),
            note_style,
            Baseline::Top,
        )
        .draw(display);
    }
    let _ = Line::new(Point::new(0, 40), Point::new(127, 40))
        .into_styled(PrimitiveStyle::with_stroke(palette::FG, 1))
        .draw(display);
    let details = format!(
        "{}\n{}\nUTC {}",
        &event.pubkey[..32],
        &event.pubkey[32..],
        event.created_at
    );
    let _ =
        Text::with_baseline(&details, Point::new(0, 43), detail_style, Baseline::Top).draw(display);
    display.flush()
}

fn show_idle(display: &mut oled::Display<'_>) {
    display.clear_buffer();
    let style = MonoTextStyle::new(&FONT_5X7, palette::FG);
    let _ = Text::with_baseline(
        "OWNER SIGNER BENCH\nPublic test key",
        Point::zero(),
        style,
        Baseline::Top,
    )
    .draw(display);
    let _ = display.flush();
}
