// firmware/src/main.rs
//
// Heartwood ESP32 -- Phase 4 boot flow (multi-master).
//
// Boot sequence:
//   1. Initialise peripherals (LED, Vext, OLED, button, serial port, NVS)
//   2. Load all masters from NVS via masters::load_all
//   3. If no masters: show "No masters -- provision me", wait for provision frame
//   4. Create secp256k1 context (shared Arc)
//   5. Show boot screen (single master -> npub, multiple -> count)
//   6. Create PolicyEngine (empty until bridge authenticates)
//   7. Enter frame dispatch loop
//
// Board selection: exactly one of the `heltec-v3` or `heltec-v4` cargo
// features must be active. The Heltec V4 routes USB-C to the ESP32-S3 native
// USB pins (GPIO19/20) and we use the USB-Serial-JTAG peripheral. The Heltec
// V3 routes USB-C through a CP2102 bridge chip to UART0 (GPIO43 TX /
// GPIO44 RX). Both boards expose the same frame protocol through the
// `serial::SerialPort` wrapper.

#[cfg(not(any(feature = "heltec-v3", feature = "heltec-v4", feature = "tdisplay", feature = "c6")))]
compile_error!(
    "heartwood-esp32 requires exactly one board feature: `heltec-v3`, \
     `heltec-v4`, `tdisplay`, or `c6`. Did you build with `--no-default-features` \
     and forget to pick a board?"
);

#[cfg(any(
    all(feature = "heltec-v3", feature = "heltec-v4"),
    all(feature = "heltec-v3", feature = "tdisplay"),
    all(feature = "heltec-v3", feature = "c6"),
    all(feature = "heltec-v4", feature = "tdisplay"),
    all(feature = "heltec-v4", feature = "c6"),
    all(feature = "tdisplay", feature = "c6"),
))]
compile_error!(
    "board features `heltec-v3`, `heltec-v4`, `tdisplay` and `c6` are mutually \
     exclusive -- enable exactly one."
);

mod approval;
mod backup;
mod bigtext;
mod board;
mod button;
mod card_hold;
mod confirm;
mod connslot;
mod entropy;
mod entropy_game;
mod identity_cache;
mod identity_meta;
mod layout;
mod network_screen;
mod log_quiet;
mod crash_crumb;
mod data_key_store;
mod display_flip;
mod management_challenge;
mod palette;
mod masters;
mod master_identity;
mod held_data_key;
mod allocation_root;
mod nip46_gates;
mod nip46_handler;
mod notes;
mod personas;
mod nvs;
mod nvs_stats;
mod nvs_scrub;
#[cfg(not(feature = "heltec-v3"))]
mod offline_qr;
mod cat_sprites;
mod oled;
mod ota;
mod pin;
mod persistent_wipe;
mod phone_unlock_cmd;
mod policy;
mod protocol;
mod provision;
mod release_key;
mod serial;
mod net_config_store;
mod boot_config;
// One-byte-a-pixel framebuffer codec shared by both colour panels; pure, and
// tested on the host through ui-preview.
#[cfg(any(feature = "st7789", feature = "c6"))]
mod pixel8;
#[cfg(feature = "st7789")]
mod st7789;
#[cfg(feature = "c6")]
mod jd9853;
mod relay;
mod rendezvous_provision;
mod session;
mod usb_move;
/// The sealed-seed KDF on this board's SHA accelerator (S3, C6) or, where
/// there is none, on the same driver over the software compression function.
mod sha_accel;
mod sign;
mod transport;
mod wdt;
mod wifi_scan;
mod wifi_retry;

use esp_idf_hal::peripherals::Peripherals;
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the display stays on after the last activity before sleeping.
const DISPLAY_TIMEOUT: Duration = Duration::from_secs(30);

/// Polling interval for the idle loop — short enough for responsive button
/// wake, long enough not to busy-spin the CPU.
const IDLE_POLL_MS: u32 = 50;

use heartwood_common::encoding::encode_npub;
use heartwood_common::types::{
    FRAME_TYPE_ACK, FRAME_TYPE_ENCRYPTED_REQUEST, FRAME_TYPE_FACTORY_RESET, FRAME_TYPE_NACK,
    FRAME_TYPE_SIGN_ENVELOPE,
    FRAME_TYPE_NIP46_REQUEST, FRAME_TYPE_NIP46_RESPONSE, FRAME_TYPE_OTA_BEGIN,
    FRAME_TYPE_OTA_CHUNK, FRAME_TYPE_OTA_FINISH, FRAME_TYPE_PIN_UNLOCK,
    FRAME_TYPE_PROVISION, FRAME_TYPE_PROVISION_LIST, FRAME_TYPE_PROVISION_REMOVE,
    FRAME_TYPE_DERIVE_IDENTITY,
    FRAME_TYPE_GENERATE_IDENTITY, FRAME_TYPE_RESTORE_IDENTITY,
    FRAME_TYPE_FIRMWARE_INFO, FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
    FRAME_TYPE_SESSION_ACK, FRAME_TYPE_SESSION_AUTH, FRAME_TYPE_SESSION_END, FRAME_TYPE_SET_BRIDGE_SECRET,
    FRAME_TYPE_DISPLAY_FLIP,
    FRAME_TYPE_SET_PIN,
    FRAME_TYPE_VAULT_SET, FRAME_TYPE_VAULT_UNLOCK, FRAME_TYPE_NOTE_CMD, FRAME_TYPE_PHONE_UNLOCK_CMD,
    FRAME_TYPE_CONNSLOT_CREATE, FRAME_TYPE_CONNSLOT_LIST, FRAME_TYPE_CONNSLOT_UPDATE,
    FRAME_TYPE_CONNSLOT_REVOKE, FRAME_TYPE_CONNSLOT_URI,
    FRAME_TYPE_BACKUP_CHUNK_REQUEST, FRAME_TYPE_BACKUP_EXPORT_REQUEST, FRAME_TYPE_BACKUP_IMPORT_BEGIN,
    FRAME_TYPE_BACKUP_IMPORT_CHUNK, FRAME_TYPE_BACKUP_IMPORT_COMMIT, FRAME_TYPE_BACKUP_IMPORT_REQUEST,
    FRAME_TYPE_SET_NET_CONFIG, FRAME_TYPE_SET_IDENTITY_META,
    FRAME_TYPE_GET_NET_CONFIG, FRAME_TYPE_PATCH_NET_CONFIG, FRAME_TYPE_SET_OPERATOR,
    FRAME_TYPE_WIFI_SCAN_REQUEST,
    FRAME_TYPE_USB_MOVE, FRAME_TYPE_USB_MOVE_CHALLENGE, FRAME_TYPE_USB_MOVE_SETTING,
};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use secp256k1::Secp256k1;

/// JSON for a FIRMWARE_INFO_RESPONSE — the running firmware version, board,
/// uptime, why the chip last reset, the signing size ceiling, and live heap.
///
/// `rng` and `rng_cause` carry the boot RNG self-test result. They are the ONLY
/// way to read it: the log console is compiled out on every board (log bytes
/// would interleave with this very frame protocol), so `RNG self-test passed`
/// is never seen. A client that needs to know whether a board's keys are
/// trustworthy branches on `rng_cause` — `draw_repeated` or `constant_draw`
/// implicate the RNG itself; the proof_* causes are storage faults.
/// Read-only and secret-free, so it is answered over USB in any mode. The reset
/// reason lets a manager (and an alpha tester) tell a deliberate restart from a
/// crash.
///
/// `max_sign_bytes` is the structural ceiling for this board, and
/// `max_sign_bytes_object` the higher one a client earns by sending `params[0]`
/// as a JSON object AND asking for `sign_event_compact`. Both are advertised
/// because the difference is the client's to claim: it is the cost of the two
/// escape/echo copies, not of the hardware, and a manager that showed only the
/// first would understate what the signer can do. `free_heap` and
/// `largest_block` are the runtime half of the same question: a request inside
/// the structural limit can still be refused when the heap is fragmented, and
/// `relay::response_transportable` needs one contiguous block a little over the
/// base64-expanded response size. Exposing both means a size sweep can record
/// the heap curve instead of only pass/fail, and a manager can show why a
/// request that worked yesterday is refused today. Neither is a secret: they
/// are allocator statistics, not contents.
///
/// `at_rest` ("none"/"pin"/"vault"/"encrypted") and `unlock_phone_count`
/// (plan G2) let Sapwood's mode chooser stop inferring the mode from side
/// effects it happened to witness this session. Both come from
/// `pin::at_rest_status`, a pure read — so answering this frame never writes
/// anything — and this is answered before any PIN or vault key is entered: a
/// locked board is exactly when a manager most needs to know which kind of
/// unlock it is waiting for. Neither field names a phone. `unlock_phone_count`
/// is JSON `null`, not `0`, when a present phone blob fails to parse — damage
/// is never reported as "no phones" — except when `at_rest` is `"none"`,
/// which always reports `0`.
///
/// `phone_relays` (plan G2's Sapwood follow-up) is `"current"`, `"pending"` or
/// `"unknown"`: whether an enrolled phone still needs telling about the
/// board's relays (an old relay accepting an update is enough to clear
/// `"pending"`; later rounds keep running regardless). If every old relay is
/// dead or refuses the delivery, `"pending"` can persist indefinitely, and the
/// only way out is revoking and re-enrolling the phones. Also a pure read
/// (`pin::phone_relay_status`), answered while locked for the same reason
/// `at_rest` is: a stranded phone is exactly the case where a locked board
/// most needs to be legible without waiting for an unlock.
///
/// `running_relays`: the relay list this boot's relay loop is actually
/// running, when the caller has one (locked or unlocked WiFi-standalone).
/// `None` when no relay loop has resolved a list yet this boot (USB-bridged
/// mode, or before WiFi-standalone's own boot decision has run); the only
/// case that falls back to `net_config_store::committed_or_active_relays`,
/// which reads NVS instead of RAM.
///
/// `bridge_authenticated`: whether this USB host has proved the bridge
/// secret (`SESSION_AUTH`). Without it `nvs_blobs` is the bare largest
/// length (`nvs_budget::BlobSizes::to_json`).
pub fn firmware_info_json(
    nvs: &esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
    running_relays: Option<&[String]>,
    bridge_authenticated: bool,
) -> String {
    let crash = crash_context()
        .map(|op| format!(",\"crashed_during\":{}", json_string(op)))
        .unwrap_or_default();
    let crash_detail = crash_detail()
        .map(|d| format!(",\"crash_detail\":{}", d.to_json()))
        .unwrap_or_default();
    let free_heap = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
    let largest_block = unsafe {
        esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
    };
    // Identity & app storage share one NVS entry table; the manager's storage
    // gauge is driven from these. Omitted (not zeroed) when the API fails so
    // "unknown" stays distinguishable from "empty".
    let nvs_stats = crate::nvs_stats::read()
        .map(|s| {
            format!(
                ",\"nvs_used_entries\":{},\"nvs_free_entries\":{},\
                 \"nvs_total_entries\":{},\"max_personas\":{}",
                s.used_entries,
                s.free_entries,
                s.total_entries,
                personas::MAX_PERSONAS,
            )
        })
        .unwrap_or_default();
    // Stored lengths of the largest hot blob and each cached picture, so a
    // refused write can be explained without reading NVS. Lengths only; the
    // key name and the pictures only to an authenticated bridge.
    let nvs_blobs = format!(
        ",\"{}\":{}",
        heartwood_common::nvs_budget::BLOB_SIZES_KEY,
        crate::nvs::blob_sizes(nvs).to_json(bridge_authenticated),
    );
    let (at_rest, unlock_phones) = pin::at_rest_status(nvs);
    // The last NVS scrub this boot (boot always runs one): entries zeroed,
    // pages skipped, and whether it was complete. Omitted if none has run.
    let scrub = nvs_scrub::last()
        .map(|r| format!(",\"nvs_scrub\":{}", r.to_json()))
        .unwrap_or_default();
    let fallback_relays;
    let current_relays: &[String] = match running_relays {
        Some(r) => r,
        None => {
            fallback_relays = net_config_store::committed_or_active_relays(nvs);
            &fallback_relays
        }
    };
    let phone_relays = pin::phone_relay_status(nvs, current_relays, unlock_phones);
    format!(
        "{{\"version\":\"{}\",\"board\":\"{}\",\"uptime_s\":{},\"last_reset\":\"{}\",\
         \"rng\":\"{}\",\"rng_cause\":\"{}\",\
         \"max_sign_bytes\":{},\"max_sign_bytes_object\":{},\
         \"free_heap\":{},\"largest_block\":{},\"display_flip\":{},\
         \"at_rest\":\"{}\",\"unlock_phone_count\":{},\"phone_relays\":\"{}\",\
         \"{}\":{},\"{}\":[\"{}\",\"{}\",\"{}\"],\"{}\":{}{}{}{}{}{}}}",
        env!("CARGO_PKG_VERSION"),
        board::BOARD,
        uptime_s(),
        reset_reason_str(),
        entropy::rng_state().wire(),
        entropy::rng_cause().wire(),
        board::MAX_SIGN_BYTES,
        board::MAX_SIGN_BYTES_OBJECT,
        free_heap,
        largest_block,
        display_flip::is_flipped(),
        at_rest.wire(),
        json_usize_or_null(unlock_phones),
        phone_relays.wire(),
        // The per-identity pairing cap.
        heartwood_common::mgmt::MAX_CLIENT_SLOTS_KEY,
        heartwood_common::policy::MAX_CONNECT_SLOTS,
        // What the cable speaks beyond the frames every firmware answers: a
        // host streams a backup only when this lists it (`backup_stream`),
        // and asks for the persona registry in it only when it lists that.
        heartwood_common::backup_stream::FIRMWARE_INFO_CAPABILITIES_KEY,
        heartwood_common::backup_stream::BACKUP_STREAM_CAPABILITY,
        heartwood_common::backup_stream::BACKUP_PERSONAS_CAPABILITY,
        // Operator-approved USB management moves, and whether the owner
        // requires them (common::usb_move).
        heartwood_common::usb_move::USB_MOVE_CAPABILITY,
        heartwood_common::usb_move::REQUIRES_OPERATOR_KEY,
        usb_move::requires_operator(nvs),
        crash,
        crash_detail,
        nvs_stats,
        nvs_blobs,
        scrub,
    )
}

/// `Option<usize>` as a bare JSON token (`null` or the number), for the
/// hand-built `format!` strings in this module — `serde_json` isn't in the
/// picture here the way it is in `relay.rs`'s `get_status`.
fn json_usize_or_null(v: Option<usize>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

/// Minimal JSON string escaping for the small, non-secret breadcrumb labels.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Seconds since boot (esp_timer starts at reset).
pub fn uptime_s() -> u64 {
    (unsafe { esp_idf_svc::sys::esp_timer_get_time() } / 1_000_000) as u64
}

/// Milliseconds since boot, on the same clock as [`uptime_s`].
pub fn uptime_ms() -> u64 {
    (unsafe { esp_idf_svc::sys::esp_timer_get_time() } / 1_000) as u64
}

/// One page of the idle info carousel in the USB-bridged loop. Page 0 is the
/// boot status card; short presses cycle the network, device and notes pages. The
/// radio is off by definition here — the WiFi tier runs its own loop — so the
/// network page reports the dormant stored network, not a live link.
pub fn draw_idle_page(
    page: u8,
    display: &mut oled::Display<'_>,
    master_count: u8,
    nvs: &mut esp_idf_svc::nvs::EspNvs<esp_idf_svc::nvs::NvsDefault>,
) {
    match page {
        1 => {
            let cfg = net_config_store::read_net_config(nvs)
                .and_then(|raw| heartwood_common::net_config::parse_net_config(&raw).ok());
            let ssid = cfg
                .as_ref()
                .filter(|c| !c.ssid.is_empty())
                .map(|c| c.ssid.as_str());
            oled::show_info_network(display, "USB bridge", ssid, "radio off", None);
        }
        2 => oled::show_info_device(
            display,
            env!("CARGO_PKG_VERSION"),
            board::BOARD,
            uptime_s(),
        ),
        3 => {
            let summary = notes::idle_summary();
            oled::show_info_notes(display, summary.held, summary.received, summary.pending);
        }
        _ => oled::show_boot(display, master_count),
    }
}

/// Human-attributable cause of the last chip reset. "software-restart" covers
/// the deliberate reboots (identity changes, network activation, removals);
/// panic/watchdog/brownout are the crashes worth investigating.
pub fn reset_reason_str() -> &'static str {
    use esp_idf_svc::sys::*;
    let reason = unsafe { esp_reset_reason() };
    match reason {
        r if r == esp_reset_reason_t_ESP_RST_POWERON => "power-on",
        r if r == esp_reset_reason_t_ESP_RST_EXT => "external-reset",
        r if r == esp_reset_reason_t_ESP_RST_SW => "software-restart",
        r if r == esp_reset_reason_t_ESP_RST_PANIC => "panic",
        r if r == esp_reset_reason_t_ESP_RST_INT_WDT => "interrupt-watchdog",
        r if r == esp_reset_reason_t_ESP_RST_TASK_WDT => "task-watchdog",
        r if r == esp_reset_reason_t_ESP_RST_WDT => "watchdog",
        r if r == esp_reset_reason_t_ESP_RST_DEEPSLEEP => "deep-sleep-wake",
        r if r == esp_reset_reason_t_ESP_RST_BROWNOUT => "brownout",
        // ESP-IDF 5.x added these two. Without them a native-USB board (the V4
        // and the C6 both drive USB-Serial-JTAG) reports "unknown" for the
        // single most likely reset it will ever see, which is precisely the
        // case this field exists to name. Observed on a V4 during the
        // 2026-08-06 size sweep, where "unknown" left a host-triggered reset
        // indistinguishable from a firmware crash.
        r if r == esp_reset_reason_t_ESP_RST_USB => "usb-peripheral-reset",
        r if r == esp_reset_reason_t_ESP_RST_JTAG => "jtag-reset",
        _ => "unknown",
    }
}

/// Whether the last reset was a crash (not a planned restart or power event).
fn reset_was_crash() -> bool {
    matches!(
        reset_reason_str(),
        "panic" | "interrupt-watchdog" | "task-watchdog" | "watchdog" | "brownout"
    )
}

use std::sync::OnceLock;

/// The operation in flight when the signer last crashed, resolved once at boot
/// from the RTC breadcrumb. `Some` only after a crash reset that left a valid
/// crumb; reported in telemetry so the owner sees "crashed on: <op>".
static CRASH_CONTEXT: OnceLock<Option<String>> = OnceLock::new();

/// What kind of crash the last one was (`heartwood_common::crash_record`):
/// a panic's `file:line`, or the failed allocation that preceded an
/// out-of-memory abort, from the final crumb window. `Some` only after a
/// crash reset; reported beside `crashed_during` as `crash_detail`.
static CRASH_DETAIL: OnceLock<Option<heartwood_common::crash_record::CrashDetail>> =
    OnceLock::new();

/// Resolve the crash context once, at boot. If the last reset was a crash and
/// a breadcrumb survived, keep it; otherwise clear any stale crumb so a later
/// clean restart never inherits it. One planned restart is also attributed:
/// the relay-health watchdog reboots deliberately (deaf signer, heap rot) and
/// records why — its crumb rides the software reset so get_status can answer
/// "why did my signer restart" without a serial console.
fn init_crash_context() {
    // The detail records are read first: they belong to the crumb window the
    // last boot ended in, and the `clear` below starts a new one.
    let detail = if reset_was_crash() {
        let (panic_site, alloc) = crash_crumb::take_detail();
        Some(heartwood_common::crash_record::CrashDetail::from_records(
            panic_site,
            alloc,
            reset_reason_str() == "panic",
        ))
    } else {
        crash_crumb::discard_detail();
        None
    };
    let ctx = if reset_was_crash() {
        crash_crumb::take()
    } else if reset_reason_str() == "software-restart" {
        crash_crumb::take().filter(|op| op.starts_with("relay watchdog"))
    } else {
        crash_crumb::clear();
        None
    };
    if let Some(d) = &detail {
        log::error!(
            "Crash detail: {} site={:?} alloc={:?}",
            d.cause.wire(),
            d.panic_site,
            d.alloc
        );
    }
    let _ = CRASH_DETAIL.set(detail);
    if let Some(op) = &ctx {
        if op.starts_with("relay watchdog") {
            log::warn!("Planned recovery restart: {op}");
        } else {
            log::error!("Recovered from a crash during: {op}");
        }
    }
    let _ = CRASH_CONTEXT.set(ctx);
}

/// The operation the signer was doing when it last crashed, if known.
pub fn crash_context() -> Option<&'static str> {
    CRASH_CONTEXT.get().and_then(|o| o.as_deref())
}

/// What kind of crash the last one was, after a crash reset.
pub fn crash_detail() -> Option<&'static heartwood_common::crash_record::CrashDetail> {
    CRASH_DETAIL.get().and_then(|o| o.as_ref())
}

/// `crash_detail` as a `get_status` field: the object, or `null` when the
/// last reset was not a crash. Parsed from its hand-written JSON rather than
/// serialised by serde, which would cost the Heltec app slot more code.
pub fn crash_detail_value() -> serde_json::Value {
    crash_detail()
        .and_then(|d| serde_json::from_str(&d.to_json()).ok())
        .unwrap_or(serde_json::Value::Null)
}

/// Fill `buf` with hardware-RNG bytes, guaranteeing a true entropy source for
/// the draw.
///
/// `esp_random()`/`esp_fill_random()` are only a true RNG while a hardware
/// entropy source is live — the RF radio (Wi-Fi/BT) or the SAR-ADC noise
/// source. Key material is generated at provision time, *before* the Wi-Fi
/// stack starts, so the radio is still off; without this the master seed and
/// connection-slot secrets would come from output ESP-IDF classifies as merely
/// pseudo-random. `bootloader_random_enable()` switches the ADC noise source on
/// for the draw; we disable it again so it can't clash with a later ADC/Wi-Fi
/// user. Safe here because nothing else touches the SAR ADC during provisioning.
pub fn fill_random_strong(buf: &mut [u8]) {
    unsafe {
        esp_idf_svc::sys::bootloader_random_enable();
        esp_idf_svc::sys::esp_fill_random(buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len());
        esp_idf_svc::sys::bootloader_random_disable();
    }
}

/// Whether the RF entropy source is live. Set once the WiFi driver is
/// started (wifi-standalone mode); stays false in the radio-off USB tier.
static RADIO_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Mark the RF entropy source live. Called from the relay task right after
/// `wifi.start()` — from then on `esp_fill_random` is a true RNG.
pub fn set_radio_active() {
    RADIO_ACTIVE.store(true, Ordering::Relaxed);
}

/// Fill `buf` with cryptographically secure random bytes, guaranteeing a true
/// entropy source in either operating tier.
///
/// With the radio up, plain `esp_fill_random` is hardware TRNG output. In the
/// radio-off USB tier it would degrade to a boot-seeded PRNG, so we route
/// through `fill_random_strong` to draw from the SAR-ADC noise source instead.
/// (The ADC bracket is safe there: radios are disabled and nothing else on
/// the board touches the SAR ADC.) Every security-relevant draw — nonces,
/// IVs, salts, secrets, aux_rand — should use this, not raw `esp_fill_random`.
pub fn fill_random(buf: &mut [u8]) {
    if RADIO_ACTIVE.load(Ordering::Relaxed) {
        unsafe {
            esp_idf_svc::sys::esp_fill_random(buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len());
        }
    } else {
        fill_random_strong(buf);
    }
}

/// A malformed/unrecoverable removal journal blocks every signing path, but it
/// must not make the device permanently unserviceable. Offer a deliberate
/// physical hold-to-wipe escape; never erase automatically on recovery error.
fn offer_removal_recovery_wipe(
    display: &mut oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    let approval = approval::run_approval_loop(display, buttons, 30, |d, remaining| {
        // NEVER title this "RECOVERY". It reads as "repair the device" and the
        // hold erases every key on it. Worse, the old call passed the warning
        // as show_sign_request's `_content_preview`, which that renderer drops
        // on the floor — so the screen showed the single word RECOVERY and the
        // words WIPE ALL DATA? were never drawn. An operator held the button
        // expecting a repair and lost four masters and every pairing
        // (2026-08-19). show_change_approval actually renders its title.
        oled::show_change_approval(d, "ERASE ALL KEYS\nThis is NOT a repair", remaining, 30);
    });
    if !matches!(approval, approval::ApprovalResult::Approved) {
        return;
    }

    oled::show_error(display, "Erasing...");
    loop {
        crate::wdt::feed();
        match persistent_wipe::erase_all() {
            Ok(()) => {
                oled::show_error(display, "Reset complete\nRebooting...");
                esp_idf_hal::delay::FreeRtos::delay_ms(1000);
                unsafe { esp_idf_svc::sys::esp_restart() }
            }
            Err(e) => {
                log::error!("Physical removal-recovery wipe failed: {e}");
                oled::show_error(display, "ERASE FAILED\nRetrying...");
                esp_idf_hal::delay::FreeRtos::delay_ms(2000);
            }
        }
    }
}

/// Storage failure is not first use. Stay before seed loading and all command
/// processing; do not retry initialization, erase, or offer a wipe as repair.
fn storage_boot_hold(display: &mut oled::Display<'_>) -> ! {
    boot_hold(display, "STORAGE HOLD\nPreserve device\nRecovery needed");
}

fn crypto_boot_hold(display: &mut oled::Display<'_>) -> ! {
    boot_hold(display, "CRYPTO HOLD\nPreserve device\nRecovery needed");
}

fn boot_hold(display: &mut oled::Display<'_>, message: &str) -> ! {
    oled::show_error(display, message);
    loop {
        wdt::feed();
        esp_idf_hal::delay::FreeRtos::delay_ms(100);
    }
}

fn main() {
    esp_idf_svc::sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    log::info!("Heartwood ESP32 — Phase 4 (multi-master)");
    log::info!("Last reset: {}", reset_reason_str());
    init_crash_context();
    crash_crumb::install_recorders();
    wdt::init();

    // Point the sealed-seed KDF at this board's SHA engine before anything can
    // read or write a sealed blob. The known-answer self-check runs lazily, on
    // the first real derivation; a mismatch drops the session to software and
    // no hardware-derived key is used. See sha_accel.rs.
    sha_accel::install();

    let peripherals = Peripherals::take().expect("failed to take peripherals");

    // --- Board hardware bring-up ---
    // All board-specific pin/peripheral wiring (LED, display power, display,
    // host transport, button(s)) lives in `board::bringup`; everything below
    // is board-agnostic. Housekeeping pins (LED, OLED power) are kept driven
    // inside `bringup`, so only handles the firmware actively uses come back.
    let board::Hw {
        mut display,
        serial: mut usb,
        // A approves/selects; B (where the board has one, e.g. the T-Display)
        // cancels/backs and drives the two-button restore picker.
        buttons,
        modem,
    } = board::bringup(peripherals);
    log::info!("Board bring-up complete ({})", board::BOARD);

    // --- Boot animation ---
    oled::show_boot_animation(&mut display);

    // Link and exercise the actual strict receipt backend before opening NVS
    // or loading keys. Known-answer failure never selects the OTA verifier.
    wdt::feed();
    if !allocation_root::crypto_backend_ready() {
        log::error!("Allocation crypto self-check failed");
        crypto_boot_hold(&mut display);
    }
    wdt::feed();

    // --- NVS init ---
    // take() enables erase/reinitialization on NO_FREE_PAGES/NEW_VERSION_FOUND.
    // Preserve the partition instead: neither error proves that it is disposable.
    let nvs_partition = match EspDefaultNvsPartition::take_with(false) {
        Ok(partition) => partition,
        Err(error) => {
            log::error!("NVS boot initialization failed (code={})", error.code());
            storage_boot_hold(&mut display);
        }
    };
    let mut nvs = match EspNvs::new(nvs_partition.clone(), "heartwood", true) {
        Ok(nvs) => nvs,
        Err(error) => {
            log::error!("NVS boot namespace open failed (code={})", error.code());
            storage_boot_hold(&mut display);
        }
    };

    // Bearer-note locker (own namespace; never fatal — a broken locker must
    // not take the signer down, it just reports unavailable and refuses).
    notes::init(nvs_partition);

    // --- RNG self-test ---
    // Prove the hardware entropy source is actually in the call path (the
    // Coldcard July 2026 failure mode: correct TRNG code, silently unused).
    // On failure the device keeps serving existing keys but refuses all fresh
    // key/secret generation — fail closed where new entropy matters.
    entropy::boot_self_test(&mut nvs);

    // Apply the persisted log verbosity before the chatty phases start. Quiet
    // mode calms boards whose activity LED is wired to the log UART.
    log_quiet::apply(log_quiet::read(&nvs));

    // Screen orientation, before anything past the boot animation is drawn.
    display_flip::apply(&mut display, display_flip::read(&nvs));

    // A master removal spans several NVS keys. Resume its durable journal
    // before loading any seed, persona, policy, or display metadata so a power
    // cut can never expose a half-shifted authority map to a signing path.
    loop {
        match masters::resume_pending_removal(&mut nvs) {
            Ok(()) => break,
            Err(e) => {
                log::error!("Master-removal recovery failed: {e}");
                // No seed/policy/persona has loaded yet. Remain fail-closed,
                // retry recovery, and give the owner a physical 2-second PRG
                // hold escape to the same complete factory wipe.
                offer_removal_recovery_wipe(&mut display, &buttons);
            }
        }
    }

    // The one-time persona-registry layout migration (five keys per entry →
    // packed chunks) and any interrupted persona removal resume here, after
    // the master-removal recovery (whose journal may predate the packed
    // layout) and before anything loads personas. An unfinished transaction
    // must be resolved before serving identities.
    loop {
        match personas::migrate_if_needed(&mut nvs)
            .and_then(|()| personas::resume_pending_removal(&mut nvs))
        {
            Ok(()) => break,
            Err(e) => {
                log::error!("Persona-registry recovery failed: {e}");
                offer_removal_recovery_wipe(&mut display, &buttons);
            }
        }
    }
    personas::prepare_after_journal_recovery(&mut nvs);

    // --- Load masters ---
    let mut loaded_masters = masters::load_all(&nvs);
    log::info!("Loaded {} master(s) from NVS", loaded_masters.len());

    // --- Load personas (per-identity registry; signing keys re-derived on use) ---
    let mut loaded_personas = personas::load_all(&nvs);
    log::info!("Loaded {} persona(s) from NVS", loaded_personas.len());

    // --- Flash-time config seed (web flasher — Raspberry Pi Imager model) ---
    // Seed NVS from the `config` partition whenever the flashed blob differs from
    // what we last seeded (CRC changed) — so re-flashing is authoritative (e.g.
    // adding an operator key). USB `SET_NET_CONFIG` changes NVS but not the
    // partition, so its CRC is unchanged and those edits persist across reboots.
    // Missing/blank/invalid partition → no-op.
    if let Some((json, crc)) = boot_config::read_flash_config() {
        if net_config_store::read_seeded_crc(&nvs) != Some(crc) {
            // The full local bounds, not just "parses" (FW-M4): a seeded
            // config with an oversized SSID/password used to boot-panic the
            // relay loop before USB recovery could run.
            let seed_valid = heartwood_common::net_config::parse_net_config(&json)
                .and_then(|cfg| {
                    heartwood_common::net_config::validate_local_net_config(&cfg).map(|()| cfg)
                })
                .is_ok();
            if seed_valid {
                match net_config_store::bump_network_revision(&mut nvs)
                    .and_then(|_| net_config_store::cancel_trial(&mut nvs))
                    .and_then(|_| net_config_store::write_net_config(&mut nvs, &json))
                {
                    Ok(()) => {
                        net_config_store::write_seeded_crc(&mut nvs, crc);
                        log::info!("Seeded net config from `config` partition (crc {crc:08x})");
                    }
                    Err(e) => log::warn!("Flash-config seed failed: {e}"),
                }
            } else {
                log::warn!("Flash-time config partition holds invalid NetConfig JSON — ignoring");
            }
        }
    }

    // --- Boot-time network config read ---
    let boot_net_cfg = net_config_store::prepare_boot_net_config(&mut nvs);
    let trial_transaction_id = boot_net_cfg.trial_transaction_id;
    let mut net_cfg = boot_net_cfg.config;
    if let Some(cfg) = &net_cfg {
        log::info!(
            "net config present: mode={:?}, {} relay(s)",
            cfg.device_mode(),
            cfg.relays.len()
        );
    }

    // --- Zero what NVS deleted but kept (nvs_scrub.rs) ---
    // After every boot-time write above (journal recovery, the flash-config
    // seed, the network trial), before any unlock and before WiFi exists, so
    // nothing else writes NVS while it runs. Needs no key: a locked board
    // runs it too. Clears residue left by earlier firmware, and finishes any
    // pass a power cut interrupted.
    nvs_scrub::run("boot");

    // If no masters are provisioned, wait for a provision frame before continuing.
    if loaded_masters.is_empty() {
        log::info!("No masters provisioned — entering provision-wait mode");
        oled::show_provision_wait(&mut display);

        loop {
            // A fully blocking read starves the task watchdog on an idle
            // serial line — an untouched unprovisioned board rebooted every
            // watchdog period and wiped whatever card was on screen (#65).
            // Poll with a bounded wait and feed between windows instead.
            // `mut`: secret-bearing payloads are scrubbed after use (FW-L3).
            let mut frame = loop {
                wdt::feed();
                if let Some(frame) = protocol::try_read_frame(&mut usb, 1000) {
                    break frame;
                }
            };
            match frame.frame_type {
                FRAME_TYPE_FIRMWARE_INFO => {
                    protocol::write_frame(
                        &mut usb,
                        FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
                        firmware_info_json(&nvs, None, false).as_bytes(),
                    );
                }
                FRAME_TYPE_PROVISION | FRAME_TYPE_GENERATE_IDENTITY | FRAME_TYPE_RESTORE_IDENTITY => {
                    // Show the "working" screen before the (one-time, slowish)
                    // secp context build so generation feedback covers it too.
                    if frame.frame_type == FRAME_TYPE_GENERATE_IDENTITY {
                        oled::show_generating(&mut display);
                    }
                    // secp context not yet created — build a temporary one for the
                    // provision/generate/restore handler to validate/derive the key.
                    let secp = Arc::new(Secp256k1::signing_only());
                    let provisioned = match frame.frame_type {
                        FRAME_TYPE_GENERATE_IDENTITY => {
                            provision::handle_generate(&mut usb, &frame, &mut nvs, &secp, &mut display, &buttons)
                        }
                        FRAME_TYPE_RESTORE_IDENTITY => {
                            provision::handle_restore(&mut usb, &frame, &mut nvs, &secp, &mut display, &buttons)
                        }
                        _ => provision::handle_add(&mut usb, &frame, &mut nvs, &secp, &mut display, &buttons),
                    };
                    // 0x01's payload carries the host-pushed seed (FW-L3).
                    frame.scrub_payload();
                    if let Some(master) = provisioned {
                        loaded_masters.push(master);
                        log::info!("First master provisioned — continuing boot");
                        // A wifi-configured device leaves the USB path the moment
                        // it has a master and runs the relay loop instead. Reboot
                        // cleanly so the wifi/relay stack initialises from a fresh
                        // boot rather than a half-set-up transition — this removes
                        // the manual reset the operator otherwise had to do, and
                        // the "USB stopped responding" confusion. The provision
                        // ACK was already sent by handle_add; delay briefly so it
                        // flushes to the host before we restart.
                        let wifi_armed = net_cfg
                            .as_ref()
                            .map(|c| {
                                c.device_mode()
                                    == heartwood_common::net_config::DeviceMode::Wifi
                            })
                            .unwrap_or(false);
                        if wifi_armed {
                            log::info!("Wifi-standalone configured — rebooting into signer mode");
                            oled::show_provisioned(&mut display);
                            esp_idf_hal::delay::FreeRtos::delay_ms(800);
                            unsafe { esp_idf_svc::sys::esp_restart() };
                        }
                        break;
                    }
                    // handle_add sent a NACK; wait for the next frame.
                }
                // Staged network config before the first identity (#66):
                // words-first ordering is not required — a provisioning flow
                // can push WiFi + relays up front. Still button-confirmed;
                // no reboot (an unprovisioned board would only boot back to
                // this screen). The wifi_armed check on provision picks the
                // staged config up and reboots into signer mode then.
                FRAME_TYPE_SET_NET_CONFIG => {
                    if let Some(cfg) = net_config_store::handle_set_net_config(
                        &mut usb,
                        &frame.payload,
                        &mut nvs,
                        &mut display,
                        &buttons,
                        false,
                    ) {
                        net_cfg = Some(cfg);
                    }
                    // The config JSON carries the WiFi password (FW-L3).
                    frame.scrub_payload();
                    oled::show_provision_wait(&mut display);
                }
                // Read-only state probe, so setup tooling can sequence itself
                // (revision for later patches, mode, relay count).
                FRAME_TYPE_GET_NET_CONFIG => {
                    net_config_store::handle_get_net_config(
                        &mut usb,
                        &mut nvs,
                        heartwood_common::net_config::NetworkRuntimeStatus::radio_off(),
                    );
                }
                _ => {
                    log::warn!(
                        "Expected provision frame, got type 0x{:02x}",
                        frame.frame_type
                    );
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, b"no identity: provision first");
                }
            }
        }
    }

    // --- PIN/vault lock ---
    // If the seeds are encrypted at rest, the device stays locked until the
    // correct PIN (PIN_UNLOCK) or host-held vault key (VAULT_UNLOCK, over an
    // authenticated bridge session) is provided. All other frames are
    // rejected, except PROVISION_LIST / FIRMWARE_INFO which are safe (no
    // secret material exposed).
    //
    // A WiFi-standalone device with an operator configured skips this
    // USB-only loop entirely: the relay path runs its own locked phase that
    // serves the remote vault delivery AND the USB unlock frames.
    let wifi_unlock_path = net_cfg.as_ref().is_some_and(|cfg| {
        cfg.device_mode() == heartwood_common::net_config::DeviceMode::Wifi
            && cfg.op_mgmt_pubkey().is_some()
            && !cfg.relays.is_empty()
    });
    if pin::is_locked(&loaded_masters) && !wifi_unlock_path {
        log::info!("At-rest encryption active — seeds encrypted, waiting for unlock");
        oled::show_error(&mut display, "Locked\nAwait unlock...");

        // Load the persisted failed-attempt counter so the wipe threshold
        // survives power cycles (attacker cannot reset by rebooting).
        let mut failed_attempts: u8 = match pin::read_failed_attempts(&nvs) {
            Ok(count) => count,
            Err(e) => {
                log::error!("PIN-attempt state invalid ({e}) — wiping fail-closed");
                oled::show_error(&mut display, "PIN STATE ERROR\nWIPING...");
                pin::wipe_and_reboot(&mut usb, &mut display);
            }
        };
        if failed_attempts >= pin::MAX_FAILED_ATTEMPTS {
            log::error!("PIN wipe threshold persisted across reboot — completing wipe");
            oled::show_error(&mut display, "PIN LOCKED\nWIPING...");
            pin::wipe_and_reboot(&mut usb, &mut display);
        }
        if failed_attempts > 0 {
            log::warn!("PIN: {} failed attempt(s) carried over from previous boot", failed_attempts);
        }
        // Vault unlock requires bridge authentication, but the policy engine
        // does not exist yet in the locked loop — track it locally.
        let mut vault_authed = false;
        loop {
            // Same idle-line watchdog starvation as the provision wait (#65):
            // a locked USB-bridged board left alone must sit on the locked
            // screen indefinitely, not watchdog-cycle every period.
            // `mut`: secret-bearing payloads are scrubbed after use (FW-L3).
            let mut frame = loop {
                wdt::feed();
                if let Some(frame) = protocol::try_read_frame(&mut usb, 1000) {
                    break frame;
                }
            };
            match frame.frame_type {
                FRAME_TYPE_PIN_UNLOCK => {
                    if pin::handle_pin_unlock(
                        &mut usb,
                        &frame.payload,
                        &mut nvs,
                        &mut loaded_masters,
                        &mut failed_attempts,
                        &mut display,
                    ) {
                        // Same proven secret unwraps the note key (and
                        // self-heals any torn sealed state) — one extra
                        // PBKDF2 run.
                        notes::sync_sealed(&frame.payload);
                        frame.scrub_payload();
                        break; // Unlocked — seeds now in RAM, continue boot.
                    }
                    frame.scrub_payload();
                }
                FRAME_TYPE_SESSION_AUTH => {
                    match session::verify_bridge_secret(&frame.payload, &nvs) {
                        Some(true) => {
                            vault_authed = true;
                            protocol::write_frame(&mut usb, FRAME_TYPE_SESSION_ACK, &[0x00]);
                        }
                        Some(false) => {
                            // A wrong secret must not deauthenticate an
                            // already-authenticated vault session (FW-M1).
                            protocol::write_frame(&mut usb, FRAME_TYPE_SESSION_ACK, &[0x01]);
                        }
                        None => {
                            protocol::write_frame(&mut usb, FRAME_TYPE_SESSION_ACK, &[0x02]);
                        }
                    }
                    frame.scrub_payload();
                }
                FRAME_TYPE_SESSION_END => {
                    session::handle_end(&mut usb, &frame.payload, &nvs, &mut vault_authed);
                    frame.scrub_payload();
                }
                FRAME_TYPE_VAULT_UNLOCK => {
                    if !vault_authed {
                        log::warn!("VAULT_UNLOCK rejected — bridge not authenticated");
                        protocol::write_frame(&mut usb, FRAME_TYPE_NACK, b"bridge auth required");
                        frame.scrub_payload();
                        continue;
                    }
                    if pin::handle_vault_unlock(
                        &mut usb,
                        &frame.payload,
                        &mut nvs,
                        &mut loaded_masters,
                        &mut display,
                    ) {
                        // Same proven secret unwraps the note key (and
                        // self-heals any torn sealed state) — one extra
                        // PBKDF2 run.
                        notes::sync_sealed(&frame.payload);
                        frame.scrub_payload();
                        break; // Unlocked — seeds now in RAM, continue boot.
                    }
                    frame.scrub_payload();
                }
                FRAME_TYPE_PROVISION_LIST => {
                    // Allow listing masters even when locked — no secrets exposed,
                    // only public npubs, which is acceptable. The policy engine
                    // is not built yet, so app counts are omitted here.
                    provision::handle_list(&mut usb, &loaded_masters, &loaded_personas, None);
                }
                FRAME_TYPE_FIRMWARE_INFO => {
                    protocol::write_frame(
                        &mut usb,
                        FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
                        firmware_info_json(&nvs, None, false).as_bytes(),
                    );
                }
                FRAME_TYPE_FACTORY_RESET => {
                    // A locked device MUST stay resettable: if the unlock
                    // secret is lost (vault key orphaned, PIN forgotten), the
                    // button-gated wipe is the only way back to a restorable
                    // state. Reset changes no authority — it destroys it — and
                    // always requires the physical hold.
                    provision::handle_factory_reset(
                        &mut usb,
                        &mut nvs,
                        &mut display,
                        &buttons,
                    );
                }
                FRAME_TYPE_NOTE_CMD => {
                    // Locked exceptions: get_info (counts and storage state,
                    // no secrets) and cable identity proof, so a host can
                    // distinguish a locked known board from a swapped one.
                    // Everything else NACKs with a reason.
                    notes::handle_note_cmd_frame_locked(&mut usb, &frame.payload);
                }
                _ => {
                    log::warn!("Device locked — rejecting frame type 0x{:02x}", frame.frame_type);
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, &[]);
                }
            }
        }
    }

    // --- secp256k1 context — created once and shared via Arc ---
    // ~130 KB on the heap. Shared with signing threads to avoid repeated
    // allocations on the ESP32's constrained heap.
    let secp = Arc::new(Secp256k1::signing_only());

    // --- Per-master identity caches ---
    // Populated on demand by heartwood extension methods
    // (heartwood_derive, heartwood_switch, heartwood_list_identities,
    // heartwood_recover).
    let mut identity_caches: Vec<identity_cache::IdentityCache> = loaded_masters
        .iter()
        .map(|m| identity_cache::IdentityCache::new(m.slot))
        .collect();

    // --- Boot screen ---
    // Single master: show its npub. Multiple masters: show the count.
    if loaded_masters.len() == 1 {
        let master = &loaded_masters[0];
        let npub = encode_npub(&master.pubkey);
        log::info!("Boot with master[0]: label={} npub={}", master.label, npub);
        let meta = identity_meta::load(&nvs, master.slot);
        let (name, avatar) = match &meta {
            Some(m) => (Some(m.name.as_str()), Some((m.w, m.h, m.avatar.as_slice()))),
            None => (None, None),
        };
        oled::show_npub(&mut display, name, &npub, avatar);
    } else {
        log::info!("Boot with {} masters", loaded_masters.len());
        oled::show_boot(&mut display, loaded_masters.len() as u8);
    }

    // --- Policy engine (load persisted TOFU policies from NVS) ---
    let mut policy_engine = policy::PolicyEngine::load_from_nvs(&mut nvs, loaded_masters.len() as u8);

    // --- OTA rollback guard ---
    // If this boot was triggered by an OTA update, mark the firmware as valid
    // so the rollback safety net is cancelled.  If this is a normal (non-OTA)
    // boot the call is a no-op and the error code is ignored.
    unsafe {
        let err = esp_idf_svc::sys::esp_ota_mark_app_valid_cancel_rollback();
        if err == esp_idf_svc::sys::ESP_OK {
            log::info!("OTA: firmware marked as valid (rollback cancelled)");
        } else {
            log::info!("OTA: not an OTA boot or already confirmed ({})", err);
        }
    }

    // --- WiFi-standalone (Plan 2): relay signing loop ---
    // In wifi mode the device handles NIP-46 over its own outbound relay
    // connection AND serves the full USB command set over the cable (see
    // relay::poll_usb) — so the cable stays completely usable without any mode
    // switch. The old "hold PRG at boot to force USB" escape hatch is therefore
    // gone: USB is always live, even while wifi is down (a bad SSID/relay can be
    // fixed over the cable). `mode=usb` remains the explicit radio-off tier and
    // falls through to the dispatch loop below. Never returns once entered.
    if let Some(cfg) = &net_cfg {
        if cfg.device_mode() == heartwood_common::net_config::DeviceMode::Wifi
            && !loaded_masters.is_empty()
        {
            log::info!("WiFi-standalone mode — entering relay loop");
            let op_mgmt = cfg.op_mgmt_pubkey();
            relay::run_wifi_standalone(
                modem,
                cfg,
                &mut loaded_masters,
                &mut loaded_personas,
                &secp,
                &mut display,
                &buttons,
                &mut policy_engine,
                &mut identity_caches,
                &mut nvs,
                op_mgmt,
                trial_transaction_id,
                &mut usb,
            );
        }
    }

    // --- OTA session state ---
    let mut ota_session: Option<ota::OtaSession> = None;
    // --- Backup stream session (0x68 to 0x6E), RAM only ---
    let mut backup_sessions = backup::BackupSessions::new();

    // --- WiFi-scan event loop (radio-off tier) ---
    // Taken lazily on the first scan request and cached: `EspSystemEventLoop`
    // can only be taken once, and a device that never scans should not take it
    // at all. In USB-only mode nothing else has taken it (the relay path, which
    // does, diverges before this loop), so the first take here always succeeds.
    let mut scan_sysloop: Option<EspSystemEventLoop> = None;

    // --- Display power management ---
    // Track the timestamp of the last activity (frame received or button press).
    // After DISPLAY_TIMEOUT of inactivity the OLED panel is switched off to
    // prevent burn-in and save power.  Any frame arriving or a short PRG
    // button press will wake it again.
    let mut last_activity = Instant::now();
    let mut display_on = true;
    // Idle info carousel: waking shows page 0 (status); further short presses
    // cycle network, device and notes pages. Sleep resets to page 0.
    let mut idle_page: u8 = 0;
    // PHONE ADDED after a cable enrolment, held until a press or
    // phone_unlock::RESULT_HOLD_MAX_MS. The host is waiting on every frame
    // here, so nothing is refused while it is up: a frame is served as ever,
    // and the result is drawn again once it has been.
    let mut held_result: Option<(Instant, phone_unlock_cmd::Added)> = None;
    // A frame's card is often answered by a hold that is still down when the
    // handler returns. Until the button has been seen up (or 10 s, in case a
    // serial bridge pins GPIO 0 low), that press belongs to the card, not to
    // whatever is on screen now: it must not dismiss a held PHONE ADDED or a
    // signing confirmation, or page the carousel. The relay loop's
    // button_settle, for the cable-only loop.
    let mut button_settle_until: Option<Instant> = None;
    // When to draw the ready screen after an enrol card that added nothing,
    // so its "Expired" or "Cancelled" card is read first.
    let mut awaiting_at: Option<Instant> = None;

    // --- Frame dispatch loop ---
    log::info!("Entering frame dispatch loop");
    loop {
        // Poll for an incoming frame with a short timeout so we can also check
        // the button state and display timeout while idle.
        // `mut`: secret-bearing payloads are scrubbed in place after their
        // handlers run (FW-L3).
        let mut frame = loop {
            wdt::feed();
            match protocol::try_read_frame(&mut usb, IDLE_POLL_MS) {
                Some(f) => {
                    // A frame arrived — mark activity and ensure the display is on.
                    last_activity = Instant::now();
                    // A backup session idle past its 30 s ends before this
                    // frame is served, however long the last handler held
                    // the loop (the idle tick below never ran meanwhile).
                    if backup_sessions.expire(backup::now_ms()) {
                        log::info!("Backup transfer idle; session ended");
                    }
                    if !display_on {
                        oled::wake_display(&mut display);
                        display_on = true;
                        log::info!("Display woken by incoming frame");
                    }
                    break f;
                }
                None => {
                    // No frame this tick — check for display timeout and button.
                    // A backup transfer idle for 30 s ends, and its staging
                    // with it.
                    if backup_sessions.expire(backup::now_ms()) {
                        log::info!("Backup transfer idle; session ended");
                    }

                    // Signing requests always wake the display (handled above when
                    // the frame arrives).  Between frames, check elapsed idle time.
                    // A held result runs out at its upper bound; until then
                    // it keeps the panel lit.
                    if held_result.as_ref().is_some_and(|(since, _)| {
                        heartwood_common::phone_unlock::ResultHold::expired(
                            since.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                        )
                    }) {
                        held_result = None;
                        idle_page = 0;
                        draw_idle_page(idle_page, &mut display, loaded_masters.len() as u8, &mut nvs);
                    }
                    if held_result.is_some() {
                        last_activity = Instant::now();
                    }
                    if awaiting_at.is_some_and(|at| Instant::now() >= at) {
                        awaiting_at = None;
                        if display_on && held_result.is_none() && !confirm::active() {
                            oled::show_awaiting(&mut display);
                        }
                    }
                    if display_on && last_activity.elapsed() >= DISPLAY_TIMEOUT {
                        oled::sleep_display(&mut display);
                        display_on = false;
                        idle_page = 0;
                        log::info!("Display slept after {}s idle", DISPLAY_TIMEOUT.as_secs());
                    }

                    // Advance held signing confirmations; restore the idle
                    // card once the last hold expires.
                    if display_on && confirm::service(&mut display) {
                        // Back to the held result, if one is waiting under it.
                        if let Some((_, added)) = &held_result {
                            added.show(&mut display);
                        } else {
                            idle_page = 0;
                            draw_idle_page(idle_page, &mut display, loaded_masters.len() as u8, &mut nvs);
                        }
                    }

                    // PRG button press (active-low GPIO 0) wakes the display.
                    // Wake on the press itself, not the release: a CH9102/CP2102
                    // bridge can pin GPIO 0 low after a web-serial flash until
                    // the cable is re-plugged, and requiring a release made the
                    // device look dead in that state. Waking on press also feels
                    // more immediate on a healthy button.
                    if button_settle_until
                        .is_some_and(|until| !buttons.a.is_low() || Instant::now() >= until)
                    {
                        button_settle_until = None;
                    }
                    if button_settle_until.is_none() && buttons.a.is_low() {
                        last_activity = Instant::now();
                        if !display_on {
                            oled::wake_display(&mut display);
                            display_on = true;
                            idle_page = 0;
                            log::info!("Display woken by button press");
                        } else if confirm::dismiss() | held_result.take().is_some() {
                            // A press while a signing confirmation or a held
                            // result is up dismisses it (both, when one is
                            // over the other: `|`, not `||`), back to the idle
                            // card. The approving press was let go before
                            // handle_frame returned, so this one is fresh.
                            idle_page = 0;
                        } else if idle_page == 2
                            && display_flip::toggle_if_held(&mut nvs, &mut display, &buttons)
                        {
                            // Turned the screen round; the device page is
                            // redrawn below, the new way up.
                        } else if launch_offline_qr_if_requested(
                            &mut display,
                            &buttons,
                            idle_page,
                        ) {
                            // The QR flow cleared the bearer image before it
                            // returned. Restore the ordinary idle identity;
                            // no secret-bearing frame is ever left behind.
                            idle_page = 0;
                        } else {
                            // Awake: a short press pages through the idle
                            // info carousel (status / network / device / notes).
                            idle_page = (idle_page + 1) % 4;
                        }
                        draw_idle_page(idle_page, &mut display, loaded_masters.len() as u8, &mut nvs);
                        let press_start = Instant::now();
                        // Drain the press, capping at 1.9 s so a long-hold that
                        // belongs to an imminent signing request is not consumed.
                        while buttons.a.is_low()
                            && press_start.elapsed() < Duration::from_millis(1900)
                        {
                            wdt::feed();
                            esp_idf_hal::delay::FreeRtos::delay_ms(20);
                        }
                    }
                }
            }
        };

        let frame_type = frame.frame_type;
        match frame_type {
            // 0x01 — add a master (host-derived) / 0x57 — self-generate on-device
            // / 0x58 — restore existing recovery words via the on-device picker
            FRAME_TYPE_PROVISION | FRAME_TYPE_GENERATE_IDENTITY | FRAME_TYPE_RESTORE_IDENTITY => {
                let provisioned = match frame.frame_type {
                    FRAME_TYPE_GENERATE_IDENTITY => {
                        provision::handle_generate(&mut usb, &frame, &mut nvs, &secp, &mut display, &buttons)
                    }
                    FRAME_TYPE_RESTORE_IDENTITY => {
                        provision::handle_restore(&mut usb, &frame, &mut nvs, &secp, &mut display, &buttons)
                    }
                    _ => provision::handle_add(&mut usb, &frame, &mut nvs, &secp, &mut display, &buttons),
                };
                // 0x01's payload carries the host-pushed seed — scrub it now
                // that the handler has copied what it needs (FW-L3).
                frame.scrub_payload();
                if let Some(master) = provisioned {
                    loaded_masters.push(master);
                }
            }

            // 0x60 — derive a named child identity on-device from an existing
            // master's tree root. No secret enters or leaves the host.
            FRAME_TYPE_DERIVE_IDENTITY => {
                if let Some(master) = provision::handle_derive(
                    &mut usb,
                    &frame,
                    &mut nvs,
                    &secp,
                    &mut display,
                    &buttons,
                    &loaded_masters,
                ) {
                    loaded_masters.push(master);
                }
            }

            // 0x59 — firmware version query (read-only, no secrets)
            FRAME_TYPE_FIRMWARE_INFO => {
                protocol::write_frame(
                    &mut usb,
                    FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
                    firmware_info_json(&nvs, None, policy_engine.bridge_authenticated).as_bytes(),
                );
            }

            // 0x5B — Sapwood-provisioned display metadata (name + avatar). Stored
            // in NVS; the signer never fetches/decodes images itself. Gated on
            // bridge auth once a bridge secret exists (FW-L1): the name/avatar on
            // the OLED is the identity card the owner approves against, so an
            // arbitrary USB host must not rewrite it; the relay twin already
            // requires operator auth. Same open-tier carve-out as the FW-M2
            // dispatch gate: with NO secret provisioned, first-run tethered
            // flows (avatar sync before pairing) rely on the cable as anchor.
            FRAME_TYPE_SET_IDENTITY_META => {
                if !policy_engine.bridge_authenticated
                    && crate::session::read_bridge_secret(&nvs).is_some()
                {
                    log::warn!("SET_IDENTITY_META rejected — bridge not authenticated");
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, b"bridge auth required");
                    continue;
                }
                let stored = identity_meta::handle_frame(&frame.payload, &loaded_masters, &mut nvs);
                let ok = stored.is_ok();
                protocol::write_frame(
                    &mut usb,
                    if ok { FRAME_TYPE_ACK } else { FRAME_TYPE_NACK },
                    stored.as_ref().err().map_or(&[][..], |reason| reason.as_bytes()),
                );
                // Refresh the single-master identity card with the new avatar.
                if ok && loaded_masters.len() == 1 {
                    let m = &loaded_masters[0];
                    let npub = encode_npub(&m.pubkey);
                    let meta = identity_meta::load(&nvs, m.slot);
                    let (name, avatar) = match &meta {
                        Some(im) => (Some(im.name.as_str()), Some((im.w, im.h, im.avatar.as_slice()))),
                        None => (None, None),
                    };
                    oled::show_npub(&mut display, name, &npub, avatar);
                }
            }

            // 0x02 — plaintext NIP-46 request (only if bridge NOT authenticated)
            FRAME_TYPE_NIP46_REQUEST => {
                if policy_engine.bridge_authenticated {
                    log::warn!("Plaintext NIP-46 rejected — bridge is authenticated; use encrypted channel");
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, &[]);
                } else if loaded_masters.is_empty() {
                    log::warn!("NIP-46 request with no masters loaded");
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, &[]);
                } else {
                    // Use the first loaded master for plaintext requests.
                    let master = &loaded_masters[0];
                    let response_json = nip46_handler::handle_request(
                        frame,
                        &master.secret,
                        &master.label,
                        master.mode,
                        master.slot,
                        &secp,
                        &mut display,
                        &buttons,
                        &mut policy_engine,
                        &mut identity_caches,
                        None,
                        &mut nvs,
                        &mut loaded_personas,
                    );
                    protocol::write_nip46_response(
                        &mut usb,
                        FRAME_TYPE_NIP46_RESPONSE,
                        response_json,
                    );
                    // Persist slots if TOFU may have added one.
                    if !loaded_masters.is_empty() {
                        policy_engine.persist_slots(&mut nvs, loaded_masters[0].slot);
                        // And any identities derived during the request, so a
                        // persona created over the plaintext cable survives
                        // reboot exactly as the encrypted and relay paths do.
                        transport::persist_fresh_identities(
                            &mut nvs,
                            &identity_caches,
                            &mut loaded_personas,
                            loaded_masters[0].slot,
                        );
                    }
                    // Leave a held signing confirmation readable — the poll
                    // loop restores the idle card when the hold expires.
                    if !confirm::active() {
                        oled::show_boot(&mut display, loaded_masters.len() as u8);
                    }
                }
            }

            // 0x04 — remove a master (button-confirmed on the device)
            FRAME_TYPE_PROVISION_REMOVE => {
                if provision::handle_remove(
                    &mut usb,
                    &frame,
                    &mut nvs,
                    &loaded_masters,
                    &mut display,
                    &buttons,
                ) {
                    // Policies, personas, identity metadata, and identity
                    // caches are all slot-indexed. Reload them from the
                    // completed journal transaction before signing again.
                    esp_idf_hal::delay::FreeRtos::delay_ms(400);
                    unsafe { esp_idf_svc::sys::esp_restart() }
                }
            }

            // 0x05 — list masters (and personas)
            FRAME_TYPE_PROVISION_LIST => {
                provision::handle_list(&mut usb, &loaded_masters, &loaded_personas, Some(&policy_engine));
            }

            // 0x10 — encrypted NIP-46 request (NIP-44 transport layer)
            FRAME_TYPE_ENCRYPTED_REQUEST => {
                if !policy_engine.bridge_authenticated {
                    log::warn!("Encrypted request rejected — bridge not authenticated");
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, &[]);
                } else {
                    transport::handle_encrypted_request(
                        &mut usb,
                        &frame,
                        &loaded_masters,
                        &mut loaded_personas,
                        &secp,
                        &mut display,
                        &buttons,
                        &mut policy_engine,
                        &mut identity_caches,
                        &mut nvs,
                        // No relay cards in this loop, but a late copy of
                        // the bundle whose cable card just closed is NACKed
                        // here too (review round 3, F3), as in the WiFi loop.
                        false,
                        &nip46_handler::is_closed_bundle_copy,
                        false,
                    );
                }
            }

            // 0x34 — SIGN_ENVELOPE (deprecated: envelope signing now happens
            // inline during handle_encrypted_request). Kept as a NACK handler
            // so stale daemon versions get an explicit rejection.
            FRAME_TYPE_SIGN_ENVELOPE => {
                log::warn!("SIGN_ENVELOPE is deprecated — envelope signing is now inline");
                protocol::write_frame(&mut usb, FRAME_TYPE_NACK, &[]);
            }

            // 0x21 — bridge authentication
            FRAME_TYPE_SESSION_AUTH => {
                session::handle_auth(
                    &mut usb,
                    &frame.payload,
                    &nvs,
                    &mut policy_engine,
                );
                // The payload is the presented bridge secret (FW-L3).
                frame.scrub_payload();
            }

            // 0x66 — screen orientation (ask, or set with bridge auth)
            FRAME_TYPE_DISPLAY_FLIP => {
                display_flip::handle_frame(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &mut display,
                    policy_engine.bridge_authenticated,
                );
            }

            // 0x2D — end the bridge session (host letting go of the port)
            FRAME_TYPE_SESSION_END => {
                session::handle_end(
                    &mut usb,
                    &frame.payload,
                    &nvs,
                    &mut policy_engine.bridge_authenticated,
                );
                frame.scrub_payload();
            }

            // 0x23 — set bridge secret
            FRAME_TYPE_SET_BRIDGE_SECRET => {
                session::handle_set_bridge_secret(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &policy_engine,
                    &mut display,
                    &buttons,
                );
                frame.scrub_payload();
            }

            // 0x72-0x75 — operator-approved moves of USB management
            FRAME_TYPE_USB_MOVE_CHALLENGE => {
                usb_move::handle_challenge(&mut usb, &mut nvs, false);
            }
            FRAME_TYPE_USB_MOVE => {
                usb_move::handle_move(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &mut policy_engine,
                    &mut display,
                    &buttons,
                    false,
                );
                // The payload carries the new bridge secret (FW-L3).
                frame.scrub_payload();
            }
            FRAME_TYPE_USB_MOVE_SETTING => {
                usb_move::handle_setting(&mut usb, &frame.payload, &mut nvs, &mut display, &buttons, false);
            }

            // 0x54 — set WiFi-standalone network config
            FRAME_TYPE_SET_NET_CONFIG => {
                net_config_store::handle_set_net_config(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &mut display,
                    &buttons,
                    true,
                );
                // The config JSON carries the WiFi password (FW-L3).
                frame.scrub_payload();
            }

            FRAME_TYPE_GET_NET_CONFIG => {
                net_config_store::handle_get_net_config(
                    &mut usb,
                    &mut nvs,
                    heartwood_common::net_config::NetworkRuntimeStatus::radio_off(),
                );
            }

            FRAME_TYPE_PATCH_NET_CONFIG => {
                net_config_store::handle_patch_net_config(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &mut display,
                    &buttons,
                );
                // A `set` password action carries the WiFi password (FW-L3).
                frame.scrub_payload();
            }

            FRAME_TYPE_SET_OPERATOR => {
                net_config_store::handle_set_operator(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &mut display,
                    &buttons,
                    false,
                );
            }

            // 0x24 — factory reset
            FRAME_TYPE_FACTORY_RESET => {
                provision::handle_factory_reset(
                    &mut usb,
                    &mut nvs,
                    &mut display,
                    &buttons,
                );
            }

            // 0x25 — set/change/clear boot PIN (encrypts/decrypts the seeds)
            FRAME_TYPE_SET_PIN => {
                // Removing the PIN while a note cannot be read would forget
                // the key it may be sealed under: refused before the card,
                // so the seeds do not change either.
                if frame.payload.is_empty() && notes::at_rest_must_stay() {
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, notes::AT_REST_MUST_STAY);
                } else if pin::handle_set_pin(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &loaded_masters,
                    &mut display,
                    &buttons,
                ) {
                    if frame.payload.is_empty() {
                        notes::disable_sealing();
                    } else {
                        notes::sync_sealed(&frame.payload);
                    }
                }
                // The payload is the PIN digits — scrub after every consumer
                // (handler, note-key rewrap) has run (FW-L3).
                frame.scrub_payload();
            }

            // 0x62 — set/clear the host-held vault key (re-wraps the seeds)
            FRAME_TYPE_VAULT_SET => {
                // As SET_PIN above. An unauthenticated bridge still hears
                // "bridge auth required" first, from the handler.
                if frame.payload.is_empty()
                    && policy_engine.bridge_authenticated
                    && notes::at_rest_must_stay()
                {
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, notes::AT_REST_MUST_STAY);
                } else if pin::handle_vault_set(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &loaded_masters,
                    policy_engine.bridge_authenticated,
                    &mut display,
                    &buttons,
                ) {
                    if frame.payload.is_empty() {
                        notes::disable_sealing();
                    } else {
                        notes::sync_sealed(&frame.payload);
                    }
                }
                // The payload is the vault key (FW-L3).
                frame.scrub_payload();
            }

            // 0x64 — phones that can unlock this board (enrol / list / revoke)
            // PHONE ADDED is held (held_result) until a fresh press. The
            // approving press does not dismiss it: handle_frame waits for it
            // to be released before it returns.
            FRAME_TYPE_PHONE_UNLOCK_CMD => {
                let screen = phone_unlock_cmd::handle_frame(
                    &mut usb,
                    &frame.payload,
                    &mut nvs,
                    &loaded_masters,
                    policy_engine.bridge_authenticated,
                    &mut display,
                    &buttons,
                );
                match screen {
                    // Refused before its card, or not an enrolment: a held
                    // result stays.
                    phone_unlock_cmd::Screen::Untouched => {}
                    // A new card went up and added nothing: an older PHONE
                    // ADDED drawn again after it would read as this phone
                    // having been added, so it goes, once "Expired" or
                    // "Cancelled" has been on screen a moment.
                    phone_unlock_cmd::Screen::NothingAdded => {
                        held_result = None;
                        awaiting_at = Some(Instant::now() + Duration::from_secs(3));
                    }
                    phone_unlock_cmd::Screen::Added(added) => held_result = Some((Instant::now(), added)),
                }
            }

            // 0x63 — vault unlock in the main loop is a no-op (the device is
            // already unlocked to be here); NACK so host bugs are visible.
            FRAME_TYPE_VAULT_UNLOCK => {
                log::warn!("VAULT_UNLOCK received while already unlocked");
                protocol::write_frame(&mut usb, FRAME_TYPE_NACK, b"already unlocked");
            }

            // 0x70 — bearer-note locker command (lnurl-vault JSON protocol;
            // gated commands run the shared approval loop). The locked USB
            // loop never reaches here, so a locked device NACKs these
            // frames — fail closed, per the goal doc.
            FRAME_TYPE_NOTE_CMD => {
                notes::handle_note_cmd_frame(&mut usb, &frame.payload, &mut display, &buttons);
                // Import-style commands carry bearer-note secrets (FW-L3).
                frame.scrub_payload();
            }

            // 0x40 -- create a connection slot
            FRAME_TYPE_CONNSLOT_CREATE => {
                connslot::handle_create(&mut usb, &frame, &mut policy_engine, &loaded_masters, &mut nvs);
            }

            // 0x42 -- list connection slots (secrets redacted)
            FRAME_TYPE_CONNSLOT_LIST => {
                connslot::handle_list(&mut usb, &frame, &mut policy_engine);
            }

            // 0x44 -- update a connection slot (requires button confirmation)
            FRAME_TYPE_CONNSLOT_UPDATE => {
                connslot::handle_update(&mut usb, &frame, &mut policy_engine, &mut nvs, &mut display, &buttons);
            }

            // 0x46 -- revoke a connection slot
            FRAME_TYPE_CONNSLOT_REVOKE => {
                connslot::handle_revoke(&mut usb, &frame, &mut policy_engine, &mut nvs);
            }

            // 0x48 -- get bunker URI for a connection slot
            FRAME_TYPE_CONNSLOT_URI => {
                connslot::handle_uri(&mut usb, &frame, &mut policy_engine, &loaded_masters);
            }

            // 0x50 -- backup export (dump all slots + bridge secret)
            FRAME_TYPE_BACKUP_EXPORT_REQUEST => {
                if !policy_engine.bridge_authenticated {
                    log::warn!("Backup export rejected -- bridge not authenticated");
                    protocol::write_frame(
                        &mut usb,
                        FRAME_TYPE_NACK,
                        heartwood_common::backup::BACKUP_NACK_AUTH,
                    );
                    continue;
                }
                backup::handle_export(
                    &mut usb,
                    &frame.payload,
                    &loaded_masters,
                    &loaded_personas,
                    &policy_engine,
                    &nvs,
                    &mut display,
                    &buttons,
                    &mut backup_sessions,
                );
            }

            // 0x69 -- the next chunk of a streamed export
            FRAME_TYPE_BACKUP_CHUNK_REQUEST => {
                if !policy_engine.bridge_authenticated {
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
                    continue;
                }
                backup::handle_chunk_request(
                    &mut usb,
                    &frame.payload,
                    &loaded_masters,
                    &loaded_personas,
                    &policy_engine,
                    &nvs,
                    &mut display,
                    &mut backup_sessions,
                    true,
                );
            }

            // 0x6B / 0x6D -- declare and send a streamed import: staged in
            // RAM, nothing written, no card
            FRAME_TYPE_BACKUP_IMPORT_BEGIN => {
                if !policy_engine.bridge_authenticated {
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
                    continue;
                }
                backup::handle_import_begin(&mut usb, &frame.payload, &mut backup_sessions);
            }
            FRAME_TYPE_BACKUP_IMPORT_CHUNK => {
                if !policy_engine.bridge_authenticated {
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
                } else {
                    backup::handle_import_chunk(&mut usb, &frame.payload, &mut backup_sessions);
                }
                // Slot secrets and the bridge secret (FW-L3).
                frame.scrub_payload();
            }

            // 0x6E -- commit a streamed import: the RESTORE card and apply
            FRAME_TYPE_BACKUP_IMPORT_COMMIT => {
                if !policy_engine.bridge_authenticated {
                    protocol::write_frame(&mut usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
                    continue;
                }
                backup::handle_import_commit(
                    &mut usb,
                    &frame.payload,
                    &loaded_masters,
                    &mut loaded_personas,
                    &mut policy_engine,
                    &mut nvs,
                    &mut display,
                    &buttons,
                    &mut backup_sessions,
                );
            }

            // 0x52 -- backup import (restore slots + bridge secret). Gated on
            // bridge auth exactly like export (FW-H2): installing authority
            // must require the same session that can read it.
            FRAME_TYPE_BACKUP_IMPORT_REQUEST => {
                if !policy_engine.bridge_authenticated {
                    log::warn!("Backup import rejected -- bridge not authenticated");
                    protocol::write_frame(
                        &mut usb,
                        FRAME_TYPE_NACK,
                        heartwood_common::backup::BACKUP_NACK_AUTH,
                    );
                } else {
                    backup::handle_import(
                        &mut usb,
                        &frame.payload,
                        &loaded_masters,
                        &mut loaded_personas,
                        &mut policy_engine,
                        &mut nvs,
                        &mut display,
                        &buttons,
                    );
                }
                // The payload carries slot secrets and the bridge secret —
                // scrub on every outcome (FW-L3).
                frame.scrub_payload();
            }

            // 0x30 -- OTA begin (sends size + expected SHA-256, triggers approval)
            FRAME_TYPE_OTA_BEGIN => {
                ota::handle_ota_begin(
                    &mut usb,
                    &frame.payload,
                    &mut display,
                    &buttons,
                    &mut ota_session,
                );
            }

            // 0x31 — OTA chunk (offset + data)
            FRAME_TYPE_OTA_CHUNK => {
                ota::handle_ota_chunk(
                    &mut usb,
                    &frame.payload,
                    &mut display,
                    &mut ota_session,
                );
            }

            // 0x32 — OTA finish (verify hash, reboot)
            FRAME_TYPE_OTA_FINISH => {
                ota::handle_ota_finish(
                    &mut usb,
                    &mut display,
                    &mut ota_session,
                );
            }

            // 0x55 — scan nearby WiFi APs (setup aid). Radio-off tier: the radio
            // is brought up only for this scan and powered straight back down, no
            // connection is made, and nothing inbound is served — remote attack
            // surface stays zero. A physical, cabled request only.
            FRAME_TYPE_WIFI_SCAN_REQUEST => {
                if scan_sysloop.is_none() {
                    scan_sysloop = EspSystemEventLoop::take().ok();
                }
                match &scan_sysloop {
                    Some(sl) => wifi_scan::respond_on_demand(&mut usb, sl),
                    None => {
                        log::error!("wifi scan: system event loop unavailable");
                        protocol::write_frame(&mut usb, FRAME_TYPE_NACK, &[]);
                    }
                }
            }

            // Unknown frame — NACK
            _ => {
                log::warn!("Unknown frame type: 0x{:02x}", frame.frame_type);
                protocol::write_frame(&mut usb, FRAME_TYPE_NACK, &[]);
            }
        }

        if buttons.a.is_low() {
            button_settle_until = Some(Instant::now() + Duration::from_secs(10));
        }

        // Reset activity timestamp after every handler returns.  This is
        // especially important after sign_event, which can hold the button
        // loop for up to 30 seconds -- without this reset the display would
        // sleep immediately after the user finishes approving a request.
        last_activity = Instant::now();

        // Return to the idle screen after non-OTA requests so the OLED doesn't
        // stay stuck on "SIGNED" or other transient confirmation screens.
        // Skip for OTA frames -- the OTA handler manages its own progress display,
        // and redrawing between chunks slows the transfer and generates log noise.
        if !matches!(frame_type,
            FRAME_TYPE_OTA_BEGIN | FRAME_TYPE_OTA_CHUNK | FRAME_TYPE_OTA_FINISH
        ) {
            // A held PHONE ADDED comes back after anything that drew over
            // it, unless a signing confirmation is being held (its end
            // brings the result back, in the poll loop above).
            match &held_result {
                Some((_, added)) if !confirm::active() => added.show(&mut display),
                Some(_) => {}
                // An enrol card's outcome is left up a moment (awaiting_at).
                None if awaiting_at.is_some() && frame_type == FRAME_TYPE_PHONE_UNLOCK_CMD => {}
                None => {
                    awaiting_at = None;
                    oled::show_awaiting(&mut display);
                }
            }
        }
    }
}

/// The V3's fixed 2 MiB OTA slot has no room for the QR encoder. Keep that
/// legacy board flashable while offering physical bearer handover on V4 and
/// the colour-panel builds that have enough application budget.
fn launch_offline_qr_if_requested(
    display: &mut oled::Display<'_>,
    buttons: &button::Buttons<'_>,
    idle_page: u8,
) -> bool {
    #[cfg(feature = "heltec-v3")]
    {
        let _ = (display, buttons, idle_page);
        false
    }
    #[cfg(not(feature = "heltec-v3"))]
    {
        idle_page == 3 && offline_qr::launch_if_requested(display, buttons)
    }
}
