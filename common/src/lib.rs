// no_std for bare-metal consumers (the ESP8266 firmware); std under `cfg(test)`
// so the crate's own host tests still link the test harness. `alloc` is always
// available — modules pull Vec/String/etc. from it.
#![cfg_attr(not(test), no_std)]

extern crate alloc;
// The `std` feature adds helpers that need serde_json's writer API (std-only);
// the crate stays no_std otherwise. Tests are std already.
#[cfg(all(feature = "std", not(test)))]
extern crate std;

/// When a cable approval card starts listening to the A button.
pub mod button_arm;
/// CRC-32 for serial frames and checksummed records, with a 64-byte table.
pub mod crc32;
pub mod deadline;
pub mod derive;
pub mod encoding;
pub mod entropy;
pub mod frame;
pub mod hex;
pub mod http_date;
pub mod kinds;
pub mod ota_target;
/// The tasks whose unused stack get_status reports, and their wire keys.
pub mod task_stacks;
pub mod types;
pub mod validate;

#[cfg(feature = "nip46")]
pub mod backup;

/// A backup as a stream of whole records over USB (frames 0x68 to 0x6E).
#[cfg(feature = "nip46")]
pub mod backup_stream;

#[cfg(feature = "nip46")]
pub mod nip46;

/// What a request will cost to parse, before anything parses it.
#[cfg(feature = "nip46")]
pub mod request_cost;

#[cfg(feature = "nip44")]
pub mod nip44;

/// Canonical, encrypted-device-only rendezvous provisioning payloads. This is
/// deliberately available only alongside NIP-44: the scalar-bearing record
/// must never be emitted except as the plaintext immediately handed to that
/// encryption primitive.
#[cfg(feature = "nip44")]
pub mod rendezvous_provision;

#[cfg(all(feature = "nip46", feature = "nip44"))]
pub mod nip59;

#[cfg(feature = "nip46")]
pub mod escalate;

#[cfg(feature = "nip04")]
pub mod nip04;

#[cfg(feature = "nip46")]
pub mod policy;

/// A pairing's method list as a mask plus rare extras (`ConnectSlot`).
#[cfg(feature = "nip46")]
pub mod method_set;

// G4 foundation only; not connected to the firmware's active policy engine.
#[cfg(feature = "nip46")]
pub mod client_grants;

#[cfg(feature = "nip46")]
pub mod slot_codec;

/// The compact binary form of a master's pairing table on flash.
#[cfg(feature = "nip46")]
pub mod pairing_record;

/// Heartwood one-hold pairing: the owner mark, the setup hold's params,
/// card and words, and Rule V / Rule D (signet-plans 2026-10-17 spec).
#[cfg(feature = "nip46")]
pub mod owner_pairing;

/// Site links made by the Heartwood, with a hold: the gate, the ceiling,
/// the LINK card text and the RAM inherit and cooldown state.
#[cfg(feature = "nip46")]
pub mod site_link;

pub mod net_config;

pub mod mgmt;

/// Masked client WebSocket frames streamed through a small buffer.
#[cfg(any(test, feature = "std"))]
pub mod ws_frame;

pub mod ws_inbound;

/// Crash cause and location recorded beside the firmware's breadcrumb.
pub mod crash_record;

pub mod persistent_state;

/// NVS entry budget: room for an in-place replace, the per-key erase-first
/// fallback policy, and the gate on writes that grow the store.
pub mod nvs_budget;

/// Zeroing, in place, the NVS entries ESP-IDF has deleted but not yet erased.
pub mod nvs_scrub;

/// Identity pictures: pixel formats and the one-byte-a-pixel stored form.
pub mod identity_avatar;

pub mod persona_pack;

/// NVS entry arithmetic for a blob write (ESP-IDF's multi-page blob layout).
pub mod nvs_room;

pub mod reply_clock;

pub mod approval_queue;

pub mod held_reply;

/// The relay loop's delivery self-check: each live session must have its own
/// probe delivered back, or it is redialled.
pub mod delivery_probe;

/// Relays that refused the client (rate-limited, banned) are left alone for a
/// while rather than redialled.
pub mod relay_cooldown;

/// Getting back to the first configured relay after the rotation moved off it.
pub mod home_relay;

/// Pinned relays (joined at nostrconnect pairing): which survive a prune.
pub mod relay_pins;

/// NIP-42 sign-in for the relay loop: the fixed kind-22242 shape, the relay's
/// AUTH/OK/CLOSED frames, and when to re-send a subscription or back off.
#[cfg(feature = "nip46")]
pub mod relay_auth;

pub mod wrap_ledger;

pub mod rendezvous_receipts;

pub mod trust;

pub mod note_store;

#[cfg(feature = "nip46")]
pub mod note_wrap;

#[cfg(feature = "nip46")]
pub mod note_cmd;

pub mod note_fmt;

#[cfg(feature = "mnemonic")]
pub mod mnemonic;

/// LUD-25 seed-recoverable note secrets. See the module docs for why this is a
/// separate tree from `derive`'s: different purpose, different shape, and the
/// only path on this device with an unhardened level in it.
#[cfg(feature = "cash")]
pub mod cash;

/// Which mints this device can derive notes for, and how far up each ladder
/// it has walked. The state behind [`cash`]'s arithmetic.
#[cfg(feature = "cash")]
pub mod cash_store;

/// LUD-25 Part 2: notes paid to this device's own keys, which it derives
/// from the identity that owns the lightning address.
#[cfg(feature = "cash")]
pub mod cash_key;

#[cfg(feature = "ota-sign")]
pub mod ota_sign;

/// Per-device cable identity challenge/response. It identifies a board to a
/// host by a key that is independent of every signer/master identity.
#[cfg(feature = "device-identity")]
pub mod device_identity;

/// PBKDF2-HMAC-SHA256 over a swappable SHA-256 compression function, so a
/// board with a SHA accelerator can run the sealed-seed KDF on the peripheral
/// while every other build keeps the pure-Rust path.
#[cfg(feature = "seed-encrypt")]
pub mod kdf;

#[cfg(feature = "seed-encrypt")]
pub mod seed_cipher;

#[cfg(feature = "seed-encrypt")]
pub mod note_seal;

/// The data key and its unlockers (PIN or vault key, and enrolled phones):
/// phone unlock, phase 1.
#[cfg(feature = "seed-encrypt")]
pub mod data_key;

/// The at-rest mode and unlock-phone count reported in FIRMWARE_INFO and
/// get_status, derived from `data_key`'s durable state.
#[cfg(feature = "seed-encrypt")]
pub mod at_rest_status;

/// Phone unlock on the wire: per-phone lock announcements, deliveries and the
/// phone's prompt rule.
#[cfg(all(feature = "seed-encrypt", feature = "nip44", feature = "nip46"))]
pub mod phone_unlock;
/// spoken-token's en-v1 word list, for phone unlock's request code.
pub mod spoken_words;
pub mod usb_move;

/// Phone unlock across a relay change: the record of what the phones were
/// told, and when and where a board tells them again.
#[cfg(all(feature = "seed-encrypt", feature = "nip44", feature = "nip46"))]
pub mod phone_relays;

#[cfg(feature = "mnemonic")]
pub mod restore;

#[cfg(feature = "mnemonic")]
pub mod recovery_words;

// Golden bytes for every serialised form of a pairing table and the policy
// decisions over it, pinned across the in-RAM layout change.
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
mod pairing_golden_host_tests;

// Compile the real firmware policy against fault-injected storage in host CI.
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
extern crate self as esp_idf_svc;
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
extern crate self as heartwood_common;
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
mod firmware_policy_host_tests;
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
pub use firmware_policy_host_tests::nvs;
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
pub use firmware_policy_host_tests::personas;

// The NIP-46 handler's pure pre-dispatch gates (firmware/src/nip46_gates.rs):
// the handler's own test module builds only for the device target, so these
// run here instead.
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
#[path = "../../firmware/src/nip46_gates.rs"]
mod firmware_nip46_gates;

// Exercise the firmware's WiFi retry ordering with a fault-injected radio.
#[cfg(test)]
#[path = "../../firmware/src/wifi_retry.rs"]
mod firmware_wifi_retry;

// The allocation prerequisite uses the real firmware identity, custody and
// storage checks; only ESP NVS I/O is fault injected by the existing mock.
#[cfg(all(test, feature = "nip46", feature = "nip44", feature = "seed-encrypt"))]
#[path = "../../firmware/src/master_identity.rs"]
mod master_identity;
#[cfg(all(test, feature = "nip46", feature = "nip44", feature = "seed-encrypt"))]
#[path = "../../firmware/src/held_data_key.rs"]
mod held_data_key;
#[cfg(all(test, feature = "nip46", feature = "nip44", feature = "seed-encrypt"))]
#[path = "../../firmware/src/allocation_root.rs"]
mod allocation_root;

#[cfg(all(test, feature = "nip46", feature = "nip44", feature = "seed-encrypt"))]
mod allocation_nvs_host_sys;
#[cfg(all(test, feature = "nip46", feature = "nip44", feature = "seed-encrypt"))]
mod allocation_partition_host_sys;

// Execute the actual destructive wipe adapter; only raw partition I/O is mocked.
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
mod persistent_wipe_host_sys;
#[cfg(all(test, feature = "nip46", feature = "nip44"))]
#[path = "../../firmware/src/persistent_wipe.rs"]
mod firmware_persistent_wipe;
