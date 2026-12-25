// firmware/src/relay.rs
//
//! WiFi-standalone relay transport (Plan 2). A hand-rolled minimal Nostr
//! WebSocket client over `EspTls`: the device connects **out** to its
//! configured relay (`wss://`), subscribes for the NIP-46 requests addressed to
//! its master pubkey(s), signs responses on-device, and publishes them back.
//! No inbound listener (no Tor, no open port).
//! See heartwood/docs/2026-06-19-relay-mediated-management.md
//!
//! The signing pipeline mirrors `transport::handle_encrypted_request` (the
//! USB-bridged path) exactly — NIP-44 decrypt → `nip46_handler::handle_request`
//! → re-encrypt → build + sign a kind:24133 envelope — but here the device also
//! does the parts the Pi bridge used to do: it subscribes, parses the inbound
//! EVENT, and publishes the response itself.
//!
//! Per-identity routing (parity with the USB path): the NIP-46 subscription is
//! `#p`-tagged to every served identity — each master AND every derived persona —
//! and an inbound request is routed by its `p` tag to the addressed identity. A
//! persona re-derives its signing key from the owning master and uses that key
//! for BOTH the NIP-44 transport and the envelope signature, so one connection ==
//! one identity, exactly as the software sidecar's `#p` routing does. Management
//! (kind 24134) stays master-only — the master pubkey is the v1 management
//! address; personas are signing-only.
//!
//! Increments 1–3 (done): wifi up → TLS → RFC-6455 handshake → subscribe by
//! served identity (master + personas) → on EVENT, decrypt/sign/publish → answer pings.
//!
//! Connection hardening: the read loop must never block forever on a silently
//! dead socket (else published requests are lost while we sit in `read`). Three
//! layers guard against that: (1) **TCP keepalive** tears down a dead peer/NAT
//! mapping (~25s) so a blocking read errors → reconnect; its ACKs are automatic
//! so it also survives the up-to-30s button wait. (2) A **recv timeout**
//! (`SO_RCVTIMEO`) makes the read loop wake periodically without busy-spinning.
//! (3) A **WS ping** every ~20s plus a silence deadline detects relay-level
//! death (TCP fine but no events flowing) and forces a reconnect.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use esp_idf_hal::delay::FreeRtos;
use esp_idf_hal::modem::Modem;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::nvs::{EspNvs, NvsDefault};
use crate::nvs::ReplaceBlob;
use esp_idf_svc::tls::{Config as TlsConfig, EspTls, InternalSocket, KeepAliveConfig};
use esp_idf_svc::wifi::{
    AuthMethod, BlockingWifi, ClientConfiguration, Configuration as WifiConfig, EspWifi,
    PmfConfiguration, WifiEvent,
};
use secp256k1::{Keypair, Secp256k1, SignOnly};
use zeroize::Zeroize;

use heartwood_common::deadline::{
    deadline_io_action, retryable_tls_io_code, DeadlineIoAction, NonblockingIoEvent,
};
use heartwood_common::delivery_probe::{
    self, MissAction, SelfCheckLedger, SessionProbe, Suppress, Tick,
};
use heartwood_common::hex::{hex_decode, hex_encode};
use heartwood_common::mgmt;
use heartwood_common::home_relay::{HomeAction, HomeReturn, HomeState};
use heartwood_common::relay_auth::{self, RelayAuth};
use heartwood_common::relay_cooldown::{self, RelayCooldowns};
use heartwood_common::relay_pins;
use heartwood_common::net_config::{
    apply_remote_net_config_patch, network_activation_source_allowed,
    network_commit_source_allowed, NetConfig, NetworkConfigTransactionParams, NetworkRuntimeError,
    NetworkRuntimeStage, NetworkRuntimeStatus, NetworkTrialPhase, StageNetworkConfigParams,
    WifiFailureReason,
};
use heartwood_common::data_key::PhoneSet;
use heartwood_common::nip44;
use heartwood_common::phone_relays;
use heartwood_common::phone_unlock::{self, LockContext};
use heartwood_common::nip46::{self, SignedEvent, UnsignedEvent};
use heartwood_common::policy::{validate_exact_slot_policy, ExactSlotPolicy};
use heartwood_common::types::{
    FRAME_TYPE_ACK, FRAME_TYPE_BACKUP_CHUNK_REQUEST, FRAME_TYPE_BACKUP_EXPORT_REQUEST,
    FRAME_TYPE_BACKUP_IMPORT_BEGIN, FRAME_TYPE_BACKUP_IMPORT_CHUNK, FRAME_TYPE_BACKUP_IMPORT_COMMIT,
    FRAME_TYPE_BACKUP_IMPORT_REQUEST,
    FRAME_TYPE_CONNSLOT_CREATE, FRAME_TYPE_CONNSLOT_LIST, FRAME_TYPE_CONNSLOT_REVOKE,
    FRAME_TYPE_CONNSLOT_UPDATE, FRAME_TYPE_CONNSLOT_URI, FRAME_TYPE_ENCRYPTED_REQUEST,
    FRAME_TYPE_FACTORY_RESET, FRAME_TYPE_FIRMWARE_INFO, FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
    FRAME_TYPE_NOTE_CMD,
    FRAME_TYPE_GENERATE_IDENTITY, FRAME_TYPE_GET_NET_CONFIG, FRAME_TYPE_NACK,
    FRAME_TYPE_NIP46_REQUEST, FRAME_TYPE_NIP46_RESPONSE, FRAME_TYPE_OTA_BEGIN,
    FRAME_TYPE_OTA_CHUNK, FRAME_TYPE_OTA_FINISH, FRAME_TYPE_PATCH_NET_CONFIG, FRAME_TYPE_PROVISION,
    FRAME_TYPE_DERIVE_IDENTITY,
    FRAME_TYPE_PROVISION_LIST, FRAME_TYPE_PROVISION_REMOVE, FRAME_TYPE_RESTORE_IDENTITY,
    FRAME_TYPE_SESSION_AUTH, FRAME_TYPE_SESSION_ACK, FRAME_TYPE_SESSION_END, FRAME_TYPE_DISPLAY_FLIP,
    FRAME_TYPE_SET_BRIDGE_SECRET, FRAME_TYPE_SET_IDENTITY_META,
    FRAME_TYPE_USB_MOVE, FRAME_TYPE_USB_MOVE_CHALLENGE, FRAME_TYPE_USB_MOVE_SETTING,
    FRAME_TYPE_SET_NET_CONFIG, FRAME_TYPE_SET_OPERATOR, FRAME_TYPE_SET_PIN,
    FRAME_TYPE_PIN_UNLOCK, FRAME_TYPE_VAULT_SET, FRAME_TYPE_VAULT_UNLOCK, FRAME_TYPE_PHONE_UNLOCK_CMD,
    FRAME_TYPE_SIGN_ENVELOPE, FRAME_TYPE_WIFI_SCAN_REQUEST,
};

use crate::identity_cache::IdentityCache;
use crate::masters::{self, LoadedMaster};
use crate::oled::{Display, NetworkDisplayState};
use crate::policy::PolicyEngine;
use crate::serial::SerialPort;
use crate::sign;

type Tls = EspTls<InternalSocket>;

pub(crate) mod site_link;

const TLS_PORT: u16 = 443;
/// One wall-clock budget for the complete HTTP Upgrade request and response.
/// `TlsConfig::timeout_ms` covers `connect`; this separate deadline prevents a
/// peer from extending the upgrade forever with partial writes or trickled reads.
const WS_UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);
/// NIP-46 request/response event kind (also the inline envelope kind).
const NIP46_KIND: u64 = 24133;
const GIFT_WRAP_KIND: u64 = heartwood_common::nip59::GIFT_WRAP_KIND;
/// Relay-management event kind (distinct permission boundary from NIP-46).
/// Requests are authenticated to the baked operator key (`op_mgmt`).
const MGMT_KIND: u64 = 24134;
/// Bound on the RAM-only management duplicate-delivery set.
const SEEN_MAX: usize = 64;
/// NVS-persisted device challenge consumed by every relay-management mutation.
/// Rotation is persisted before dispatch, so an old captured ciphertext can
/// never become current again after request-id eviction or reboot.
/// Initial capacity of the inbound byte-accumulation buffer.
const READ_BUF: usize = 8192;
/// Largest single inbound WS frame we'll accept; bigger ⇒ drop + reconnect.
/// Sized for the biggest legitimate message: a `set_identity_meta` mgmt event
/// carrying a 64x64 Rgb565 avatar (8KB raw → ~11KB base64 inside the NIP-44
/// ciphertext → ~17KB event JSON), with headroom.
const MAX_WS_FRAME: usize = 32768;
/// `SO_RCVTIMEO` for the read loop — how long a `read` blocks before returning
/// "no data yet" so the loop can ping / check the silence deadline.
const RECV_TIMEOUT_MS: i64 = 1000;
/// `SO_SNDTIMEO` for session sockets. A peer that stops ACKing (stalled relay,
/// dead NAT path) leaves data queued unACKed, so TCP keepalive never fires and
/// `write_all` blocks inside lwIP's retransmission backoff — for MINUTES — the
/// moment anything publishes. That froze the whole single-threaded loop: every
/// client saw timeouts, the log showed nothing (the loop was inside `send`),
/// and replies flushed in a late burst when the peer recovered. With a send
/// timeout the write errors instead, the one session is dropped mid-record
/// (mandatory after a partial TLS write) and the primary re-dials ~3s later,
/// so a stalled relay costs ~11s on one socket instead of a global freeze.
const SEND_TIMEOUT_MS: i64 = 8_000;
/// Send a WebSocket ping after this much inactivity (relay-level keepalive).
const PING_INTERVAL: Duration = Duration::from_secs(20);
/// Reconnect if nothing at all (data or pong) arrives for this long.
const SILENCE_LIMIT: Duration = Duration::from_secs(50);
/// A RECEIVE card that lapsed is offered again this much later, and keeps
/// being offered until the owner holds or declines: a note that landed while
/// nobody was watching must not need a power cycle to come back, and must
/// not take the screen every 30 s either.
const LAPSED_WRAP_RETRY: Duration = Duration::from_secs(10 * 60);
/// Lapsed wraps tracked for that retry. Past this, the oldest is released
/// to the next catch-up early rather than forgotten.
const LAPSED_WRAP_MAX: usize = 8;

/// A catch-up that comes back with a full page may be hiding older wraps
/// behind it (#89): the relay hands back the newest CATCH_UP_LIMIT, and a
/// flood, or simply a long life, pushes an undecided wrap past them. Page
/// down with `until` this many times before giving up for this pass.
const CATCH_UP_MAX_PAGES: u8 = 4;
/// The side subscription the pages arrive on, closed after each page.
const CATCH_UP_PAGE_SUB: &str = "wrappage";

/// A catch-up in progress: what the current page has delivered so far.
struct CatchUp {
    delivered: u32,
    /// Oldest `created_at` seen across every page of this pass; the next
    /// page asks for strictly older.
    oldest: u64,
    pages: u8,
}

/// Re-send the `REQ` this often so a silently-dropped subscription self-heals.
/// Some relays close a subscription (or stop delivering to it) while keeping the
/// WS connection alive, so the connection never looks dead — periodic re-REQ
/// (same sub id, idempotent overwrite) re-establishes delivery either way.
///
/// Two minutes, not the 40 s it was: every re-REQ is a request a relay counts
/// against its limits, and the delivery self-check (`delivery_probe`) now
/// catches a session that has stopped delivering whatever the cause. On a
/// relay where the self-check went inert (one that does not echo a probe to
/// its publisher) this is still the only self-heal, and a silent drop there
/// now lasts up to two minutes rather than 40 s.
const RESUB_INTERVAL: Duration = Duration::from_secs(120);
/// Blank the OLED after this much inactivity to prevent burn-in on a 24/7 shelf
/// device. The wifi-standalone relay loop otherwise leaves a static npub on the
/// panel forever. Mirrors the USB frame loop's DISPLAY_TIMEOUT. A request or a
/// PRG press wakes it again.
const DISPLAY_TIMEOUT: Duration = Duration::from_secs(30);
/// Recent NIP-46 activity exposed to Sapwood over authenticated management.
/// Entries are summaries only: no secrets, no encrypted payloads or plaintexts.
const SIGN_AUDIT_MAX: usize = 32;
/// How many of the stored audit entries the polled get_status response carries.
/// The full ring is kept in RAM; but a status response that serialised all 32 —
/// each re-encrypted, padded and base64'd for transport — is the largest, most
/// allocation-heavy relay response on a no-PSRAM heap, and get_status is polled
/// every few seconds. Reporting only the most recent window keeps the routine
/// poll small enough to clear the transport heap guard, so the request log stays
/// visible under the fragmentation that would otherwise force it dropped whole.
const SIGN_AUDIT_REPORT_MAX: usize = 16;
/// Ceiling on simultaneous relay sessions: the primary (rotating over the
/// configured set) plus pinned relays joined at nostrconnect pairing. Each
/// mbedTLS session costs ~40-50KB of heap; PSRAM is off and one build profile
/// must hold on the weakest board, so two is the safe ceiling.
const MAX_SESSIONS: usize = 2;
/// Backoff between reconnect attempts for the primary session (as before).
const PRIMARY_BACKOFF: Duration = Duration::from_secs(3);
/// When every configured relay has refused us and is cooling, the primary
/// still dials (the soonest to end), but no more often than this.
const COOLED_DIAL_SPACING: Duration = Duration::from_secs(60);
/// Base backoff for pinned relays — slower than the primary, and doubling per
/// consecutive failure up to PINNED_BACKOFF_MAX: each failed dial blocks the
/// loop for up to the 10s TLS timeout, so a dead client relay must decay to a
/// rare probe rather than a 40% duty-cycle drain.
const PINNED_BACKOFF: Duration = Duration::from_secs(15);
/// Ceiling for the pinned-relay exponential backoff (10 minutes).
const PINNED_BACKOFF_MAX: Duration = Duration::from_secs(600);
/// Minimum free heap before dialling a second relay session. A fresh mbedTLS
/// session costs ~40-50KB and an allocation failure deep inside the TLS or
/// WiFi stack can abort the chip rather than error — observed as a reset on
/// the no-PSRAM T-Display when pairing dialled mid-session (2026-07-08).
const DIAL_MIN_FREE_HEAP: u32 = 70_000;
/// Minimum largest contiguous free block before dialling: mbedTLS wants a
/// 16KB record buffer in one piece, so total-free alone is not enough on a
/// fragmented heap.
const DIAL_MIN_LARGEST_BLOCK: usize = 24_000;
/// The heap a SECOND configured relay may be dialled on (#92). Stricter than
/// the pinned guard: a pinned relay is one a client needs, the secondary is
/// redundancy, so it only takes memory the board can comfortably spare. On a
/// board that never has this much (the no-PSRAM T-Display) it never dials.
const SECONDARY_MIN_FREE_HEAP: u32 = 120_000;
const SECONDARY_MIN_LARGEST_BLOCK: usize = 48_000;
/// Close the secondary when the largest free block falls below this, so a
/// response, a signature or a note never has to compete with redundancy.
const SECONDARY_SHED_BLOCK: usize = 32_000;
/// Relay-health watchdog: restart the signer when WiFi is up and relays are
/// configured, yet no session has been simultaneously live and publishable
/// for this long. A fragmented no-PSRAM heap can reach a state where every
/// TLS dial or response publish is refused — the guards here deliberately
/// degrade instead of crashing, so nothing panics, nothing self-resets, and
/// the owner sees a signer that answers nothing until power-cycled. A
/// controlled restart with attribution beats an indefinitely deaf signer.
/// Longer than any outage the loop rides out itself (relay failover ~13s per
/// candidate; WiFi-down and no-relay-config states reset the timer so USB
/// recovery is never interrupted), and equal to NETWORK_TRIAL_TIMEOUT — but
/// trials are excluded outright: their own deadline owns recovery until the
/// candidate config commits or rolls back.
const RELAY_HEALTH_RESTART_AFTER: Duration = Duration::from_secs(5 * 60);
/// A live session only counts as healthy while the largest contiguous free
/// block clears response_transportable's floor — below it every reply
/// degrades to an error, which is deafness with extra steps.
const RELAY_HEALTH_MIN_BLOCK: usize = 16_384;
/// Cadence of the heap telemetry line. The decay curve of the largest free
/// block against sign/mgmt traffic is exactly the evidence needed to pin
/// field fragmentation reports, and one line a minute costs nothing.
const RELAY_HEAP_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Whether the free heap can safely transport a response of `len` bytes.
///
/// Owned encryption pads and encrypts the plaintext in its own allocation and
/// base64-encodes it into one output-sized allocation beside it; the
/// WebSocket writer then streams the event through a 512-byte buffer
/// (`ws_send_framed`) rather than copying it into a whole frame. Require
/// one contiguous block large enough for the exact NIP-44 output plus envelope
/// overhead, and enough total free heap for that allocation plus runtime
/// working room. A genuinely starved or fragmented heap still degrades to a
/// clean error instead of aborting the allocator.
pub(crate) fn response_transportable(len: usize) -> bool {
    const ENVELOPE_OVERHEAD: usize = 1_024;
    const WORKING_MARGIN: usize = 16_384;

    let Some(encoded_len) = nip44::encoded_len(len) else {
        return false;
    };
    let largest_need = encoded_len
        .saturating_add(ENVELOPE_OVERHEAD)
        .max(16_384);
    let total_need = encoded_len.saturating_add(WORKING_MARGIN);
    let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() } as usize;
    let largest = unsafe {
        esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
    };
    free >= total_need && largest >= largest_need
}

/// NVS key the pinned-relay list is persisted under (JSON array).
const PINNED_NVS_KEY: &str = "pinned_rly";
/// A candidate that reconnects but is never committed rolls back automatically.
const NETWORK_TRIAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Management responses are published synchronously; retain a little extra
/// flush time before an activated/aborted trial restarts the device.
const NETWORK_RESTART_DELAY: Duration = Duration::from_secs(2);

struct SignAuditEntry {
    seq: u64,
    method: String,
    label: String,
    client: String,
    kind: Option<u64>,
    preview: String,
    outcome: String,
}

struct SignAuditDraft {
    method: String,
    label: String,
    client: String,
    kind: Option<u64>,
    preview: String,
    success_outcome: String,
}

/// Signing context borrowed from `main` for the lifetime of the relay loop.
/// `masters`/`secp`/`buttons` are shared refs; the rest are exclusive.
/// `'d` (display) and `'b` (button) stay independent — like the USB path —
/// so the `main` call site needn't prove the two peripherals share a lifetime.
struct SignCtx<'a, 'd, 'b> {
    masters: &'a [LoadedMaster],
    secp: &'a Arc<Secp256k1<SignOnly>>,
    display: &'a mut Display<'d>,
    buttons: &'a crate::button::Buttons<'b>,
    policy_engine: &'a mut PolicyEngine,
    identity_caches: &'a mut Vec<IdentityCache>,
    nvs: &'a mut EspNvs<NvsDefault>,
    /// Persona registry, needed by the encrypted (bridge) USB signing path so
    /// the cable stays fully usable in wifi mode. Not touched by the relay
    /// signing path, so it does not affect the `masters` borrow discipline.
    personas: &'a mut Vec<crate::personas::LoadedPersona>,
    /// In-flight OTA transfer, when a firmware update is being streamed over USB
    /// while in wifi mode. `None` when idle.
    ota_session: Option<crate::ota::OtaSession>,
    /// The cable's backup stream (frames 0x68 to 0x6E), RAM only. While one
    /// is open the loop dials no secondary relay and no home return, so a
    /// chunk or the staged tables never compete with a further TLS session.
    backup_sessions: crate::backup::BackupSessions,
    /// Operator pubkey authorised for kind-24134 management (`None` disables it).
    op_mgmt: Option<[u8; 32]>,
    /// The relay currently being served (one of `relays`).
    relay_url: String,
    /// All configured relays — advertised in bunker URIs so clients publish to
    /// every relay, and cycled through on reconnect for failover.
    relays: Vec<String>,
    /// RAM-only bounded set suppressing duplicate delivery across live relays.
    /// Durable mutation replay safety comes from `MGMT_CHALLENGE_KEY`, not this.
    seen: Vec<String>,
    /// OLED power state — false once blanked for burn-in protection.
    display_on: bool,
    /// Last time a real request touched the screen (drives the blank timeout).
    last_activity: Instant,
    /// Cached display name from the primary master's own kind-0 profile, shown on
    /// the idle identity screen once fetched. `None` until a profile arrives (the
    /// screen falls back to the short npub). `identity_name_ts` is the source
    /// event's `created_at`, so only a newer replaceable event overwrites it.
    identity_name: Option<String>,
    identity_name_ts: u64,
    sign_audit: Vec<SignAuditEntry>,
    sign_audit_seq: u64,
    /// Recently-processed NIP-46 event ids. With more than one live relay
    /// session, a client that publishes one request event to several relays
    /// would otherwise be dispatched once per session — a double button
    /// prompt, or a double execution of a non-idempotent method. Bounded ring;
    /// management (24134) has its own persisted inner-id replay guard.
    nip46_seen: Vec<String>,
    /// Same ring for bearer-note gift wraps (kind 1059), kept apart so busy
    /// NIP-46 traffic cannot evict a wrap id inside the re-REQ interval.
    /// Holds what is on a card or was junk; a wrap dropped for want of room
    /// is deliberately NOT here, so the next catch-up can offer it again.
    wrap_seen: Vec<String>,
    /// Wraps the owner has decided on, across reboots, and the lower bound
    /// of the catch-up REQ (`wrap_ledger`).
    wrap_ledger: heartwood_common::wrap_ledger::WrapLedger,
    /// A wrap was dropped because the letterbox was full: re-run the
    /// catch-up once there is room, rather than waiting for a reconnect.
    wrap_retry_when_room: bool,
    /// RECEIVE cards that lapsed, oldest first, with when: each is released
    /// from `wrap_seen` after [`LAPSED_WRAP_RETRY`] so the catch-up can
    /// offer it again.
    wrap_lapsed: Vec<(String, Instant)>,
    /// The button was down when the card on screen resolved: the rest of
    /// that hold, and its release, belong to the card and must not page the
    /// idle carousel. Cleared the first time the button is seen up.
    button_settle: bool,
    /// The catch-up pass in flight, if any (see [`CatchUp`]).
    catch_up: Option<CatchUp>,
    /// Last failed nostrconnect dial (url, when): throttles operator-driven
    /// re-dials of a dead relay, which the pinned backoff cannot cover (no
    /// PinnedRelay exists until a dial succeeds).
    dial_cooldown: Option<(String, Instant)>,
    /// Set when a pairing's relay was dialled while the request arrived on the
    /// secondary: the main loop closes the secondary as that step returns, so
    /// the pin keeps the slot (#92).
    shed_secondary: bool,
    /// Present only while this boot is serving a TRYING network candidate.
    network_trial_id: Option<String>,
    network_trial_deadline: Option<Instant>,
    /// Set by a management method, acted on only after its encrypted response
    /// has returned through `sign_and_publish` and control reaches the loop.
    network_restart_at: Option<Instant>,
    /// Identifier-free runtime connectivity state exposed only on local USB.
    network_runtime: NetworkRuntimeStatus,
    /// A short-lived network status card restores to the idle identity screen
    /// at this deadline. Progress/failure cards leave this unset and remain
    /// visible until the next transition or normal burn-in blanking.
    network_display_restore_at: Option<Instant>,
    /// Idle info carousel position: 0 identity, 1 network, 2 device, 3 notes. Short
    /// presses while the panel is awake advance it; sleep resets it.
    idle_page: u8,
    /// Refresh only while the network page still owns the panel.
    network_page_draw: Option<(u32, Instant)>,
    /// Candidate being attempted; distinct from the successfully joined index.
    wifi_attempt_index: Option<u8>,
    wifi_surveying: bool,
    /// Set when the served persona set changed (a derive over any path, or a
    /// registry removal): the live "hw" subscriptions re-REQ with fresh
    /// filters on the next loop pass instead of waiting for a reconnect, so
    /// a freshly derived persona is addressable promptly (D4). A rename never
    /// sets it — pubkeys are unchanged.
    resubscribe_needed: bool,
    /// C4 parked interactive requests awaiting a guardian verdict (RAM only,
    /// capped at `PARK_MAX`, expired by `service_parks`).
    parks: Vec<ParkedRequest>,
    /// Expired parks' (client, key) so a late approve verdict can still
    /// install the transient allow (schema §1.4's expired column). RAM only.
    park_tombstones: Vec<ParkTombstone>,
    /// C4 petition counters per (client, method-or-kind): asks since the
    /// last verdict, so repeated nagging coalesces into one notice row.
    petitions: Vec<PetitionCounter>,
    /// Session-monotonic floor for C4/C5 rumor timestamps (schema §0.1).
    audit_last_stamped: u64,
    /// Uniqueness counter inside the C5 `d` tag's pseudo-millisecond suffix.
    audit_emit_seq: u64,
    /// Freshest wall-clock reading seen from the relays. The chip has no
    /// clock of its own, so this is what lets a reply held behind an approval
    /// window be stamped for when it is sent rather than when it arrived (#64).
    reply_clock: heartwood_common::reply_clock::ReplyClock,
    /// Interactive asks waiting on the device button. Index 0 is the card on
    /// screen; the rest wait their turn. RAM only, capped by the counts in
    /// `approval_queue` and by `CARD_BYTE_BUDGET`.
    button_cards: Vec<ButtonCard>,
    /// Approved replies that no live session would take, waiting for the next
    /// one (#82). RAM only and short-lived; see `common::held_reply`.
    held_replies: heartwood_common::held_reply::HeldReplies,
    /// A card's result screen that must stay up before anything replaces it
    /// (an enrolment's check code, or the record to revoke). RAM only.
    card_screen_hold: Option<ScreenHold>,
    /// A FULL ACCESS refusal drawn by `show_full_access_blocked` stays on the
    /// glass until then before a card may tick and draw over it (review round
    /// 3, F1). Not a held result: nothing waits for a press, and the loop
    /// keeps running underneath.
    refusal_shown_until: Option<Instant>,
    /// The per-boot key the delivery self-check signs its probes with, so a
    /// probe is recognised by its author before anything else looks at it.
    probe_key: ProbeKey,
    /// Nonce of the last probe published, on any session.
    probe_seq: u32,
    /// Self-check redials since boot, and the escalation that follows when
    /// they stop helping. RAM only.
    selfcheck: SelfCheckLedger,
    /// Relays that refused this client (rate-limited, banned), left alone
    /// until their cooldown ends (`common::relay_cooldown`). RAM only.
    relay_cooldowns: RelayCooldowns,
}

/// The delivery self-check's per-boot probe key (see
/// `heartwood_common::delivery_probe`). It authors nothing but probes, so it
/// is not an identity and never leaves RAM.
struct ProbeKey {
    sk: [u8; 32],
    pk_hex: String,
}

impl ProbeKey {
    fn generate(secp: &Secp256k1<SignOnly>) -> Self {
        let mut sk = [0u8; 32];
        let pk = loop {
            crate::fill_random(&mut sk);
            if let Ok(kp) = Keypair::from_seckey_slice(secp, &sk) {
                break kp.x_only_public_key().0.serialize();
            }
        };
        ProbeKey {
            sk,
            pk_hex: hex_encode(&pk),
        }
    }
}

impl Drop for ProbeKey {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

/// Uptime in milliseconds, the delivery self-check's clock.
fn uptime_ms() -> u64 {
    (unsafe { esp_idf_svc::sys::esp_timer_get_time() } / 1_000) as u64
}

/// Timestamp for a reply to a request that arrived `held` ago.
///
/// A park can sit on the shelf for the whole ten-minute TTL and an approval
/// card for its whole window, so echoing the trigger's own `created_at` — as
/// every reply used to — backdates the answer by the entire wait (#64). See
/// [`heartwood_common::reply_clock`] for how the two estimates combine.
fn reply_stamp(ctx: &SignCtx, request_created_at: u64, held: Duration) -> u64 {
    let now = crate::uptime_s();
    ctx.reply_clock
        .stamp(request_created_at, now.saturating_sub(held.as_secs()), now)
}

/// Wake the panel on a press; while awake, further presses page the idle
/// info carousel. Drains the press (bounded) so one physical press moves
/// exactly one page. Called from the top of the relay loop AND from inside
/// the USB-serving wait windows, so a wake press keeps working while WiFi is
/// reconnecting instead of playing dead for the length of the retry.
fn service_button(ctx: &mut SignCtx<'_, '_, '_>) {
    // A held result screen (PHONE ADDED) owns the button: a press dismisses
    // it, and nothing pages the carousel over it. The loop's WiFi-down and
    // no-relay waits call this at 20 ms, so the press is caught there too.
    if ctx.card_screen_hold.is_some() {
        service_card_screen_hold(ctx);
        return;
    }
    // The finger that approved (or declined) the last card is still coming
    // off the button. A 2 s hold does not end the instant the bar fills, and
    // the release that follows was reported from the bench as "approving
    // takes you onto the next screen". Swallow the level until it is up,
    // and the edge with it.
    if ctx.button_settle {
        crate::button::clear_press_edge();
        if ctx.buttons.a.is_low() {
            return;
        }
        ctx.button_settle = false;
        return;
    }
    if ctx.display_on && ctx.idle_page == 1 && ctx.button_cards.is_empty() {
        if let Some((generation, drawn_at)) = ctx.network_page_draw {
            if generation == crate::oled::draw_generation()
                && drawn_at.elapsed() >= Duration::from_secs(2)
            {
                draw_relay_idle_page(ctx);
            }
        }
    }
    // A latched edge counts even when the finger is already off: this loop's
    // pass is ~1 s (socket recv timeouts dominate), longer than a human tap,
    // so sampling the live level alone missed most dismiss-taps (#61).
    let latched = crate::button::take_press_edge();
    if !latched && !ctx.buttons.a.is_low() {
        return;
    }
    if latched && !ctx.buttons.a.is_low() {
        // The level sample would have missed this tap entirely — the latch
        // is what caught it. Logged so the fix is verifiable over serial.
        log::info!("[relay] press consumed from latch (tap ended before sample)");
    }
    if !ctx.display_on {
        crate::oled::wake_display(ctx.display);
        ctx.display_on = true;
        ctx.idle_page = 0;
        // Redraw the idle card rather than re-lighting whatever frame was in
        // panel RAM — waking into a stale approval countdown reads as a live
        // prompt that ignores the buttons.
        show_idle_identity(ctx);
    } else if crate::confirm::dismiss() {
        // A press while a signing confirmation is held dismisses the run
        // early, back to the idle identity card.
        ctx.idle_page = 0;
        show_idle_identity(ctx);
    } else if ctx.idle_page == 2
        && crate::display_flip::toggle_if_held(ctx.nvs, ctx.display, ctx.buttons)
    {
        // Turned the screen round: redraw the device page the new way up.
        draw_relay_idle_page(ctx);
    } else if launch_offline_qr_if_requested(ctx) {
        // The physically-confirmed QR flow is self-contained and clears its
        // bearer frame before returning. Restore ordinary idle state instead
        // of leaving the last QR lit on a relay-connected unattended signer.
        ctx.idle_page = 0;
        show_idle_identity(ctx);
    } else {
        // Awake: a short press pages the idle info carousel.
        ctx.idle_page = (ctx.idle_page + 1) % 4;
        draw_relay_idle_page(ctx);
    }
    ctx.last_activity = Instant::now();
    let drain_start = Instant::now();
    while ctx.buttons.a.is_low() && drain_start.elapsed() < Duration::from_millis(1900) {
        crate::wdt::feed();
        FreeRtos::delay_ms(20);
    }
    // The drain consumed the physical press; swallow release bounce and drop
    // any edge the sampler latched from this same press so it cannot replay
    // as a phantom carousel page.
    FreeRtos::delay_ms(30);
    crate::button::clear_press_edge();
}

/// Keep the V3 within its fixed OTA slot; V4 and colour boards retain the
/// physical QR handover flow.
fn launch_offline_qr_if_requested(ctx: &mut SignCtx<'_, '_, '_>) -> bool {
    #[cfg(feature = "heltec-v3")]
    {
        let _ = ctx;
        false
    }
    #[cfg(not(feature = "heltec-v3"))]
    {
        ctx.idle_page == 3
            && crate::offline_qr::launch_if_requested(ctx.display, ctx.buttons)
    }
}

/// One page of the idle info carousel. Page 1 shows the network the station
/// joined or is currently attempting, with the live runtime stage; page 2
/// the firmware version, board, and uptime; page 3 the privacy-preserving
/// locker counts.
fn draw_relay_idle_page(ctx: &mut SignCtx<'_, '_, '_>) {
    match ctx.idle_page {
        1 => {
            // A failed join clears wifi_index. Keep the actual attempt visible
            // during rotation instead of repeatedly naming the primary SSID.
            let selected = ctx.network_runtime.wifi_index.or(ctx.wifi_attempt_index);
            let ssid = crate::net_config_store::read_net_config(ctx.nvs)
                .and_then(|raw| heartwood_common::net_config::parse_net_config(&raw).ok())
                .and_then(|cfg| {
                    selected
                        .and_then(|i| cfg.network_at(i))
                        .or(Some(cfg.ssid.as_str()))
                        .filter(|ssid| !ssid.is_empty())
                        .map(str::to_string)
                });
            let status = match ctx.network_runtime.stage {
                NetworkRuntimeStage::Online => "online",
                NetworkRuntimeStage::SubscriptionSent => "relay connecting",
                NetworkRuntimeStage::RelayConnecting => "relay connecting",
                NetworkRuntimeStage::WifiReady => "wifi up",
                NetworkRuntimeStage::WifiConnecting if ctx.wifi_surveying => "scanning wifi",
                NetworkRuntimeStage::WifiConnecting => "joining wifi",
                NetworkRuntimeStage::Starting => "starting",
                NetworkRuntimeStage::ConfigError => "config error",
                NetworkRuntimeStage::RadioOff => "radio off",
            };
            let mut ap: esp_idf_svc::sys::wifi_ap_record_t = Default::default();
            // SAFETY: ESP-IDF fills this valid out-parameter; a disconnected
            // station returns an error, never a made-up zero-strength reading.
            let rssi = if ctx.network_runtime.wifi_connected
                && unsafe { esp_idf_svc::sys::esp_wifi_sta_get_ap_info(&mut ap) } == 0
            {
                Some(ap.rssi)
            } else {
                None
            };
            crate::oled::show_info_network(
                ctx.display,
                "WiFi standalone",
                if ctx.wifi_surveying { Some("Saved networks") } else { ssid.as_deref() },
                status,
                rssi,
            );
            ctx.network_page_draw = Some((crate::oled::draw_generation(), Instant::now()));
        }
        2 => crate::oled::show_info_device(
            ctx.display,
            env!("CARGO_PKG_VERSION"),
            crate::board::BOARD,
            crate::uptime_s(),
        ),
        3 => {
            let summary = crate::notes::idle_summary();
            crate::oled::show_info_notes(
                ctx.display,
                summary.held,
                summary.received,
                summary.pending,
            );
        }
        _ => show_idle_identity(ctx),
    }
}

/// Light a blanked panel for a request or a cable frame, which may draw
/// nothing at all. A wake alone is not enough: on the colour LCDs the sleep
/// blanked the frame (`St7789Display::set_display_on`), so the backlight came
/// on over black and stayed so for the whole blank timeout, which reads as a
/// hung board (bench 2026-11-08, a `heartwood_capabilities` probe); on the
/// mono panel it re-lit whatever was last in panel RAM, possibly a stale
/// card. The idle screen goes up at once, as a button wake already does
/// ([`service_button`]), and anything the request draws replaces it.
fn wake_to_idle(ctx: &mut SignCtx<'_, '_, '_>) {
    if ctx.display_on {
        return;
    }
    crate::oled::wake_display(ctx.display);
    ctx.display_on = true;
    ctx.idle_page = 0;
    show_idle_identity(ctx);
}

fn show_idle_identity(ctx: &mut SignCtx<'_, '_, '_>) {
    if !ctx.display_on {
        return;
    }
    if ctx.masters.len() == 1 {
        let slot = ctx.masters[0].slot;
        let npub = heartwood_common::encoding::encode_npub(&ctx.masters[0].pubkey);
        let meta = crate::identity_meta::load(ctx.nvs, slot);
        let fallback = ctx.identity_name.clone();
        let (name, avatar) = match &meta {
            Some(m) => (Some(m.name.as_str()), Some((m.w, m.h, m.avatar.as_slice()))),
            None => (fallback.as_deref(), None),
        };
        crate::oled::show_npub(ctx.display, name, &npub, avatar);
    } else {
        crate::oled::show_boot(ctx.display, ctx.masters.len() as u8);
    }
}

fn show_network_feedback(
    ctx: &mut SignCtx<'_, '_, '_>,
    state: NetworkDisplayState,
    wake: bool,
    restore_after: Option<Duration>,
) {
    // An approval card owns the screen until the operator answers it - the
    // same rule the idle carousel and the confirm-restore already follow.
    // Connectivity churn is frequent and unprompted, so without this a relay
    // reconnect or a wifi rejoin repaints straight over a live card: the
    // operator is asked to hold a button for something they can no longer
    // see, and the hold they do make lands on whatever replaced it. Found
    // running checklist section 14, where a RECEIVE card was clobbered by
    // the wifi-standalone screen mid-decision.
    // A result held past its first 20 s (PHONE ADDED, waiting on a press)
    // does not block a status: the status shows, and the result comes back
    // after it.
    if screen_busy(ctx) {
        return;
    }
    if wake && !ctx.display_on {
        crate::oled::wake_display(ctx.display);
        ctx.display_on = true;
    }
    if !ctx.display_on {
        return;
    }
    crate::oled::show_network_status(ctx.display, state);
    ctx.last_activity = Instant::now();
    if ctx.card_screen_hold.is_some() {
        interrupt_held_result(ctx, restore_after.unwrap_or(Duration::from_secs(3)), false);
    } else {
        ctx.network_display_restore_at = restore_after.map(|delay| Instant::now() + delay);
    }
}

fn set_network_runtime(
    ctx: &mut SignCtx<'_, '_, '_>,
    stage: NetworkRuntimeStage,
    wifi_connected: bool,
    relay_connected: bool,
    last_error_class: NetworkRuntimeError,
) {
    let next = NetworkRuntimeStatus {
        stage,
        wifi_connected,
        relay_connected,
        last_error_class,
        last_wifi_failure: if last_error_class == NetworkRuntimeError::WifiUnavailable {
            ctx.network_runtime.last_wifi_failure
        } else {
            None
        },
        last_wifi_error_code: if last_error_class == NetworkRuntimeError::WifiUnavailable {
            ctx.network_runtime.last_wifi_error_code
        } else {
            None
        },
        // Carried across a stage change, and cleared the instant no relay is
        // being served. A stale index would name a relay that is no longer
        // answering, which is worse than admitting we are between sessions:
        // the whole point of reporting it is to tell "deaf on the relay you
        // can reach" apart from "offline".
        relay_index: if relay_connected {
            ctx.network_runtime.relay_index
        } else {
            None
        },
        secondary_index: if relay_connected {
            ctx.network_runtime.secondary_index
        } else {
            None
        },
        // Likewise the joined network: kept while the station is up, dropped
        // the moment it is not, so it never names a network we have left.
        wifi_index: if wifi_connected {
            ctx.network_runtime.wifi_index
        } else {
            None
        },
    };
    if ctx.network_runtime == next {
        return;
    }
    ctx.network_runtime = next;

    // Keep an explicitly opened network page live through reconnects. Only
    // redraw if it still owns the glass; never replace a card or its result.
    if ctx.display_on && ctx.idle_page == 1 && !screen_busy(ctx)
        && ctx.network_page_draw.is_some_and(|(generation, _)| {
            generation == crate::oled::draw_generation()
        })
    {
        ctx.network_display_restore_at = None;
        draw_relay_idle_page(ctx);
        return;
    }

    let feedback = match stage {
        NetworkRuntimeStage::RadioOff => None,
        NetworkRuntimeStage::Starting | NetworkRuntimeStage::WifiConnecting => Some(
            if last_error_class == NetworkRuntimeError::WifiUnavailable {
                NetworkDisplayState::WifiFailed
            } else {
                NetworkDisplayState::JoiningWifi
            },
        ),
        NetworkRuntimeStage::WifiReady
        | NetworkRuntimeStage::RelayConnecting
        | NetworkRuntimeStage::SubscriptionSent => {
            Some(if last_error_class == NetworkRuntimeError::None {
                NetworkDisplayState::OpeningRelay
            } else {
                NetworkDisplayState::RelayFailed
            })
        }
        NetworkRuntimeStage::Online => Some(NetworkDisplayState::Online),
        NetworkRuntimeStage::ConfigError => Some(NetworkDisplayState::InvalidConfig),
    };
    if let Some(feedback) = feedback {
        let restore = (stage == NetworkRuntimeStage::Online).then_some(Duration::from_secs(2));
        // Automatic connectivity churn does not wake a panel already blanked
        // for burn-in protection. Explicit management transitions do.
        show_network_feedback(ctx, feedback, false, restore);
    }
}

/// The station reason values are the stable ESP-IDF `wifi_err_reason_t`
/// values. They are intentionally converted to a closed local label before
/// they cross the USB frame boundary; the raw code remains only to help an
/// attached operator compare it with the ESP-IDF manual.
const WIFI_REASON_AUTH_EXPIRE: u16 = 2;
const WIFI_REASON_ASSOC_EXPIRE: u16 = 4;
const WIFI_REASON_ASSOC_TOO_MANY: u16 = 5;
const WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT: u16 = 15;
const WIFI_REASON_NO_AP_FOUND: u16 = 201;
const WIFI_REASON_AUTH_FAIL: u16 = 202;
const WIFI_REASON_ASSOC_FAIL: u16 = 203;
const WIFI_REASON_HANDSHAKE_TIMEOUT: u16 = 204;

#[derive(Clone, Copy)]
enum WifiJoinStage {
    Connect,
    WaitForIp,
}

/// Each join stage's limit: the one `BlockingWifi::connect` and
/// `wait_netif_up` apply (esp-idf-svc's CONNECT_TIMEOUT).
const WIFI_JOIN_STAGE_TIMEOUT: Duration = Duration::from_secs(15);

/// Asynchronous surveys keep USB, cards and relay sockets serviced. Offline
/// rounds are ranked once; connected surveys never disconnect the station.
struct WifiSelector {
    survey: Option<(Instant, bool)>, // deadline, offline
    next_survey: Instant,
    roam: crate::wifi_retry::Roam,
}

impl WifiSelector {
    fn new() -> Self {
        Self {
            survey: None,
            next_survey: Instant::now() + Duration::from_secs(60),
            roam: Default::default(),
        }
    }

    fn busy(&self) -> bool {
        self.survey.is_some()
    }

    /// False only while an offline survey is pending. An online survey lets
    /// normal relay service continue; a selected roam is joined next pass.
    fn poll(
        &mut self,
        wifi: &mut BlockingWifi<EspWifi<'_>>,
        candidates: &[(String, String)],
        retry: &mut crate::wifi_retry::WifiRetry,
        allow_roam: bool,
    ) -> bool {
        let offline = retry.needs_join(wifi.is_up().unwrap_or(false));
        if self
            .survey
            .is_some_and(|(_, was_offline)| was_offline != offline)
        {
            let _ = wifi.wifi_mut().stop_scan();
            let _ = wifi.wifi_mut().get_scan_result();
            self.survey = None;
            self.roam.reset();
        }
        if !offline && !allow_roam {
            self.roam.reset();
        }
        if self.survey.is_none() {
            let needed = if offline {
                retry.needs_scan(wifi.is_up().unwrap_or(false))
            } else {
                allow_roam && candidates.len() > 1 && Instant::now() >= self.next_survey
            };
            if !needed {
                return true;
            }
            let started = (|| {
                if offline {
                    crate::wifi_retry::Station::disconnect(&mut WifiStation { wifi, candidates })?;
                }
                wifi.wifi_mut().start_scan(&Default::default(), false)
            })();
            self.next_survey = Instant::now() + Duration::from_secs(30);
            if let Err(error) = started {
                log::warn!("[relay] WiFi survey unavailable: {error:?}");
                if offline {
                    retry.rank(&vec![None; candidates.len()]);
                }
                self.roam.reset();
                return true;
            }
            self.survey = Some((Instant::now() + Duration::from_secs(8), offline));
            return !offline;
        }
        let (deadline, _) = self.survey.unwrap();
        let complete = wifi.wifi().is_scan_done().unwrap_or(false);
        if !complete && Instant::now() < deadline {
            return !offline;
        }
        if !complete {
            let _ = wifi.wifi_mut().stop_scan();
        }
        let aps = wifi.wifi_mut().get_scan_result();
        self.survey = None;
        let scores: Vec<Option<i8>> = candidates
            .iter()
            .map(|(ssid, _)| {
                aps.as_ref().ok().and_then(|aps| {
                    aps.iter()
                        .filter(|ap| ap.ssid.as_str() == ssid)
                        .map(|ap| ap.signal_strength)
                        .max()
                })
            })
            .collect();
        if offline {
            retry.rank(&scores);
            self.roam.reset();
            self.next_survey = Instant::now() + Duration::from_secs(60);
        } else if complete && aps.is_ok() && allow_roam {
            if let Ok(ap) = wifi.wifi().get_ap_info() {
                if let Some(index) = self.roam.observe(
                    &scores,
                    retry.index(),
                    ap.signal_strength,
                    crate::uptime_s(),
                ) {
                    log::info!(
                        "[relay] stronger saved WiFi confirmed; switching to candidate {}",
                        index + 1
                    );
                    retry.rank(&scores);
                    retry.prefer(index);
                    self.roam.reset();
                }
            } else {
                self.roam.reset();
            }
        } else {
            self.roam.reset();
        }
        true
    }
}

/// A WiFi join that is polled rather than waited on, so the cable is served
/// while it runs. `BlockingWifi::connect` waits only for the station to
/// associate and ignores the disconnect that reports a missing network, so a
/// failed join held the loop for the whole 15 s, leaving USB 3 s in every 18
/// with a network out of range: Sapwood's connect probe timed out inside the
/// block and gave the board up as dead, exactly when the cable was the way to
/// fix its WiFi (2026-10-02). Same stages, limits and timeout error as the
/// blocking calls, so a failure is recorded and reported as before.
struct WifiJoin {
    stage: WifiJoinStage,
    deadline: Instant,
}

enum JoinPoll {
    Pending,
    Joined,
    Failed(WifiJoinStage, esp_idf_svc::sys::EspError),
}

impl WifiJoin {
    fn start(
        wifi: &mut BlockingWifi<EspWifi<'_>>,
        candidates: &[(String, String)],
        retry: &crate::wifi_retry::WifiRetry,
    ) -> Result<Self, esp_idf_svc::sys::EspError> {
        retry.start(&mut WifiStation { wifi, candidates })?;
        Ok(Self {
            stage: WifiJoinStage::Connect,
            deadline: Instant::now() + WIFI_JOIN_STAGE_TIMEOUT,
        })
    }

    fn poll(&mut self, wifi: &BlockingWifi<EspWifi<'_>>) -> JoinPoll {
        if matches!(self.stage, WifiJoinStage::Connect) && wifi.is_connected().unwrap_or(false) {
            self.stage = WifiJoinStage::WaitForIp;
            self.deadline = Instant::now() + WIFI_JOIN_STAGE_TIMEOUT;
        }
        if matches!(self.stage, WifiJoinStage::WaitForIp) && wifi.is_up().unwrap_or(false) {
            return JoinPoll::Joined;
        }
        if Instant::now() >= self.deadline {
            return JoinPoll::Failed(
                self.stage,
                esp_idf_svc::sys::EspError::from_infallible::<{ esp_idf_svc::sys::ESP_ERR_TIMEOUT }>(),
            );
        }
        JoinPoll::Pending
    }
}

/// One pass of cable and button service while the relays are unreachable.
/// `wifi` lends the driver to a 0x55 scan; pass `None` while a join is in
/// flight, since a scan would pull the radio off the channel it is joining.
fn serve_offline(
    usb: &mut SerialPort<'_>,
    ctx: &mut SignCtx<'_, '_, '_>,
    wifi: Option<&mut BlockingWifi<EspWifi<'_>>>,
    sessions: &mut [RelaySession],
) {
    poll_usb(usb, ctx, wifi, sessions);
    // A relay card still owns the button and the screen: tick it with
    // no session, so it can be answered (an approval's reply waits in
    // the #82 outbox; an enrolment finds no live relay and adds
    // nothing) and, above all, expires on time instead of standing,
    // and refusing the cable, until a power cycle. A held result is
    // served inside service_button.
    if ctx.button_cards.is_empty() {
        service_button(ctx);
    } else {
        service_button_cards(ctx, &mut []);
    }
}

fn classify_wifi_failure(stage: WifiJoinStage, station_reason: u16) -> WifiFailureReason {
    match station_reason {
        WIFI_REASON_AUTH_EXPIRE => WifiFailureReason::AuthenticationExpired,
        WIFI_REASON_AUTH_FAIL => WifiFailureReason::AuthenticationFailed,
        WIFI_REASON_ASSOC_EXPIRE | WIFI_REASON_ASSOC_TOO_MANY | WIFI_REASON_ASSOC_FAIL => {
            WifiFailureReason::AssociationFailed
        }
        WIFI_REASON_NO_AP_FOUND => WifiFailureReason::NetworkNotFound,
        WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT | WIFI_REASON_HANDSHAKE_TIMEOUT => {
            WifiFailureReason::HandshakeTimedOut
        }
        _ if matches!(stage, WifiJoinStage::WaitForIp) => WifiFailureReason::IpUnavailable,
        _ => WifiFailureReason::DriverError,
    }
}

fn record_wifi_failure(
    ctx: &mut SignCtx<'_, '_, '_>,
    stage: WifiJoinStage,
    error: &esp_idf_svc::sys::EspError,
    disconnect_reason: &AtomicU16,
) {
    let station_reason = disconnect_reason.load(Ordering::Acquire);
    ctx.network_runtime.last_wifi_failure = Some(classify_wifi_failure(stage, station_reason));
    ctx.network_runtime.last_wifi_error_code = Some(if station_reason == 0 {
        error.code()
    } else {
        i32::from(station_reason)
    });
}

/// Collapse detailed internal transport errors into the closed diagnostic
/// vocabulary exposed over USB. Raw messages stay in local logs only.
fn runtime_error_class(error: &str) -> NetworkRuntimeError {
    if error.starts_with(REFUSED_PREFIX) {
        NetworkRuntimeError::RelayRefused
    } else if error.contains("silent") {
        NetworkRuntimeError::RelaySilent
    } else if error.starts_with("ws handshake")
        || error.starts_with("ws upgrade")
        || error.starts_with("ws req")
        || error.starts_with("ws resp")
    {
        NetworkRuntimeError::WebsocketUpgrade
    } else if error.contains("closed") || error.contains("eof") {
        NetworkRuntimeError::RelayClosed
    } else if error.contains("frame") || error.contains("protocol") {
        NetworkRuntimeError::RelayProtocol
    } else {
        NetworkRuntimeError::RelayTransport
    }
}

/// Every session error that comes from a relay refusing this client starts
/// with this, so `runtime_error_class` can name it.
const REFUSED_PREFIX: &str = "relay refused us";

/// A relay refused this client (`relay_cooldown::classify` on its own words):
/// cool its host and hand back the error that drops the session, so the loop
/// rotates or backs off instead of reconnecting into the same refusal.
fn refused(host: &str, refusal: relay_cooldown::Refusal, ctx: &mut SignCtx) -> String {
    ctx.relay_cooldowns.cool(host, refusal, uptime_ms());
    format!(
        "{REFUSED_PREFIX} ({}) on {host}; leaving it {} min",
        refusal.label(),
        refusal.cooldown_ms() / 60_000
    )
}

/// The human-readable part of a NOTICE, CLOSED or OK frame: its last string
/// element. These frames are small, so a Value tree is fine here.
fn relay_message_text(raw: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.as_array().and_then(|a| a.last()).and_then(|m| m.as_str()).map(str::to_string))
        .unwrap_or_default()
}

/// A dial that failed because the relay refused us at the upgrade (an HTTP
/// 429): cool it like any other refusal. Other dial failures are left to the
/// ordinary backoff.
fn note_dial_refusal(url: &str, error: &str, ctx: &mut SignCtx) {
    if let Some(refusal) = relay_cooldown::classify(error) {
        let note = refused(relay_host(url), refusal, ctx);
        log::warn!("[relay] {note}");
    }
}

/// Host out of a `wss://`/`ws://` relay URL (scheme, port and path stripped).
fn relay_host(url: &str) -> &str {
    let h = url.trim_start_matches("wss://").trim_start_matches("ws://");
    let h = h.split('/').next().unwrap_or(h);
    h.split(':').next().unwrap_or(h)
}

/// Compare caller-supplied and configured URLs for the same relay endpoint.
fn same_relay(a: &str, b: &str) -> bool {
    relay_pins::same_relay(a, b)
}

/// One live relay connection: TLS + WS + subscription plus its keepalive
/// bookkeeping. The primary session rotates over the configured relay set on
/// failure; a pinned session is bound to one URL joined at nostrconnect
/// pairing and reconnects only to that URL.
struct RelaySession {
    tls: Tls,
    url: String,
    rx: Vec<u8>,
    last_rx: Instant,
    last_ping: Instant,
    /// The silence limit counts from the later of this and `last_rx`. A
    /// cable card that holds the loop (an enrol card can take about 55 s
    /// with its release wait) moves it on, so a quiet relay is not redialled
    /// for silence the board itself caused; `last_rx` stays what was really
    /// heard, which the enrol card's liveness snapshot depends on.
    silence_from: Instant,
    last_resub: Instant,
    recv_timeout_on: bool,
    /// Wall clock from this relay's `Date` header at upgrade, if it sent one.
    /// The signer has no RTC; this is where it learns the time.
    server_time: Option<u64>,
    /// The subscription REQ sent at connect, re-sent periodically to self-heal.
    sub_req: String,
    pinned: bool,
    /// A second CONFIGURED relay beside the primary (#92), dialled only when
    /// the slot is free and the heap can spare it. Neither the primary nor
    /// pinned: it gives its slot back to a pinned relay or a pairing, is
    /// promoted when the primary drops, and is shed when the heap tightens.
    secondary: bool,
    /// Bytes still owed from an oversize frame being discarded. See `try_parse`:
    /// an over-cap frame is skipped rather than killing the session, and it may
    /// span several reads, so the remainder is carried here between pump passes.
    skip: usize,
    /// Keepalive re-REQs sent on this session (evidence for a self-check
    /// redial: a deaf session had been re-subscribed this many times).
    resubs: u32,
    /// The delivery self-check: probes this session published and must see
    /// delivered back (`heartwood_common::delivery_probe`). Fresh per connect.
    probe: SessionProbe,
    /// Event id of the probe in flight, to match the relay's `OK` for it.
    probe_id: Option<String>,
    /// NIP-42 sign-in on this connection (`heartwood_common::relay_auth`).
    /// Fresh per connect; idle unless the relay sends a challenge.
    auth: RelayAuth,
}

/// A relay joined at nostrconnect pairing because the client dictated it.
/// Persisted to NVS so the pairing survives reboot; pruned when the slot that
/// created it is revoked.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PinnedRelay {
    url: String,
    /// Master slot and client slot the pairing created, for revoke-time pruning.
    ms: u8,
    si: u8,
    /// Not persisted: next reconnect attempt.
    #[serde(skip, default = "Instant::now")]
    next_attempt: Instant,
    /// Not persisted: consecutive dial failures, drives the exponential backoff.
    #[serde(skip)]
    fails: u32,
}

impl PinnedRelay {
    fn back_off(&mut self) -> Duration {
        self.fails = self.fails.saturating_add(1);
        let delay = (PINNED_BACKOFF * (1u32 << self.fails.min(6))).min(PINNED_BACKOFF_MAX);
        self.next_attempt = Instant::now() + delay;
        delay
    }

    fn connected(&mut self) {
        self.fails = 0;
        self.next_attempt = Instant::now();
    }
}

fn pin_dial_ready(pinned: &[PinnedRelay], url: &str, now: Instant) -> bool {
    !pinned.iter().any(|p| now < p.next_attempt && same_relay(&p.url, url))
}

/// The relay sessions OTHER than the one currently being pumped, plus the
/// pinned-relay bookkeeping. The main loop split-borrows: it takes the active
/// session out of the vec, so a management command (nostrconnect dial-out)
/// can add or address sessions without aliasing the one it arrived on.
struct RelayPool<'p> {
    others: &'p mut Vec<RelaySession>,
    pinned: &'p mut Vec<PinnedRelay>,
}

/// Load the persisted pinned-relay list. Absent/corrupt ⇒ empty.
fn load_pinned(nvs: &mut EspNvs<NvsDefault>) -> Vec<PinnedRelay> {
    let mut buf = [0u8; 512];
    match nvs.get_blob(PINNED_NVS_KEY, &mut buf) {
        Ok(Some(data)) => serde_json::from_slice(data).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Persist the pinned-relay list (bounded by MAX_SESSIONS - 1 in practice) and
/// verify the exact bytes before a pairing reports durable reachability.
fn save_pinned(nvs: &mut EspNvs<NvsDefault>, pinned: &[PinnedRelay]) -> bool {
    match serde_json::to_vec(pinned) {
        Ok(json) => {
            if let Err(e) = nvs.replace_blob(PINNED_NVS_KEY, &json) {
                log::error!("[relay] persist pinned relays: {e:?}");
            }
            match nvs.blob_len(PINNED_NVS_KEY) {
                Ok(Some(len)) if len == json.len() => {
                    let mut verify = vec![0u8; len];
                    matches!(
                        nvs.get_blob(PINNED_NVS_KEY, &mut verify),
                        Ok(Some(stored)) if stored == json.as_slice()
                    )
                }
                Ok(Some(len)) => {
                    log::error!(
                        "[relay] pinned relay read-back length mismatch: {len} != {}",
                        json.len()
                    );
                    false
                }
                Ok(None) => {
                    log::error!("[relay] pinned relay read-back missing");
                    false
                }
                Err(e) => {
                    log::error!("[relay] pinned relay read-back failed: {e:?}");
                    false
                }
            }
        }
        Err(e) => {
            log::error!("[relay] serialise pinned relays: {e}");
            false
        }
    }
}

/// Drop pinned relays whose creating slot no longer exists (revoked). A pin on
/// a configured relay is kept: the rotation serves one configured relay at a
/// time, so the pin is what keeps the board on the relay its app named
/// (`heartwood_common::relay_pins`). Returns true when the list changed.
fn prune_pinned(pinned: &mut Vec<PinnedRelay>, policy_engine: &PolicyEngine) -> bool {
    relay_pins::prune_pins(pinned, |p| {
        policy_engine
            .list_slots(p.ms)
            .iter()
            .any(|s| s.slot_index == p.si)
    })
}

/// Charge a failed dial or a dropped session to its pin, regardless of role.
fn back_off_pin(pinned: &mut [PinnedRelay], url: &str) {
    if let Some(p) = pinned.iter_mut().find(|p| same_relay(&p.url, url)) {
        p.back_off();
    }
}

fn reset_pin_retry(pinned: &mut [PinnedRelay], url: &str) {
    if let Some(p) = pinned.iter_mut().find(|p| same_relay(&p.url, url)) {
        p.connected();
    }
}

/// Bring up wifi and serve the relay forever. Never returns.
#[allow(clippy::too_many_arguments)]
pub fn run_wifi_standalone<'d, 'b>(
    modem: Modem,
    cfg: &NetConfig,
    masters: &mut [LoadedMaster],
    personas: &mut Vec<crate::personas::LoadedPersona>,
    secp: &Arc<Secp256k1<SignOnly>>,
    display: &mut Display<'d>,
    buttons: &crate::button::Buttons<'b>,
    policy_engine: &mut PolicyEngine,
    identity_caches: &mut Vec<IdentityCache>,
    nvs: &mut EspNvs<NvsDefault>,
    op_mgmt: Option<[u8; 32]>,
    network_trial_id: Option<String>,
    usb: &mut SerialPort<'_>,
) -> ! {
    log::info!(
        "[relay] WiFi-standalone: SSID={:?} (+{} fallback(s)), {} relay(s), {} master(s), mgmt={}",
        cfg.ssid,
        cfg.networks.len(),
        cfg.relays.len(),
        masters.len(),
        if op_mgmt.is_some() { "on" } else { "off" }
    );
    if let Some(op) = &op_mgmt {
        log::info!("[relay] operator (op_mgmt): {}", hex_encode(op));
    }

    let sysloop = EspSystemEventLoop::take().expect("relay: sysloop");
    // ESP-IDF reports why a station left through the event loop, not through
    // `connect()`'s generic EspError. Keep only that small numeric reason so
    // GET_NET_CONFIG can answer an attached owner without bringing console
    // bytes back onto the shared USB frame channel.
    let wifi_disconnect_reason = Arc::new(AtomicU16::new(0));
    let reason_from_event = Arc::clone(&wifi_disconnect_reason);
    let _wifi_event_subscription = sysloop
        .subscribe::<WifiEvent<'_>, _>(move |event| {
            if let WifiEvent::StaDisconnected(disconnected) = event {
                reason_from_event.store(disconnected.reason(), Ordering::Release);
            }
        })
        .expect("relay: wifi event subscription");
    let mut wifi = BlockingWifi::wrap(
        EspWifi::new(modem, sysloop.clone(), None).expect("relay: wifi new"),
        sysloop.clone(),
    )
    .expect("relay: blocking wrap");

    // Ordered join candidates: the primary pair first, then the stored
    // fallback list. Owned copies so the list is free of `cfg` borrows for
    // the lifetime of the loop below. Any credential that does not fit the
    // fixed-capacity ESP-IDF fields is dropped, loudly (FW-M4): a config
    // written by older/looser firmware must degrade to a USB-servable
    // config error, never a boot-time panic.
    let wifi_candidates: Vec<(String, String)> = cfg
        .network_candidates()
        .into_iter()
        .map(|(ssid, password)| (ssid.to_string(), password.to_string()))
        .filter(|(ssid, password)| {
            let usable = wifi_client_config(ssid, password).is_some();
            if !usable {
                log::error!(
                    "[relay] stored credential for {ssid:?} exceeds ESP-IDF field bounds — unusable"
                );
            }
            usable
        })
        .collect();
    // Each candidate's place in the GET_NET_CONFIG response, reported as
    // `runtime.wifi_index` once that candidate is the one joined.
    let wifi_positions: Vec<Option<u8>> = wifi_candidates
        .iter()
        .map(|(ssid, _)| cfg.network_position(ssid))
        .collect();
    let wifi_config_ok = !wifi_candidates.is_empty();
    let mut wifi_retry = crate::wifi_retry::WifiRetry::default();
    let mut wifi_selector = WifiSelector::new();
    // Initialise station mode only. Every join applies its own credentials
    // after cancelling the previous attempt, including the first boot join.
    wifi.set_configuration(&WifiConfig::Client(ClientConfiguration::default()))
        .expect("relay: wifi station mode");
    wifi.start().expect("relay: wifi start");
    // RF entropy source is live from here on — plain esp_fill_random (via
    // crate::fill_random) is a true RNG again.
    crate::set_radio_active();

    // All configured relays. The signer listens on one at a time and fails over
    // to the next on any disconnect, so a single dead or quiet relay never takes
    // it offline. Bunker URIs advertise every relay, so clients publish to all of
    // them and still meet the device on whichever one it is currently serving.
    let relays: Vec<String> = cfg
        .relays
        .iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();
    let mut relay_idx = 0usize;

    // Locked at rest (PIN/vault encryption)? The full signer cannot run — its
    // subscription and every decrypt need the seeds. Serve only the vault
    // delivery channel (plus USB PIN/vault unlock) until they are decrypted,
    // then fall through to the normal boot below with the radio already up.
    //
    // The phase runs when someone can answer it: the operator (Sapwood), or
    // an enrolled phone (phone unlock, docs/specs/2026-09-24-phone-unlock-design.md).
    //
    // Phone unlock also has to follow relay changes. A change takes effect
    // only through a restart, so this is the one place to notice one: if the
    // live list has a relay the phones were never told about, `told.old` is
    // the list they were told, where they still listen. The locked phase
    // repeats its lock announcements there, and the unlocked loop posts
    // relay updates there (RelayUpdate), resuming from the rounds an earlier
    // boot already sent. See heartwood_common::phone_relays.
    let told: phone_relays::BootRelays = {
        let phones = if relays.is_empty() {
            PhoneSet::default()
        } else {
            heartwood_common::data_key::load_phones(&crate::data_key_store::NvsBlobs(nvs))
                .unwrap_or_else(|e| {
                    log::error!("[relay] phone records unreadable ({e:?}); phone unlock off this boot");
                    PhoneSet::default()
                })
        };
        let told = phone_relays::relays_at_boot(
            &mut crate::data_key_store::NvsBlobs(nvs),
            !phones.is_empty(),
            network_trial_id.is_some(),
            &relays,
        )
        .unwrap_or_else(|_| {
            log::warn!("[relay] phones' relay record unreadable; no relay update this boot");
            phone_relays::BootRelays::default()
        });
        if told.unreadable {
            log::warn!("[relay] phones' relay record not readable by this firmware; left as it is, no relay update this boot");
        }
        if !told.old.is_empty() {
            log::info!(
                "[relay] relays changed since the phones were told; telling them on {} old relay(s), {} of {} update rounds already sent",
                told.old.len(),
                told.rounds_done,
                phone_relays::ROUNDS
            );
        }
        if crate::pin::is_locked(masters) && !relays.is_empty() && (op_mgmt.is_some() || !phones.is_empty()) {
            log::info!("[relay] seeds locked — entering vault-unlock phase");
            locked_relay_phase(
                &mut wifi,
                &wifi_candidates,
                &mut wifi_retry,
                &mut wifi_selector,
                &relays,
                op_mgmt.as_ref(),
                &phones,
                &told.old,
                secp,
                masters,
                personas,
                nvs,
                usb,
                display,
                buttons,
            );
        }
        told
    };
    let mut relay_update = phone_relays::UpdatePlan::from_boot(told).map(|plan| RelayUpdate {
        plan,
        key: None,
        deferral_logged: false,
    });

    let network_trial_deadline = network_trial_id
        .as_ref()
        .map(|_| Instant::now() + NETWORK_TRIAL_TIMEOUT);
    let mut ctx = SignCtx {
        masters,
        secp,
        display,
        buttons,
        policy_engine,
        identity_caches,
        nvs,
        personas,
        ota_session: None,
        backup_sessions: crate::backup::BackupSessions::new(),
        op_mgmt,
        relay_url: relays.first().cloned().unwrap_or_default(),
        relays: relays.clone(),
        // Do not persist read request ids: Sapwood polls every four seconds and
        // would otherwise cause tens of thousands of needless NVS writes/day.
        // The old `mgmt_seen` blob from earlier firmware is intentionally ignored.
        seen: Vec::new(),
        display_on: true,
        last_activity: Instant::now(),
        identity_name: None,
        identity_name_ts: 0,
        sign_audit: Vec::new(),
        sign_audit_seq: 0,
        nip46_seen: Vec::new(),
        wrap_seen: Vec::new(),
        wrap_ledger: crate::notes::load_wrap_ledger()
            .and_then(|blob| heartwood_common::wrap_ledger::WrapLedger::decode(&blob))
            .unwrap_or_default(),
        wrap_retry_when_room: false,
        wrap_lapsed: Vec::new(),
        button_settle: false,
        catch_up: None,
        dial_cooldown: None,
        shed_secondary: false,
        network_trial_id,
        network_trial_deadline,
        network_restart_at: None,
        network_runtime: NetworkRuntimeStatus::starting(),
        network_display_restore_at: None,
        idle_page: 0,
        network_page_draw: None,
        wifi_attempt_index: None,
        wifi_surveying: false,
        resubscribe_needed: false,
        parks: Vec::new(),
        park_tombstones: Vec::new(),
        petitions: Vec::new(),
        audit_last_stamped: 0,
        audit_emit_seq: 0,
        reply_clock: heartwood_common::reply_clock::ReplyClock::new(),
        button_cards: Vec::new(),
        held_replies: heartwood_common::held_reply::HeldReplies::new(),
        card_screen_hold: None,
        refusal_shown_until: None,
        probe_key: ProbeKey::generate(secp),
        probe_seq: 0,
        selfcheck: SelfCheckLedger::new(),
        relay_cooldowns: RelayCooldowns::new(),
    };

    // Pinned relays joined at nostrconnect pairing, restored from NVS. Prune
    // entries whose creating slot has since been revoked over USB.
    let mut pinned = load_pinned(ctx.nvs);
    if prune_pinned(&mut pinned, ctx.policy_engine) {
        let _ = save_pinned(ctx.nvs, &pinned);
    }
    if !pinned.is_empty() {
        log::info!("[relay] restored {} pinned relay(s) from NVS", pinned.len());
    }

    // Live sessions: at most MAX_SESSIONS — one primary rotating over the
    // configured set, the rest pinned. The vec is split-borrowed each pump so
    // management commands can dial new sessions (see RelayPool).
    let mut sessions: Vec<RelaySession> = Vec::new();
    let mut primary_next = Instant::now();
    // When the primary last dialled a relay still cooling (every one was).
    let mut last_cooled_dial: Option<Instant> = None;
    // Getting back to relay 1 once the rotation has moved off it.
    let mut home_return = HomeReturn::new(uptime_ms());
    // The second configured relay (#92): which one to try next, when, and how
    // many dials in a row have failed (drives the same backoff as a pinned
    // relay). It starts one past the primary and never duplicates a live one.
    let mut secondary_idx: usize = relay_idx.wrapping_add(1);
    let mut secondary_next = Instant::now() + PINNED_BACKOFF;
    let mut secondary_fails: u32 = 0;

    // Relay-health watchdog + heap telemetry (see RELAY_HEALTH_RESTART_AFTER).
    let mut last_relay_healthy = Instant::now();
    let mut next_heap_log = Instant::now();

    // Opening a USB-UART adapter commonly resets the classic ESP32. Sapwood
    // sends its first read-only probe as soon as the port opens, so service the
    // bytes already waiting in UART before the first blocking WiFi/TLS dial.
    // Without this grace window a healthy T-Display can look absent for tens of
    // seconds while networking starts, precisely when USB is needed for local
    // recovery. This does not hold the radio off: WiFi is already started and
    // the normal relay loop begins immediately afterwards.
    let usb_startup_grace = Instant::now() + Duration::from_secs(2);
    while Instant::now() < usb_startup_grace {
        poll_usb(usb, &mut ctx, Some(&mut wifi), &mut sessions);
        FreeRtos::delay_ms(20);
    }

    loop {
        crate::wdt::feed();
        // Before anything that may `continue`: a result screen's hold must
        // see its press, give way and run out on time whether or not the
        // relays are up.
        service_card_screen_hold(&mut ctx);
        network_state_tick(&mut ctx);
        // Expire overdue C4 parks into tombstones so late verdicts still land.
        service_parks(&mut ctx);
        // Advance held signing confirmations; restore the idle identity card
        // once the last hold expires. An approval card outranks them: it owns
        // the screen until the operator answers it.
        if ctx.display_on && !approval_card_open(&ctx) && crate::confirm::service(ctx.display) {
            ctx.idle_page = 0;
            show_idle_identity(&mut ctx);
        }
        if ctx.network_restart_at.is_some() {
            // A management response already scheduled a restart. Do not enter
            // any socket read (including another session's degraded blocking
            // read) before the deadline is serviced at the top of the loop.
            FreeRtos::delay_ms(20);
            continue;
        }
        if !wifi_config_ok {
            // No stored credential is usable (FW-M4) — a config error,
            // fixable only over USB. Exactly like the no-relay case below:
            // not the watchdog's case, and the cable stays fully served.
            last_relay_healthy = Instant::now();
            log::error!("[relay] no usable wifi credential in stored config");
            set_network_runtime(
                &mut ctx,
                NetworkRuntimeStage::ConfigError,
                true,
                false,
                NetworkRuntimeError::InvalidConfig,
            );
            let until = Instant::now() + Duration::from_secs(10);
            while Instant::now() < until {
                serve_offline(usb, &mut ctx, Some(&mut wifi), &mut sessions);
                FreeRtos::delay_ms(20);
            }
            continue;
        }
        let allow_roam = ctx.button_cards.is_empty()
            && ctx.card_screen_hold.is_none()
            && !crate::confirm::active()
            && ctx.ota_session.is_none()
            && ctx.network_trial_id.is_none()
            && ctx.network_restart_at.is_none();
        let selection_ready = wifi_selector.poll(
            &mut wifi, &wifi_candidates, &mut wifi_retry, allow_roam,
        );
        ctx.wifi_surveying = !selection_ready;
        if !selection_ready {
            last_relay_healthy = Instant::now();
            sessions.clear();
            set_network_runtime(
                &mut ctx, NetworkRuntimeStage::WifiConnecting,
                false, false, NetworkRuntimeError::None,
            );
            serve_offline(usb, &mut ctx, None, &mut sessions);
            FreeRtos::delay_ms(20);
            continue;
        }
        // Every relay session depends on the station link; restore it before
        // attempting any relay dial.
        if wifi_retry.needs_join(wifi.is_up().unwrap_or(false)) {
            // Offline is not rot: a restart cannot fix the AP, and USB
            // service (fixing credentials over the cable) must never be
            // interrupted. The health watchdog only times unhealthy periods
            // while the station link is up.
            last_relay_healthy = Instant::now();
            ctx.wifi_attempt_index = wifi_positions.get(wifi_retry.index()).copied().flatten();
            let previous_error = ctx.network_runtime.last_error_class;
            set_network_runtime(
                &mut ctx,
                NetworkRuntimeStage::WifiConnecting,
                false,
                false,
                previous_error,
            );
            if !sessions.is_empty() {
                log::warn!(
                    "[relay] wifi down; dropping {} live session(s)",
                    sessions.len()
                );
                sessions.clear();
            }
            wifi_disconnect_reason.store(0, Ordering::Release);
            // Polled, not waited on: the cable, the button and a scheduled
            // restart are all served for as long as the join runs (WifiJoin).
            let joined = match WifiJoin::start(&mut wifi, &wifi_candidates, &wifi_retry) {
                Err(error) => Err((WifiJoinStage::Connect, error)),
                Ok(mut join) => loop {
                    crate::wdt::feed();
                    match join.poll(&wifi) {
                        JoinPoll::Joined => break Ok(()),
                        JoinPoll::Failed(stage, error) => break Err((stage, error)),
                        JoinPoll::Pending => {}
                    }
                    network_state_tick(&mut ctx);
                    serve_offline(usb, &mut ctx, None, &mut sessions);
                    FreeRtos::delay_ms(20);
                },
            };
            if let Err((stage, e)) = joined {
                // Keep serving USB while wifi is unreachable, so a bad SSID or
                // password can always be fixed over the cable.
                log::error!("[relay] wifi connect failed: {e:?}; serving USB, retry in 3s");
                record_wifi_failure(&mut ctx, stage, &e, &wifi_disconnect_reason);
                // Rotate to the next stored network for the next attempt. With
                // a single configured network this re-selects the same one.
                wifi_selector.roam.failed(wifi_retry.index(), crate::uptime_s());
                wifi_retry.advance(wifi_candidates.len());
                set_network_runtime(
                    &mut ctx,
                    NetworkRuntimeStage::WifiConnecting,
                    false,
                    false,
                    NetworkRuntimeError::WifiUnavailable,
                );
                let until = Instant::now() + Duration::from_secs(3);
                while Instant::now() < until {
                    serve_offline(usb, &mut ctx, Some(&mut wifi), &mut sessions);
                    FreeRtos::delay_ms(20);
                }
                continue;
            }
            log::info!("[relay] wifi up");
            wifi_retry.mark_joined();
            wifi_selector.roam.reset();
            wifi_selector.next_survey = Instant::now() + Duration::from_secs(60);
            // The station is still pointed at the last candidate selected, so
            // that is the network it joined (a fallback, perhaps, not the
            // primary). Set before the stage change, which carries it.
            ctx.network_runtime.wifi_index = wifi_positions
                .get(wifi_retry.index())
                .copied()
                .flatten();
            set_network_runtime(
                &mut ctx,
                NetworkRuntimeStage::WifiReady,
                true,
                false,
                NetworkRuntimeError::None,
            );
        }

        // A locked boot may already have joined a fallback before unlock.
        // Both phases share the cursor, including for runtime reporting.
        ctx.network_runtime.wifi_index = wifi_positions
            .get(wifi_retry.index())
            .copied()
            .flatten();

        if relays.is_empty() {
            // Config error, fixable only over USB — not the watchdog's case.
            last_relay_healthy = Instant::now();
            log::error!("[relay] no relay configured");
            set_network_runtime(
                &mut ctx,
                NetworkRuntimeStage::ConfigError,
                true,
                false,
                NetworkRuntimeError::InvalidConfig,
            );
            // Keep the cable fully served while stuck — this state is only
            // fixable over USB.
            let until = Instant::now() + Duration::from_secs(10);
            while Instant::now() < until {
                serve_offline(usb, &mut ctx, Some(&mut wifi), &mut sessions);
                FreeRtos::delay_ms(20);
            }
            continue;
        }

        // Wake the panel promptly on a BOOT-button press, and serve USB, once
        // per pass regardless of how many sessions are live or connecting.
        // While an approval card is up the button belongs to that decision,
        // so the idle carousel does not get to consume the press.
        if !approval_card_open(&ctx) {
            service_button(&mut ctx);
        }
        // The cabled scan is blocking, unlike the roaming survey. Lend the
        // driver only between sessions and never while a survey owns its
        // scan results, keeping relay service and scan ownership intact.
        let blocked = if sessions.is_empty() && !wifi_selector.busy() {
            poll_usb(usb, &mut ctx, Some(&mut wifi), &mut sessions)
        } else {
            poll_usb(usb, &mut ctx, None, &mut sessions)
        };
        if blocked {
            // A cable card held the loop with nothing reading the relays:
            // excuse that silence, or a quiet relay trips SILENCE_LIMIT and
            // redials straight after. Nothing was heard, so last_rx (the
            // enrol card's liveness) is left alone, and so is last_ping, so a
            // ping goes out on the next idle tick and finds out.
            let now = Instant::now();
            let now_ms = uptime_ms();
            for s in sessions.iter_mut() {
                s.silence_from = now;
                // Same credit for a delivery probe in flight: it could not
                // have been read while the card held the loop.
                s.probe.credit(now_ms);
            }
        }

        // Advance any approval card. This is the whole point of holding the
        // ask rather than blocking inside the dispatch: the cable was served
        // immediately above, and the sessions are pumped immediately below,
        // both of them while the card is still on screen (#64).
        service_button_cards(&mut ctx, &mut sessions);

        // Anything an earlier pass approved but could not publish goes out on
        // whatever is live now, and ages out if nothing ever is (#82).
        flush_held_replies(&mut ctx, &mut sessions);

        // The primary dropped while a secondary was live: promote it. It is a
        // configured relay, already subscribed and past its catch-up, so the
        // signer never goes deaf while a replacement dials (#92).
        if !sessions.iter().any(|s| !s.pinned && !s.secondary) {
            if let Some(promoted) = sessions.iter_mut().find(|s| s.secondary) {
                promoted.secondary = false;
                if let Some(idx) = relays.iter().position(|r| same_relay(r, &promoted.url)) {
                    relay_idx = idx;
                }
                log::info!("[relay] {} takes over as the primary", relay_host(&promoted.url));
                ctx.relay_url = promoted.url.clone();
                ctx.network_runtime.relay_index = u8::try_from(relay_idx % relays.len()).ok();
                ctx.network_runtime.secondary_index = None;
                set_network_runtime(
                    &mut ctx,
                    NetworkRuntimeStage::Online,
                    true,
                    true,
                    NetworkRuntimeError::None,
                );
                secondary_idx = relay_idx.wrapping_add(1);
                secondary_next = Instant::now() + PRIMARY_BACKOFF;
            }
        }

        // Relay 1 is the home relay (common::home_relay): the rotation only
        // ever moves on, so without this a board that left it stays away, and
        // a client that knows only relay 1 cannot reach it. Before the primary
        // and secondary dials below, so whatever this frees is redialled on
        // this same pass.
        if !relays.is_empty() {
            let home = relays[0].clone();
            let primary_live = sessions.iter().any(|s| !s.pinned && !s.secondary);
            let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
            let largest = unsafe {
                esp_idf_svc::sys::heap_caps_get_largest_free_block(
                    esp_idf_svc::sys::MALLOC_CAP_8BIT,
                )
            };
            let now_ms = uptime_ms();
            let state = HomeState {
                relays: relays.len(),
                home_live: sessions.iter().any(|s| same_relay(&s.url, &home)),
                home_cooling: ctx.relay_cooldowns.cooling(relay_host(&home), now_ms),
                // No primary: the primary dial below is already choosing.
                suppress: !primary_live
                    || approval_card_open(&ctx)
                    || ctx.ota_session.is_some()
                    || !ctx.backup_sessions.is_idle()
                    || ctx.network_trial_id.is_some()
                    || relay_update.as_ref().is_some_and(|u| u.plan.in_round())
                    || sessions.iter().any(|se| !se.recv_timeout_on),
                secondary_fits: sessions.len() < MAX_SESSIONS
                    && free >= SECONDARY_MIN_FREE_HEAP
                    && largest >= SECONDARY_MIN_LARGEST_BLOCK,
                secondary_elsewhere: sessions
                    .iter()
                    .any(|s| s.secondary && !same_relay(&s.url, &home)),
            };
            match home_return.step(now_ms, state) {
                HomeAction::Nothing => {}
                HomeAction::DialSecondary => {
                    log::info!(
                        "[relay] back to {}: dialling it beside the primary (attempt {})",
                        relay_host(&home),
                        home_return.attempts()
                    );
                    secondary_idx = 0;
                    secondary_next = Instant::now();
                }
                HomeAction::FreeSecondary => {
                    if let Some(pos) = sessions.iter().position(|s| s.secondary) {
                        let freed = sessions.remove(pos);
                        log::info!(
                            "[relay] back to {}: closing the secondary on {} to make room",
                            relay_host(&home),
                            relay_host(&freed.url)
                        );
                        ctx.network_runtime.secondary_index = None;
                        retune_recv_timeouts(&mut sessions);
                    }
                    secondary_idx = 0;
                    secondary_next = Instant::now();
                }
                HomeAction::SwapPrimary => {
                    if let Some(pos) = sessions.iter().position(|s| !s.pinned && !s.secondary) {
                        let left = sessions.remove(pos);
                        log::info!(
                            "[relay] back to {}: one session fits, so leaving {} for it (attempt {})",
                            relay_host(&home),
                            relay_host(&left.url),
                            home_return.attempts()
                        );
                        retune_recv_timeouts(&mut sessions);
                    }
                    relay_idx = 0;
                    primary_next = Instant::now();
                }
            }
        }

        let on_trial = ctx.network_trial_id.is_some();

        // Ensure the primary session (rotates over the configured set).
        if !sessions.iter().any(|s| !s.pinned && !s.secondary) && Instant::now() >= primary_next {
            // Skip pin retries that are still waiting. Apply relay refusal
            // cooldowns to the remaining picks, with a spaced last-resort
            // probe when every eligible endpoint is cooling.
            let now = Instant::now();
            let step = {
                let urls: Vec<&str> = relays.iter().map(String::as_str).collect();
                let hosts: Vec<&str> = relays.iter().map(|r| relay_host(r)).collect();
                let live: Vec<&str> = sessions.iter().map(|s| s.url.as_str()).collect();
                relay_pins::primary_step(
                    &urls,
                    &hosts,
                    &live,
                    &ctx.relay_cooldowns,
                    relay_idx % relays.len(),
                    uptime_ms(),
                    |url| pin_dial_ready(&pinned, url, now),
                )
            };
            let (pick, replace_pin) = match step {
                relay_pins::PrimaryStep::Dial(pick) => (Some(pick), None),
                relay_pins::PrimaryStep::Promote { session, pick } if on_trial => {
                    // The configured dial is the trial's reachability proof.
                    (Some(pick), Some(session))
                }
                relay_pins::PrimaryStep::Promote { session, pick } => {
                    let promoted = &mut sessions[session];
                    promoted.pinned = false;
                    promoted.secondary = false;
                    relay_idx = pick.index;
                    log::info!(
                        "[relay] pinned {} takes over as the primary",
                        relay_host(&promoted.url)
                    );
                    ctx.relay_url = promoted.url.clone();
                    ctx.network_runtime.relay_index = u8::try_from(relay_idx % relays.len()).ok();
                    set_network_runtime(
                        &mut ctx,
                        NetworkRuntimeStage::Online,
                        true,
                        true,
                        NetworkRuntimeError::None,
                    );
                    secondary_idx = relay_idx.wrapping_add(1);
                    secondary_next = Instant::now() + PRIMARY_BACKOFF;
                    (None, None)
                }
                relay_pins::PrimaryStep::Idle => (None, None),
            };
            let all_cooling = pick.is_some_and(|p| p.all_cooling);
            if let Some(p) = pick {
                relay_idx = p.index;
            }
            let cooled_wait = all_cooling
                && last_cooled_dial.is_some_and(|t: Instant| t.elapsed() < COOLED_DIAL_SPACING);
            if let Some(session) = replace_pin.filter(|_| !cooled_wait) {
                // Release the existing socket before the trial's dial.
                drop(sessions.remove(session));
                retune_recv_timeouts(&mut sessions);
            }
            // A fresh mbedTLS session costs ~40-50 KB. Guard the dial to
            // avoid an allocation abort inside the TLS or WiFi stack.
            let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
            let largest = unsafe {
                esp_idf_svc::sys::heap_caps_get_largest_free_block(
                    esp_idf_svc::sys::MALLOC_CAP_8BIT,
                )
            };
            if pick.is_none() {
                // Promoted a live session, or every pick is waiting to retry.
                primary_next = Instant::now() + PRIMARY_BACKOFF;
            } else if cooled_wait {
                primary_next = last_cooled_dial.map_or_else(Instant::now, |t| t + COOLED_DIAL_SPACING);
            } else if free < DIAL_MIN_FREE_HEAP || largest < DIAL_MIN_LARGEST_BLOCK {
                log::warn!(
                    "[relay] heap too tight to dial (free {free} B, largest {largest} B); retry in 3s"
                );
                primary_next = Instant::now() + PRIMARY_BACKOFF;
            } else {
                if all_cooling {
                    last_cooled_dial = Some(Instant::now());
                    log::warn!(
                        "[relay] eligible relays refused us recently; trying {} (its cooldown ends soonest)",
                        relay_host(&relays[relay_idx % relays.len()])
                    );
                }
                let previous_error = ctx.network_runtime.last_error_class;
                set_network_runtime(
                    &mut ctx,
                    NetworkRuntimeStage::RelayConnecting,
                    true,
                    false,
                    previous_error,
                );
                let url = relays[relay_idx % relays.len()].clone();
                let host = relay_host(&url).to_string();
                if relays.len() > 1 {
                    log::info!(
                        "[relay] serving via {host} (relay {} of {})",
                        relay_idx % relays.len() + 1,
                        relays.len()
                    );
                }
                match connect_relay(&url, false, &mut ctx) {
                    Ok(s) => {
                        reset_pin_retry(&mut pinned, &url);
                        ctx.relay_url = url;
                        sessions.push(s);
                        retune_recv_timeouts(&mut sessions);
                        // Publish which relay this actually is before the
                        // status update, so the two land together and a host
                        // never reads `relay_connected: true` with no index.
                        ctx.network_runtime.relay_index =
                            u8::try_from(relay_idx % relays.len()).ok();
                        set_network_runtime(
                            &mut ctx,
                            NetworkRuntimeStage::SubscriptionSent,
                            true,
                            true,
                            NetworkRuntimeError::None,
                        );
                    }
                    Err(e) => {
                        back_off_pin(&mut pinned, &url);
                        note_dial_refusal(&url, &e, &mut ctx);
                        log::error!("[relay] {e}; failing over in 3s");
                        let error_class = runtime_error_class(&e);
                        set_network_runtime(
                            &mut ctx,
                            NetworkRuntimeStage::RelayConnecting,
                            true,
                            false,
                            error_class,
                        );
                        relay_idx = relay_idx.wrapping_add(1);
                        primary_next = Instant::now() + PRIMARY_BACKOFF;
                    }
                }
            }
        }

        // A pinned relay is one a client needs; the secondary is only
        // redundancy. When a pinned relay is due and the secondary holds the
        // last slot, the secondary gives it back.
        let pin_due = |p: &PinnedRelay, sessions: &[RelaySession], cooldowns: &RelayCooldowns| {
            Instant::now() >= p.next_attempt
                && !sessions.iter().any(|s| same_relay(&s.url, &p.url))
                && !cooldowns.cooling(relay_host(&p.url), uptime_ms())
                // During a trial the configured rotation opens these routes.
                && !(on_trial && relays.iter().any(|url| same_relay(url, &p.url)))
        };
        if sessions.len() >= MAX_SESSIONS
            && pinned.iter().any(|p| pin_due(p, &sessions, &ctx.relay_cooldowns))
        {
            if let Some(pos) = sessions.iter().position(|s| s.secondary) {
                let yielded = sessions.remove(pos);
                log::info!("[relay] secondary {} yields its slot to a pinned relay", relay_host(&yielded.url));
                ctx.network_runtime.secondary_index = None;
                secondary_next = Instant::now() + PRIMARY_BACKOFF;
                retune_recv_timeouts(&mut sessions);
            }
        }

        // Ensure pinned sessions, capacity and backoff permitting. A pinned
        // dial failing never advances the primary rotation, and no pinned dial
        // happens while any live session runs degraded (a blocking-read
        // session already stalls the loop; more sockets multiply the stall).
        let any_degraded = sessions.iter().any(|se| !se.recv_timeout_on);
        for p in pinned.iter_mut() {
            if sessions.len() >= MAX_SESSIONS || any_degraded {
                break;
            }
            if !pin_due(p, &sessions, &ctx.relay_cooldowns) {
                continue;
            }
            // Same heap guard as the pairing-time dial: never let an automatic
            // reconnect abort the chip on a tight heap. Counts as a failure so
            // the backoff still decays a persistently tight board to rare probes.
            let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
            let largest = unsafe {
                esp_idf_svc::sys::heap_caps_get_largest_free_block(
                    esp_idf_svc::sys::MALLOC_CAP_8BIT,
                )
            };
            if free < DIAL_MIN_FREE_HEAP || largest < DIAL_MIN_LARGEST_BLOCK {
                let delay = p.back_off();
                log::warn!(
                    "[relay] pinned {}: heap too tight for a second session (free {free} B, largest {largest} B); retry in {}s",
                    p.url,
                    delay.as_secs()
                );
                continue;
            }
            match connect_relay(&p.url, true, &mut ctx) {
                Ok(s) => {
                    log::info!("[relay] pinned relay joined: {}", p.url);
                    p.connected();
                    sessions.push(s);
                    retune_recv_timeouts(&mut sessions);
                }
                Err(e) => {
                    note_dial_refusal(&p.url, &e, &mut ctx);
                    let delay = p.back_off();
                    log::warn!(
                        "[relay] pinned {}: {e}; retry in {}s",
                        p.url,
                        delay.as_secs()
                    );
                }
            }
        }

        // A second configured relay, when the slot is free and the heap can
        // spare it (#92). The primary alone hears only its own relay, and one
        // that silently stops delivering hides every wrap and request sent
        // there, while clients and senders publish to all of them.
        if relays.len() > 1
            && sessions.len() < MAX_SESSIONS
            && sessions.iter().any(|s| !s.pinned && !s.secondary)
            && !sessions.iter().any(|se| !se.recv_timeout_on)
            && ctx.network_trial_id.is_none()
            && ctx.ota_session.is_none()
            && ctx.backup_sessions.is_idle()
            // A relay update round closes the secondary and keeps it closed
            // until the round ends, so its dials never make a third session.
            && !relay_update.as_ref().is_some_and(|u| u.plan.in_round())
            && Instant::now() >= secondary_next
        {
            let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
            let largest = unsafe {
                esp_idf_svc::sys::heap_caps_get_largest_free_block(
                    esp_idf_svc::sys::MALLOC_CAP_8BIT,
                )
            };
            // Never a cooling relay: the secondary is only redundancy, and the
            // primary already guarantees the board something to listen on.
            let now = Instant::now();
            let now_ms = uptime_ms();
            let candidate = (0..relays.len())
                .map(|k| (secondary_idx.wrapping_add(k)) % relays.len())
                .find(|&k| {
                    !sessions.iter().any(|s| same_relay(&s.url, &relays[k]))
                        && pin_dial_ready(&pinned, &relays[k], now)
                        && !ctx.relay_cooldowns.cooling(relay_host(&relays[k]), now_ms)
                });
            if free < SECONDARY_MIN_FREE_HEAP || largest < SECONDARY_MIN_LARGEST_BLOCK {
                // Not a failure: the board simply cannot spare it now.
                secondary_next = Instant::now() + PINNED_BACKOFF_MAX;
            } else if let Some(k) = candidate {
                let url = relays[k].clone();
                match connect_secondary(&url, &mut ctx) {
                    Ok(s) => {
                        reset_pin_retry(&mut pinned, &url);
                        log::info!(
                            "[relay] also listening on {} (relay {} of {})",
                            relay_host(&url),
                            k + 1,
                            relays.len()
                        );
                        sessions.push(s);
                        retune_recv_timeouts(&mut sessions);
                        secondary_idx = k;
                        secondary_fails = 0;
                        ctx.network_runtime.secondary_index = u8::try_from(k).ok();
                    }
                    Err(e) => {
                        back_off_pin(&mut pinned, &url);
                        note_dial_refusal(&url, &e, &mut ctx);
                        secondary_fails = secondary_fails.saturating_add(1);
                        let delay = (PINNED_BACKOFF * (1u32 << secondary_fails.min(6))).min(PINNED_BACKOFF_MAX);
                        log::warn!("[relay] secondary {}: {e}; retry in {}s", relay_host(&url), delay.as_secs());
                        secondary_idx = k.wrapping_add(1);
                        secondary_next = Instant::now() + delay;
                    }
                }
            }
        }

        // Relay-health watchdog: a session that is live while the heap can
        // still place a response proves the signer useful. Anything else —
        // every dial refused or failing, or a heap too fragmented to publish
        // — sustained for RELAY_HEALTH_RESTART_AFTER is rot a reboot alone
        // clears, so take a controlled one and attribute it: the crumb
        // survives a software reset and the next boot reports it.
        let health_now = Instant::now();
        let heap_log_due = health_now >= next_heap_log;
        if !sessions.is_empty() || heap_log_due {
            let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
            let largest = unsafe {
                esp_idf_svc::sys::heap_caps_get_largest_free_block(
                    esp_idf_svc::sys::MALLOC_CAP_8BIT,
                )
            };
            if !sessions.is_empty() && largest >= RELAY_HEALTH_MIN_BLOCK {
                last_relay_healthy = health_now;
            }
            if largest < SECONDARY_SHED_BLOCK {
                if let Some(pos) = sessions.iter().position(|s| s.secondary) {
                    let shed = sessions.remove(pos);
                    log::warn!(
                        "[relay] heap tight (largest {largest} B): closing the secondary on {}",
                        relay_host(&shed.url)
                    );
                    ctx.network_runtime.secondary_index = None;
                    secondary_next = health_now + PINNED_BACKOFF_MAX;
                    retune_recv_timeouts(&mut sessions);
                }
            }
            if heap_log_due {
                log::info!(
                    "[relay] heap: free {free} B, largest {largest} B, {} session(s)",
                    sessions.len()
                );
                next_heap_log = health_now + RELAY_HEAP_LOG_INTERVAL;
            }
        }
        if ctx.network_trial_id.is_none()
            && ctx.ota_session.is_none()
            && health_now.duration_since(last_relay_healthy) >= RELAY_HEALTH_RESTART_AFTER
        {
            let largest = unsafe {
                esp_idf_svc::sys::heap_caps_get_largest_free_block(
                    esp_idf_svc::sys::MALLOC_CAP_8BIT,
                )
            };
            log::error!(
                "[relay] no usable relay session for {}s (largest free block {largest} B); restarting to clear the heap",
                RELAY_HEALTH_RESTART_AFTER.as_secs()
            );
            crate::crash_crumb::set(&format!(
                "relay watchdog: deaf {}s largest {}k",
                RELAY_HEALTH_RESTART_AFTER.as_secs(),
                largest / 1024
            ));
            FreeRtos::delay_ms(200);
            unsafe { esp_idf_svc::sys::esp_restart() };
        }

        if sessions.is_empty() {
            // Nothing live and nothing dialled this pass — don't busy-spin.
            FreeRtos::delay_ms(20);
            continue;
        }

        // Phone unlock: tell the phones about a relay change, one old relay
        // per pass. Not during a network trial (the list may yet roll back),
        // an OTA, or while a card waits for the owner.
        if relay_update.is_some()
            && ctx.network_trial_id.is_none()
            && ctx.ota_session.is_none()
            && !screen_busy(&ctx)
        {
            service_relay_update(
                &mut relay_update,
                &mut ctx,
                &mut sessions,
                &mut pinned,
                &wifi,
                &relays,
            );
        }

        // Pump each session: split-borrow the active one out so management
        // commands arriving on it can dial/address the others.
        let mut i = 0;
        while i < sessions.len() {
            let mut s = sessions.swap_remove(i);
            let step = {
                let mut pool = RelayPool {
                    others: &mut sessions,
                    pinned: &mut pinned,
                };
                session_step(&mut s, &mut ctx, &mut pool)
            };
            match step {
                Ok(()) if s.secondary && ctx.shed_secondary => {
                    // A pairing arrived through the secondary and dialled the
                    // client's relay into the pool: the slot is the pin's now.
                    ctx.shed_secondary = false;
                    log::info!("[relay] secondary {} closed for a pairing's relay", relay_host(&s.url));
                    ctx.network_runtime.secondary_index = None;
                    secondary_next = Instant::now() + PINNED_BACKOFF_MAX;
                    retune_recv_timeouts(&mut sessions);
                }
                Ok(()) => {
                    sessions.insert(i.min(sessions.len()), s);
                    i += 1;
                }
                Err(e) if s.secondary => {
                    back_off_pin(&mut pinned, &s.url);
                    secondary_fails = secondary_fails.saturating_add(1);
                    let delay = (PINNED_BACKOFF * (1u32 << secondary_fails.min(6))).min(PINNED_BACKOFF_MAX);
                    log::warn!("[relay] secondary {} dropped: {e}; next in {}s", relay_host(&s.url), delay.as_secs());
                    ctx.network_runtime.secondary_index = None;
                    secondary_idx = secondary_idx.wrapping_add(1);
                    secondary_next = Instant::now() + delay;
                    retune_recv_timeouts(&mut sessions);
                }
                Err(e) => {
                    back_off_pin(&mut pinned, &s.url);
                    if s.pinned {
                        log::warn!("[relay] pinned {} dropped: {e}", s.url);
                    } else {
                        log::error!("[relay] {e}; failing over in 3s");
                        let error_class = runtime_error_class(&e);
                        set_network_runtime(
                            &mut ctx,
                            NetworkRuntimeStage::RelayConnecting,
                            true,
                            false,
                            error_class,
                        );
                        relay_idx = relay_idx.wrapping_add(1);
                        primary_next = Instant::now() + PRIMARY_BACKOFF;
                    }
                    retune_recv_timeouts(&mut sessions);
                    // `s` dropped here; do not advance `i` — swap_remove moved
                    // a new candidate into this position.
                }
            }
        }

        // The persona set changed this pass (derive or removal, over any
        // transport): rebuild the "hw" subscription and re-REQ it on every
        // live session NOW — the same-id REQ replaces the filters server-side
        // — instead of waiting for a reconnect or the keepalive re-REQ (which
        // would resend the stale stored filters). The stored copy is updated
        // so the keepalive stays truthful. A failed send is left to the
        // session's own silence/reconnect machinery.
        // A RECEIVE card settling, or the letterbox regaining room, raises
        // the same flag: the catch-up filter goes out once, and the stored
        // keepalive copy stays live-only.
        // Re-run once ANY room appears (a trusted sender's room is the
        // wider of the two); a stranger's wrap that still does not fit is
        // cheaply deferred again.
        if ctx.wrap_retry_when_room
            && crate::notes::with_locker(|n| n.store.has_room_for_received(true))
        {
            ctx.wrap_retry_when_room = false;
            ctx.resubscribe_needed = true;
        }
        if ctx
            .wrap_lapsed
            .first()
            .is_some_and(|(_, at)| at.elapsed() >= LAPSED_WRAP_RETRY)
        {
            let (id, _) = ctx.wrap_lapsed.remove(0);
            ctx.wrap_seen.retain(|seen| *seen != id);
            ctx.resubscribe_needed = true;
        }
        if ctx.resubscribe_needed {
            ctx.resubscribe_needed = false;
            if !sessions.is_empty() {
                let sub_req = build_sub_req(&ctx, true);
                let keepalive_req = build_sub_req(&ctx, false);
                ctx.catch_up = Some(CatchUp { delivered: 0, oldest: u64::MAX, pages: 0 });
                for s in sessions.iter_mut() {
                    s.sub_req = keepalive_req.clone();
                    s.last_resub = Instant::now();
                    if let Err(e) = ws_send(&mut s.tls, OP_TEXT, sub_req.as_bytes()) {
                        log::warn!(
                            "[relay] persona resubscribe on {} failed: {e}; session will heal on reconnect",
                            s.url
                        );
                    }
                }
                log::info!("[relay] re-subscribed with the fresh persona set");
            }
        }

        // A revoke (relay or USB) may have orphaned a pinned relay: prune the
        // list when its creating slot is gone, and close any session whose pin
        // was dropped. Cheap (slots × pinned, pinned ≤ 1) so it runs each pass.
        if prune_pinned(&mut pinned, ctx.policy_engine) {
            let _ = save_pinned(ctx.nvs, &pinned);
        }
        let before = sessions.len();
        sessions.retain(|se| !se.pinned || pinned.iter().any(|p| same_relay(&p.url, &se.url)));
        if sessions.len() != before {
            log::info!("[relay] closed pinned session(s) after revoke");
            retune_recv_timeouts(&mut sessions);
        }

        // Burn-in protection is global, not per-session: blank the OLED after
        // inactivity; a PRG press (top of loop) or a request wakes it.
        let now = Instant::now();
        if ctx.display_on && now.duration_since(ctx.last_activity) >= DISPLAY_TIMEOUT {
            crate::oled::sleep_display(ctx.display);
            ctx.display_on = false;
            ctx.idle_page = 0;
            // Observable on the serial tap: lets a bench run measure how long
            // an outcome card actually stayed lit before burn-in blanking.
            log::info!("[relay] display blanked after inactivity");
        }
    }
}

/// Apply delayed network restarts only from the outer relay loop, after the
/// management handler has returned and its encrypted response has been sent.
/// A live candidate that is never committed is aborted and rebooted back to A.
fn network_state_tick(ctx: &mut SignCtx) {
    let now = Instant::now();
    // Deferred while a card is up, not cancelled: the deadline stays pending
    // so the identity screen still returns once the operator has answered.
    // Firing it under a live card is what put "N masters loaded" over a
    // RECEIVE card in the section 14 bench run.
    if ctx
        .network_display_restore_at
        .map(|deadline| now >= deadline)
        .unwrap_or(false)
        && !approval_card_open(ctx)
    {
        ctx.network_display_restore_at = None;
        show_idle_identity(ctx);
    }

    if ctx
        .network_restart_at
        .map(|deadline| now >= deadline)
        .unwrap_or(false)
    {
        log::info!("[relay] applying scheduled network restart");
        FreeRtos::delay_ms(100);
        unsafe { esp_idf_svc::sys::esp_restart() };
    }

    if ctx
        .network_trial_deadline
        .map(|deadline| now >= deadline)
        .unwrap_or(false)
    {
        let transaction_id = ctx.network_trial_id.clone().unwrap_or_default();
        log::warn!(
            "[relay] network trial {} timed out before commit — rolling back",
            transaction_id
        );
        match crate::net_config_store::rollback_trial(ctx.nvs, &transaction_id) {
            Ok(true) => {
                // Commit crossed the authoritative active=B write before its
                // ACK/cleanup failed. Finalisation won; never reboot/rollback B.
                log::info!("[relay] timed trial reconciled as already committed");
                ctx.network_trial_id = None;
                ctx.network_trial_deadline = None;
                return;
            }
            Ok(false) => {}
            Err(_) => {
                if crate::net_config_store::read_trial(ctx.nvs).is_some() {
                    // NVS may be transiently unable to write the terminal
                    // marker. Preserve the last valid trial proof and retry;
                    // never erase/reboot a possibly committed transaction.
                    log::error!(
                        "[relay] network trial finalisation failed; retaining proof for retry"
                    );
                    ctx.network_trial_deadline = Some(Instant::now() + Duration::from_secs(10));
                    return;
                }
                // Only genuinely unreadable/corrupt trial state is safe to
                // clear before returning to untouched active A.
                let _ = crate::net_config_store::clear_trial(ctx.nvs);
            }
        }
        show_network_feedback(ctx, NetworkDisplayState::UpdateFailed, true, None);
        FreeRtos::delay_ms(800);
        show_network_feedback(ctx, NetworkDisplayState::RollingBack, true, None);
        FreeRtos::delay_ms(800);
        unsafe { esp_idf_svc::sys::esp_restart() };
    }
}

/// Split `RECV_TIMEOUT_MS` across live sessions so one pass of the pump loop
/// still wakes about once a second for USB and keepalive work, no matter how
/// many sockets are quiet.
fn retune_recv_timeouts(sessions: &mut [RelaySession]) {
    let n = sessions.len().max(1) as i64;
    for s in sessions.iter_mut() {
        if s.recv_timeout_on {
            if let Err(e) = set_recv_timeout(&mut s.tls, RECV_TIMEOUT_MS / n) {
                log::warn!("[relay] recv-timeout retune failed on {}: {e}", s.url);
            }
        }
    }
}

/// The subscription REQ for one session. NIP-46 (24133) is addressable to any
/// served identity — each master AND every derived persona — so a persona's
/// bunker URI reaches the device exactly as it does on the USB path.
/// Management (24134), when an operator is configured, stays master-only: the
/// master pubkey is the v1 management address; personas are signing-only. Two
/// filters keep that boundary explicit. limit:0 → no stored replay, live
/// stream only. A third filter fetches our own masters' kind-0 profiles (by
/// author, limit:1 → the stored replaceable event) for the idle screen name.
/// `catch_up` widens the gift-wrap filter to stored events; see there.
fn build_sub_req(ctx: &SignCtx, catch_up: bool) -> String {
    let quoted = |pk: &[u8; 32]| format!("\"{}\"", hex_encode(pk));
    let master_p = ctx
        .masters
        .iter()
        .map(|m| quoted(&m.pubkey))
        .collect::<Vec<_>>();
    let master_p_list = master_p.join(",");
    // Served identities, then the delivery self-check's probe key: the probe
    // is p-tagged to that key, so it comes back through this very filter
    // object without ever being addressed to an identity that another signer
    // of it (a Pi heartwoodd on the same master) also serves. Every REQ the
    // loop sends ("hw" at connect, the keepalive copy, the persona
    // re-subscribe) is built here, so the key is never dropped.
    let served: Vec<String> = ctx
        .masters
        .iter()
        .map(|m| hex_encode(&m.pubkey))
        .chain(ctx.personas.iter().map(|p| hex_encode(&p.pubkey)))
        .collect();
    let nip46_p_list = delivery_probe::nip46_p_values(&served, &ctx.probe_key.pk_hex)
        .iter()
        .map(|pk| format!("\"{pk}\""))
        .collect::<Vec<_>>()
        .join(",");
    // The stored profile on connect; the keepalive copy is live-only, or the
    // relay would replay the same kind-0 at every re-REQ. Same sub id, so the
    // filter stays in place and a profile edit still arrives live.
    let profile_limit = if catch_up { 1 } else { 0 };
    let profile_filter = format!(
        r##"{{"kinds":[0],"authors":[{master_p_list}],"limit":{profile_limit}}}"##
    );
    // Bearer notes gift-wrapped to a master npub. A wrap is a stored event
    // and nobody but this device can open one sealed to its key, so the
    // connect-time REQ (and the one after a settled card) asks for what
    // arrived while the device was off: newest first, bounded, and no older
    // than the last decision less the NIP-59 backdate. The keepalive re-REQ
    // goes back to live-only so the relay is not replaying at every re-REQ.
    let wrap_filter = if catch_up {
        wrap_catch_up_filter(ctx, None)
    } else {
        format!(r##"{{"kinds":[{GIFT_WRAP_KIND}],"#p":[{master_p_list}],"limit":0}}"##)
    };
    if ctx.op_mgmt.is_some() {
        format!(
            r##"["REQ","hw",{{"kinds":[{NIP46_KIND}],"#p":[{nip46_p_list}],"limit":0}},{{"kinds":[{MGMT_KIND}],"#p":[{master_p_list}],"limit":0}},{profile_filter},{wrap_filter}]"##
        )
    } else {
        format!(
            r##"["REQ","hw",{{"kinds":[{NIP46_KIND}],"#p":[{nip46_p_list}],"limit":0}},{profile_filter},{wrap_filter}]"##
        )
    }
}

/// At the end of a catch-up page: if the relay filled it, there may be
/// older wraps behind it, so ask for the next page below the oldest seen,
/// on a side subscription that is closed again once it has answered.
fn continue_catch_up(s: &mut RelaySession, ctx: &mut SignCtx) {
    let Some(c) = ctx.catch_up.as_mut() else {
        return;
    };
    let full_page = c.delivered >= heartwood_common::wrap_ledger::CATCH_UP_LIMIT;
    if full_page && c.pages < CATCH_UP_MAX_PAGES && c.oldest > 0 {
        c.pages += 1;
        c.delivered = 0;
        let until = c.oldest - 1;
        let page = c.pages;
        let req = format!(r##"["REQ","{CATCH_UP_PAGE_SUB}",{}]"##, wrap_catch_up_filter(ctx, Some(until)));
        match ws_send(&mut s.tls, OP_TEXT, req.as_bytes()) {
            Ok(()) => log::info!("[relay] catch-up page {page}: wraps older than {until}"),
            Err(e) => {
                log::warn!("[relay] catch-up page failed to send: {e}");
                ctx.catch_up = None;
            }
        }
        return;
    }
    if c.pages > 0 {
        if full_page {
            log::warn!("[relay] catch-up stopped after {} pages with more behind", c.pages);
        }
        let close = format!(r##"["CLOSE","{CATCH_UP_PAGE_SUB}"]"##);
        let _ = ws_send(&mut s.tls, OP_TEXT, close.as_bytes());
    }
    ctx.catch_up = None;
}

/// The stored-wrap filter: newest CATCH_UP_LIMIT, no older than the ledger
/// allows, and when paging, strictly older than `until`.
fn wrap_catch_up_filter(ctx: &SignCtx, until: Option<u64>) -> String {
    let master_p_list = ctx
        .masters
        .iter()
        .map(|m| format!("\"{}\"", hex_encode(&m.pubkey)))
        .collect::<Vec<_>>()
        .join(",");
    let since = ctx
        .wrap_ledger
        .since(wall_clock_estimate())
        .map(|s| format!(r##","since":{s}"##))
        .unwrap_or_default();
    let until = until.map(|u| format!(r##","until":{u}"##)).unwrap_or_default();
    format!(
        r##"{{"kinds":[{GIFT_WRAP_KIND}],"#p":[{master_p_list}]{since}{until},"limit":{}}}"##,
        heartwood_common::wrap_ledger::CATCH_UP_LIMIT
    )
}

/// Open one relay session: TLS → WS handshake → recv timeout → subscribe.
fn connect_relay(url: &str, pinned: bool, ctx: &mut SignCtx) -> Result<RelaySession, String> {
    let sub_req = build_sub_req(ctx, true);
    let keepalive_req = build_sub_req(ctx, false);
    ctx.catch_up = Some(CatchUp { delivered: 0, oldest: u64::MAX, pages: 0 });
    // A session without the recv timeout would starve its peers, so a pinned
    // dial (or a network trial, whose rollback deadline must stay live)
    // refuses to run degraded.
    let require_recv_timeout = pinned || ctx.network_trial_id.is_some();
    connect_relay_raw(url, sub_req, pinned, require_recv_timeout)
        .map(|mut s| {
            s.sub_req = keepalive_req;
            s
        })
        .map_err(|e| {
        if e == RECV_TIMEOUT_REQUIRED && require_recv_timeout {
            if pinned {
                "pinned relay needs a recv timeout (would starve the primary)".into()
            } else {
                "network trial needs a recv timeout (rollback deadline must remain live)".into()
            }
        } else {
            e
        }
    })
}

/// A second configured relay beside the primary (#92). Like a pinned session
/// it may never run degraded: a blocking read on it would starve the primary.
fn connect_secondary(url: &str, ctx: &mut SignCtx) -> Result<RelaySession, String> {
    let sub_req = build_sub_req(ctx, true);
    let keepalive_req = build_sub_req(ctx, false);
    ctx.catch_up = Some(CatchUp { delivered: 0, oldest: u64::MAX, pages: 0 });
    connect_relay_raw(url, sub_req, false, true)
        .map(|mut s| {
            s.sub_req = keepalive_req;
            s.secondary = true;
            s
        })
        .map_err(|e| {
            if e == RECV_TIMEOUT_REQUIRED {
                "secondary relay needs a recv timeout (would starve the primary)".into()
            } else {
                e
            }
        })
}

/// Relay sessions opened since boot (every dial that returns `Ok`), reported by
/// `get_status` as `relay_connects` to correlate heap drift with reconnects.
static RELAY_CONNECTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Unused stack of each task that runs firmware Rust code, plus two C-only
/// controls, as `get_status`'s `stack_free` (`heartwood_common::task_stacks`):
/// bytes never touched since the task started, `null` for a task not running.
/// Read here, on the main task, from each task's handle; a lookup that finds
/// nothing is never passed on, since a null handle would read the caller's.
fn stack_free() -> serde_json::Value {
    use esp_idf_svc::sys::{uxTaskGetStackHighWaterMark, xTaskGetHandle, TaskHandle_t};
    use heartwood_common::task_stacks::{BTN_LATCH_KEY, TASKS_BY_NAME};
    let mark = |task: TaskHandle_t| -> serde_json::Value {
        if task.is_null() {
            serde_json::Value::Null
        } else {
            unsafe { uxTaskGetStackHighWaterMark(task) }.into()
        }
    };
    let mut marks = serde_json::Map::new();
    for (key, name) in TASKS_BY_NAME {
        marks.insert((*key).into(), mark(unsafe { xTaskGetHandle(name.as_ptr()) }));
    }
    marks.insert(BTN_LATCH_KEY.into(), mark(crate::button::latch_task()));
    marks.into()
}

/// Sentinel error: the relay socket could not be given a recv timeout and the
/// caller required one (see [`connect_relay_raw`]).
const RECV_TIMEOUT_REQUIRED: &str = "recv-timeout required";

/// Open one relay session against a caller-supplied subscription. Split from
/// [`connect_relay`] so the locked-boot vault phase can subscribe for vault
/// deliveries without a full SignCtx. When `require_recv_timeout` is set and
/// the socket refuses one, fails with [`RECV_TIMEOUT_REQUIRED`].
fn connect_relay_raw(
    url: &str,
    sub_req: String,
    pinned: bool,
    require_recv_timeout: bool,
) -> Result<RelaySession, String> {
    let host = relay_host(url).to_string();
    // Rolling activity marker over the TLS handshake — the other place a
    // panic could strike (cert/allocation) with no request in flight.
    crate::crash_crumb::set(&format!("relay connecting {host}"));
    let mut tls = EspTls::new().map_err(|e| format!("tls init: {e:?}"))?;
    let mut tls_cfg = TlsConfig::new();
    tls_cfg.common_name = Some(&host);
    tls_cfg.timeout_ms = 10_000;
    // TCP keepalive: probe an idle link so a dead peer/NAT mapping tears the
    // socket down (~25s) instead of blocking `read` forever. Probe ACKs are
    // handled by the peer's TCP stack, so this also keeps the link alive during
    // the up-to-30s sign-approval button wait.
    tls_cfg.keep_alive_cfg = Some(KeepAliveConfig {
        enable: true,
        idle: Duration::from_secs(10),
        interval: Duration::from_secs(5),
        count: 3,
    });
    // Config::new() defaults use_crt_bundle_attach = true → Mozilla CA bundle.
    tls.connect(&host, TLS_PORT, &tls_cfg)
        .map_err(|e| format!("tls connect {host}: {e:?}"))?;
    log::info!("[relay] TLS connected to {host}:{TLS_PORT}");

    // The TLS timeout above ends with `connect`. The HTTP Upgrade temporarily
    // makes the underlying socket nonblocking and drives EspTls itself against
    // one absolute deadline, so a partial TLS record cannot restart a blocking
    // socket timeout. The original fd flags are restored before this returns.
    let upgrade_started = Instant::now();
    let server_time = ws_handshake(&mut tls, &host, upgrade_started)?;
    log::info!("[relay] websocket open ({url})");

    // From here on, reads are paced by a shorter recv timeout so the pump wakes
    // periodically to ping / check silence. If this fails we degrade to
    // blocking reads (still functional for single
    // round-trips, just without the WS-ping/silence layer) rather than tearing
    // the session down — TCP keepalive still guards against a dead socket.
    // Note: a session without the timeout would starve its peers, so a pinned
    // dial refuses to run degraded (checked at the dial site).
    let recv_timeout_on = match set_recv_timeout(&mut tls, RECV_TIMEOUT_MS) {
        Ok(()) => true,
        Err(e) => {
            log::warn!(
                "[relay] recv-timeout unavailable ({e}); blocking reads, TCP-keepalive only"
            );
            false
        }
    };
    if !recv_timeout_on && require_recv_timeout {
        return Err(RECV_TIMEOUT_REQUIRED.into());
    }

    // A send timeout bounds how long a publish to a stalled peer can hold the
    // loop (see SEND_TIMEOUT_MS). Failure degrades to blocking sends — same
    // posture as the recv timeout above — but on lwIP both use one setsockopt
    // path, so if the recv timeout landed this one will too.
    if let Err(e) = set_send_timeout(&mut tls, SEND_TIMEOUT_MS) {
        log::warn!("[relay] send-timeout unavailable ({e}); blocking sends");
    }

    // An empty REQ is a publish-only connection (see `publish_once`).
    if !sub_req.is_empty() {
        ws_send(&mut tls, OP_TEXT, sub_req.as_bytes())?;
        log::info!("[relay] subscribed on {url}");
    }

    let now = Instant::now();
    RELAY_CONNECTS.fetch_add(1, Ordering::Relaxed);
    Ok(RelaySession {
        tls,
        url: url.to_string(),
        rx: Vec::with_capacity(READ_BUF),
        last_rx: now,
        last_ping: now,
        silence_from: now,
        last_resub: now,
        recv_timeout_on,
        server_time,
        sub_req,
        pinned,
        secondary: false,
        skip: 0,
        resubs: 0,
        probe: SessionProbe::new(uptime_ms()),
        probe_id: None,
        auth: RelayAuth::new(),
    })
}

// ---------------------------------------------------------------------------
// Locked-boot vault phase (WiFi-standalone)
// ---------------------------------------------------------------------------

/// Ephemeral kind: locked-signer boot announcement, device → operator. Signed
/// by the one-time unlock keypair; content is unauthenticated metadata only.
pub const LOCKED_ANNOUNCE_KIND: u64 = 24135;
/// Ephemeral kind: vault-key delivery, operator → one-time unlock pubkey.
/// Content is NIP-44(operator → unlock_pk) of the 64-char hex vault key.
pub const VAULT_DELIVERY_KIND: u64 = 24136;
/// How often a locked signer re-announces. Ephemeral events are not stored,
/// so an operator who opens Sapwood after the boot must still hear it.
const LOCKED_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(60);
/// How long a publish-only connection waits for the relay's OK frames.
const PUBLISH_ONCE_ACK_WAIT: Duration = Duration::from_secs(3);


/// Publish the locked-boot announcement: a one-time unlock pubkey the
/// operator's Sapwood can encrypt the vault key to. See the security notes on
/// [`locked_relay_phase`].
fn publish_locked_announce(
    tls: &mut Tls,
    secp: &Arc<Secp256k1<SignOnly>>,
    unlock_sk: &[u8; 32],
    unlock_pk_hex: &str,
    op_mgmt: &[u8; 32],
    created_at: u64,
) -> Result<(), String> {
    let unsigned = UnsignedEvent {
        pubkey: unlock_pk_hex.to_string(),
        // Wall clock, sampled from the relay — NOT seconds-since-boot, which is
        // what this used to send. Relays age-filter ephemeral events precisely
        // *because* they are forwarded live rather than stored, and a freshly
        // booted signer stamping `created_at` in the low tens is announcing
        // from January 1970. Measured 2026-09-07 publishing this very kind:
        // nos.lol and relay.damus.io both answered `invalid: ephemeral event
        // expired`, relay.primal.net dropped it with no OK at all, and all
        // three accepted the identical event carrying a wall clock. The
        // announcement therefore never reached an operator, the one-time
        // unlock pubkey was never learned, no kind-24136 delivery could be
        // addressed, and every unlock fell back to the cable — which is the
        // whole thing the WiFi path exists to avoid.
        created_at,
        kind: LOCKED_ANNOUNCE_KIND,
        tags: vec![vec!["p".to_string(), hex_encode(op_mgmt)]],
        content: "{\"status\":\"locked\"}".to_string(),
    };
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = sign::sign_hash(secp, unlock_sk, &event_id).map_err(|e| format!("sign: {e}"))?;
    let signed = SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    };
    ws_send_event(tls, &signed)?;
    log::info!("[relay] locked: announced unlock pubkey {}…", &unlock_pk_hex[..16]);
    Ok(())
}

/// Serve the relays while the seeds are locked: announce the one-time unlock
/// pubkey, wait for the operator's vault-key delivery, and keep the USB cable
/// live for PIN/vault unlock. Returns once the seeds are decrypted in RAM.
///
/// Security notes (docs/specs/2026-08-08-encrypted-at-rest-unlock-design.md):
/// - The unlock keypair is generated fresh each locked boot and lives only in
///   RAM — a flash dump yields no unlock capability.
/// - Delivery is a live push to an ephemeral kind addressed to the one-time
///   pubkey; relays never store it, so there is no standing ciphertext to
///   scrape.
/// - The announcement is NOT authenticated (it cannot be — every attesting
///   key is locked). A fake announcement could phish a vault key out of an
///   inattentive operator, but exploiting it still requires the physical
///   flash. Sapwood therefore never auto-sends: the operator taps, and the UI
///   tells them to unlock only a signer they know rebooted.
#[allow(clippy::too_many_arguments)]
/// Client configuration for one stored network. The auth/PMF pairing keeps
/// the original single-network behaviour: ESP-IDF treats auth_method as a
/// minimum-strength scan threshold, so WPA2 admits WPA2 and stronger WPA3
/// APs, while PMF-capable supplies the WPA3 requirement without excluding a
/// WPA2 AP that does not advertise PMF. Open networks advertise no PMF.
///
/// Returns `None` when a stored credential does not fit the fixed-capacity
/// ESP-IDF fields — never a panic (FW-M4): a malformed stored config must
/// degrade to a USB-servable config error, not a boot loop.
fn wifi_client_config(ssid: &str, password: &str) -> Option<WifiConfig> {
    let (auth, pmf_cfg) = if password.is_empty() {
        (AuthMethod::None, PmfConfiguration::NotCapable)
    } else {
        (
            AuthMethod::WPA2Personal,
            PmfConfiguration::Capable { required: false },
        )
    };
    Some(WifiConfig::Client(ClientConfiguration {
        ssid: ssid.try_into().ok()?,
        password: password.try_into().ok()?,
        auth_method: auth,
        pmf_cfg,
        ..Default::default()
    }))
}

/// Adapter for the host-tested retry sequence. A failed configuration is
/// propagated: connecting here with the previous SSID would fake a rotation.
struct WifiStation<'a, 'd> {
    wifi: &'a mut BlockingWifi<EspWifi<'d>>,
    candidates: &'a [(String, String)],
}

impl crate::wifi_retry::Station for WifiStation<'_, '_> {
    type Error = esp_idf_svc::sys::EspError;

    fn disconnect(&mut self) -> Result<(), Self::Error> {
        // Also cancels a pending association. Waiting for the disconnect
        // event when associated prevents a stale is_up() from completing the
        // new join before the driver has left the old AP.
        self.wifi.wifi_mut().disconnect()?;
        self.wifi.wifi_wait_while(
            || self.wifi.is_connected(),
            Some(Duration::from_secs(1)),
        )
    }

    fn configure(&mut self, index: usize) -> Result<(), Self::Error> {
        let invalid = || Self::Error::from_infallible::<{ esp_idf_svc::sys::ESP_ERR_INVALID_ARG }>();
        let (ssid, password) = self.candidates.get(index).ok_or_else(invalid)?;
        let config = wifi_client_config(ssid, password).ok_or_else(invalid)?;
        log::info!(
            "[relay] wifi network {}/{}: {:?}",
            index + 1,
            self.candidates.len(),
            ssid
        );
        self.wifi.set_configuration(&config)
    }

    fn connect(&mut self) -> Result<(), Self::Error> {
        self.wifi.wifi_mut().connect()
    }
}

fn locked_relay_phase(
    wifi: &mut BlockingWifi<EspWifi<'_>>,
    wifi_candidates: &[(String, String)],
    wifi_retry: &mut crate::wifi_retry::WifiRetry,
    wifi_selector: &mut WifiSelector,
    relays: &[String],
    op_mgmt: Option<&[u8; 32]>,
    phones: &PhoneSet,
    told_old: &[String],
    secp: &Arc<Secp256k1<SignOnly>>,
    masters: &mut [LoadedMaster],
    personas: &[crate::personas::LoadedPersona],
    nvs: &mut EspNvs<NvsDefault>,
    usb: &mut SerialPort<'_>,
    display: &mut Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    // One-time unlock keypair, RAM only. Loop in the (astronomically
    // unlikely) case the draw is not a valid scalar.
    let mut unlock_sk = [0u8; 32];
    let unlock_pk = loop {
        crate::fill_random(&mut unlock_sk);
        if let Ok(kp) = Keypair::from_seckey_slice(secp, &unlock_sk) {
            break kp.x_only_public_key().0.serialize();
        }
    };
    let unlock_pk_hex = hex_encode(&unlock_pk);
    crate::oled::show_error(display, "Locked\nAwait unlock...");

    let sub_req = format!(
        r##"["REQ","locked",{{"kinds":[{VAULT_DELIVERY_KIND}],"#p":["{unlock_pk_hex}"],"limit":0}}]"##
    );

    // Phone unlock: count this locked restart for the phones' prompt rule, and
    // publish the operator's announcement (the one stable `p` tag) only if the
    // owner has not switched it off, or no phone could answer instead.
    let locked_boot = if phones.is_empty() {
        0
    } else {
        crate::data_key_store::next_locked_boot(nvs)
    };
    let op_announce = op_mgmt.filter(|_| phones.is_empty() || crate::data_key_store::announce_operator(nvs));
    if !phones.is_empty() {
        log::info!(
            "[relay] locked: {} phone(s) can unlock; operator announcement {}",
            phones.records().len(),
            if op_announce.is_some() { "on" } else { "off" }
        );
    }

    // PIN state for the USB path mirrors the main locked loop exactly.
    let mut failed_attempts: u8 = match crate::pin::read_failed_attempts(nvs) {
        Ok(count) => count,
        Err(e) => {
            log::error!("PIN-attempt state invalid ({e}) — wiping fail-closed");
            crate::pin::wipe_and_reboot(usb, display);
        }
    };
    if failed_attempts >= crate::pin::MAX_FAILED_ATTEMPTS {
        log::error!("PIN wipe threshold persisted across reboot — completing wipe");
        crate::pin::wipe_and_reboot(usb, display);
    }
    let mut vault_authed = false;

    let mut relay_idx = 0usize;
    let mut session: Option<RelaySession> = None;
    let mut next_announce = Instant::now();
    let mut next_wifi_attempt = Instant::now();
    let mut wifi_join: Option<WifiJoin> = None;
    // Wall clock, learned from the relay. Until it has a reading there is
    // nothing worth publishing: an announcement stamped from boot time is
    // rejected as an expired ephemeral event, so it would be a signature and a
    // round trip spent on an event no operator will ever see. Reset per dial —
    // the sample belongs to the relay that gave it.
    let mut clock = heartwood_common::reply_clock::ReplyClock::new();
    // Relays changed since the phones were told (`told_old`): the phones
    // listen there, not here, so each phone's announcement is repeated on
    // them. When, and how a dead one backs off: phone_relays::OldRelayDials.
    let mut old_dials = phone_relays::OldRelayDials::new(if phones.is_empty() { &[] } else { told_old });
    // Relays whose NIP-42 sign-in failed or did not help this phase, passed
    // by in the rotation for a while (`locked_relay_auth`). Empty, and so no
    // change to the rotation, unless a relay asked for a sign-in.
    let mut auth_cooldowns = RelayCooldowns::new();
    let mut dial_after = Instant::now();

    loop {
        crate::wdt::feed();
        // Set by the pass that put the phones' announcement on the live
        // relay: the one pass an old-relay dial may take.
        let mut just_announced = false;
        // This phase runs before the main loop ever connects the station, so
        // it owns its own join attempts — without this, the unlock announce
        // could never reach a relay. Rotates through the stored network list,
        // paced so USB unlock stays served between attempts. Each attempt is
        // polled across passes (WifiJoin), so USB unlock is served during it
        // too, not only in the 3 s between.
        let selection_ready = if wifi_join.is_none() && Instant::now() >= next_wifi_attempt {
            wifi_selector.poll(wifi, wifi_candidates, wifi_retry, true)
        } else {
            true
        };
        if !wifi_retry.needs_join(wifi.is_up().unwrap_or(false)) {
            if wifi_join.take().is_some() {
                log::info!("[relay] locked: wifi up");
            }
        } else {
            if session.is_some() {
                session = None;
            }
            let failed = match wifi_join.as_mut().map(|join| join.poll(wifi)) {
                Some(JoinPoll::Pending) => None,
                Some(JoinPoll::Joined) => {
                    wifi_join = None;
                    wifi_retry.mark_joined();
                    wifi_selector.roam.reset();
                    wifi_selector.next_survey = Instant::now() + Duration::from_secs(60);
                    log::info!("[relay] locked: wifi up");
                    None
                }
                Some(JoinPoll::Failed(_, e)) => Some(e),
                None if selection_ready && Instant::now() >= next_wifi_attempt => {
                    match WifiJoin::start(wifi, wifi_candidates, wifi_retry) {
                        Ok(join) => {
                            wifi_join = Some(join);
                            None
                        }
                        Err(e) => Some(e),
                    }
                }
                None => None,
            };
            if let Some(e) = failed {
                log::warn!("[relay] locked: wifi connect failed: {e:?}; retry in 3s");
                wifi_join = None;
                wifi_selector.roam.failed(wifi_retry.index(), crate::uptime_s());
                wifi_retry.advance(wifi_candidates.len());
                next_wifi_attempt = Instant::now() + Duration::from_secs(3);
            }
        }
        // (Re)connect round-robin until a relay holds.
        if session.is_none()
            && !wifi_retry.needs_join(wifi.is_up().unwrap_or(false))
            && Instant::now() >= dial_after
        {
            // Pass by a relay that refused the sign-in; when every one has,
            // dial the soonest to cool, no more often than the main loop does.
            let hosts: Vec<&str> = relays.iter().map(|r| relay_host(r)).collect();
            if let Some(pick) = auth_cooldowns.pick(&hosts, relay_idx, uptime_ms()) {
                relay_idx = pick.index;
                if pick.all_cooling {
                    dial_after = Instant::now() + COOLED_DIAL_SPACING;
                }
            }
            drop(hosts);
            match connect_relay_raw(&relays[relay_idx], sub_req.clone(), false, true) {
                Ok(s) => {
                    log::info!("[relay] locked: connected {}", relays[relay_idx]);
                    // The upgrade response already told us the time. A reading
                    // from the previous relay is not carried over: the dial
                    // that failed may have been minutes ago.
                    clock = heartwood_common::reply_clock::ReplyClock::new();
                    match s.server_time {
                        Some(now) => {
                            clock.observe(now, crate::uptime_s());
                            log::info!("[relay] locked: clock {now} from Date header");
                        }
                        None => {
                            // No clock, no announcement a relay would keep. Try
                            // the next one rather than sit here stamping events
                            // that will be rejected as expired.
                            log::warn!(
                                "[relay] locked: no Date header from {}; rotating",
                                relays[relay_idx]
                            );
                            relay_idx = (relay_idx + 1) % relays.len();
                            FreeRtos::delay_ms(1000);
                            continue;
                        }
                    }
                    session = Some(s);
                    // Announce immediately on every (re)connect.
                    next_announce = Instant::now();
                }
                Err(e) => {
                    log::warn!("[relay] locked: connect {} failed: {e}", relays[relay_idx]);
                    relay_idx = (relay_idx + 1) % relays.len();
                    FreeRtos::delay_ms(1000);
                }
            }
        }

        if let Some(s) = session.as_mut() {
            // Periodic boot announcement, but only once the relay has said what
            // time it is. Without a reading there is nothing to publish that a
            // relay would keep, so this waits rather than spending a signature
            // and a round trip on an event that is rejected as expired.
            let now_wall = clock.projected(crate::uptime_s());
            if now_wall > 0 && Instant::now() >= next_announce {
                let mut published = op_announce.map_or(Ok(()), |op| {
                    publish_locked_announce(&mut s.tls, secp, &unlock_sk, &unlock_pk_hex, op, now_wall)
                });
                if published.is_ok() && !phones.is_empty() {
                    // One phone at a time: built, sent, dropped.
                    let ctx = phone_lock_context(wifi, relays, locked_boot);
                    published = phones.records().iter().try_for_each(|rec| {
                        let ev = build_phone_event(secp, &unlock_sk, &unlock_pk, rec, &ctx, now_wall)?;
                        ws_send_event(&mut s.tls, &ev).map(|_| ())
                    });
                }
                if let Err(e) = published {
                    log::warn!("[relay] locked: announce failed: {e}");
                    session = None;
                    continue;
                }
                next_announce = Instant::now() + LOCKED_ANNOUNCE_INTERVAL;
                just_announced = !phones.is_empty();
            }

            // Sign-in deadlines (see `locked_relay_auth`).
            let step = s.auth.tick(uptime_ms());
            match locked_auth_step(s, step) {
                Ok(LockedAuth::Continue) => {}
                Ok(LockedAuth::BackOff) => {
                    auth_cooldowns.cool(relay_host(&s.url), relay_cooldown::Refusal::AuthRefused, uptime_ms());
                    log::warn!("[relay] locked: {} refused the sign-in; rotating", relay_host(&s.url));
                    relay_idx = (relay_idx + 1) % relays.len();
                    session = None;
                    continue;
                }
                Err(e) => {
                    log::warn!("[relay] locked: re-subscribe failed: {e}");
                    session = None;
                    continue;
                }
            }

            // Drain one buffered frame, else one read (recv-timeout paced).
            match try_parse(&mut s.rx, &mut s.skip) {
                Ok(Some(WsMsg::Text(raw))) => {
                    s.last_rx = Instant::now();
                    let tag = nip46::relay_message_tag(&raw);
                    if let Some(tag @ ("AUTH" | "OK" | "CLOSED")) = tag {
                        let wall = clock.projected(crate::uptime_s());
                        match locked_relay_auth(s, tag, &raw, secp, &unlock_sk, &unlock_pk_hex, wall) {
                            Ok(LockedAuth::Continue) => {}
                            Ok(LockedAuth::BackOff) => {
                                auth_cooldowns.cool(relay_host(&s.url), relay_cooldown::Refusal::AuthRefused, uptime_ms());
                                log::warn!("[relay] locked: {} refused the sign-in; rotating", relay_host(&s.url));
                                relay_idx = (relay_idx + 1) % relays.len();
                                session = None;
                                continue;
                            }
                            Err(e) => {
                                log::warn!("[relay] locked: sign-in send failed: {e}");
                                session = None;
                                continue;
                            }
                        }
                    } else if tag == Some("EVENT") {
                        if let Ok(msg) =
                            serde_json::from_slice::<nip46::RelayEventMessage>(&raw)
                        {
                            let ev = &msg.2;
                            // Deliberately NOT fed to the clock. Events are
                            // stamped by whoever wrote them and can be in the
                            // future — measured 2026-09-07, one relay's newest
                            // note was 42 s ahead — and `projected` has no skew
                            // cap. The Date header is the relay's own clock and
                            // is the only source used here.
                            // The operator's key is the only stable author;
                            // anything else is a phone's throwaway key, and
                            // holding a slot secret is its only credential.
                            let from_operator = op_mgmt.is_some_and(|op| {
                                hex_decode(&ev.pubkey).ok().as_deref() == Some(op.as_slice())
                            });
                            let unlocked = ev.kind == VAULT_DELIVERY_KIND
                                && match op_mgmt {
                                    Some(op) if from_operator => handle_vault_delivery(
                                        ev, &unlock_sk, op, nvs, masters, display,
                                    ),
                                    _ => {
                                        !phones.is_empty()
                                            && handle_phone_delivery(
                                                ev,
                                                &unlock_sk,
                                                &unlock_pk_hex,
                                                phones,
                                                nvs,
                                                masters,
                                                display,
                                            )
                                    }
                                };
                            if unlocked {
                                unlock_sk.iter_mut().for_each(|b| *b = 0);
                                crate::oled::show_error(display, "Unlocked!");
                                FreeRtos::delay_ms(500);
                                return;
                            }
                        }
                    }
                }
                Ok(Some(WsMsg::Ping(p))) => {
                    if ws_send(&mut s.tls, OP_PONG, &p).is_err() {
                        session = None;
                        continue;
                    }
                }
                Ok(Some(WsMsg::Close)) => {
                    session = None;
                    continue;
                }
                Ok(Some(WsMsg::Pong)) | Ok(Some(WsMsg::Other)) => {}
                Ok(None) => match pump(&mut s.tls, &mut s.rx) {
                    Ok(n) if n > 0 => s.last_rx = Instant::now(),
                    Ok(_) => {}
                    Err(e) => {
                        log::warn!("[relay] locked: read failed: {e}");
                        session = None;
                        continue;
                    }
                },
                Err(e) => {
                    log::warn!("[relay] locked: frame parse failed: {e}");
                    session = None;
                    continue;
                }
            }
        }

        // At most one old relay per announce interval, in the pass straight
        // after the live announcement, before anyone can have answered it. A
        // dial blocks for at most about 35 s (phone_relays::OldRelayDials), so
        // it ends well before the next announcement, and a delivery that
        // arrives during it is read first. The announcements carry this
        // boot's one-time author, exactly as on the live relay: a phone that
        // hears both prompts once. Its delivery goes to the relays the
        // announcement lists, where this phase listens.
        let now_s = crate::uptime_s();
        let now_wall = clock.projected(now_s);
        let dial = session
            .as_ref()
            .filter(|_| now_wall > 0)
            .and_then(|s| old_dials.next(now_s, just_announced, &s.url).map(str::to_string));
        if let Some(url) = dial {
            let ctx = phone_lock_context(wifi, relays, locked_boot);
            // One live session here, so the ordinary dial guard, as for a
            // pinned relay beside the primary.
            let outcome = publish_once(&url, now_wall, |created_at, send| {
                phones.records().iter().try_for_each(|rec| {
                    send(build_phone_event(secp, &unlock_sk, &unlock_pk, rec, &ctx, created_at)?)
                })
            });
            let reached = matches!(outcome, Ok(n) if n > 0);
            match outcome {
                Ok(accepted) => log::info!(
                    "[relay] locked: announced on old relay {} ({accepted} accepted)",
                    relay_host(&url)
                ),
                Err(e) => log::warn!("[relay] locked: old relay {}: {e}", relay_host(&url)),
            }
            // A heap too tight to dial is not the relay's fault, but backing
            // off is still right: the heap will not be looser in a minute.
            old_dials.report(&url, reached, crate::uptime_s());
        }

        // USB stays live while locked over relay: PIN or vault unlock locally.
        // `mut`: secret-bearing payloads are scrubbed after use (FW-L3).
        if let Some(mut frame) = crate::protocol::try_read_frame(usb, 0) {
            match frame.frame_type {
                FRAME_TYPE_PIN_UNLOCK => {
                    if crate::pin::handle_pin_unlock(
                        usb,
                        &frame.payload,
                        nvs,
                        masters,
                        &mut failed_attempts,
                        display,
                    ) {
                        // Same proven secret unwraps the note key (and
                        // self-heals torn sealed state) — relay-created
                        // notes must not sit plaintext under sealed seeds.
                        crate::notes::sync_sealed(&frame.payload);
                        frame.scrub_payload();
                        unlock_sk.iter_mut().for_each(|b| *b = 0);
                        return;
                    }
                    frame.scrub_payload();
                }
                FRAME_TYPE_SESSION_AUTH => {
                    match crate::session::verify_bridge_secret(&frame.payload, nvs) {
                        Some(true) => {
                            vault_authed = true;
                            crate::protocol::write_frame(usb, FRAME_TYPE_SESSION_ACK, &[0x00]);
                        }
                        Some(false) => {
                            // A wrong secret must not deauthenticate an
                            // already-authenticated vault session (FW-M1).
                            crate::protocol::write_frame(usb, FRAME_TYPE_SESSION_ACK, &[0x01]);
                        }
                        None => {
                            crate::protocol::write_frame(usb, FRAME_TYPE_SESSION_ACK, &[0x02]);
                        }
                    }
                    frame.scrub_payload();
                }
                FRAME_TYPE_SESSION_END => {
                    crate::session::handle_end(usb, &frame.payload, nvs, &mut vault_authed);
                    frame.scrub_payload();
                }
                FRAME_TYPE_VAULT_UNLOCK => {
                    if !vault_authed {
                        crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"bridge auth required");
                        frame.scrub_payload();
                    } else if crate::pin::handle_vault_unlock(
                        usb,
                        &frame.payload,
                        nvs,
                        masters,
                        display,
                    ) {
                        // See PIN_UNLOCK above: the note key rides the same
                        // secret.
                        crate::notes::sync_sealed(&frame.payload);
                        frame.scrub_payload();
                        unlock_sk.iter_mut().for_each(|b| *b = 0);
                        return;
                    } else {
                        frame.scrub_payload();
                    }
                }
                FRAME_TYPE_FIRMWARE_INFO => crate::protocol::write_frame(
                    usb,
                    FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
                    // `Some(relays)`: the locked phase's own list, the same
                    // one `relays_at_boot` compared against this boot.
                    crate::firmware_info_json(nvs, Some(relays), false).as_bytes(),
                ),
                FRAME_TYPE_PROVISION_LIST => {
                    // Safe while locked (npubs only, no secrets) and REQUIRED
                    // for Sapwood to recognise the signer and show its locked
                    // banner — without it a locked signer looks brand new.
                    crate::provision::handle_list(usb, masters, personas, None);
                }
                FRAME_TYPE_FACTORY_RESET => {
                    // A locked device MUST stay resettable: with the unlock
                    // secret lost, the button-gated wipe is the only way back
                    // to a restorable state. Always physically confirmed.
                    crate::provision::handle_factory_reset(usb, nvs, display, buttons);
                }
                _ => crate::protocol::write_frame(usb, FRAME_TYPE_NACK, &[]),
            }
        }

        FreeRtos::delay_ms(10);
    }
}

/// What the locked phase does with its session after a sign-in frame.
enum LockedAuth {
    Continue,
    /// Drop the session and pass the relay by for a while.
    BackOff,
}

/// NIP-42 on the locked phase's session: sign in as this boot's one-time
/// unlock key, the one key the `locked` REQ names (`#p`), so a relay that
/// applies the authors/`#p` rule lets the vault delivery through. The key is
/// per boot and already on the wire as that `#p`, so the sign-in links
/// nothing new. Only the relay's own challenge, only the URL this phase
/// dialled. A closure that is not the sign-in's is ignored, as it always was
/// here. `Err` is a send that failed: drop the session.
fn locked_relay_auth(
    s: &mut RelaySession,
    tag: &str,
    raw: &[u8],
    secp: &Secp256k1<SignOnly>,
    unlock_sk: &[u8; 32],
    unlock_pk_hex: &str,
    wall: u64,
) -> Result<LockedAuth, String> {
    let step = match tag {
        "AUTH" => {
            let Some(challenge) = relay_auth::parse_challenge(raw) else {
                log::warn!("[relay] locked: AUTH not answered: not a challenge this board signs");
                return Ok(LockedAuth::Continue);
            };
            if !s.auth.challenge(&challenge) {
                return Ok(LockedAuth::Continue);
            }
            let mut ids = Vec::new();
            if wall == 0 {
                log::warn!("[relay] locked: no wall clock to stamp a sign-in with");
            } else {
                match sign_auth_event(secp, unlock_sk, unlock_pk_hex.to_string(), &s.url, &challenge, wall) {
                    Ok(ev) => {
                        ws_send_auth(&mut s.tls, &ev)?;
                        ids.push(ev.id);
                        log::info!("[relay] locked: signing in to {} as the unlock key", relay_host(&s.url));
                    }
                    Err(e) => log::warn!("[relay] locked: sign-in event not signed ({e})"),
                }
            }
            s.auth.sent(ids, uptime_ms())
        }
        "OK" => match relay_auth::parse_ok(raw).and_then(|(id, ok)| s.auth.ok(&id, ok)) {
            Some(step) => step,
            None => return Ok(LockedAuth::Continue),
        },
        "CLOSED" => {
            let step = relay_auth::parse_closed(raw).and_then(|(sub, message)| {
                s.auth.closed(&sub, relay_auth::closed_reason(&message), uptime_ms())
            });
            match step {
                Some(step) => step,
                None => {
                    log::warn!("[relay] locked: CLOSED: {}", snippet(raw, 160));
                    return Ok(LockedAuth::Continue);
                }
            }
        }
        _ => return Ok(LockedAuth::Continue),
    };
    locked_auth_step(s, step)
}

/// Act on the sign-in state machine's step for the locked session: the only
/// subscription it has is `locked`, re-sent as dialled.
fn locked_auth_step(s: &mut RelaySession, step: relay_auth::Step) -> Result<LockedAuth, String> {
    match step {
        relay_auth::Step::Nothing => Ok(LockedAuth::Continue),
        relay_auth::Step::Resend(subs) => {
            if subs.iter().any(|sub| sub == "locked") {
                ws_send(&mut s.tls, OP_TEXT, s.sub_req.as_bytes())?;
                log::info!("[relay] locked: signed in to {}; subscription re-sent", relay_host(&s.url));
            }
            Ok(LockedAuth::Continue)
        }
        relay_auth::Step::BackOff => Ok(LockedAuth::BackOff),
    }
}

/// The context every phone announcement this boot shares, minus the phone
/// id. Read fresh on each announce tick so it names the network actually in
/// use.
fn phone_lock_context(
    wifi: &BlockingWifi<EspWifi<'_>>,
    relays: &[String],
    locked_boot: u32,
) -> LockContext {
    let ssid = match wifi.get_configuration() {
        Ok(WifiConfig::Client(c)) => c.ssid.as_str().to_string(),
        _ => String::new(),
    };
    let bssid = {
        let mut ap: esp_idf_svc::sys::wifi_ap_record_t = Default::default();
        // SAFETY: a plain out-parameter call; ESP-IDF fills `ap` or errors.
        if unsafe { esp_idf_svc::sys::esp_wifi_sta_get_ap_info(&mut ap) } == 0 {
            ap.bssid.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
        } else {
            String::new()
        }
    };
    LockContext {
        v: 1,
        t: phone_unlock::TYPE_LOCKED.to_string(),
        id: 0,
        boot: locked_boot,
        reset: crate::reset_reason_str().to_string(),
        ssid,
        bssid,
        fw: env!("CARGO_PKG_VERSION").to_string(),
        relays: relays.to_vec(),
    }
}

/// One phone's event under the one-time key `sk`: tagged only with the hint
/// that phone can recognise, content sealed to that phone's key. Nothing in
/// it names the phone. A lock announcement or a relay update, as `shared.t`
/// says. Built one at a time, so a board never holds every phone's event.
fn build_phone_event(
    secp: &Arc<Secp256k1<SignOnly>>,
    sk: &[u8; 32],
    pk: &[u8; 32],
    rec: &heartwood_common::data_key::PhoneRecord,
    shared: &LockContext,
    created_at: u64,
) -> Result<SignedEvent, String> {
    let mut nonce = [0u8; 12];
    crate::fill_random(&mut nonce);
    let (hint, content) = phone_unlock::phone_message(rec, shared, pk, &nonce);
    let unsigned = UnsignedEvent {
        pubkey: hex_encode(pk),
        created_at,
        kind: LOCKED_ANNOUNCE_KIND,
        tags: vec![vec![phone_unlock::HINT_TAG.to_string(), hint]],
        content,
    };
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = sign::sign_hash(secp, sk, &event_id).map_err(|e| format!("sign: {e}"))?;
    Ok(SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    })
}

/// Why a publish-only dial did not happen or did not finish.
enum PublishOnceError {
    /// The heap cannot spare another TLS session now. Not the relay's fault.
    HeapTight(String),
    Failed(String),
}

impl core::fmt::Display for PublishOnceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PublishOnceError::HeapTight(e) | PublishOnceError::Failed(e) => f.write_str(e),
        }
    }
}

/// Publish on a connection of its own: dial `url` with no subscription (so
/// nothing on it names the signer), let `emit` build and `send` its events
/// one at a time, wait up to [`PUBLISH_ONCE_ACK_WAIT`] for the relay's OKs,
/// and close. `created_at` is `wall` when the caller knows the time, else the
/// relay's own `Date` header. Returns how many events the relay accepted.
/// Refuses, before dialling, on a heap below the ordinary dial guard: the
/// session lives for seconds, and every caller keeps within MAX_SESSIONS.
/// Worst case it blocks about 35 s: TLS 10 s, the WebSocket upgrade
/// (WS_UPGRADE_TIMEOUT) 10 s, one stalled send (SEND_TIMEOUT_MS) 8 s, the OK
/// wait 3 s plus one 1 s read, and DNS.
fn publish_once(
    url: &str,
    wall: u64,
    emit: impl FnOnce(u64, &mut dyn FnMut(SignedEvent) -> Result<(), String>) -> Result<(), String>,
) -> Result<usize, PublishOnceError> {
    let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
    let largest = unsafe {
        esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
    };
    if free < DIAL_MIN_FREE_HEAP || largest < DIAL_MIN_LARGEST_BLOCK {
        return Err(PublishOnceError::HeapTight(format!(
            "heap too tight to dial (free {free} B, largest {largest} B)"
        )));
    }
    crate::wdt::feed();
    let mut s = connect_relay_raw(url, String::new(), false, true).map_err(PublishOnceError::Failed)?;
    crate::wdt::feed();
    let created_at = if wall > 0 { wall } else { s.server_time.unwrap_or(0) };
    if created_at == 0 {
        return Err(PublishOnceError::Failed("no clock to stamp with".into()));
    }
    let mut tally = phone_relays::OkTally::new();
    {
        let tls = &mut s.tls;
        let mut send = |ev: SignedEvent| -> Result<(), String> {
            ws_send_event(tls, &ev)?;
            tally.expect(ev.id);
            Ok(())
        };
        emit(created_at, &mut send).map_err(PublishOnceError::Failed)?;
    }
    crate::wdt::feed();
    let until = Instant::now() + PUBLISH_ONCE_ACK_WAIT;
    while !tally.done() && Instant::now() < until {
        match try_parse(&mut s.rx, &mut s.skip) {
            Ok(Some(WsMsg::Text(raw))) => tally.feed(&raw),
            Ok(Some(WsMsg::Ping(p))) => {
                let _ = ws_send(&mut s.tls, OP_PONG, &p);
            }
            Ok(Some(WsMsg::Close)) | Err(_) => break,
            Ok(Some(_)) => {}
            Ok(None) => {
                if pump(&mut s.tls, &mut s.rx).is_err() {
                    break;
                }
            }
        }
    }
    let _ = ws_send(&mut s.tls, OP_CLOSE, &[]);
    Ok(tally.accepted())
}

/// An unlocked board's relay update: the plan (common::phone_relays, which
/// decides everything) and this round's one-time key. RAM only; the round
/// count is persisted after each round.
struct RelayUpdate {
    plan: phone_relays::UpdatePlan,
    key: Option<RoundKey>,
    /// A deferral is logged once per round, not every DEFER_SECS.
    deferral_logged: bool,
}

/// A round's fresh one-time key: nothing inside a round's events ties it to
/// another round, to a boot's lock announcements, or to a phone. (Timing and
/// the board's IP address are what a relay can still see; see phone_relays.)
struct RoundKey {
    sk: [u8; 32],
    pk: [u8; 32],
}

impl Drop for RoundKey {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

fn secure_draw() -> u32 {
    let mut b = [0u8; 4];
    crate::fill_random(&mut b);
    u32::from_le_bytes(b)
}

/// Advance the relay update by one step of its plan. Every update goes out
/// on a publish-only connection of its own, never on a session that carries
/// the signer's subscription, and never as a third TLS session: the
/// secondary closes for the round (the main loop does not redial it while a
/// round is under way), and a pinned relay steps aside for one dial after the
/// plan has waited MAX_DEFER_SECS on a full ceiling, redialling after
/// PINNED_BACKOFF. Each step checks that the stored record is still the
/// plan's and addresses only the round's phones that are still enrolled.
fn service_relay_update(
    update: &mut Option<RelayUpdate>,
    ctx: &mut SignCtx,
    sessions: &mut Vec<RelaySession>,
    pinned: &mut [PinnedRelay],
    wifi: &BlockingWifi<EspWifi<'_>>,
    relays: &[String],
) {
    let Some(u) = update.as_mut() else {
        return;
    };
    // A revoke or an enrolment since the last pass may have replaced or
    // removed the record: if so, end now rather than at the next round.
    if crate::phone_unlock_cmd::take_phones_changed()
        && !phone_relays::record_is(&crate::data_key_store::NvsBlobs(ctx.nvs), u.plan.expected()).unwrap_or(false)
    {
        log::info!("[relay] phones' relay record changed (revoke or enrolment); relay update ended");
        *update = None;
        return;
    }
    let now = crate::uptime_s();
    let view = phone_relays::Sessions {
        live: sessions.len(),
        secondary: sessions.iter().any(|s| s.secondary),
        pinned: sessions.iter().any(|s| s.pinned),
    };
    match u.plan.next_action(now, view, MAX_SESSIONS) {
        phone_relays::UpdateAction::Wait => {}
        phone_relays::UpdateAction::Arm => u.plan.arm(now, secure_draw()),
        phone_relays::UpdateAction::StartRound => {
            let record = phone_relays::record_is(&crate::data_key_store::NvsBlobs(ctx.nvs), u.plan.expected())
                .map_err(|_| ());
            let ids = heartwood_common::data_key::load_phones(&crate::data_key_store::NvsBlobs(ctx.nvs))
                .map(|p| p.records().iter().map(|r| r.id).collect::<Vec<u32>>())
                .map_err(|_| ());
            match u.plan.begin_round(record, ids) {
                phone_relays::RoundStart::Go => {
                    let mut sk = [0u8; 32];
                    let pk = loop {
                        crate::fill_random(&mut sk);
                        if let Ok(kp) = Keypair::from_seckey_slice(ctx.secp, &sk) {
                            break kp.x_only_public_key().0.serialize();
                        }
                    };
                    log::info!(
                        "[relay] relay update round {} of {}: {} phone(s), {} old relay(s)",
                        u.plan.rounds_done() + 1,
                        phone_relays::ROUNDS,
                        u.plan.round_ids().len(),
                        u.plan.old().len()
                    );
                    u.key = Some(RoundKey { sk, pk });
                    sk.zeroize();
                    u.deferral_logged = false;
                }
                phone_relays::RoundStart::NoPhones => {
                    log::info!("[relay] no phones left to tell about the relay change");
                }
                phone_relays::RoundStart::Superseded => {
                    log::info!("[relay] phones' relay record changed (revoke or enrolment); relay update ended");
                }
                phone_relays::RoundStart::Unreadable => {
                    log::error!("[relay] phone records or relay record unreadable; relay update ended");
                }
            }
        }
        phone_relays::UpdateAction::Defer => {
            if !u.deferral_logged {
                log::info!("[relay] relay update waiting: the primary and a pinned relay fill the session ceiling");
                u.deferral_logged = true;
            }
            u.plan.defer(now);
        }
        phone_relays::UpdateAction::Dial { url, step_aside } => {
            let Some(key) = u.key.as_ref() else {
                u.plan.end();
                return;
            };
            // Still the plan's record, and still these phones.
            let store = crate::data_key_store::NvsBlobs(ctx.nvs);
            if !phone_relays::record_is(&store, u.plan.expected()).unwrap_or(false) {
                log::info!("[relay] phones' relay record changed; relay update ended");
                u.plan.end();
                *update = None;
                return;
            }
            let table = match heartwood_common::data_key::load_phones(&store) {
                Ok(t) => t,
                Err(_) => {
                    log::error!("[relay] phone records unreadable; relay update ended");
                    u.plan.end();
                    *update = None;
                    return;
                }
            };
            if phone_relays::round_phones(u.plan.round_ids(), &table).next().is_none() {
                log::info!("[relay] no phone of this round is still enrolled; round skips {}", relay_host(&url));
                u.plan.skip();
                return;
            }
            match step_aside {
                phone_relays::StepAside::None => {}
                phone_relays::StepAside::Secondary => {
                    if let Some(pos) = sessions.iter().position(|s| s.secondary) {
                        let shed = sessions.remove(pos);
                        log::info!("[relay] secondary {} closes for the relay update round", relay_host(&shed.url));
                        ctx.network_runtime.secondary_index = None;
                        retune_recv_timeouts(sessions);
                    }
                }
                phone_relays::StepAside::Pinned => {
                    if let Some(pos) = sessions.iter().position(|s| s.pinned) {
                        // Only an idle pinned session closes: nothing buffered,
                        // nothing received for a few seconds, so no NIP-46
                        // request is dropped. Otherwise try again next pass.
                        let quiet = &sessions[pos];
                        if !phone_relays::pinned_may_step_aside(
                            quiet.rx.is_empty() && quiet.skip == 0,
                            quiet.last_rx.elapsed().as_secs(),
                        ) {
                            return;
                        }
                        let shed = sessions.remove(pos);
                        log::info!("[relay] pinned {} steps aside for one relay update dial", relay_host(&shed.url));
                        if let Some(p) = pinned.iter_mut().find(|p| same_relay(&p.url, &shed.url)) {
                            p.next_attempt = Instant::now() + PINNED_BACKOFF;
                        }
                        retune_recv_timeouts(sessions);
                    }
                }
            }
            let shared = phone_lock_context(wifi, relays, crate::data_key_store::locked_boots(ctx.nvs)).as_relay_update();
            let wall = ctx.reply_clock.projected(crate::uptime_s());
            let secp = ctx.secp;
            let round_ids = u.plan.round_ids();
            let outcome = publish_once(&url, wall, |created_at, send| {
                phone_relays::round_phones(round_ids, &table).try_for_each(|rec| {
                    send(build_phone_event(secp, &key.sk, &key.pk, rec, &shared, created_at)?)
                })
            });
            match outcome {
                Ok(accepted) => {
                    log::info!("[relay] relay update on old relay {} ({accepted} accepted)", relay_host(&url));
                    u.plan.dialled(accepted > 0);
                }
                Err(PublishOnceError::HeapTight(e)) => {
                    if u.plan.heap_tight(crate::uptime_s()) {
                        log::warn!("[relay] relay update gives up {} this round: {e}", relay_host(&url));
                    } else if !u.deferral_logged {
                        log::info!("[relay] relay update waiting: {e}");
                        u.deferral_logged = true;
                    }
                }
                Err(PublishOnceError::Failed(e)) => {
                    log::warn!("[relay] relay update on old relay {}: {e}", relay_host(&url));
                    u.plan.dialled(false);
                }
            }
        }
        phone_relays::UpdateAction::FinishRound => {
            u.key = None;
            let reached = u.plan.reached();
            let phone_relays::RoundEnd::Counted { done } = u.plan.finish_round(now, secure_draw()) else {
                log::info!("[relay] relay update round dialled no relay (heap too tight); it will run again");
                return;
            };
            log::info!(
                "[relay] relay update round {done} done: {reached} of {} old relay(s) took it",
                u.plan.old().len()
            );
            let recorded = phone_relays::record_round(
                &mut crate::data_key_store::NvsBlobs(ctx.nvs),
                u.plan.expected(),
                relays,
                done,
                u.plan.reached_any(),
            );
            match recorded {
                Ok(phone_relays::RoundRecorded::Progress(record)) => u.plan.recorded(record),
                Ok(phone_relays::RoundRecorded::Ended) => {
                    log::info!("[relay] phones told about the relay change; recorded")
                }
                Ok(phone_relays::RoundRecorded::Superseded) => {
                    log::info!("[relay] phones' relay record changed; relay update ended");
                    u.plan.end();
                }
                Err(_) => log::warn!("[relay] relay record not saved; this round repeats next boot"),
            }
        }
    }
    if u.plan.is_over() {
        *update = None;
    }
}

/// Handle a delivery that is not from the operator: a phone's `{v, id, s}`,
/// NIP-44 from a throwaway key to our one-time key. S unwraps the data key
/// from that phone's record, and the data key opens the seeds with no
/// stretching. A failure is a plain refusal: it never feeds the PIN wipe
/// counter, and costs the board one HKDF and one MAC. Returns true when the
/// seeds unlocked.
fn handle_phone_delivery(
    ev: &SignedEvent,
    unlock_sk: &[u8; 32],
    unlock_pk_hex: &str,
    phones: &PhoneSet,
    nvs: &mut EspNvs<NvsDefault>,
    masters: &mut [LoadedMaster],
    display: &mut Display<'_>,
) -> bool {
    // The subscription filters on our `p` tag; relays are not trusted, so
    // check it again.
    if !ev.tags.iter().any(|t| t.len() >= 2 && t[0] == "p" && t[1] == unlock_pk_hex) {
        return false;
    }
    let Some(author) = hex_decode(&ev.pubkey).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()) else {
        return false;
    };
    let Ok(conversation_key) = nip44::get_conversation_key(unlock_sk, &author) else {
        log::warn!("[relay] phone delivery: bad author key");
        return false;
    };
    let mut plaintext = match nip44::decrypt(&conversation_key, &ev.content) {
        Ok(p) => p,
        Err(e) => {
            log::warn!("[relay] phone delivery decrypt failed: {e}");
            return false;
        }
    };
    let delivery = phone_unlock::Delivery::parse(&plaintext);
    plaintext.zeroize();
    let Ok(delivery) = delivery else {
        log::warn!("[relay] phone delivery malformed");
        return false;
    };
    let mut dk = match phones.unwrap(delivery.id, &delivery.slot_secret) {
        Ok(dk) => dk,
        Err(e) => {
            log::warn!("[relay] phone delivery refused: {e:?}");
            return false;
        }
    };
    let locked: Vec<u8> = masters.iter().filter(|m| m.locked).map(|m| m.slot).collect();
    let unlocked = heartwood_common::data_key::unlock_with_data_key(
        &crate::data_key_store::NvsBlobs(nvs),
        &locked,
        &dk,
    );
    let unlocked = match unlocked {
        Ok(u) => u,
        Err(e) => {
            // NeedsSecret: a seed is still in the pre-data-key format. The
            // PIN or vault key has to be used once to migrate it.
            log::warn!("[relay] phone delivery could not open the seeds: {e:?}");
            dk.zeroize();
            return false;
        }
    };
    for (slot, seed) in unlocked.seeds.iter() {
        if let Some(m) = masters.iter_mut().find(|m| m.slot == *slot) {
            m.secret = *seed;
            m.locked = false;
        }
    }
    crate::data_key_store::remember(dk);
    dk.zeroize();
    let label = phones
        .records()
        .iter()
        .find(|r| r.id == delivery.id)
        .map(|r| r.label.clone())
        .unwrap_or_default();
    log::info!("[relay] phone {} unlocked the board", delivery.id);
    crate::oled::show_result(display, &format!("Unlocked by\n{label}"));
    crate::notes::sync_sealed_with_data_key();
    true
}

/// Handle one vault-delivery event. The event must be authored by the
/// operator and p-tagged to our one-time unlock pubkey (the subscription
/// already filters the tag; re-check both regardless — relays are not
/// trusted). Content decrypts with the operator⇄unlock conversation key to
/// the 64-char hex vault key. Returns true when the seeds unlocked.
fn handle_vault_delivery(
    ev: &SignedEvent,
    unlock_sk: &[u8; 32],
    op_mgmt: &[u8; 32],
    nvs: &mut EspNvs<NvsDefault>,
    masters: &mut [LoadedMaster],
    display: &mut Display<'_>,
) -> bool {
    if hex_decode(&ev.pubkey).ok().and_then(|v| v.try_into().ok())
        != Some(*op_mgmt)
    {
        log::warn!("[relay] vault delivery from non-operator {}; ignoring", &ev.pubkey[..16.min(ev.pubkey.len())]);
        return false;
    }
    let conversation_key = match nip44::get_conversation_key(unlock_sk, op_mgmt) {
        Ok(ck) => ck,
        Err(e) => {
            log::warn!("[relay] vault delivery conversation key failed: {e}");
            return false;
        }
    };
    let plaintext = match nip44::decrypt(&conversation_key, &ev.content) {
        Ok(p) => p,
        Err(e) => {
            log::warn!("[relay] vault delivery decrypt failed: {e}");
            return false;
        }
    };
    let mut vault_key: [u8; 32] = match hex_decode(&plaintext).ok().and_then(|v| v.try_into().ok()) {
        Some(k) => k,
        None => {
            log::warn!("[relay] vault delivery payload not 64-char hex");
            return false;
        }
    };
    // The unseal is the slow part of a WiFi unlock too, and this path has an
    // OLED in front of the owner just like the cabled one.
    let ok = crate::pin::try_unlock(nvs, masters, &vault_key, &mut |p| {
        crate::pin::show_unlock_progress(display, p, false)
    });
    if ok {
        log::info!("[relay] vault key accepted — device unlocked");
        // `try_unlock` already cleared the PIN-attempt counter, before its
        // own optional writes (migration, marker self-repair).
        // The note key rides the same secret (see the locked-phase USB
        // unlock arms) — sync before the key is scrubbed.
        crate::notes::sync_sealed(&vault_key);
    } else {
        log::warn!("[relay] vault key rejected (AEAD check failed)");
    }
    vault_key.iter_mut().for_each(|b| *b = 0);
    ok
}

/// One pump pass over a session: drain buffered frames, one read, idle tick.
/// An `Err` means the session is dead and should be dropped; per-request
/// errors are handled (and swallowed) further down the dispatch chain.
fn session_step(
    s: &mut RelaySession,
    ctx: &mut SignCtx,
    pool: &mut RelayPool,
) -> Result<(), String> {
    // Process at most ONE buffered frame per step, so the outer loop serves
    // USB between frames — same cadence the single-session loop kept (a burst
    // of frames must never starve the cable).
    if let Some(msg) = try_parse(&mut s.rx, &mut s.skip)? {
        match msg {
            WsMsg::Text(p) => handle_relay_msg(s, &p, ctx, pool)?,
            WsMsg::Ping(p) => ws_send(&mut s.tls, OP_PONG, &p)?,
            WsMsg::Close => return Err("relay sent close".into()),
            WsMsg::Pong | WsMsg::Other => {}
        }
        // A large frame (avatar event ~17KB) grows rx and Vec never gives
        // capacity back on its own — reclaim it so one big message doesn't
        // permanently shrink the heap for the rest of the session.
        if s.rx.capacity() > READ_BUF * 2 {
            s.rx.shrink_to(READ_BUF);
        }
        // Handling a frame can block (a card on the button); credit the
        // silence deadline so it doesn't trip right after. last_rx is left at
        // the read that brought the frame in: a frame drained from a buffer
        // filled before a block says nothing about whether the relay is
        // still there, and the enrol card's liveness snapshot reads last_rx.
        s.silence_from = Instant::now();
        return Ok(());
    }

    // No full frame — one read. With the recv timeout this returns 0 after the
    // tuned quiet period; without it (degraded, primary only) it blocks.
    if pump(&mut s.tls, &mut s.rx)? > 0 {
        s.last_rx = Instant::now();
        return Ok(());
    }

    // Sign-in deadlines: OKs that never came, or a challenge that never
    // followed an `auth-required:` closure. Nothing at all unless the relay
    // asked for a sign-in or closed a subscription for one.
    let step = s.auth.tick(uptime_ms());
    apply_auth_step(s, step, ctx)?;

    // Idle tick (only meaningful when the recv timeout is active): keep the
    // relay link warm, refresh the subscription, and bail if it's gone quiet.
    if s.recv_timeout_on {
        let now = Instant::now();
        if now.duration_since(s.last_ping) >= PING_INTERVAL {
            ws_send(&mut s.tls, OP_PING, b"hw")?;
            s.last_ping = now;
        }
        // Periodic re-REQ: self-heals a subscription the relay dropped
        // silently (connection still alive, so silence never trips).
        if now.duration_since(s.last_resub) >= RESUB_INTERVAL {
            ws_send(&mut s.tls, OP_TEXT, s.sub_req.as_bytes())?;
            s.last_resub = now;
            s.resubs = s.resubs.saturating_add(1);
            log::debug!("[relay] re-subscribed on {} (keepalive)", s.url);
        }
        // Delivery self-check: the ping and the re-REQ above prove the socket,
        // not the subscription (pongs and EOSEs keep last_rx fresh on a deaf
        // session). Judged here, on an idle tick with the socket drained, so
        // a probe still sitting unread in the buffer is never a miss.
        delivery_selfcheck(s, ctx)?;
        if now.duration_since(s.last_rx.max(s.silence_from)) >= SILENCE_LIMIT {
            return Err(format!(
                "relay {} silent (no data/pong); reconnecting",
                s.url
            ));
        }
    }
    Ok(())
}

/// One idle tick of a session's delivery self-check (see
/// `heartwood_common::delivery_probe`): send a probe when one is due, count a
/// probe that never came back, and drop the session when two in a row have
/// not. An `Err` takes the ordinary reconnect path for the kind of session
/// this is: the primary rotates, a secondary or pinned relay backs off.
fn delivery_selfcheck(s: &mut RelaySession, ctx: &mut SignCtx) -> Result<(), String> {
    let now_ms = uptime_ms();
    let suppress = Suppress {
        card: approval_card_open(ctx),
        ota: ctx.ota_session.is_some(),
        trial: ctx.network_trial_id.is_some(),
    };
    match s.probe.tick(now_ms, suppress) {
        Tick::Idle => Ok(()),
        Tick::Send => send_probe(s, ctx, now_ms),
        Tick::Missed { misses } => {
            s.probe_id = None;
            log::warn!(
                "[relay] delivery self-check: probe not delivered back on {} within {}s ({misses} of {} before a redial)",
                relay_host(&s.url),
                delivery_probe::PROBE_WAIT_MS / 1_000,
                delivery_probe::MISS_LIMIT
            );
            Ok(())
        }
        Tick::Redial => selfcheck_redial(s, ctx, now_ms),
    }
}

/// Publish one delivery probe on `s`: kind 24133, authored by the per-boot
/// probe key and p-tagged to that same key (which `build_sub_req` puts in the
/// live 24133 filter's `#p` list), with a nonce tag. Skipped, never counted
/// as a miss, when there is no wall clock to stamp it with (relays reject an
/// ephemeral event dated 1970) or a heap below the publish guard.
fn send_probe(s: &mut RelaySession, ctx: &mut SignCtx, now_ms: u64) -> Result<(), String> {
    let created_at = session_wall_clock(s, now_ms);
    if created_at == 0 || !response_transportable(delivery_probe::PROBE_CONTENT.len()) {
        log::debug!("[relay] delivery probe deferred on {} (no clock or heap tight)", s.url);
        s.probe.skipped(now_ms);
        return Ok(());
    }
    ctx.probe_seq = ctx.probe_seq.wrapping_add(1);
    let nonce = ctx.probe_seq;
    let unsigned = UnsignedEvent {
        pubkey: ctx.probe_key.pk_hex.clone(),
        created_at,
        kind: NIP46_KIND,
        tags: delivery_probe::probe_tags(&ctx.probe_key.pk_hex, nonce),
        content: delivery_probe::PROBE_CONTENT.to_string(),
    };
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = match sign::sign_hash(ctx.secp, &ctx.probe_key.sk, &event_id) {
        Ok(sig) => sig,
        Err(e) => {
            log::warn!("[relay] delivery probe not signed ({e}); deferred");
            s.probe.skipped(now_ms);
            return Ok(());
        }
    };
    let signed = SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    };
    ws_send_event(&mut s.tls, &signed)?;
    s.probe.sent(nonce, now_ms);
    log::debug!("[relay] delivery probe {nonce} out on {}", relay_host(&s.url));
    s.probe_id = Some(signed.id);
    Ok(())
}

/// Best wall-clock reading for stamping an event on `s`: the loop's estimate,
/// else this relay's own `Date` header plus the time since it connected.
/// 0 when neither is known.
fn session_wall_clock(s: &RelaySession, now_ms: u64) -> u64 {
    let wall = wall_clock_estimate();
    if wall > 0 {
        return wall;
    }
    s.server_time
        .map(|t| t + now_ms.saturating_sub(s.probe.connected_ms()) / 1_000)
        .unwrap_or(0)
}

/// One NIP-42 sign-in event for `relay_url`, signed with `sk` (borrowed, not
/// copied: the caller's key stays where it is zeroised). The shape is
/// `relay_auth::auth_event`'s and nothing else.
fn sign_auth_event(
    secp: &Secp256k1<SignOnly>,
    sk: &[u8; 32],
    pubkey_hex: String,
    relay_url: &str,
    challenge: &str,
    created_at: u64,
) -> Result<SignedEvent, String> {
    let unsigned = relay_auth::auth_event(&pubkey_hex, relay_url, challenge, created_at);
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = sign::sign_hash(secp, sk, &event_id).map_err(|e| format!("sign: {e}"))?;
    Ok(SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    })
}

/// The relay sent `["AUTH", challenge]` on `s`: sign in as every unlocked
/// master, and as this boot's delivery-probe key, with the URL this board
/// dialled as the `relay` tag. No button: this answers the board's own
/// connection, in a shape that carries nothing but that URL and the
/// challenge.
///
/// Masters, because the owner's relay admits a REQ from any signed-in key on
/// its allowlist. The probe key, because it costs one signature and makes the
/// live 24133 filter's `#p` list fully signed in on a relay that applies only
/// the authors/`#p` rule, whenever the board serves no personas. Personas are
/// NOT signed in: each one is a re-derivation plus a signature on every
/// connect to every relay (up to 64 of them on a T-Display), and a 22242 per
/// persona over the same challenge as its master is a proof anyone can check
/// that the two are held together, which a persona exists to avoid. A relay
/// that needs them closes the subscription again and is backed off.
fn answer_auth(s: &mut RelaySession, raw: &[u8], ctx: &mut SignCtx) -> Result<(), String> {
    let Some(challenge) = relay_auth::parse_challenge(raw) else {
        log::warn!("[relay] AUTH from {} not answered: not a challenge this board signs", relay_host(&s.url));
        return Ok(());
    };
    if !s.auth.challenge(&challenge) {
        log::info!("[relay] AUTH from {} not answered: repeat, in flight, or past the per-connection cap", relay_host(&s.url));
        return Ok(());
    }
    let now_ms = uptime_ms();
    let created_at = session_wall_clock(s, now_ms);
    let mut ids = Vec::new();
    if created_at == 0 {
        log::warn!("[relay] AUTH from {}: no wall clock to stamp a sign-in with", relay_host(&s.url));
    } else {
        let unlocked: Vec<_> = ctx.masters.iter().filter(|m| !m.locked).collect();
        for role in relay_auth::auth_sign_order(unlocked.len()) {
            let (pk_hex, sk) = match role {
                relay_auth::AuthKeyRole::Probe => (ctx.probe_key.pk_hex.clone(), &ctx.probe_key.sk),
                relay_auth::AuthKeyRole::Master(idx) => {
                    let m = unlocked[idx];
                    (hex_encode(&m.pubkey), &m.secret)
                }
            };
            match sign_auth_event(ctx.secp, sk, pk_hex, &s.url, &challenge, created_at) {
                Ok(ev) => {
                    ws_send_auth(&mut s.tls, &ev)?;
                    ids.push(ev.id);
                }
                Err(e) => log::warn!("[relay] sign-in event not signed ({e})"),
            }
        }
        log::info!("[relay] signing in to {} as {} key(s)", relay_host(&s.url), ids.len());
    }
    let step = s.auth.sent(ids, now_ms);
    apply_auth_step(s, step, ctx)
}

/// Act on what the sign-in state machine decided for `s`.
fn apply_auth_step(s: &mut RelaySession, step: relay_auth::Step, ctx: &mut SignCtx) -> Result<(), String> {
    match step {
        relay_auth::Step::Nothing => Ok(()),
        relay_auth::Step::Resend(subs) => {
            if subs.iter().any(|sub| sub == "hw") {
                // The connect-time REQ again, catch-up included: the one the
                // relay closed delivered nothing. Stored copy stays live-only.
                let sub_req = build_sub_req(ctx, true);
                s.sub_req = build_sub_req(ctx, false);
                ctx.catch_up = Some(CatchUp { delivered: 0, oldest: u64::MAX, pages: 0 });
                s.last_resub = Instant::now();
                ws_send(&mut s.tls, OP_TEXT, sub_req.as_bytes())?;
                log::info!("[relay] signed in to {}; subscription re-sent", relay_host(&s.url));
            } else if subs.iter().any(|sub| sub == CATCH_UP_PAGE_SUB) {
                // A page is not worth a REQ of its own: the next catch-up
                // starts from the top again.
                ctx.catch_up = None;
                log::info!("[relay] catch-up page closed on {} for sign-in; left to the next catch-up", relay_host(&s.url));
            }
            Ok(())
        }
        relay_auth::Step::BackOff => {
            Err(refused(relay_host(&s.url), relay_cooldown::Refusal::AuthRefused, ctx))
        }
    }
}

/// A probe of ours arrived on `s`. It counts only if it is the one this
/// session published (a probe published on S must be seen on S).
fn probe_delivered(s: &mut RelaySession, ev: &SignedEvent, ctx: &mut SignCtx) {
    let Some(nonce) = delivery_probe::our_probe_nonce(&ev.pubkey, &ev.tags, &ctx.probe_key.pk_hex) else {
        return;
    };
    if s.probe.delivered(nonce, uptime_ms()) {
        s.probe_id = None;
        ctx.selfcheck.delivered(relay_host(&s.url));
        log::info!("[relay] delivery probe {nonce} back on {}", relay_host(&s.url));
    } else {
        log::debug!(
            "[relay] delivery probe {nonce} on {} is not this session's; ignored",
            relay_host(&s.url)
        );
    }
}

/// The relay's `OK` for an event we published: when it is the probe in
/// flight and the relay refused it (an allowlist, auth, a policy on unknown
/// authors), the probe can never come back, so the self-check goes inert for
/// this session instead of reading the refusal as deafness.
fn probe_ok(s: &mut RelaySession, raw: &[u8]) {
    let Some(id) = s.probe_id.as_deref() else {
        return;
    };
    if !raw.windows(id.len()).any(|w| w == id.as_bytes()) {
        return;
    }
    let accepted = serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.get(2).and_then(|b| b.as_bool()));
    if accepted != Some(false) {
        return;
    }
    if let Some(nonce) = s.probe.outstanding_nonce() {
        if s.probe.refused(nonce) {
            log::warn!(
                "[relay] {} refused the delivery probe ({}); self-check off for this session",
                relay_host(&s.url),
                snippet(raw, 120)
            );
        }
    }
    s.probe_id = None;
}

/// Two probes in a row did not come back on `s`. Record it (log, crumb,
/// get_status), then drop the session, or, when redialling has stopped
/// helping, take the relay-health watchdog's controlled restart.
fn selfcheck_redial(s: &mut RelaySession, ctx: &mut SignCtx, now_ms: u64) -> Result<(), String> {
    let host = relay_host(&s.url).to_string();
    let escalate = match ctx.selfcheck.on_redial_due(&host) {
        MissAction::Inert => {
            s.probe.go_inert();
            s.probe_id = None;
            log::warn!(
                "[relay] delivery self-check: {host} has not delivered a probe this boot and was already redialled once for it; it may not echo events to their publisher, so the self-check is off for this session"
            );
            return Ok(());
        }
        MissAction::Redial { escalate } => escalate,
    };
    let since_s = s.probe.since_delivered_ms(now_ms) / 1_000;
    let rx_age_s = s.last_rx.elapsed().as_secs();
    let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
    let largest = unsafe {
        esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
    } as u32;
    let index = if s.pinned {
        None
    } else {
        ctx.relays.iter().position(|r| same_relay(r, &s.url))
    };
    let reason = delivery_probe::redial_reason(&host, index, since_s, rx_age_s, s.resubs, free, largest);
    log::warn!(
        "[relay] delivery self-check failed ({reason}): the session answers pings but its own probes never came back; redialling"
    );
    crate::crash_crumb::set(&delivery_probe::redial_crumb(
        &host, index, since_s, rx_age_s, s.resubs, free, largest,
    ));
    ctx.selfcheck.set_reason(reason);
    if escalate && ctx.network_trial_id.is_none() && ctx.ota_session.is_none() {
        log::error!(
            "[relay] delivery self-check: {} redials in a row and no probe delivered on any session; restarting, as the relay-health watchdog does",
            ctx.selfcheck.streak()
        );
        crate::crash_crumb::set(&delivery_probe::escalation_crumb(
            ctx.selfcheck.streak(),
            since_s,
            largest,
        ));
        FreeRtos::delay_ms(200);
        unsafe { esp_idf_svc::sys::esp_restart() };
    }
    Err(format!(
        "relay {} silent to its own delivery probes (self-check); reconnecting",
        s.url
    ))
}

/// Reboot after a command changed persisted state the live relay subscription
/// depends on (the master set). The subscription is built from the masters at
/// boot, so re-deriving from fresh NVS on the next boot is the simplest correct
/// way to pick up an add/remove — cheaper to reason about than live re-subscribe.
fn reboot_after_state_change(reason: &str) {
    log::info!("[relay] {reason} — rebooting to re-derive signer state");
    // Let the ACK flush to the host before the USB CDC drops on restart.
    FreeRtos::delay_ms(400);
    unsafe { esp_idf_svc::sys::esp_restart() };
}

/// Serve one USB frame while the relay loop runs — the FULL command set, so the
/// cable stays completely usable in wifi mode (signing + management + OTA), not
/// a restricted subset. Non-blocking: a quiet poll returns at once. Commands
/// that change the master set reboot afterwards so the relay subscription
/// re-derives from fresh NVS. Mirrors the USB-only dispatch loop in `main`.
/// `wifi` is the live driver when the caller can lend it (WiFi up but idle in the
/// connect loop), letting a 0x55 scan reuse the already-started radio; it is
/// `None` while a relay connection is being served, where scanning would knock
/// the link off its channel — that case declines rather than disrupt signing.
/// Serve one USB frame, if one is waiting ([`poll_usb_frame`]). True when the
/// frame held the loop for [`CABLE_BLOCKED`] or more: a cable card, answered
/// or left to expire, while no relay was read (the caller moves the
/// sessions' `silence_from` on). A result held on screen is drawn again shortly
/// after any frame, since the command may have drawn over it; after a
/// blocking one it also waits for the button to come up, so the release of
/// that card's hold does not dismiss it.
fn poll_usb(
    usb: &mut SerialPort<'_>,
    ctx: &mut SignCtx,
    wifi: Option<&mut BlockingWifi<EspWifi<'_>>>,
    sessions: &mut [RelaySession],
) -> bool {
    // A backup transfer idle for 30 s ends, and its staging with it. Here,
    // since every pass and every WiFi-down wait polls the cable.
    if ctx.backup_sessions.expire(crate::backup::now_ms()) {
        log::info!("[relay] Backup transfer idle; session ended");
    }
    let started = Instant::now();
    if !poll_usb_frame(usb, ctx, wifi, sessions) {
        return false;
    }
    let blocked = started.elapsed() >= CABLE_BLOCKED;
    interrupt_held_result(ctx, HELD_RESULT_REDRAW, blocked);
    if blocked {
        // Belt and braces for the refusal in poll_usb_frame: whatever held
        // the loop may have been answered with the button, and that hold is
        // no relay card's. The front card waits for the button to be seen
        // up again (the enrol card as well as its gate), and the latched
        // edge and release go.
        if let Some(card) = ctx.button_cards.first_mut() {
            card.armed = false;
        }
        crate::button::clear_press_edge();
    }
    blocked
}

/// How long a cable frame must hold the loop to count as blocking: longer
/// than any frame that does not wait on the button.
const CABLE_BLOCKED: Duration = Duration::from_secs(2);

/// How long something else may stay on screen over a held result before the
/// result is drawn again.
const HELD_RESULT_REDRAW: Duration = Duration::from_secs(2);

/// Read and handle one USB frame; false when none was waiting. `sessions`
/// carries the answers of relay cards a recovery command takes the screen
/// from.
fn poll_usb_frame(
    usb: &mut SerialPort<'_>,
    ctx: &mut SignCtx,
    wifi: Option<&mut BlockingWifi<EspWifi<'_>>>,
    sessions: &mut [RelaySession],
) -> bool {
    let mut frame = match crate::protocol::try_read_frame(usb, 0) {
        Some(f) => f,
        None => return false,
    };

    // USB activity wakes the panel, same as a relay request.
    wake_to_idle(ctx);
    ctx.last_activity = Instant::now();

    // One screen, one button, one decision. A cable card answered while a
    // relay card waits leaves its hold behind (the sampler latches the
    // release with the whole press), which the relay card would read as its
    // own approval: a compromised host could send any card-raising frame
    // while the owner hesitates over a relay enrolment and harvest the hold.
    // So every frame that may raise a card (`phone_unlock::cable_frame_claim`,
    // which ui-preview checks against this match) is refused while a card,
    // or a result younger than RESULT_HOLD_MS, is up; the per-arm checks
    // below predate this and are kept. The owner's recovery commands are the
    // exception: anyone can keep a relay card up (a RECEIVE card comes back
    // for every wrap published to the board), and a board whose network,
    // firmware or whole state needs fixing over the cable must not wait on
    // that, so these take the screen over instead (take_screen_for_recovery).
    // Not here, though: each recovery arm does it straight before its card,
    // once its handler's checks have passed, so a frame that is refused (a
    // garbage OTA_BEGIN every second from any host) never costs a relay card
    // anything. A SET_NET_CONFIG is a recovery only while it keeps the stored
    // operator; one that hands relay management to another key waits like
    // any other card.
    let stored_net_config = (frame.frame_type == FRAME_TYPE_SET_NET_CONFIG)
        .then(|| crate::net_config_store::read_net_config(ctx.nvs))
        .flatten();
    let claim = heartwood_common::phone_unlock::cable_frame_claim(
        frame.frame_type,
        &frame.payload,
        stored_net_config.as_deref(),
    );
    // Except an encrypted request while a relay FULL ACCESS card waits: it
    // may be a second bundle, which must close that card (review round W3,
    // round 2 S1), so its arm decrypts it and lets nothing but a bundle
    // through, and a bundle there is refused before any card of its own.
    let bundle_may_race = frame.frame_type == FRAME_TYPE_ENCRYPTED_REQUEST && full_access_waiting(ctx);
    if claim == heartwood_common::phone_unlock::CableClaim::Card && cable_card_refused(ctx) && !bundle_may_race {
        // A streamed import's COMMIT refused here keeps its staging for the
        // host's next one (it offers COMMIT every 2 s), never past the
        // session's three-minute cap (`StreamSessions::commit_deferred`).
        // Only from an authenticated bridge session: this gate runs before
        // the arm's own auth check, and nothing else may keep a session up.
        if frame.frame_type == FRAME_TYPE_BACKUP_IMPORT_COMMIT && ctx.policy_engine.bridge_authenticated {
            ctx.backup_sessions.commit_deferred(&frame.payload, crate::backup::now_ms());
        }
        crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
        // Some of these carry secrets (a PIN, a vault key, a seed).
        frame.scrub_payload();
        return true;
    }

    match frame.frame_type {
        FRAME_TYPE_FIRMWARE_INFO => crate::protocol::write_frame(
            usb,
            FRAME_TYPE_FIRMWARE_INFO_RESPONSE,
            // `Some(&ctx.relays)`: the list this relay loop is actually
            // running, not a fresh net-config read.
            crate::firmware_info_json(ctx.nvs, Some(&ctx.relays), ctx.policy_engine.bridge_authenticated).as_bytes(),
        ),

        // 0x5B — Sapwood-provisioned display metadata (name + avatar), stored in
        // NVS. The signer never fetches/decodes images itself. Bridge-auth gated
        // (FW-L1) exactly as in the USB-only loop: the OLED identity card is
        // what the owner approves against, so it is not freely rewritable. Same
        // open-tier carve-out as FW-M2: no bridge secret provisioned → the
        // cable is the trust anchor (first-run avatar sync precedes pairing).
        FRAME_TYPE_SET_IDENTITY_META => {
            if !ctx.policy_engine.bridge_authenticated
                && crate::session::read_bridge_secret(ctx.nvs).is_some()
            {
                log::warn!("[relay] SET_IDENTITY_META rejected — bridge not authenticated");
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"bridge auth required");
            } else {
            let stored = crate::identity_meta::handle_frame(&frame.payload, ctx.masters, ctx.nvs);
            let ok = stored.is_ok();
            crate::protocol::write_frame(
                usb,
                if ok { FRAME_TYPE_ACK } else { FRAME_TYPE_NACK },
                stored.as_ref().err().map_or(&[][..], |reason| reason.as_bytes()),
            );
            // Not over a card or a held result: the identity card would hide
            // the words the owner is reading.
            if ok && ctx.masters.len() == 1 && ctx.display_on && !approval_card_open(ctx) {
                let slot = ctx.masters[0].slot;
                let npub = heartwood_common::encoding::encode_npub(&ctx.masters[0].pubkey);
                let meta = crate::identity_meta::load(ctx.nvs, slot);
                let (name, avatar) = match &meta {
                    Some(m) => (Some(m.name.as_str()), Some((m.w, m.h, m.avatar.as_slice()))),
                    None => (None, None),
                };
                crate::oled::show_npub(ctx.display, name, &npub, avatar);
            }
            }
        }

        FRAME_TYPE_PROVISION_LIST => crate::provision::handle_list(usb, ctx.masters, ctx.personas, Some(ctx.policy_engine)),

        // Plaintext NIP-46 — only when the bridge is not authenticated (mirrors
        // the USB-only loop). Uses the first master, like the tethered path.
        FRAME_TYPE_NIP46_REQUEST => {
            if cable_card_refused(ctx) {
                // The USB paths still put their own card up and block on it,
                // which would paint over the relay card already on screen and
                // silently let it expire. One screen, one decision: say so.
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
            } else if ctx.policy_engine.bridge_authenticated || ctx.masters.is_empty() {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            } else {
                let master_secret = ctx.masters[0].secret;
                let master_label = ctx.masters[0].label.clone();
                let master_mode = ctx.masters[0].mode;
                let master_slot = ctx.masters[0].slot;
                let response_json = crate::nip46_handler::handle_request(
                    frame,
                    &master_secret,
                    &master_label,
                    master_mode,
                    master_slot,
                    ctx.secp,
                    ctx.display,
                    ctx.buttons,
                    ctx.policy_engine,
                    ctx.identity_caches,
                    None,
                    ctx.nvs,
                    ctx.personas,
                );
                crate::protocol::write_nip46_response(
                    usb,
                    FRAME_TYPE_NIP46_RESPONSE,
                    response_json,
                );
                ctx.policy_engine.persist_slots(ctx.nvs, master_slot);
                // Persist identities derived during this request, exactly as
                // the encrypted and relay paths do — the plaintext cable path
                // historically cached them RAM-only, silently losing them at
                // reboot. Registry changes join the live `#p` filters below.
                let personas_before = ctx.personas.len();
                crate::transport::persist_fresh_identities(
                    ctx.nvs,
                    ctx.identity_caches,
                    ctx.personas,
                    master_slot,
                );
                if ctx.personas.len() != personas_before {
                    ctx.resubscribe_needed = true;
                }
            }
        }

        // Encrypted NIP-46 (bridge transport) — requires an authenticated bridge.
        //
        // While a relay FULL ACCESS card waits (on screen, queued, or with
        // its window passed but not yet ticked out), a bundle over the cable
        // is a second bundle (review round W3, round 2 S1): it is refused
        // `another full access request arrived` before any card of its own,
        // and the relay card closes with the same reply, nothing granted. A
        // copy of the card's own bundle (the same client, identity, inner id
        // and params) is not a second bundle: it is NACKed and the card
        // stays (review round 3, S2). With the screen busy, anything else is still refused "approval on
        // screen", only now after the decrypt that tells the two apart. A
        // site-link request is NACKed too (`site_link::cable_nacks`): the
        // board answers it on the relay, and a cable reply would be
        // published as its answer.
        FRAME_TYPE_ENCRYPTED_REQUEST => {
            let waiting = full_access_waiting(ctx);
            let busy = cable_card_refused(ctx);
            // An unauthenticated bridge gets the old answer under a card,
            // and no decrypt.
            if busy && (!waiting || !ctx.policy_engine.bridge_authenticated) {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
            } else if !ctx.policy_engine.bridge_authenticated {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, &[]);
            } else {
                let personas_before = ctx.personas.len();
                // A copy of the bundle the relay card holds is NACKed before
                // dispatch, so it neither raises a card nor closes this one
                // (review round 3, S2).
                let cards = &ctx.button_cards;
                // A late copy of a bundle whose card just closed is NACKed
                // too, so heartwoodd publishes no `shown recently` for it.
                let is_copy = |client_hex: &str, target_pk: &[u8; 32], request: &nip46::Nip46Request| {
                    is_waiting_bundle_copy(cards, client_hex, target_pk, request)
                        || crate::nip46_handler::is_closed_bundle_copy(client_hex, target_pk, request)
                };
                // No queue on the cable: its own card blocks.
                let ((), raced) = crate::nip46_handler::with_full_access_waiting(waiting, false, || {
                    crate::transport::handle_encrypted_request(
                        usb,
                        &frame,
                        ctx.masters,
                        ctx.personas,
                        ctx.secp,
                        ctx.display,
                        ctx.buttons,
                        ctx.policy_engine,
                        ctx.identity_caches,
                        ctx.nvs,
                        busy,
                        &is_copy,
                        true,
                    )
                });
                if raced {
                    refuse_waiting_full_access(ctx);
                }
                if ctx.personas.len() != personas_before {
                    ctx.resubscribe_needed = true;
                }
            }
        }

        // Deprecated inline-envelope signing — explicit reject like the USB loop.
        FRAME_TYPE_SIGN_ENVELOPE => crate::protocol::write_frame(usb, FRAME_TYPE_NACK, &[]),

        FRAME_TYPE_SESSION_AUTH => {
            crate::session::handle_auth(usb, &frame.payload, ctx.nvs, ctx.policy_engine);
            // The payload is the presented bridge secret (FW-L3).
            frame.scrub_payload();
        }
        FRAME_TYPE_SESSION_END => {
            crate::session::handle_end(
                usb,
                &frame.payload,
                ctx.nvs,
                &mut ctx.policy_engine.bridge_authenticated,
            );
            frame.scrub_payload();
        }
        FRAME_TYPE_DISPLAY_FLIP => crate::display_flip::handle_frame(
            usb,
            &frame.payload,
            ctx.nvs,
            ctx.display,
            ctx.policy_engine.bridge_authenticated,
        ),
        FRAME_TYPE_SET_BRIDGE_SECRET => {
            crate::session::handle_set_bridge_secret(
                usb,
                &frame.payload,
                ctx.nvs,
                ctx.policy_engine,
                ctx.display,
                ctx.buttons,
            );
            frame.scrub_payload();
        }
        FRAME_TYPE_USB_MOVE_CHALLENGE => crate::usb_move::handle_challenge(usb, ctx.nvs, true),
        FRAME_TYPE_USB_MOVE => {
            crate::usb_move::handle_move(
                usb,
                &frame.payload,
                ctx.nvs,
                ctx.policy_engine,
                ctx.display,
                ctx.buttons,
                true,
            );
            // The payload carries the new bridge secret (FW-L3).
            frame.scrub_payload();
        }
        FRAME_TYPE_USB_MOVE_SETTING => {
            crate::usb_move::handle_setting(usb, &frame.payload, ctx.nvs, ctx.display, ctx.buttons, true)
        }

        // Network reconfig — the handler reboots into the new mode itself on a
        // wifi save (and simply persists a radio-off save). Recovery arms
        // (this one only while it keeps the operator) take the screen from
        // the relay cards straight before their card, after their checks.
        FRAME_TYPE_SET_NET_CONFIG => {
            if let Some(cfg) = crate::net_config_store::check_set_net_config(usb, &frame.payload) {
                if claim == heartwood_common::phone_unlock::CableClaim::Recovery {
                    take_screen_for_recovery(ctx, sessions);
                }
                crate::net_config_store::confirm_set_net_config(
                    usb,
                    &frame.payload,
                    cfg,
                    ctx.nvs,
                    ctx.display,
                    ctx.buttons,
                    true,
                );
            }
            // The config JSON carries the WiFi password (FW-L3).
            frame.scrub_payload();
        }

        FRAME_TYPE_GET_NET_CONFIG => {
            crate::net_config_store::handle_get_net_config(usb, ctx.nvs, ctx.network_runtime)
        }

        FRAME_TYPE_PATCH_NET_CONFIG => {
            if let Some(plan) = crate::net_config_store::check_patch_net_config(usb, &frame.payload, ctx.nvs) {
                take_screen_for_recovery(ctx, sessions);
                crate::net_config_store::confirm_patch_net_config(usb, plan, ctx.nvs, ctx.display, ctx.buttons);
            }
            // A `set` password action carries the WiFi password (FW-L3).
            frame.scrub_payload();
        }

        FRAME_TYPE_SET_OPERATOR => crate::net_config_store::handle_set_operator(
            usb,
            &frame.payload,
            ctx.nvs,
            ctx.display,
            ctx.buttons,
            true,
        ),

        // At-rest changes are refused while notes are held: the at-rest
        // enable/disable note-sync only runs on the USB-mode path, and
        // changing the secret under sealed notes here would strand them.
        // The flag stays fresh — every note command (USB frame or relay
        // method) re-stores it.
        FRAME_TYPE_SET_PIN => {
            if crate::notes::any_notes_held() {
                crate::protocol::write_frame(
                    usb,
                    FRAME_TYPE_NACK,
                    b"at-rest changes need USB mode while notes are held",
                );
            } else {
                let _ = crate::pin::handle_set_pin(
                    usb,
                    &frame.payload,
                    ctx.nvs,
                    ctx.masters,
                    ctx.display,
                    ctx.buttons,
                );
            }
            // The payload is the PIN digits (FW-L3).
            frame.scrub_payload();
        }

        // Vault management over the cable in wifi mode (mirrors the USB-only
        // loop). VAULT_UNLOCK is a no-op here — a device serving poll_usb is
        // already unlocked; the locked wifi path handles it in
        // locked_relay_phase.
        FRAME_TYPE_VAULT_SET => {
            if crate::notes::any_notes_held() {
                crate::protocol::write_frame(
                    usb,
                    FRAME_TYPE_NACK,
                    b"at-rest changes need USB mode while notes are held",
                );
            } else {
                let _ = crate::pin::handle_vault_set(
                    usb,
                    &frame.payload,
                    ctx.nvs,
                    ctx.masters,
                    ctx.policy_engine.bridge_authenticated,
                    ctx.display,
                    ctx.buttons,
                );
            }
            // The payload is the vault key (FW-L3).
            frame.scrub_payload();
        }
        FRAME_TYPE_VAULT_UNLOCK => {
            // The payload is a vault key, answered or not (FW-L3).
            frame.scrub_payload();
            crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"already unlocked");
        }
        // A cable enrolment puts its own blocking card up, which would paint
        // over a relay card already on screen and let it expire unseen: one
        // screen, one decision. The rest of the command set needs no card.
        FRAME_TYPE_PHONE_UNLOCK_CMD
            if matches!(
                heartwood_common::phone_unlock::PhoneCmd::parse(&frame.payload),
                Ok(heartwood_common::phone_unlock::PhoneCmd::Enrol { .. })
            ) && cable_card_refused(ctx) =>
        {
            crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
        }
        FRAME_TYPE_PHONE_UNLOCK_CMD => {
            let screen = crate::phone_unlock_cmd::handle_frame(
                usb,
                &frame.payload,
                ctx.nvs,
                ctx.masters,
                ctx.policy_engine.bridge_authenticated,
                ctx.display,
                ctx.buttons,
            );
            match screen {
                // Refused before its card, or not an enrolment: a held
                // result is untouched.
                crate::phone_unlock_cmd::Screen::Untouched => {}
                // A new card went up and added nothing: an older PHONE ADDED
                // drawn again after it would read as this phone having been
                // added, so it goes, but only once "Expired" or "Cancelled"
                // has been read.
                crate::phone_unlock_cmd::Screen::NothingAdded => {
                    if ctx.card_screen_hold.is_some() {
                        release_card_screen_hold(ctx, Some(Duration::from_secs(3)));
                    }
                }
                // The check code stays up until a press, as a relay
                // enrolment's does (hold_card_screen).
                crate::phone_unlock_cmd::Screen::Added(added) => {
                    hold_card_screen(ctx, HeldScreen::PhoneAdded(added));
                }
            }
        }

        FRAME_TYPE_CONNSLOT_CREATE => {
            crate::connslot::handle_create(usb, &frame, ctx.policy_engine, ctx.masters, ctx.nvs)
        }
        FRAME_TYPE_CONNSLOT_LIST => crate::connslot::handle_list(usb, &frame, ctx.policy_engine),
        FRAME_TYPE_CONNSLOT_UPDATE => crate::connslot::handle_update(
            usb,
            &frame,
            ctx.policy_engine,
            ctx.nvs,
            ctx.display,
            ctx.buttons,
        ),
        FRAME_TYPE_CONNSLOT_REVOKE => {
            crate::connslot::handle_revoke(usb, &frame, ctx.policy_engine, ctx.nvs)
        }
        FRAME_TYPE_CONNSLOT_URI => {
            crate::connslot::handle_uri(usb, &frame, ctx.policy_engine, ctx.masters)
        }

        FRAME_TYPE_BACKUP_EXPORT_REQUEST => {
            if !ctx.policy_engine.bridge_authenticated {
                log::warn!("[relay] Backup export rejected -- bridge not authenticated");
                crate::protocol::write_frame(
                    usb,
                    FRAME_TYPE_NACK,
                    heartwood_common::backup::BACKUP_NACK_AUTH,
                );
            } else {
                crate::backup::handle_export(
                    usb,
                    &frame.payload,
                    ctx.masters,
                    ctx.personas,
                    ctx.policy_engine,
                    ctx.nvs,
                    ctx.display,
                    ctx.buttons,
                    &mut ctx.backup_sessions,
                );
            }
        }
        // The record stream's frames that raise no card: served under a relay
        // card too, since they wait on nothing and change nothing on flash.
        FRAME_TYPE_BACKUP_CHUNK_REQUEST => {
            if !ctx.policy_engine.bridge_authenticated {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
            } else {
                let screen_free = !screen_busy(ctx);
                crate::backup::handle_chunk_request(
                    usb,
                    &frame.payload,
                    ctx.masters,
                    ctx.personas,
                    ctx.policy_engine,
                    ctx.nvs,
                    ctx.display,
                    &mut ctx.backup_sessions,
                    screen_free,
                );
            }
        }
        FRAME_TYPE_BACKUP_IMPORT_BEGIN => {
            if !ctx.policy_engine.bridge_authenticated {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
            } else {
                crate::backup::handle_import_begin(usb, &frame.payload, &mut ctx.backup_sessions);
            }
        }
        FRAME_TYPE_BACKUP_IMPORT_CHUNK => {
            if !ctx.policy_engine.bridge_authenticated {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
            } else {
                crate::backup::handle_import_chunk(usb, &frame.payload, &mut ctx.backup_sessions);
            }
            // Slot secrets and the bridge secret (FW-L3).
            frame.scrub_payload();
        }
        FRAME_TYPE_BACKUP_IMPORT_COMMIT => {
            // Same gates as the one-frame import. A COMMIT under a relay
            // card never gets here: the card gate above refuses it, before
            // the session is consumed, and keeps the staging.
            if !ctx.policy_engine.bridge_authenticated {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
            } else {
                let personas_before = ctx.personas.len();
                crate::backup::handle_import_commit(
                    usb,
                    &frame.payload,
                    ctx.masters,
                    ctx.personas,
                    ctx.policy_engine,
                    ctx.nvs,
                    ctx.display,
                    ctx.buttons,
                    &mut ctx.backup_sessions,
                );
                // Restored personas join the live `#p` filters.
                if ctx.personas.len() != personas_before {
                    ctx.resubscribe_needed = true;
                }
            }
        }
        FRAME_TYPE_BACKUP_IMPORT_REQUEST => {
            // Same bridge-auth gate as export (FW-H2).
            if !ctx.policy_engine.bridge_authenticated {
                log::warn!("[relay] Backup import rejected -- bridge not authenticated");
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, heartwood_common::backup::BACKUP_NACK_AUTH);
            } else if cable_card_refused(ctx) {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
            } else {
                crate::backup::handle_import(
                    usb,
                    &frame.payload,
                    ctx.masters,
                    ctx.personas,
                    ctx.policy_engine,
                    ctx.nvs,
                    ctx.display,
                    ctx.buttons,
                );
            }
            // The payload carries slot secrets and the bridge secret — scrub
            // on every outcome (FW-L3).
            frame.scrub_payload();
        }

        // OTA — the finish handler verifies the image and reboots into it.
        FRAME_TYPE_OTA_BEGIN => {
            if let Some(plan) = crate::ota::check_ota_begin(usb, &frame.payload) {
                take_screen_for_recovery(ctx, sessions);
                crate::ota::confirm_ota_begin(usb, plan, ctx.display, ctx.buttons, &mut ctx.ota_session);
            }
        }
        FRAME_TYPE_OTA_CHUNK => {
            crate::ota::handle_ota_chunk(usb, &frame.payload, ctx.display, &mut ctx.ota_session)
        }
        FRAME_TYPE_OTA_FINISH => {
            crate::ota::handle_ota_finish(usb, ctx.display, &mut ctx.ota_session)
        }

        // Master-set changes: perform, then reboot so the relay re-subscribes
        // from the fresh master set. `masters` here is a shared slice, so the
        // add handlers persist to NVS and we reboot rather than mutate in place.
        FRAME_TYPE_PROVISION | FRAME_TYPE_GENERATE_IDENTITY | FRAME_TYPE_RESTORE_IDENTITY => {
            if cable_card_refused(ctx) {
                // One screen, one decision: these handlers now run their own
                // button prompt (FW-M3) and must not paint over a relay card.
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
            } else {
            let provisioned = match frame.frame_type {
                FRAME_TYPE_GENERATE_IDENTITY => crate::provision::handle_generate(
                    usb,
                    &frame,
                    ctx.nvs,
                    ctx.secp,
                    ctx.display,
                    ctx.buttons,
                ),
                FRAME_TYPE_RESTORE_IDENTITY => crate::provision::handle_restore(
                    // `Buttons` carries the second button where the board has
                    // one, so a restore over USB in Wi-Fi relay mode now gets
                    // the same two-button picker as the main.rs paths.
                    usb,
                    &frame,
                    ctx.nvs,
                    ctx.secp,
                    ctx.display,
                    ctx.buttons,
                ),
                _ => crate::provision::handle_add(usb, &frame, ctx.nvs, ctx.secp, ctx.display, ctx.buttons),
            };
            // 0x01's payload carries the host-pushed seed (FW-L3).
            frame.scrub_payload();
            if provisioned.is_some() {
                reboot_after_state_change("master added");
            }
            }
        }

        // Derive a named child on-device and store it as a new master. A
        // master-set change like PROVISION, so reboot to re-subscribe; an
        // idempotent re-derive (existing slot) returns None and needs none.
        FRAME_TYPE_DERIVE_IDENTITY => {
            if cable_card_refused(ctx) {
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
            } else if crate::provision::handle_derive(usb, &frame, ctx.nvs, ctx.secp, ctx.display, ctx.buttons, ctx.masters)
                .is_some()
            {
                reboot_after_state_change("identity derived");
            }
        }
        // 0x04 — remove a master. Routes through the same handler as the
        // USB-only loop (FW-H1): the OLED shows slot + npub and the owner must
        // complete the 2 s hold — a bare frame from the USB host must never
        // destroy an identity on a wifi-standalone signer. On success the
        // relay subscription re-derives from the fresh master set by reboot.
        FRAME_TYPE_PROVISION_REMOVE => {
            if cable_card_refused(ctx) {
                // One screen, one decision: a relay approval card already owns
                // the display and the button.
                crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"approval on screen");
            } else if crate::provision::handle_remove(
                usb,
                &frame,
                ctx.nvs,
                ctx.masters,
                ctx.display,
                ctx.buttons,
            ) {
                reboot_after_state_change("master removed");
            }
        }
        // Factory reset wipes NVS and reboots inside the handler. It checks
        // nothing before its card, so it takes the screen at once.
        FRAME_TYPE_FACTORY_RESET => {
            take_screen_for_recovery(ctx, sessions);
            crate::provision::handle_factory_reset(usb, ctx.nvs, ctx.display, ctx.buttons)
        }

        // 0x55 — scan nearby WiFi APs. Reuses the relay's own started driver when
        // it is lent (WiFi up but idle); mid-connection the caller passes `None`
        // and we decline, so a diagnostic scan never bumps a live signing link.
        FRAME_TYPE_WIFI_SCAN_REQUEST => match wifi {
            Some(w) => crate::wifi_scan::respond(usb, w),
            None => crate::protocol::write_frame(usb, FRAME_TYPE_NACK, &[]),
        },

        // 0x70 — the USB note-frame surface is USB-mode only: its gated
        // commands run a blocking 30 s approval, which must not stall this
        // loop (the exact problem #64's Deferred machinery solved). In this
        // mode the locker is served as `heartwood_note_*` NIP-46 extensions
        // instead, whose gated methods ride that machinery. NACK with a
        // reason so the wallet reports "wrong surface", not "broken".
        FRAME_TYPE_NOTE_CMD => {
            crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"use heartwood_note_* over the relay");
        }

        other => {
            log::warn!("[relay] USB frame 0x{other:02x} not recognised");
            crate::protocol::write_frame(usb, FRAME_TYPE_NACK, b"unknown frame");
        }
    }

    // Approval-gated arms (plaintext and encrypted NIP-46, slot updates,
    // restores) can block on the button for tens of seconds, so the arrival
    // refresh above is already spent by the time their outcome card draws —
    // which then blanked within moments (#62). The interaction that just
    // finished is user activity: restart the blank clock so the outcome
    // card gets its full window.
    ctx.last_activity = Instant::now();
    true
}

/// Parse one inbound relay message (`["EVENT",sub,ev]` / `EOSE` / `OK` / …).
fn handle_relay_msg(
    s: &mut RelaySession,
    raw: &[u8],
    ctx: &mut SignCtx,
    pool: &mut RelayPool,
) -> Result<(), String> {
    // Route on the tag WITHOUT building a Value tree.
    //
    // Every inbound message used to be parsed into a serde_json::Value first,
    // just to read its first element. For an EVENT that tree is a complete
    // second copy of the message — including the event's whole content string —
    // held at the same time as the raw bytes, and `from_value` then copied the
    // content a THIRD time into the SignedEvent. At the top of the signing
    // range the message is ~28 KB, so the peak was ~84 KB of transient
    // allocation for a 28 KB message.
    //
    // That was fatal in the field: the same 27824-byte message was handled
    // successfully on one occasion and panicked the device on another, leaving
    // "relay inbound event". The size guard in nip46_handler cannot help — it
    // runs after decryption, long past this point. Deserialising the event
    // directly removes one full copy and the tree.
    let tag = match heartwood_common::nip46::relay_message_tag(raw) {
        Some(t) => t,
        None => {
            log::warn!("[relay] non-JSON or untagged frame ({} bytes)", raw.len());
            return Ok(());
        }
    };
    match tag {
        "EVENT" => {
            set_network_runtime(
                ctx,
                NetworkRuntimeStage::Online,
                true,
                true,
                NetworkRuntimeError::None,
            );
            // Coarse breadcrumb over the WHOLE inbound-event window: the parse,
            // signature verification, and kind routing all run before any
            // per-handler breadcrumb, so a crash there (not a NIP-46 request)
            // previously left nothing. Handlers refine this with specifics.
            let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
            crate::crash_crumb::set(&format!("relay inbound event (heap {}k)", free / 1024));
            match serde_json::from_slice::<heartwood_common::nip46::RelayEventMessage>(raw) {
                // No clear here: the breadcrumb is a rolling "last activity"
                // marker. The pump's next read overwrites it with "relay
                // reading" once the loop goes idle, so a stale request is
                // never misattributed, and the reset-reason gate ignores it
                // entirely on a clean (non-crash) restart.
                Ok(msg) => process_event(s, msg.2, ctx, pool)?,
                Err(e) => log::warn!("[relay] bad EVENT json: {e}"),
            }
        }
        "EOSE" => {
            set_network_runtime(
                ctx,
                NetworkRuntimeStage::Online,
                true,
                true,
                NetworkRuntimeError::None,
            );
            log::info!("[relay] EOSE — live, waiting for requests");
            continue_catch_up(s, ctx);
        }
        "OK" => {
            set_network_runtime(
                ctx,
                NetworkRuntimeStage::Online,
                true,
                true,
                NetworkRuntimeError::None,
            );
            log::info!("[relay] OK: {}", snippet(raw, 120));
            // A publish refused because the relay is limiting us is not the
            // probe's allowlist case (`probe_ok` makes the self-check inert
            // for that): leave the relay alone for a while instead.
            let refusal = serde_json::from_slice::<serde_json::Value>(raw).ok().and_then(|v| {
                (v.get(2).and_then(|b| b.as_bool()) == Some(false))
                    .then(|| v.get(3).and_then(|m| m.as_str()).and_then(relay_cooldown::classify))
                    .flatten()
            });
            if let Some(refusal) = refusal {
                return Err(refused(relay_host(&s.url), refusal, ctx));
            }
            // The OK for one of this connection's sign-in events.
            if let Some((id, accepted)) = relay_auth::parse_ok(raw) {
                if let Some(step) = s.auth.ok(&id, accepted) {
                    return apply_auth_step(s, step, ctx);
                }
            }
            probe_ok(s, raw);
        }
        "NOTICE" => {
            log::warn!("[relay] NOTICE: {}", snippet(raw, 160));
            if let Some(refusal) = relay_cooldown::classify(&relay_message_text(raw)) {
                return Err(refused(relay_host(&s.url), refusal, ctx));
            }
        }
        // The relay closed our subscription (limit, error, policy). The WS stays
        // open so silence-detection won't fire — propagate so we reconnect and
        // re-subscribe cleanly rather than sit with a dead subscription. Unless
        // it closed it because it is limiting us: reconnecting at once and
        // re-sending the connect-time REQ is what a violation counter punishes.
        //
        // `auth-required:` and `restricted:` are the NIP-42 sign-in's
        // (`relay_auth`): held until the sign-in lands, re-sent once, or
        // backed off. A `restricted:` from a relay that never asked for a
        // sign-in, and every other closure, reconnects as it always did.
        "CLOSED" => {
            log::warn!("[relay] CLOSED: {}", snippet(raw, 160));
            if let Some(refusal) = relay_cooldown::classify(&relay_message_text(raw)) {
                return Err(refused(relay_host(&s.url), refusal, ctx));
            }
            if let Some((sub, message)) = relay_auth::parse_closed(raw) {
                let reason = relay_auth::closed_reason(&message);
                if let Some(step) = s.auth.closed(&sub, reason, uptime_ms()) {
                    return apply_auth_step(s, step, ctx);
                }
            }
            return Err("relay closed our subscription".into());
        }
        // NIP-42: the relay wants this connection to sign in.
        "AUTH" => answer_auth(s, raw, ctx)?,
        _ => {}
    }
    Ok(())
}

/// Cache the primary master's own kind-0 profile name and refresh the idle
/// identity screen with it. Ignores profiles not authored by one of our masters,
/// keeps only the newest replaceable event, and redraws only a live (non-blanked)
/// single-master screen — a multi-master device shows a count, not one identity.
fn handle_profile_event(ev: &SignedEvent, ctx: &mut SignCtx) {
    let author: [u8; 32] = match hex_decode(&ev.pubkey).ok().and_then(|v| v.try_into().ok()) {
        Some(a) => a,
        None => return,
    };
    if !ctx.masters.iter().any(|m| m.pubkey == author) {
        return; // not ours — ignore
    }
    if ev.created_at < ctx.identity_name_ts {
        return; // older than what we already have
    }
    let name = match profile_name(&ev.content) {
        Some(n) => n,
        None => return, // profile with no usable name
    };
    ctx.identity_name_ts = ev.created_at;
    let changed = ctx.identity_name.as_deref() != Some(name.as_str());
    ctx.identity_name = Some(name);
    log::info!(
        "[relay] profile name: {}",
        ctx.identity_name.as_deref().unwrap_or("")
    );

    // Not over a card or a held result: the identity card would hide what
    // the owner is reading, and time under it would count as reading time.
    if changed && ctx.display_on && ctx.masters.len() == 1 && !approval_card_open(ctx) {
        let slot = ctx.masters[0].slot;
        let npub = heartwood_common::encoding::encode_npub(&ctx.masters[0].pubkey);
        // Sapwood-provisioned metadata (name + avatar) wins; the kind-0 name is
        // only the fallback when nothing has been provisioned.
        let meta = crate::identity_meta::load(ctx.nvs, slot);
        let fallback = ctx.identity_name.clone();
        let (name, avatar) = match &meta {
            Some(m) => (Some(m.name.as_str()), Some((m.w, m.h, m.avatar.as_slice()))),
            None => (fallback.as_deref(), None),
        };
        // Refine the inbound-event breadcrumb to the render: a kind-0 event
        // echoes back when the signer's own profile is edited, and drawing the
        // name/avatar is a non-request path. handle_relay_msg owns the clear.
        crate::crash_crumb::set("relay profile render");
        crate::oled::show_npub(ctx.display, name, &npub, avatar);
    }
}

/// Extract a display name from a kind-0 profile's JSON content: prefer
/// `display_name`, then `name`, then `nip05`. `None` if none are usable.
fn profile_name(content: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(content).ok()?;
    for key in ["display_name", "name", "nip05"] {
        if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
            let s = s.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

/// Route an inbound EVENT by kind. Errors specific to one request are logged
/// and swallowed (return `Ok`) so a single bad request never drops the session;
/// only transport errors propagate to trigger a reconnect.
fn process_event(
    s: &mut RelaySession,
    ev: SignedEvent,
    ctx: &mut SignCtx,
    pool: &mut RelayPool,
) -> Result<(), String> {
    if let Err(e) = nip46::verify_signed_event(&ev) {
        log::warn!("[relay] invalid Nostr EVENT ({e}); ignoring");
        return Ok(());
    }

    // The delivery self-check's own probe, recognised by its per-boot author
    // before anything else: it is never dispatched, never deduped against
    // client traffic, never wakes the panel or counts as activity, and its
    // timestamp (our own estimate) never feeds the reply clock. Anything the
    // probe key authored is swallowed here; it counts as a delivery only when
    // it is also p-tagged to the probe key (`our_probe_nonce`).
    if ev.kind == NIP46_KIND && ev.pubkey == ctx.probe_key.pk_hex {
        probe_delivered(s, &ev, ctx);
        return Ok(());
    }

    // Every authentic event carries someone's idea of the wall clock, which is
    // the only such reading this chip ever gets. Feed it to the reply clock
    // before any routing decision, so even traffic we go on to ignore keeps
    // our sense of "now" fresh. Backdated events (a NIP-59 seal jitters into
    // the past) cannot drag it backwards.
    ctx.reply_clock.observe(ev.created_at, crate::uptime_s());
    note_wall_clock(ctx);

    // Our own kind-0 profile: cache the name and refresh the idle identity
    // screen. This is not a user request, so it must never wake a blanked panel.
    if ev.kind == 0 {
        handle_profile_event(&ev, ctx);
        return Ok(());
    }
    if ev.kind == GIFT_WRAP_KIND {
        handle_note_wrap(ev, ctx);
        return Ok(());
    }
    if ev.kind != NIP46_KIND && ev.kind != MGMT_KIND {
        return Ok(());
    }
    // A real request wakes the panel and marks activity so the burn-in blank
    // timer restarts. (Relay control traffic does NOT count, or the periodic
    // re-REQ would keep the static screen lit forever.) Many requests draw
    // nothing (connect, capabilities, an auto-approved sign), so the wake puts
    // the idle screen up itself.
    wake_to_idle(ctx);
    ctx.last_activity = Instant::now();

    // The identity this request addresses — its `p` tag. NIP-46 (24133) can
    // target any served identity (a master or one of its personas); management
    // (24134) is master-only. There is exactly one `p` tag on a NIP-46 request,
    // so the first valid one is the target.
    let target_pk: [u8; 32] = match ev
        .tags
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "p")
        .find_map(|t| hex_decode(&t[1]).ok().and_then(|v| v.try_into().ok()))
    {
        Some(pk) => pk,
        None => {
            log::warn!("[relay] EVENT has no valid p tag; ignoring");
            return Ok(());
        }
    };

    let result = if ev.kind == MGMT_KIND {
        match masters::find_by_pubkey(ctx.masters, &target_pk) {
            Some(master_idx) => {
                // The mgmt dispatch can also grow the persona registry — a
                // park completion's persist hook retries cache entries whose
                // first write failed (bench-observed: the NP auto-derived for
                // a notice under NVS pressure). Mirror the 24133 path's
                // growth check or the fresh persona never joins the live
                // `#p` filters until reboot.
                let personas_before = ctx.personas.len();
                let outcome = handle_mgmt_event(s, &ev, ctx, master_idx, pool);
                if ctx.personas.len() != personas_before {
                    ctx.resubscribe_needed = true;
                }
                outcome
            }
            None => {
                log::warn!("[relay] mgmt EVENT not addressed to a known master; ignoring");
                Ok(())
            }
        }
    } else {
        // Dedupe across sessions: one request published to several relays must
        // dispatch once, not once per session (see SignCtx::nip46_seen).
        if ctx.nip46_seen.iter().any(|id| id == &ev.id) {
            log::debug!(
                "[relay] duplicate NIP-46 event {}…; ignoring",
                &ev.id[..ev.id.len().min(12)]
            );
            return Ok(());
        }
        if ctx.nip46_seen.len() >= SEEN_MAX {
            ctx.nip46_seen.remove(0);
        }
        ctx.nip46_seen.push(ev.id.clone());
        // Registry mutations inside the dispatch (a fresh persona persisted by
        // the post-request hook, or heartwood_remove_persona) must reach the
        // live `#p` filters without waiting for a reconnect.
        let personas_before = ctx.personas.len();
        let outcome = handle_nip46_event(&mut s.tls, ev, ctx, &target_pk);
        if ctx.personas.len() != personas_before {
            ctx.resubscribe_needed = true;
        }
        outcome
    };
    // A button-gated approval can spend its whole 30 s window inside the
    // dispatch above, leaving the arrival refresh already expired when the
    // outcome card draws (#62's USB variant, latent here for slow
    // approvals). The finished interaction is activity — restart the clock.
    ctx.last_activity = Instant::now();
    result
}

fn client_label(ctx: &SignCtx, master_slot: u8, client_hex: &str) -> String {
    ctx.policy_engine
        .find_slot_by_pubkey(master_slot, client_hex)
        .map(|s| s.label.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("client {}", &client_hex[..client_hex.len().min(8)]))
}

// ---------------------------------------------------------------------------
// C4 escalation + C5 audit rail (family bunker, schema doc 2026-08-14).
// Pure semantics live in heartwood_common::{escalate, nip59}; this section is
// the relay-loop state and the gift-wrap emission glue. Every emission is
// best-effort: a failed publish logs and never fails the signing path.
// ---------------------------------------------------------------------------

/// Parked interactive requests held in RAM (schema §1.1 `park-ttl`).
const PARK_MAX: usize = 4;
/// Expired-park records kept so late verdicts still land (RAM ring).
const PARK_TOMBSTONE_MAX: usize = 8;
/// Petition counters kept per (client, key) (RAM ring).
const PETITION_MAX: usize = 8;
/// Best-effort child wraps per audit emission (schema §2.1 cap discipline).
const CHILD_WRAP_MAX: usize = 4;

/// One interactive request parked for a guardian verdict. Holds the parsed
/// request (its params carry the event to sign) but never a secret — the
/// signing key is re-derived at completion, exactly as live dispatch does.
struct ParkedRequest {
    authority_epoch: Option<u32>,
    /// The triggering request event's id hex — the notice's `park` handle.
    park_id: String,
    request: nip46::Nip46Request,
    target_pk: [u8; 32],
    client_pubkey: [u8; 32],
    client_hex: String,
    /// The trigger event's created_at: completion responses echo it, and the
    /// notice stamps from it (§0.1).
    created_at: u64,
    master_slot: u8,
    method: String,
    event_kind: Option<u64>,
    /// X-only pubkey of the identity the request acts as, when identity-scoped
    /// (it may be a child the context derives, not `target_pk`). The notice
    /// names it and an approve verdict covers it and nothing else.
    identity: Option<[u8; 32]>,
    /// Whether the CALLER sent the Heartwood context the request carries. A
    /// park resolves a session's active identity into the request before it
    /// waits, so the completion acts as the identity the notice named; this
    /// keeps that from reading as caller-supplied on a strict slot, exactly as
    /// a deferred card's `Resume` does.
    explicit_context: bool,
    /// The card the device would have shown (heading, flattened detail), for
    /// a park whose card the verdict is going to answer. `None` for every
    /// other park, and never `None` for one whose card a verdict may answer:
    /// such a request is not parked at all unless its preview can be built
    /// and sent, so the guardian never approves a note movement blind (#160).
    card: Option<(String, String)>,
    parked_at: Instant,
}

/// What survives a park's expiry: enough to honour a late approve verdict
/// by installing the transient allow (schema §1.4's expired column).
#[derive(Clone)]
struct ParkTombstone {
    authority_epoch: Option<u32>,
    park_id: String,
    client_hex: String,
    key: String,
    identity: Option<[u8; 32]>,
    master_slot: u8,
}

/// Asks since the last verdict for one (client, method-or-kind).
struct PetitionCounter {
    client_hex: String,
    key: String,
    count: u64,
}

/// The C5 facts extracted from a request before dispatch consumes its params.
struct RailDraft {
    event_kind: Option<u64>,
    method_tag: Option<String>,
    counterparty: Option<String>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Build the C5 draft for the methods the rail covers: sign_event (compact
/// included) carries the kind and, for small events, the first `p` tag;
/// the four transport methods carry the method name and their peer.
fn audit_rail_draft(req: &nip46::Nip46Request) -> Option<RailDraft> {
    match req.method.as_str() {
        "sign_event" | "sign_event_compact" => {
            let kind = nip46::unsigned_event_kind(&req.params)?;
            let encoded_bytes = req
                .params
                .first()
                .and_then(|value| value.as_str())
                .map(str::len)
                .unwrap_or(0);
            // Mirror sign_audit_draft's bound: never re-parse a large event
            // just for a metadata tag.
            let counterparty = if encoded_bytes <= 2_048 {
                nip46::parse_unsigned_event(&req.params).ok().and_then(|event| {
                    event
                        .tags
                        .iter()
                        .find(|t| t.len() >= 2 && t[0] == "p" && is_hex64(&t[1]))
                        .map(|t| t[1].to_ascii_lowercase())
                })
            } else {
                None
            };
            Some(RailDraft { event_kind: Some(kind), method_tag: None, counterparty })
        }
        "nip04_encrypt" | "nip04_decrypt" | "nip44_encrypt" | "nip44_decrypt" => {
            let peer = req
                .params
                .first()
                .and_then(|v| v.as_str())
                .filter(|s| is_hex64(s))
                .map(|s| s.to_ascii_lowercase());
            Some(RailDraft {
                event_kind: None,
                method_tag: Some(req.method.clone()),
                counterparty: peer,
            })
        }
        _ => None,
    }
}

/// The same C5 draft, built from an event dispatch has already parsed out of
/// `params`.
///
/// A deferred ask (#64) carries the parsed event and an emptied `params`, so
/// the builder above would see nothing there and silently drop the record for
/// every button-approved sign on a dependant persona.
fn audit_rail_draft_from_event(event: &UnsignedEvent) -> RailDraft {
    // Same bound as above: never walk a large event just for a metadata tag.
    let counterparty = if event.content.len() <= 2_048 {
        event
            .tags
            .iter()
            .find(|t| t.len() >= 2 && t[0] == "p" && is_hex64(&t[1]))
            .map(|t| t[1].to_ascii_lowercase())
    } else {
        None
    };
    RailDraft {
        event_kind: Some(event.kind),
        method_tag: None,
        counterparty,
    }
}

/// The NIP-46 error string of a response, if it carried one.
fn response_error_of(response_json: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(response_json)
        .ok()?
        .get("error")?
        .as_str()
        .map(str::to_string)
}

/// Derive the guardian NP identity (secret + x-only pubkey) of the owning
/// tree — the author and addressee of every C4/C5 rumor (schema §0.2/§0.3).
/// `natural-person` is a fixed protocol name, so it derives blind whether or
/// not the persona is in the registry.
fn guardian_np(
    masters: &[LoadedMaster],
    master_slot: u8,
) -> Result<(zeroize::Zeroizing<[u8; 32]>, [u8; 32]), String> {
    let master = masters
        .iter()
        .find(|m| m.slot == master_slot)
        .ok_or("owning master not loaded")?;
    crate::nip46_handler::derive_identity(
        &master.secret,
        master.mode,
        "nostr:persona:natural-person",
        0,
    )
    .map_err(|e| format!("guardian NP derivation: {e}"))
}

/// Gift-wrap a rumor to `recipient_pk` (sealed by `author_secret`, wrapped by
/// a fresh ephemeral key) and publish it on the given session. Heap-guarded:
/// on a fragmented heap the emission is skipped, never crashed.
fn emit_gift_wrap(
    tls: &mut Tls,
    secp: &Arc<Secp256k1<SignOnly>>,
    rumor: &heartwood_common::nip46::UnsignedEvent,
    author_secret: &[u8; 32],
    recipient_pk: &[u8; 32],
    expiration: Option<u64>,
) -> Result<(), String> {
    let wrap = build_gift_wrap(secp, rumor, author_secret, recipient_pk, expiration)?;
    ws_send_event(tls, &wrap).map(|_| ())
}

/// Opted-in guardian-client recipients for a master. The binding must name
/// the derived guardian NP exactly and the flag is separate from child audit
/// wrapping, so a dependant reader cannot receive guardian notices merely by
/// being audit-visible. Invalid or duplicate targets are ignored; the NP is
/// already receiving the compatibility copy.
fn guardian_client_targets(
    ctx: &SignCtx,
    master_slot: u8,
    guardian_hex: &str,
    guardian_pk: &[u8; 32],
) -> Vec<[u8; 32]> {
    let mut targets = Vec::new();
    for client_pk in heartwood_common::policy::guardian_notice_recipient_pubkeys(
        ctx.policy_engine.list_slots(master_slot),
        guardian_hex,
    ) {
        if client_pk != *guardian_pk && !targets.contains(&client_pk) {
            targets.push(client_pk);
            if targets.len() == CHILD_WRAP_MAX {
                break;
            }
        }
    }
    targets
}

/// Best-effort local-client copies of C4/C5 guardian notices. The canonical
/// guardian-NP wrap has already succeeded before this is called, so a failed
/// extra recipient can never suppress the compatibility path or signing work.
fn emit_guardian_client_wraps(
    tls: &mut Tls,
    ctx: &SignCtx,
    master_slot: u8,
    guardian_hex: &str,
    guardian_secret: &[u8; 32],
    guardian_pk: &[u8; 32],
    rumor: &heartwood_common::nip46::UnsignedEvent,
    expiration: Option<u64>,
) {
    for client_pk in guardian_client_targets(ctx, master_slot, guardian_hex, guardian_pk) {
        if let Err(e) = emit_gift_wrap(
            tls,
            ctx.secp,
            rumor,
            guardian_secret,
            &client_pk,
            expiration,
        ) {
            log::warn!("[relay] guardian client wrap: {e}");
        }
    }
}

fn build_gift_wrap(
    secp: &Arc<Secp256k1<SignOnly>>,
    rumor: &heartwood_common::nip46::UnsignedEvent,
    author_secret: &[u8; 32],
    recipient_pk: &[u8; 32],
    expiration: Option<u64>,
) -> Result<SignedEvent, String> {
    // Rumors here are small (~600 B of tags); the outermost plaintext is the
    // serialised seal, roughly 1.5x the rumor after one NIP-44+base64 round.
    // Budget conservatively at 2x + envelope overhead and skip when tight.
    //
    // black_box stops LLVM folding the two constants into `2*len + 2048`:
    // 2048 is one past xtensa's signed 12-bit `movi` range and hits an
    // instruction-selection hole in the esp 1.94/1.95 toolchains — the
    // release build dies with `rustc-LLVM ERROR: Cannot select: i32 =
    // Constant<2048>` (#63). Semantics are identical.
    let rumor_estimate = rumor.content.len()
        + rumor.tags.iter().flatten().map(String::len).sum::<usize>()
        + 512;
    if !response_transportable(rumor_estimate * 2 + core::hint::black_box(1_024)) {
        return Err("low heap; emission skipped".into());
    }

    let mut eph_sk = [0u8; 32];
    let eph_pk = loop {
        crate::fill_random(&mut eph_sk);
        if let Ok(kp) = Keypair::from_seckey_slice(secp, &eph_sk) {
            break kp.x_only_public_key().0.serialize();
        }
    };
    let mut jitter = [0u8; 8];
    crate::fill_random(&mut jitter);
    let seal_jitter = u64::from_be_bytes(jitter);
    crate::fill_random(&mut jitter);
    let wrap_jitter = u64::from_be_bytes(jitter);
    let seal_nonce = random_nonce_32();
    let wrap_nonce = random_nonce_32();

    let secp_ref = Arc::clone(secp);
    let sign = move |secret: &[u8; 32], hash: &[u8; 32]| {
        crate::sign::sign_hash(&secp_ref, secret, hash)
    };
    let wrap = heartwood_common::nip59::gift_wrap(
        rumor,
        author_secret,
        recipient_pk,
        &eph_sk,
        &eph_pk,
        heartwood_common::nip59::WrapTimes {
            seal_created_at: heartwood_common::nip59::jitter_past(rumor.created_at, seal_jitter),
            wrap_created_at: heartwood_common::nip59::jitter_past(rumor.created_at, wrap_jitter),
        },
        expiration,
        &seal_nonce,
        &wrap_nonce,
        &sign,
    );
    eph_sk.iter_mut().for_each(|b| *b = 0);
    wrap.map_err(|e| format!("gift wrap: {e}"))
}

/// Publish the §1.1 approval-needed notice for a park, addressed to the
/// guardian NP of the owning tree.
fn emit_approval_notice(
    tls: &mut Tls,
    ctx: &mut SignCtx,
    park: &ParkedRequest,
) -> Result<(), String> {
    let (np_secret, np_pk) = guardian_np(ctx.masters, park.master_slot)?;
    let guardian_hex = hex_encode(&np_pk);
    let stamped =
        heartwood_common::nip59::stamp_monotonic(park.created_at, &mut ctx.audit_last_stamped);
    let rumor = heartwood_common::nip59::build_approval_notice(
        &heartwood_common::nip59::ApprovalNotice {
            guardian_np_hex: &guardian_hex,
            client_hex: &park.client_hex,
            park_id_hex: &park.park_id,
            identity_hex: &hex_encode(park.identity.as_ref().unwrap_or(&park.target_pk)),
            method: &park.method,
            event_kind: park.event_kind,
            park_ttl_secs: heartwood_common::escalate::PARK_TTL_SECS,
            created_at: stamped,
            // What the press would have released. A verdict may answer that
            // card only because this is in front of the approver (#160).
            card: park.card.as_ref().map(|(heading, detail)| {
                heartwood_common::nip59::ApprovalCard { heading, detail }
            }),
        },
    );
    let expiration = Some(stamped + heartwood_common::nip59::APPROVAL_EXPIRY_SECS);
    emit_gift_wrap(
        tls,
        ctx.secp,
        &rumor,
        &np_secret,
        &np_pk,
        expiration,
    )?;
    emit_guardian_client_wraps(
        tls,
        ctx,
        park.master_slot,
        &guardian_hex,
        &np_secret,
        &np_pk,
        &rumor,
        expiration,
    );
    Ok(())
}

/// Count a petition ask and publish the §1.2 notice (low priority, 7-day
/// expiry). The deny already happened; this is purely a message.
fn petition_and_notify(
    tls: &mut Tls,
    ctx: &mut SignCtx,
    master_slot: u8,
    client_hex: &str,
    target_pk: &[u8; 32],
    method: &str,
    event_kind: Option<u64>,
    trigger_created_at: u64,
) {
    let key = heartwood_common::nip59::method_or_kind_key(method, event_kind);
    let count = {
        if let Some(entry) = ctx
            .petitions
            .iter_mut()
            .find(|p| p.client_hex == client_hex && p.key == key)
        {
            entry.count = entry.count.saturating_add(1);
            entry.count
        } else {
            if ctx.petitions.len() >= PETITION_MAX {
                ctx.petitions.remove(0);
            }
            ctx.petitions.push(PetitionCounter {
                client_hex: client_hex.to_string(),
                key: key.clone(),
                count: 1,
            });
            1
        }
    };
    let result = (|| -> Result<(), String> {
        let (np_secret, np_pk) = guardian_np(ctx.masters, master_slot)?;
        let guardian_hex = hex_encode(&np_pk);
        let stamped = heartwood_common::nip59::stamp_monotonic(
            trigger_created_at,
            &mut ctx.audit_last_stamped,
        );
        let rumor = heartwood_common::nip59::build_petition_notice(
            &guardian_hex,
            client_hex,
            &hex_encode(target_pk),
            method,
            event_kind,
            count,
            stamped,
        );
        let expiration = Some(stamped + heartwood_common::nip59::PETITION_EXPIRY_SECS);
        emit_gift_wrap(
            tls,
            ctx.secp,
            &rumor,
            &np_secret,
            &np_pk,
            expiration,
        )?;
        emit_guardian_client_wraps(
            tls,
            ctx,
            master_slot,
            &guardian_hex,
            &np_secret,
            &np_pk,
            &rumor,
            expiration,
        );
        Ok(())
    })();
    if let Err(e) = result {
        log::warn!("[relay] petition notice: {e}");
    }
}

/// Publish the C5 audit rumor for a policy-decided request on a dependant
/// persona: guardian wrap always (no expiration — the permanent record),
/// then best-effort child wraps to every flagged slot bound to the identity.
#[allow(clippy::too_many_arguments)]
fn emit_audit_rail(
    tls: &mut Tls,
    ctx: &mut SignCtx,
    master_slot: u8,
    target_hex: &str,
    draft: &RailDraft,
    outcome: &'static str,
    trigger_created_at: u64,
) -> Result<(), String> {
    let (np_secret, np_pk) = guardian_np(ctx.masters, master_slot)?;
    let guardian_hex = hex_encode(&np_pk);
    let stamped =
        heartwood_common::nip59::stamp_monotonic(trigger_created_at, &mut ctx.audit_last_stamped);
    ctx.audit_emit_seq = ctx.audit_emit_seq.wrapping_add(1);
    let rumor = heartwood_common::nip59::build_audit_rumor(&heartwood_common::nip59::AuditRumor {
        guardian_np_hex: &guardian_hex,
        dependant_hex: target_hex,
        created_at: stamped,
        emit_counter: ctx.audit_emit_seq,
        event_kind: draft.event_kind,
        method: draft.method_tag.as_deref(),
        outcome,
        counterparty_hex: draft.counterparty.as_deref(),
    });
    emit_gift_wrap(tls, ctx.secp, &rumor, &np_secret, &np_pk, None)?;
    emit_guardian_client_wraps(
        tls,
        ctx,
        master_slot,
        &guardian_hex,
        &np_secret,
        &np_pk,
        &rumor,
        None,
    );

    // §2.1 dual-address: same rumor, sealed by the same NP, wrapped to each
    // audit-visible child slot bound to this identity. Best effort each.
    let child_targets: Vec<[u8; 32]> = ctx
        .policy_engine
        .list_slots(master_slot)
        .iter()
        .filter(|slot| slot.audit_child_wrap && slot.bound_identity.as_deref() == Some(target_hex))
        .filter_map(|slot| slot.current_pubkey)
        .take(CHILD_WRAP_MAX)
        .collect();
    for child_pk in child_targets {
        if let Err(e) = emit_gift_wrap(tls, ctx.secp, &rumor, &np_secret, &child_pk, None) {
            log::warn!("[relay] audit child wrap: {e}");
        }
    }
    Ok(())
}

/// Record a park's (client, key) so a late verdict still lands after expiry.
fn tombstone_park(ctx: &mut SignCtx, park: &ParkedRequest) {
    if ctx.park_tombstones.len() >= PARK_TOMBSTONE_MAX {
        ctx.park_tombstones.remove(0);
    }
    ctx.park_tombstones.push(ParkTombstone {
        authority_epoch: park.authority_epoch,
        park_id: park.park_id.clone(),
        client_hex: park.client_hex.clone(),
        key: heartwood_common::nip59::method_or_kind_key(&park.method, park.event_kind),
        identity: park.identity,
        master_slot: park.master_slot,
    });
}

/// Park an interactive request and notify the guardian. No response is
/// published — the child's client waits (fast verdicts complete the original
/// request; slow ones land as a transient allow for the retry, §7.1's
/// timing-honesty rule).
fn park_and_notify(tls: &mut Tls, ctx: &mut SignCtx, park: ParkedRequest) {
    if ctx.parks.len() >= PARK_MAX {
        let dropped = ctx.parks.remove(0);
        log::warn!("[relay] park queue full; oldest park expired early");
        tombstone_park(ctx, &dropped);
    }
    log::info!(
        "[relay] parked interactive {} from {}… awaiting guardian verdict",
        park.method,
        &park.client_hex[..park.client_hex.len().min(8)]
    );
    if let Err(e) = emit_approval_notice(tls, ctx, &park) {
        log::warn!("[relay] approval notice: {e}");
    }
    ctx.parks.push(park);
}

/// Expire overdue parks into tombstones. Called once per relay-loop pass.
fn service_parks(ctx: &mut SignCtx) {
    let ttl = Duration::from_secs(heartwood_common::escalate::PARK_TTL_SECS);
    let now = Instant::now();
    let mut index = 0;
    while index < ctx.parks.len() {
        if now.duration_since(ctx.parks[index].parked_at) >= ttl {
            let expired = ctx.parks.remove(index);
            log::info!("[relay] park for {} expired unresolved", expired.method);
            tombstone_park(ctx, &expired);
        } else {
            index += 1;
        }
    }
}

/// Complete a guardian-approved park: install the transient allow (which is
/// what makes both this dispatch and the child's own retry silent), re-derive
/// the signing identity, dispatch through the normal handler, publish the
/// response with the original request's timestamp, and emit the C5 `approved`
/// record. Returns true when the response was published.
///
/// The dispatch is `VerdictApproved`, never `Interactive` (#160). The verdict
/// is an approval of this one request: the guardian answered the notice for
/// this park id, which is the request event's own id. So it answers the
/// method's own card too, but only for the bearer-note set escalation exists
/// for, and only because the notice carried that card's preview. Previously
/// that card went up on the board and blocked the relay loop for its whole
/// 30 s window, on a tier whose entire purpose is that nobody is at the board.
///
/// Everything else it does not answer: `VerdictApproved` refuses any other
/// card rather than pressing it by proxy (a scalar hand-off and a wallet
/// pairing never reach here at all, being refused at routing), and the
/// handler's own `Resume` check refuses if the request now resolves to a
/// different identity or needs a gate card the verdict does not cover.
fn complete_parked(
    tls: &mut Tls,
    ctx: &mut SignCtx,
    park: ParkedRequest,
    window_secs: u64,
) -> bool {
    if !ctx.policy_engine.approval_is_current(park.authority_epoch) {
        log::warn!("[relay] stale guardian approval ignored after authority changed");
        return false;
    }
    // The verdict covers the identity the guardian's notice named, and no
    // other: if the request now resolves to a different identity, the
    // completion meets the identity gate like any other request.
    let key = heartwood_common::nip59::method_or_kind_key(&park.method, park.event_kind);
    let method_enum = nip46::Nip46Method::from_str(&park.method);
    let completion = heartwood_common::escalate::park_completion(
        &heartwood_common::escalate::ParkVerdict {
            held_secs: park.parked_at.elapsed().as_secs(),
            device_press_only: method_enum.device_press_only(),
            needs_preview: method_enum.verdict_may_answer_card(),
            notice_showed_preview: park.card.is_some(),
        },
    );
    ctx.policy_engine.install_transient_allow(
        park.master_slot,
        park.client_hex.clone(),
        key,
        park.identity,
        window_secs,
    );
    if let heartwood_common::escalate::ParkCompletion::Window { reason } = completion {
        // Nothing is dispatched and no card goes up: the client asks again
        // and meets the gate afresh, with the window standing for the ask the
        // guardian did approve. `applied` reports `window`, not `completed`.
        log::info!("[relay] park not completed: {reason}");
        return false;
    }

    // Re-resolve the identity — the served set may have changed while parked.
    let Some((signing_secret, label, mode, slot, persona_purpose)) =
        resolve_served_identity(ctx, &park.target_pk)
    else {
        log::warn!("[relay] parked identity no longer served; park dropped");
        return false;
    };
    let Ok(conversation_key) = nip44::get_conversation_key(&signing_secret, &park.client_pubkey)
    else {
        log::warn!("[relay] park completion: conversation key failed");
        return false;
    };

    let rail = persona_purpose
        .as_deref()
        .filter(|purpose| heartwood_common::escalate::is_dependant_purpose(purpose))
        .and_then(|_| audit_rail_draft(&park.request));
    let request_id = park.request.id.clone();
    let target_hex = hex_encode(&park.target_pk);
    let created_at = park.created_at;
    let held = park.parked_at.elapsed();
    let client_hex = park.client_hex;
    let client_pubkey = park.client_pubkey;
    // What the guardian's notice showed, so the dispatch can prove the
    // verdict still answers the request as it now stands: no gate card of its
    // own (the transient allow above satisfies the identity gate for exactly
    // the identity the notice named), and that identity only.
    let resume = crate::nip46_handler::Resume {
        authority_epoch: park.authority_epoch,
        explicit_context: park.explicit_context,
        shown: heartwood_common::policy::ShownCard { card: None, identity: park.identity },
    };

    let mut response_json = match crate::nip46_handler::dispatch(
        park.request,
        None,
        Some(resume),
        &signing_secret,
        &label,
        mode,
        slot,
        ctx.secp,
        ctx.display,
        ctx.buttons,
        ctx.policy_engine,
        ctx.identity_caches,
        Some(&client_pubkey),
        ctx.nvs,
        ctx.personas,
        crate::nip46_handler::ApprovalDecision::VerdictApproved,
    ) {
        crate::nip46_handler::Dispatch::Answered(json) => json,
        // Unreachable: an approved dispatch never asks for a card, which is
        // the whole point: the loop cannot be left holding one.
        crate::nip46_handler::Dispatch::NeedsApproval(pending) => {
            log::error!("[relay] park completion asked to defer an approval; refusing");
            nip46::build_error_response(&pending.request.id, -4, "internal approval error")
                .unwrap_or_default()
        }
    };
    // Same rule as a card's (#137): claim what the dispatch earned next to
    // the dispatch, arm it only if the reply goes out.
    let mut earned = earned_for(crate::notes::take_earned_grant(), &client_pubkey);
    if !ctx.policy_engine.persist_slots(ctx.nvs, slot) {
        log::error!("[relay] slot persist failed after park completion");
    }
    crate::transport::persist_fresh_identities(ctx.nvs, ctx.identity_caches, ctx.personas, slot);

    if let Some(draft) = rail {
        let error = response_error_of(&response_json);
        if let Some(outcome) = heartwood_common::escalate::audit_outcome(
            heartwood_common::policy::ApprovalTier::AutoApprove,
            error.as_deref(),
            true,
        ) {
            if let Err(e) =
                emit_audit_rail(tls, ctx, slot, &target_hex, &draft, outcome, created_at)
            {
                log::warn!("[relay] audit rail: {e}");
            }
        }
    }

    if !response_transportable(response_json.len()) {
        response_json = nip46::build_error_response(
            &request_id,
            -4,
            "response too large for this signer's memory; the request was not completed",
        )
        .unwrap_or_default();
        earned = None;
    }
    let sealed = seal_reply(
        ctx.secp,
        &signing_secret,
        &conversation_key,
        &client_hex,
        NIP46_KIND,
        reply_stamp(ctx, created_at, held),
        response_json,
    );
    let signed = match sealed {
        Ok(signed) => signed,
        Err(e) => {
            log::warn!("[relay] park completion publish: {e}");
            return false;
        }
    };
    match publish_sealed(tls, &signed) {
        Ok(()) => {
            if let Some(earned) = earned {
                crate::notes::arm_earned_grant(earned);
            }
            true
        }
        Err(e) => {
            log::warn!("[relay] park completion publish: {e}");
            // A guardian-approved park is the same shape as an approved card:
            // the device did the thing, so the answer is kept for the next
            // session rather than dropped (#82). The verdict's own `applied`
            // value deliberately still reports the failed publish, because
            // that is what the guardian asked about.
            hold_reply(
                ctx,
                &client_pubkey,
                slot,
                &request_id,
                &signed,
                heartwood_common::held_reply::Decision::Approved,
                earned,
            );
            false
        }
    }
}

/// NACK a guardian-denied park to its client and emit the C5 `denied` record.
fn deny_parked(tls: &mut Tls, ctx: &mut SignCtx, park: ParkedRequest) {
    let resolved = if let Some(midx) = masters::find_by_pubkey(ctx.masters, &park.target_pk) {
        let m = &ctx.masters[midx];
        Some((zeroize::Zeroizing::new(m.secret), None))
    } else if let Some(pidx) = crate::personas::find_by_pubkey(ctx.personas, &park.target_pk) {
        let p = &ctx.personas[pidx];
        ctx.masters
            .iter()
            .find(|m| m.slot == p.master_slot)
            .and_then(|owning| {
                crate::nip46_handler::derive_identity(&owning.secret, owning.mode, &p.purpose, p.index)
                    .ok()
                    .map(|(secret, _pk)| (secret, Some(p.purpose.clone())))
            })
    } else {
        None
    };
    let Some((signing_secret, persona_purpose)) = resolved else {
        return;
    };
    if let Some(draft) = persona_purpose
        .as_deref()
        .filter(|purpose| heartwood_common::escalate::is_dependant_purpose(purpose))
        .and_then(|_| audit_rail_draft(&park.request))
    {
        let target_hex = hex_encode(&park.target_pk);
        if let Err(e) = emit_audit_rail(
            tls,
            ctx,
            park.master_slot,
            &target_hex,
            &draft,
            "denied",
            park.created_at,
        ) {
            log::warn!("[relay] audit rail: {e}");
        }
    }
    let Ok(conversation_key) = nip44::get_conversation_key(&signing_secret, &park.client_pubkey)
    else {
        return;
    };
    let response = nip46::build_error_response(&park.request.id, -1, "user denied")
        .unwrap_or_default();
    if let Err(e) = sign_and_publish(
        tls,
        ctx.secp,
        &signing_secret,
        &conversation_key,
        &park.client_hex,
        NIP46_KIND,
        reply_stamp(ctx, park.created_at, park.parked_at.elapsed()),
        response,
    ) {
        log::warn!("[relay] park deny publish: {e}");
    }
}

// ---------------------------------------------------------------------------
// Interactive approvals that do not stop the loop (#64)
// ---------------------------------------------------------------------------
//
// The button approval used to run inside the dispatch call: one main task owns
// the display, the buttons, the websocket and the USB cable, so a card on
// screen stopped all four for the length of its window. A status probe over
// the cable went unanswered, and a burst of unapproved sign_events ran their
// windows one after another — minutes of a wedged signer for what the operator
// sees as one decision.
//
// So a card is held here instead, the way a C4 park is held: the ask is
// remembered, the dispatch returns immediately, and the loop carries on
// serving everything else while the card is up. The hold itself is measured by
// the sampler thread that already watches the pin (#61), which is what lets a
// loop running at roughly one pass a second judge a two-second hold — or one
// that started and finished entirely between two passes.
//
// What has NOT changed: the request is still dispatched only after a physical
// 2-second hold on the same GPIO, by the same signing path, and a denial or an
// expiry still answers with an error. The identity is re-resolved at answer
// time exactly as a park's is, so a registry change while the card was up
// cannot sign with a stale key.

/// How long a card stays up before it expires unanswered. Matches the blocking
/// loop's window, so what the operator sees is unchanged. The enrol card has
/// its own, longer window ([`card_window`]).
const CARD_WINDOW: Duration = Duration::from_secs(30);

/// Whether this card adds an unlock phone.
fn is_enrol_card(card: &ButtonCard) -> bool {
    card.asks
        .first()
        .is_some_and(|a| matches!(a.ask.card, crate::nip46_handler::AskCard::PhoneEnrol { .. }))
}

/// How long this card stays up: [`CARD_WINDOW`], except an unlock phone's
/// enrol card, which has `phone_unlock::ENROL_CARD_SECS` (45 s) for its five
/// words to be read a page at a time and compared with the phone, as the
/// cable's has.
fn card_window(card: &ButtonCard) -> Duration {
    if is_enrol_card(card) {
        Duration::from_secs(u64::from(heartwood_common::phone_unlock::ENROL_CARD_SECS))
    } else if is_full_access_card(card) {
        // The enrol window (one-hold pairing spec 4.2): time to read.
        Duration::from_secs(heartwood_common::owner_pairing::FULL_ACCESS_CARD_SECS)
    } else {
        CARD_WINDOW
    }
}

/// Whether this card is the setup hold's FULL ACCESS card.
fn is_full_access_card(card: &ButtonCard) -> bool {
    card.asks
        .first()
        .is_some_and(|a| matches!(a.ask.card, crate::nip46_handler::AskCard::FullAccess { .. }))
}

/// Whether a FULL ACCESS card is queued or on screen, its window passed or
/// not (review round 2, S1: an overdue card is still one a hold may answer
/// until the loop ticks it out).
fn full_access_waiting(ctx: &SignCtx) -> bool {
    ctx.button_cards.iter().any(is_full_access_card)
}

/// Whether the card queue would answer a bundle's FULL ACCESS card busy
/// (`approval_queue::unshared_ask_busy`, the decision `queue_button_ask`
/// makes for it: a bundle carries no event, so weighs 256 bytes there),
/// asked before the bundle's room and registry checks (review round 2).
fn full_access_queue_busy(ctx: &SignCtx) -> bool {
    let held_bytes: usize = ctx
        .button_cards
        .iter()
        .flat_map(|card| card.asks.iter())
        .map(|ask| ask.weight)
        .sum();
    heartwood_common::approval_queue::unshared_ask_busy(
        !ctx.button_cards.is_empty(),
        ctx.button_cards.len().saturating_sub(1),
        held_bytes,
        256,
        CARD_BYTE_BUDGET,
    )
}

/// Close every waiting FULL ACCESS card with nothing granted (review round
/// W3): a second bundle arrived. Each is answered
/// `unauthorised: another full access request arrived` on the next pass of
/// `service_button_cards`, before any press on it is judged.
fn refuse_waiting_full_access(ctx: &mut SignCtx) {
    for card in ctx.button_cards.iter_mut().filter(|card| is_full_access_card(card)) {
        let refusal = heartwood_common::owner_pairing::BundleError::AnotherFullAccess;
        card.refused = Some(CardRefusal::FullAccess(refusal));
    }
}

/// Whether this request is a copy of the bundle a waiting FULL ACCESS card
/// already holds (review round 2, N1): the same client key, the same inner
/// request id and the same params, republished (after a relay reconnect, or
/// to another relay with a new outer event id) to the same identity
/// (`owner_pairing::is_bundle_copy`). Ignored like an outer-id duplicate on
/// the relay, and NACKed on the cable (review round 3, S2), so the owner's
/// own retry does not close the owner's own card. Only the client-key
/// holder can make one: the inner id lives inside NIP-44 under the
/// conversation key of the client, and a request that does not decrypt is
/// dropped before dispatch on either transport. A different id, or
/// different params, from the same client is a new bundle, and the one-card
/// rule applies.
fn is_waiting_bundle_copy(
    cards: &[ButtonCard],
    client_hex: &str,
    target_pk: &[u8; 32],
    request: &nip46::Nip46Request,
) -> bool {
    use heartwood_common::owner_pairing::{is_bundle_copy, BundleKey};
    let incoming = BundleKey { client_hex, target: target_pk, id: &request.id, params: &request.params };
    cards.iter().filter(|card| is_full_access_card(card)).any(|card| {
        card.asks.iter().any(|a| {
            let held = BundleKey {
                client_hex: &card.key.client_hex,
                target: &card.target_pk,
                id: &a.ask.request.id,
                params: &a.ask.request.params,
            };
            is_bundle_copy(&held, &request.method, &incoming)
        })
    })
}

/// Whether this card pages five words at rest and arms only once they have
/// all been shown (`phone_unlock::EnrolGate`): the enrol card, and the FULL
/// ACCESS card (review round W2).
fn is_paged_card(card: &ButtonCard) -> bool {
    is_enrol_card(card) || is_full_access_card(card)
}

/// The hold that approves this card, matching the interactive loop's
/// (`card_hold::hold_ms`): 5 s for FULL ACCESS, 2 s for every other card.
fn card_hold_ms(card: &ButtonCard) -> u32 {
    crate::card_hold::hold_ms(is_full_access_card(card))
}

/// Judge a press on this card: `card_hold::judge` against its own hold, or,
/// for FULL ACCESS, `card_hold::judge_full_access`, which counts only the time
/// the card's words have been on screen.
fn judge_card_press(card: &ButtonCard, held_ms: u32, released: Option<u32>) -> crate::card_hold::Press {
    crate::card_hold::judge_card(is_full_access_card(card), card.words, held_ms, released)
}

/// How far the front card's hold has got, for its bar and its burst: the
/// press's length, or for FULL ACCESS the time its words have been up
/// (`card_hold::card_progress`, host-tested in ui-preview).
fn card_hold_progress(card: &ButtonCard, held_ms: u32) -> u32 {
    crate::card_hold::card_progress(is_full_access_card(card), card.words, held_ms)
}

/// How long the tick may sample closely while the button is actually down,
/// and how often. The loop's own cadence is roughly a second — far too coarse
/// to fill a two-second bar, which would jump in two or three steps and then
/// leave the operator holding a finished hold. Polling tightly for half a
/// second while their finger is on the button is not the stall this change
/// exists to remove: it happens only during a hold, and only for as long as
/// the hold lasts.
const CARD_HOLD_BURST: Duration = Duration::from_millis(600);
/// Characters that fit one title line on the narrowest panel we ship
/// (128 px at FONT_5X8). Titles are built to this so the renderer never has
/// to clip one.
const TITLE_LINE_CHARS: usize = 25;
const CARD_HOLD_POLL_MS: u32 = 40;

/// Total bytes all waiting asks may hold. Cards keep whole parsed requests
/// alive, and a signing request can be tens of kilobytes on a board with no
/// PSRAM, so the count caps in `approval_queue` are not enough on their own.
const CARD_BYTE_BUDGET: usize = 8 * 1024;

/// How long an ask may wait for a screen it has not yet reached. With one
/// operator and one button the queue is inherently serial, so an ask behind
/// several full windows outlives its client's patience — answer it rather
/// than hold a request whose caller stopped listening.
const CARD_QUEUE_TTL_SECS: u64 = 90;

/// One request inside a card's batch.
struct ButtonAsk {
    ask: crate::nip46_handler::DeferredAsk,
    created_at: u64,
    received_uptime: u64,
    /// Roughly what this ask is holding, for [`CARD_BYTE_BUDGET`].
    weight: usize,
    /// Drawn before dispatch, while the request still had its params, and
    /// pushed to the activity ring once the card is answered — otherwise a
    /// button-approved sign would go missing from the ring the moment the
    /// approval stopped happening inside the dispatch call.
    audit: Option<SignAuditDraft>,
}

/// An interactive ask waiting on the device button.
struct ButtonCard {
    key: heartwood_common::approval_queue::AskKey,
    target_pk: [u8; 32],
    client_pubkey: [u8; 32],
    /// Asks this one decision answers. More than one only when the same client
    /// asked again for the same identity while the card was already up.
    asks: Vec<ButtonAsk>,
    /// Set when the card reaches the screen. The window runs from then, not
    /// from when the ask arrived, so a queued ask still gets a full window.
    opened_at: Option<Instant>,
    /// A press already under way when the card appeared must not answer it,
    /// and neither must that press's release: the card arms only once the
    /// button has been seen up.
    armed: bool,
    last_remaining: u32,
    last_pct: u32,
    /// A paged card's pages and press gate (`phone_unlock::EnrolGate`): the
    /// enrol card's and the FULL ACCESS card's, stepped every tick; unused
    /// by other cards.
    page_gate: heartwood_common::phone_unlock::EnrolGate,
    /// A paged card's (page, armed) last drawn, so a change is drawn at once
    /// and the page the gate counts is the page on screen.
    drawn_view: Option<(usize, bool)>,
    /// `oled::draw_generation` just after this card last drew its face (the
    /// FULL ACCESS card: or its hold screen); `None` before the first draw.
    drawn_gen: Option<u32>,
    /// The FULL ACCESS card's words on its hold screen: its hold counts only
    /// for the time they have been on the glass (`card_hold::WordsShown`,
    /// review m1); unused by other cards.
    words: crate::card_hold::WordsShown,
    /// Closed before it was answered, with this refusal (review round W3: a
    /// second bundle arrived while this FULL ACCESS card waited; or a second
    /// link ask while this LINK card waited). Resolved on the next pass of
    /// `service_button_cards`; nothing is granted.
    refused: Option<CardRefusal>,
}

/// A refusal that closes a waiting card.
#[derive(Debug, Clone, Copy)]
enum CardRefusal {
    /// A FULL ACCESS card a second bundle closed.
    FullAccess(heartwood_common::owner_pairing::BundleError),
    /// A LINK card a second ask or the slot tables closed.
    Link(heartwood_common::site_link::LinkRefusal),
}

impl CardRefusal {
    fn code(self) -> i32 {
        match self {
            Self::FullAccess(e) => e.code(),
            Self::Link(why) => why.error().code(),
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::FullAccess(e) => e.message(),
            Self::Link(why) => why.error().message(),
        }
    }
}

/// Whether this card has been on screen for its whole window.
fn card_overdue(card: &ButtonCard) -> bool {
    card.opened_at.is_some_and(|at| at.elapsed() >= card_window(card))
}

/// Whether something else has been drawn since this card last drew its face.
fn card_overdrawn(card: &ButtonCard) -> bool {
    card.drawn_gen.is_some_and(|g| g != crate::oled::draw_generation())
}

/// What one card tick concluded.
enum CardTick {
    Pending,
    Approved,
    Denied,
    Expired,
    /// Closed unanswered with this refusal (review round W3); nothing is
    /// granted and every ask on it gets the refusal's message.
    Refused(CardRefusal),
}

/// Re-resolve a served identity to its signing key and owning master.
///
/// Both deferred paths answer long after the ask arrived, by which time the
/// served set may have changed — so the key is derived again at answer time
/// rather than held in RAM for the wait.
fn resolve_served_identity(
    ctx: &SignCtx,
    target_pk: &[u8; 32],
) -> Option<(
    zeroize::Zeroizing<[u8; 32]>,
    String,
    heartwood_common::types::MasterMode,
    u8,
    Option<String>,
)> {
    if let Some(midx) = masters::find_by_pubkey(ctx.masters, target_pk) {
        let m = &ctx.masters[midx];
        return Some((
            zeroize::Zeroizing::new(m.secret),
            m.label.clone(),
            m.mode,
            m.slot,
            None,
        ));
    }
    let pidx = crate::personas::find_by_pubkey(ctx.personas, target_pk)?;
    let p = &ctx.personas[pidx];
    let owning = ctx.masters.iter().find(|m| m.slot == p.master_slot)?;
    crate::nip46_handler::derive_identity(&owning.secret, owning.mode, &p.purpose, p.index)
        .ok()
        .map(|(secret, _pk)| {
            (
                secret,
                // Cards name the identity served, not its owning master.
                crate::nip46_handler::identity_label_for(ctx.personas, "", &p.pubkey, None),
                owning.mode,
                owning.slot,
                Some(p.purpose.clone()),
            )
        })
}

/// Take an interactive ask off the dispatch path and put it on the button.
///
/// Publishes nothing when the ask is accepted — the client waits, exactly as
/// it does for a C4 park — and answers busy rather than growing without bound.
#[allow(clippy::too_many_arguments)]
fn queue_button_ask(
    tls: &mut Tls,
    ctx: &mut SignCtx,
    ask: crate::nip46_handler::DeferredAsk,
    slot: u8,
    target_pk: &[u8; 32],
    client_pubkey: &[u8; 32],
    client_hex: &str,
    conversation_key: &[u8; 32],
    signing_secret: &[u8; 32],
    created_at: u64,
    received_uptime: u64,
    audit: Option<SignAuditDraft>,
) -> Result<(), String> {
    use heartwood_common::approval_queue::{admit, Admission, AskKey};

    // One FULL ACCESS card at a time (review round W3), before the queue
    // looks at it. The bundle's own validation already applied this rule,
    // after its slot check and before room and the registry (review round
    // 2, S3), against the same queue, so this is a second fence that should
    // never fire: a bundle that arrives while another waits (queued or on
    // screen) is refused, and so is the waiting one, on the next pass of
    // `service_button_cards`, with nothing granted; one that arrives within
    // a minute of the last FULL ACCESS card closing is refused and never
    // shown. A client racing the owner's own bundle can then only block the
    // pairing, never ride the owner's hold.
    if matches!(ask.card, crate::nip46_handler::AskCard::FullAccess { .. }) {
        let waiting = ctx.button_cards.iter().any(is_full_access_card);
        if let Err(refusal) = crate::nip46_handler::full_access_admission(waiting) {
            if refusal == heartwood_common::owner_pairing::BundleError::AnotherFullAccess {
                refuse_waiting_full_access(ctx);
            }
            log::warn!("[relay] heartwood_approve_bundle {} refused: {}", ask.request.id, refusal.message());
            let response =
                nip46::build_error_response(&ask.request.id, refusal.code(), refusal.message()).unwrap_or_default();
            return sign_and_publish(
                tls,
                ctx.secp,
                signing_secret,
                conversation_key,
                client_hex,
                NIP46_KIND,
                reply_stamp(
                    ctx,
                    created_at,
                    Duration::from_secs(crate::uptime_s().saturating_sub(received_uptime)),
                ),
                response,
            );
        }
    }

    let mut kind_key = heartwood_common::nip59::method_or_kind_key(
        &ask.request.method,
        ask.event.as_ref().map(|event| event.kind),
    );
    // Sends to two recipients are two decisions: the batch card names one
    // recipient, so only sends to that recipient may share it.
    if ask.request.method == "heartwood_note_send" {
        let to = note_param(&ask.request, "to").unwrap_or_default();
        kind_key = format!("{kind_key}:{to}");
    }
    // Asks acting as different identities are different decisions: one hold
    // must never approve an identity its card did not name.
    if let Some(identity) = ask.identity.as_ref() {
        kind_key.push('@');
        kind_key.extend(heartwood_common::policy::identity_tag(identity).iter().map(|&b| b as char));
    }
    // A login challenge never shares a card: its card shows one code, so one
    // hold must never also sign a second challenge. The key is unique per ask
    // and owes nothing to the client, which picks its own request ids.
    if ask
        .event
        .as_ref()
        .is_some_and(|event| heartwood_common::policy::is_login_challenge(event.kind, &event.tags))
    {
        // 32-bit: none of the boards has 64-bit atomics. Wrapping is harmless, as
        // a key only has to differ from the cards alive beside it.
        static LOGIN_ASK_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = LOGIN_ASK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        kind_key = heartwood_common::approval_queue::login_kind_key(&kind_key, seq);
    }
    // Nor does an address proof or a trust: each card names one decision
    // (an address, action and branch; one sender's npub), and a batch card
    // speaks in notes and sats, so a second ask must never ride the first
    // one's hold.
    if heartwood_common::approval_queue::never_shares_card(&ask.request.method) {
        static UNSHARED_ASK_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = UNSHARED_ASK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        kind_key = heartwood_common::approval_queue::unshared_kind_key(&kind_key, seq);
    }
    // A HOLD TO SIGN ask and an ALLOW AS ask (or any two card kinds) are
    // different decisions and never share one hold.
    kind_key.push_str(heartwood_common::policy::card_batch_marker(ask.resume.shown.card));
    let key = AskKey::new(slot, client_hex.to_string(), hex_encode(target_pk), kind_key);
    // A LINK ask holds its request's params, which nothing else bounds as
    // tightly: weigh them as they are.
    let weight = match (&ask.event, &ask.card) {
        (Some(event), _) => event.content.len() + 256,
        (None, crate::nip46_handler::AskCard::SiteLink { .. }) => {
            heartwood_common::site_link::ask_weight(&ask.request.params)
        }
        _ => 256,
    };
    let held_bytes: usize = ctx
        .button_cards
        .iter()
        .flat_map(|card| card.asks.iter())
        .map(|ask| ask.weight)
        .sum();

    let open = ctx.button_cards.first();
    let admission = if held_bytes.saturating_add(weight) > CARD_BYTE_BUDGET {
        Admission::Busy
    } else {
        admit(
            open.map(|card| &card.key),
            open.map(|card| card.asks.len()).unwrap_or(0),
            ctx.button_cards.len().saturating_sub(1),
            &key,
        )
    };

    let request_id = ask.request.id.clone();
    match admission {
        Admission::Busy => {
            log::warn!("[relay] approval queue full; answering busy for {request_id}");
            let response = nip46::build_error_response(
                &request_id,
                -1,
                heartwood_common::approval_queue::BUSY_ERROR,
            )
            .unwrap_or_default();
            sign_and_publish(
                tls,
                ctx.secp,
                signing_secret,
                conversation_key,
                client_hex,
                NIP46_KIND,
                reply_stamp(
                    ctx,
                    created_at,
                    Duration::from_secs(crate::uptime_s().saturating_sub(received_uptime)),
                ),
                response,
            )
        }
        Admission::Collapse => {
            if let Some(card) = ctx.button_cards.first_mut() {
                card.asks.push(ButtonAsk {
                    ask,
                    created_at,
                    received_uptime,
                    weight,
                    audit,
                });
                // Redraw: the card now speaks for more than it did. And
                // disarm: a press already under way was aimed at the card
                // as it read a moment ago, so it is discarded along with
                // its release, and the operator must press again on the
                // card that names the whole batch (tick_button_card).
                card.last_remaining = u32::MAX;
                card.armed = false;
                // The wording belongs to draw_button_card, which logs it on
                // the redraw the MAX above forces. Reporting it here too gave
                // a bench two "card reads" lines for one card.
                log::info!(
                    "[relay] {request_id} joins the open approval card ({} asks)",
                    card.asks.len()
                );
            }
            Ok(())
        }
        Admission::Open | Admission::Wait => {
            log::info!("[relay] {request_id} waiting on the button");
            ctx.button_cards.push(ButtonCard {
                key,
                target_pk: *target_pk,
                client_pubkey: *client_pubkey,
                asks: vec![ButtonAsk {
                    ask,
                    created_at,
                    received_uptime,
                    weight,
                    audit,
                }],
                opened_at: None,
                armed: false,
                last_remaining: u32::MAX,
                last_pct: u32::MAX,
                page_gate: Default::default(),
                drawn_view: None,
                drawn_gen: None,
                words: Default::default(),
                refused: None,
            });
            Ok(())
        }
    }
}

/// Draw the front card, when what it shows has changed.
fn draw_button_card(ctx: &mut SignCtx, remaining: u32, hold_ms: u32) {
    if !ctx.display_on {
        crate::oled::wake_display(ctx.display);
        ctx.display_on = true;
    }
    // A live card is activity: the panel must not blank mid-decision.
    ctx.last_activity = Instant::now();

    if hold_ms > 0 {
        let progress = card_hold_progress(&ctx.button_cards[0], hold_ms);
        let pct = crate::card_hold::hold_pct(card_hold_ms(&ctx.button_cards[0]), progress);
        if pct / 5 != ctx.button_cards[0].last_pct / 5 {
            ctx.button_cards[0].last_pct = pct;
            // The FULL ACCESS card shows all five words for the whole hold.
            match &ctx.button_cards[0].asks[0].ask.card {
                crate::nip46_handler::AskCard::FullAccess { client_pubkey, label, .. } => {
                    let client = *client_pubkey;
                    let label = label.clone();
                    crate::oled::show_full_access_hold(ctx.display, &label, &client, pct);
                    // The hold counts from here, once the words are on the
                    // glass, on the sampler's clock (review m1). The hold
                    // screen counts as this card's own face, so a later
                    // overdraw is seen and restarts the count.
                    ctx.button_cards[0].words.drawn(crate::button::hold_ms());
                    ctx.button_cards[0].drawn_gen = Some(crate::oled::draw_generation());
                }
                _ => crate::oled::show_hold_progress(ctx.display, pct),
            }
        }
        return;
    }

    // First draw of this wording: a join sets last_remaining back to MAX to
    // force a redraw, so a card that grows logs again with what it now says.
    let first_draw = ctx.button_cards[0].last_remaining == u32::MAX;
    // A paged card (enrol, FULL ACCESS) also redraws the moment its page or
    // gate changes.
    let view = is_paged_card(&ctx.button_cards[0])
        .then(|| (ctx.button_cards[0].page_gate.page(), ctx.button_cards[0].page_gate.armed()));
    if remaining == ctx.button_cards[0].last_remaining
        && view == ctx.button_cards[0].drawn_view
        && !card_overdrawn(&ctx.button_cards[0])
    {
        return;
    }
    ctx.button_cards[0].last_remaining = remaining;
    ctx.button_cards[0].drawn_view = view;
    ctx.button_cards[0].last_pct = u32::MAX;

    let batch = ctx.button_cards[0].asks.len();
    enum Draw {
        Sign(String, u64, Option<String>, Option<String>, Option<String>),
        Extension(String, String, String),
        Titled(&'static str, String),
        Batch(String, String),
        Enrol([&'static str; heartwood_common::phone_unlock::REQUEST_CODE_WORDS], String),
        FullAccess(String, [u8; 32], Vec<String>, heartwood_common::owner_pairing::Style),
        Link(heartwood_common::site_link::LinkCard),
    }
    // A paged card's page and whether a hold counts yet (its hint).
    let (card_page, card_armed) = view.unwrap_or((0, true));
    let card = match &ctx.button_cards[0].asks[0].ask.card {
        crate::nip46_handler::AskCard::Sign { requester, kind, identity, heading, login_code } => {
            // The count belongs on screen: one hold answers all of them, and
            // the operator must never be shown "sign this" for a batch.
            let label = if batch > 1 {
                format!("{requester} x{batch}")
            } else {
                requester.clone()
            };
            Draw::Sign(label, *kind, identity.clone(), heading.clone(), login_code.clone())
        }
        crate::nip46_handler::AskCard::Extension {
            heading,
            method,
            preview,
        } => match note_card_header(&ctx.button_cards[0].asks[0].ask.request.method)
            // A gate card (ALLOW AS / NPUB AS / LIST IDS) carries the app, not
            // the method, on its second line, and is never a money card.
            .filter(|_| method == &ctx.button_cards[0].asks[0].ask.request.method)
        {
            // A batched note card must say what the one hold releases: the
            // count, the total and the mint, never just the first note.
            Some(header) if batch > 1 => {
                let (head, title) = note_batch_card(header, &ctx.button_cards[0].asks);
                Draw::Batch(head, title)
            }
            Some(header) => Draw::Titled(header, preview.clone()),
            None => Draw::Extension(heading.clone(), method.clone(), preview.clone()),
        },
        crate::nip46_handler::AskCard::Receive { title } => {
            Draw::Titled("RECEIVE NOTE", title.clone())
        }
        crate::nip46_handler::AskCard::PhoneEnrol { words, label, .. } => Draw::Enrol(*words, label.clone()),
        crate::nip46_handler::AskCard::FullAccess { label, client_pubkey, act_as, style } => {
            Draw::FullAccess(label.clone(), *client_pubkey, act_as.clone(), *style)
        }
        crate::nip46_handler::AskCard::SiteLink { card, .. } => Draw::Link(card.clone()),
    };
    // What the panel now READS, once per wording, so a bench can check an
    // amount or a mint without a camera on the OLED (checklist 13, 2b).
    // Header and body take the roles the renderer gives them, through the
    // renderer's own helpers, so a line here is the panel's wording and not
    // the values behind it. Widths are still the renderer's: this says what
    // was handed to the glass, never whether the glass had room for it.
    if first_draw {
        let (head, body) = match &card {
            Draw::Sign(label, _, _, heading, Some(code)) => (
                heading.clone().unwrap_or_else(|| "LOG IN".to_string()),
                format!("{} / {code}", crate::oled::display_app_label(label)),
            ),
            Draw::Sign(label, kind, identity, heading, None) => (
                heading.clone().unwrap_or_else(|| "HOLD TO SIGN".to_string()),
                format!(
                    "{} / {} / kind {kind} / {}",
                    crate::oled::display_app_label(label),
                    crate::oled::kind_name_line(*kind),
                    identity.as_deref().unwrap_or(""),
                ),
            ),
            Draw::Extension(heading, method, preview) => (
                heading.clone(),
                format!("{method} / {preview}"),
            ),
            Draw::Titled(header, title) => ((*header).to_string(), title.clone()),
            Draw::Batch(header, title) => (header.clone(), title.clone()),
            Draw::Enrol(words, label) => (format!("ADD \"{label}\"?"), words.join(" ")),
            Draw::FullAccess(label, client, act_as, style) => {
                let card = heartwood_common::owner_pairing::full_access_card(label, 64, client, act_as, *style);
                (card.header.to_string(), card.lines()[1..].join(" / "))
            }
            Draw::Link(card) => {
                let [head, lines @ ..] = card.lines(64, 64, 64);
                (head, lines.join(" / "))
            }
        };
        log::info!("[relay] card reads '{head}' / '{}'", body.replace('\n', " / "));
    }
    match card {
        Draw::Sign(label, kind, identity, heading, login_code) => crate::oled::show_sign_request_as(
            ctx.display,
            &label,
            kind,
            identity.as_deref(),
            heading.as_deref(),
            login_code.as_deref(),
            remaining,
        ),
        Draw::Extension(heading, method, preview) => crate::oled::show_master_sign_request(
            ctx.display,
            &heading,
            &method,
            None,
            &preview,
            remaining,
        ),
        Draw::Titled(header, title) => crate::oled::show_titled_approval(
            ctx.display,
            header,
            &title,
            remaining,
            CARD_WINDOW.as_secs() as u32,
        ),
        Draw::Batch(header, title) => crate::oled::show_titled_approval(
            ctx.display,
            &header,
            &title,
            remaining,
            CARD_WINDOW.as_secs() as u32,
        ),
        Draw::Enrol(words, label) => crate::oled::show_enrol_approval(
            ctx.display,
            &words,
            &label,
            remaining,
            heartwood_common::phone_unlock::ENROL_CARD_SECS,
            card_page,
            card_armed,
        ),
        Draw::Link(card) => crate::oled::show_link_request(ctx.display, &card, remaining),
        Draw::FullAccess(_label, client, act_as, style) => crate::oled::show_full_access(
            ctx.display,
            &client,
            &act_as,
            style,
            remaining,
            heartwood_common::owner_pairing::FULL_ACCESS_CARD_SECS as u32,
            card_page,
            card_armed,
        ),
    }
    // What is on the glass is this card's face, as of now.
    ctx.button_cards[0].drawn_gen = Some(crate::oled::draw_generation());
}

/// A string parameter of a `heartwood_note_*` request (`params[0].<name>`).
fn note_param(request: &nip46::Nip46Request, name: &str) -> Option<String> {
    request
        .params
        .first()
        .and_then(|p| p.get(name))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Header and title for a note card answering several asks with one hold:
/// each ask's note looked up in the locker now, so the total is what the
/// locker would release, and the count is every ask whatever the locker
/// says (`heartwood_common::note_cmd::batch_card`).
fn note_batch_card(header: &str, asks: &[ButtonAsk]) -> (String, String) {
    use heartwood_common::note_cmd::{batch_card, BatchNote};
    let metas: Vec<Option<heartwood_common::note_store::NoteMeta>> = asks
        .iter()
        .map(|a| {
            let id = note_param(&a.ask.request, "id")?;
            crate::notes::with_locker(|notes| notes.store.get_meta(&id))
        })
        .collect();
    let notes: Vec<BatchNote<'_>> = metas
        .iter()
        .map(|m| match m {
            Some(m) => BatchNote { amount_msat: m.amount_msat, host: m.host.as_str() },
            None => BatchNote { amount_msat: 0, host: "" },
        })
        .collect();
    let to = if header == "SEND NOTE" {
        asks.first().and_then(|a| note_param(&a.ask.request, "to"))
    } else {
        None
    };
    batch_card(header, &notes, to.as_deref())
}

/// Note methods get the amount card rather than the method-name card, with
/// the same header the cable path uses for the same command.
fn note_card_header(method: &str) -> Option<&'static str> {
    Some(match method {
        "heartwood_note_export" => "RELEASE NOTE",
        "heartwood_note_spent" => "SPEND NOTE",
        "heartwood_note_discard" => "DISCARD NOTE",
        "heartwood_note_send" => "SEND NOTE",
        "heartwood_note_rename" => "RENAME NOTE",
        "heartwood_note_trust" => "TRUST SENDER",
        "heartwood_note_address_proof" => heartwood_common::note_cmd::ADDRESS_PROOF_HEADER,
        "heartwood_pair_wallet" => "PAIR NEW WALLET",
        _ => return None,
    })
}

/// Advance the front card by one loop pass.
fn tick_button_card(ctx: &mut SignCtx) -> CardTick {
    if ctx.button_cards.is_empty() {
        return CardTick::Pending;
    }
    // A FULL ACCESS card a second bundle closed is never ticked towards an
    // approval, whoever calls this (review round W3).
    if let Some(refusal) = ctx.button_cards[0].refused {
        return CardTick::Refused(refusal);
    }
    let now = Instant::now();
    if ctx.button_cards[0].opened_at.is_none() {
        // Anything the sampler latched before the card went up belongs to
        // whatever the operator was doing then, not to this decision.
        crate::button::clear_press_edge();
        ctx.button_cards[0].opened_at = Some(now);
        log::info!(
            "[relay] card took the screen: queue={} asks={}",
            ctx.button_cards.len(),
            ctx.button_cards[0].asks.len()
        );
    }

    let opened_at = ctx.button_cards[0].opened_at.unwrap_or(now);
    let elapsed = now.duration_since(opened_at);
    let window = card_window(&ctx.button_cards[0]);
    if elapsed >= window {
        return CardTick::Expired;
    }
    let remaining = (window - elapsed).as_secs() as u32;

    let hold_ms = crate::button::hold_ms();
    let released = crate::button::take_release();

    // A paged card (the enrol card, and the FULL ACCESS card since review
    // round W2) turns its pages and keeps its gate every tick
    // (phone_unlock::EnrolGate, the cable's rule too): a page moves on only
    // after its full dwell on screen, however long a stalled pass took, and
    // the card arms only once every page has had that dwell, 12 s have
    // passed and the button is up. A hold on page 1 alone would rest on two
    // words.
    let paged = is_paged_card(&ctx.button_cards[0]);
    if paged {
        let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        // Something else was drawn since the card last drew itself (a
        // signing confirmation, an OTA chunk, a screen turned round): the
        // words were hidden for some of that time, so the page on screen
        // starts its dwell again once the card is back (drawn below). A card
        // drawn over again and again only expires.
        if card_overdrawn(&ctx.button_cards[0]) {
            ctx.button_cards[0].page_gate.restart_page(elapsed_ms);
        }
        ctx.button_cards[0].page_gate.step(elapsed_ms, hold_ms > 0);
    }

    if !ctx.button_cards[0].armed {
        let arms = hold_ms == 0 && (!paged || ctx.button_cards[0].page_gate.armed());
        if arms {
            ctx.button_cards[0].armed = true;
        }
        // B still cancels a paged card during its gate: it is the explicit
        // "no", and that is always the owner's to give.
        if paged && ctx.buttons.b_pressed() {
            ctx.buttons.drain_b();
            return CardTick::Denied;
        }
        // Both the in-progress hold and its release are discarded until the
        // card is armed, so a press aimed at the idle carousel cannot answer
        // a card that appeared underneath it, and a tap during a paged
        // card's gate neither approves nor declines (nor spends the key).
        draw_button_card(ctx, remaining, 0);
        return CardTick::Pending;
    }

    // B, where the board has one, is an explicit cancel and never an approve.
    if ctx.buttons.b_pressed() {
        ctx.buttons.drain_b();
        return CardTick::Denied;
    }

    // The FULL ACCESS card's words were covered since its hold screen was
    // drawn (another screen took the panel between passes): the time they
    // were hidden does not count, so the count starts again at the next draw.
    if is_full_access_card(&ctx.button_cards[0])
        && ctx.button_cards[0].words.shown()
        && card_overdrawn(&ctx.button_cards[0])
    {
        ctx.button_cards[0].words.hidden();
        ctx.button_cards[0].last_pct = u32::MAX;
    }

    // The card's own hold: 5 s for FULL ACCESS, 2 s for every other card. A
    // hold that began and ended between two passes still counts for a 2 s
    // card: the sampler measured it even though the loop never saw it in
    // progress. FULL ACCESS counts only the time its words were on screen,
    // so a hold measured between passes alone never approves it (review
    // m1). A shorter press declines.
    let hold = card_hold_ms(&ctx.button_cards[0]);
    match judge_card_press(&ctx.button_cards[0], hold_ms, released) {
        crate::card_hold::Press::Approved => return CardTick::Approved,
        crate::card_hold::Press::Declined => return CardTick::Denied,
        crate::card_hold::Press::Pending => {}
    }

    if hold_ms > 0 {
        // The button is down: follow it to the end rather than for a fixed
        // burst. A 600 ms window did not cover a 2 s hold, so the bar froze
        // partway - reported from the bench as "only got to 75% before it
        // said 12 sats" - while the relay pass that followed took long
        // enough for the hold to complete unseen. An operator with a finger
        // on the button is a foreground interaction: the socket can wait the
        // second or so it takes, and the watchdog is fed every poll.
        //
        // FULL ACCESS follows until its words have been up the whole hold
        // (they are drawn on the first pass below if they are not yet).
        let progress = card_hold_progress(&ctx.button_cards[0], hold_ms);
        let burst_until = Instant::now()
            + CARD_HOLD_BURST.max(Duration::from_millis(u64::from(hold.saturating_sub(progress)) + 200));
        loop {
            crate::wdt::feed();
            // The window is enforced at the moment of approval (review m2):
            // a hold still under way when it closes expires the card, as the
            // interactive loop's deadline does.
            if card_overdue(&ctx.button_cards[0]) {
                return CardTick::Expired;
            }
            let held = crate::button::hold_ms();
            if held == 0 {
                // Released mid-burst: the sampler has the length. No release
                // recorded: treat it as nothing having happened and let the
                // next pass decide (FULL ACCESS: a decline once its words
                // were shown).
                return match judge_card_press(&ctx.button_cards[0], 0, crate::button::take_release()) {
                    crate::card_hold::Press::Approved => CardTick::Approved,
                    crate::card_hold::Press::Declined => CardTick::Denied,
                    crate::card_hold::Press::Pending => CardTick::Pending,
                };
            }
            if judge_card_press(&ctx.button_cards[0], held, None) == crate::card_hold::Press::Approved {
                return CardTick::Approved;
            }
            draw_button_card(ctx, remaining, held);
            if Instant::now() >= burst_until {
                return CardTick::Pending;
            }
            FreeRtos::delay_ms(CARD_HOLD_POLL_MS);
        }
    }

    draw_button_card(ctx, remaining, hold_ms);
    CardTick::Pending
}

/// Answer every ask on one card with a single decision, and publish.
///
/// `index` is 0 for the card on screen; a later index is a card that timed
/// out in the queue without ever reaching it, which draws nothing, or a
/// FULL ACCESS card the one-card rule closed there, whose refusal draws
/// over the card on screen (review round 3, S1).
/// Take a closing card out of the queue, with what its close sets off before
/// anything else can happen: a LINK card (site links design 4.4) cools its
/// phone unless it was held ([`heartwood_common::site_link::LinkClose`]),
/// and a FULL ACCESS card, whatever the outcome, starts the minute in which
/// no other may be raised (review round W3). The LINK card's close is
/// returned; its hold makes the slot in `site_link::complete`, and its reply
/// goes the way every card's does.
fn take_closed_card(
    ctx: &mut SignCtx,
    index: usize,
    outcome: &CardTick,
) -> Option<(ButtonCard, Option<heartwood_common::site_link::LinkClose>)> {
    use heartwood_common::site_link::{LinkClose, LinkRefusal};
    if index >= ctx.button_cards.len() {
        return None;
    }
    let card = ctx.button_cards.remove(index);
    let link = site_link::is_link_card(&card).then(|| match outcome {
        CardTick::Approved => LinkClose::Held,
        CardTick::Denied => LinkClose::Declined,
        CardTick::Refused(CardRefusal::Link(why)) => LinkClose::Refused(*why),
        // Never set on a LINK card; were it, it would cool like a second ask.
        CardTick::Refused(CardRefusal::FullAccess(_)) => LinkClose::Refused(LinkRefusal::AnotherLink),
        CardTick::Expired | CardTick::Pending => LinkClose::TimedOut,
    });
    if let Some(close) = link {
        site_link::card_closed(&card.key.client_hex, close);
    }
    if is_full_access_card(&card) {
        crate::nip46_handler::full_access_closed(card.asks.first().map(|a| {
            heartwood_common::owner_pairing::BundleKey {
                client_hex: &card.key.client_hex,
                target: &card.target_pk,
                id: &a.ask.request.id,
                params: &a.ask.request.params,
            }
        }));
    }
    Some((card, link))
}

fn resolve_button_card(
    ctx: &mut SignCtx,
    sessions: &mut [RelaySession],
    index: usize,
    outcome: &CardTick,
) {
    let Some((card, link)) = take_closed_card(ctx, index, outcome) else {
        return;
    };
    let full_access_unopened = is_full_access_card(&card) && card.opened_at.is_none();
    if index == 0 {
        // Whatever the button did to decide this card is spent: the edge
        // that started the hold, and the hold itself if it is still going.
        crate::button::clear_press_edge();
        ctx.button_settle = ctx.buttons.a.is_low();
    }
    if card
        .asks
        .first()
        .is_some_and(|a| matches!(a.ask.card, crate::nip46_handler::AskCard::Receive { .. }))
    {
        // Nobody is owed a NIP-46 response: the wrap's sender hears nothing
        // either way, and the outcome is the locker's state.
        resolve_receive_card(ctx, card, outcome, index == 0);
        return;
    }
    if card
        .asks
        .first()
        .is_some_and(|a| matches!(a.ask.card, crate::nip46_handler::AskCard::PhoneEnrol { .. }))
    {
        // The device operator is owed a management answer, not a NIP-46 one.
        resolve_phone_enrol_card(ctx, sessions, card, outcome, index == 0);
        return;
    }
    // A LINK card closed unanswered says why in its own words.
    let blocked = link.and_then(|close| close.blocked());
    match outcome {
        // A FULL ACCESS card closed by a second bundle: the owner sees it
        // refused, not merely gone, whether or not it had reached the screen
        // (review round 3, S1). Its close restarts the minute, so a racer
        // could otherwise keep pairing blocked with nothing on the board.
        // A LINK card a second link ask or the slot tables closed says so
        // in its own words.
        CardTick::Refused(_) if blocked.is_some() => {
            if let Some((title, why)) = blocked {
                show_card_blocked(ctx, title, why);
            }
        }
        CardTick::Refused(_) => show_full_access_blocked(ctx),
        // Closed without ever reaching the screen for any other reason (it
        // expired in the queue): its close restarts the minute just the
        // same, so the owner sees the same refusal (review round 3, F2).
        _ if full_access_unopened => show_full_access_blocked(ctx),
        _ if index != 0 => {}
        CardTick::Approved => crate::oled::show_approved(ctx.display),
        CardTick::Denied => crate::oled::show_denied(ctx.display),
        _ => crate::oled::show_request_expired(ctx.display),
    }

    let Some((signing_secret, label, mode, slot, persona_purpose)) =
        resolve_served_identity(ctx, &card.target_pk)
    else {
        // Nothing can answer: the reply would be signed by the identity that
        // is gone. The screen must not keep claiming APPROVED.
        log::warn!("[relay] approved identity no longer served; card dropped");
        if index == 0 && matches!(outcome, CardTick::Approved) {
            show_card_not_done(ctx, "Identity removed", "Nothing was done");
        }
        return;
    };
    let Ok(conversation_key) = nip44::get_conversation_key(&signing_secret, &card.client_pubkey)
    else {
        log::warn!("[relay] approval completion: conversation key failed");
        if index == 0 && matches!(outcome, CardTick::Approved) {
            show_card_not_done(ctx, "Not completed", "Nothing was done");
        }
        return;
    };
    let target_hex = hex_encode(&card.target_pk);
    let dependant = persona_purpose
        .as_deref()
        .is_some_and(heartwood_common::escalate::is_dependant_purpose);

    // A card used to be abandoned outright when no session was live, which is
    // half of what #82 reports: the operator held the button, saw "approved",
    // and the device did nothing at all. The reply no longer needs a session
    // (it is sealed and held), so the work can go ahead, with one exception.
    // A dependant persona's action owes a C5 audit rail, and a rail is a gift
    // wrap that has to leave down a live socket or not at all. Doing the work
    // while the accountability record cannot be written is the wrong trade, so
    // that one case keeps the old behaviour and waits for the next ask.
    if sessions.is_empty() && dependant {
        log::warn!(
            "[relay] approval decided with no relay session and an audit rail owed; {} ask(s) unanswered",
            card.asks.len()
        );
        // APPROVED went up with the hold, and nothing was done: say so.
        if index == 0 && matches!(outcome, CardTick::Approved) {
            show_card_not_done(ctx, "Offline", "Nothing was done");
        }
        return;
    }

    // A button-approved heartwood_derive_persona (or remove) changes the
    // registry here, long after the arrival path's growth check has run. Mirror
    // that check or the fresh persona never joins the live `#p` filters until
    // reboot, and requests addressed to it go unanswered.
    let personas_before = ctx.personas.len();
    // APPROVED went up with the hold; the first request that then failed
    // replaces it, so the owner is never left looking at a success that did
    // not happen.
    let mut not_done = None;
    for ask in card.asks {
        let request_id = ask.ask.request.id.clone();
        let rail = if !dependant {
            None
        } else if let Some(event) = ask.ask.event.as_ref() {
            Some(audit_rail_draft_from_event(event))
        } else {
            audit_rail_draft(&ask.ask.request)
        };

        let mut response_json = match outcome {
            CardTick::Approved if link.is_some() => site_link::complete(ctx, &ask.ask, slot, &card.key.client_hex),
            CardTick::Approved => {
                match crate::nip46_handler::dispatch(
                    ask.ask.request,
                    ask.ask.event,
                    Some(ask.ask.resume),
                    &signing_secret,
                    &label,
                    mode,
                    slot,
                    ctx.secp,
                    ctx.display,
                    ctx.buttons,
                    ctx.policy_engine,
                    ctx.identity_caches,
                    Some(&card.client_pubkey),
                    ctx.nvs,
                    ctx.personas,
                    crate::nip46_handler::ApprovalDecision::ButtonApproved,
                ) {
                    crate::nip46_handler::Dispatch::Answered(json) => json,
                    // Unreachable: the hold is in hand, so nothing defers.
                    crate::nip46_handler::Dispatch::NeedsApproval(pending) => {
                        log::error!("[relay] approved dispatch asked to defer again; refusing");
                        nip46::build_error_response(
                            &pending.request.id,
                            -4,
                            "internal approval error",
                        )
                        .unwrap_or_default()
                    }
                }
            }
            CardTick::Denied => nip46::build_error_response(&request_id, -1, "user denied")
                .unwrap_or_default(),
            CardTick::Refused(refusal) => {
                nip46::build_error_response(&request_id, refusal.code(), refusal.message()).unwrap_or_default()
            }
            _ => nip46::build_error_response(&request_id, -1, "timeout").unwrap_or_default(),
        };

        // #137: an approved export records the grant a DELIVERED reply would
        // be worth instead of minting one where the secret is generated.
        // Claim it next to the dispatch that earned it, so nothing stale can
        // be armed later; on any branch but an approval this is either None
        // or a leftover, and both are dropped.
        let mut earned = crate::notes::take_earned_grant()
            .filter(|_| matches!(outcome, CardTick::Approved));

        if matches!(outcome, CardTick::Approved) {
            if !ctx.policy_engine.persist_slots(ctx.nvs, slot) {
                log::error!("[relay] slot persist failed after an approved card");
            }
            crate::transport::persist_fresh_identities(
                ctx.nvs,
                ctx.identity_caches,
                ctx.personas,
                slot,
            );
        }
        if let Some(draft) = ask.audit {
            push_sign_audit(ctx, draft, &response_json);
        }

        if let Some(draft) = rail {
            let error = response_error_of(&response_json);
            if let Some(rail_outcome) = heartwood_common::escalate::audit_outcome(
                heartwood_common::policy::ApprovalTier::ButtonRequired,
                error.as_deref(),
                false,
            ) {
                match sessions.first_mut() {
                    Some(session) => {
                        if let Err(e) = emit_audit_rail(
                            &mut session.tls,
                            ctx,
                            slot,
                            &target_hex,
                            &draft,
                            rail_outcome,
                            ask.created_at,
                        ) {
                            log::warn!("[relay] audit rail: {e}");
                        }
                    }
                    // Unreachable: a dependant persona with no session
                    // returned above, before anything was dispatched.
                    None => log::warn!("[relay] audit rail: no live session"),
                }
            }
        }

        if !response_transportable(response_json.len()) {
            log::warn!("[relay] approved response for {request_id} too large for free heap");
            response_json = nip46::build_error_response(
                &request_id,
                -4,
                "response too large for this signer's memory; the request was not completed",
            )
            .unwrap_or_default();
            // The caller is getting an error, not the secret, so nothing was
            // earned however well the dispatch went (#137).
            earned = None;
        }
        if index == 0 && matches!(outcome, CardTick::Approved) && not_done.is_none() {
            not_done = heartwood_common::approval_queue::approved_but_not_done(
                response_error_of(&response_json).as_deref(),
            );
        }

        let held = Duration::from_secs(crate::uptime_s().saturating_sub(ask.received_uptime));
        // Sealed first, published second: an approved answer that no live
        // session will take is kept for the next one rather than dropped with
        // the socket (#82). The decision travels with it, and the queue is
        // what refuses to hold a denial or an expiry; both still go out down
        // a live session if there is one.
        let sealed = seal_reply(
            ctx.secp,
            &signing_secret,
            &conversation_key,
            &card.key.client_hex,
            NIP46_KIND,
            reply_stamp(ctx, ask.created_at, held),
            response_json,
        );
        let decision = if matches!(outcome, CardTick::Approved) {
            heartwood_common::held_reply::Decision::Approved
        } else {
            heartwood_common::held_reply::Decision::Refused
        };
        match sealed {
            Ok(signed) => publish_reply_or_hold(
                sessions,
                ctx,
                &card.client_pubkey,
                slot,
                &request_id,
                signed,
                decision,
                earned,
            ),
            Err(e) => log::warn!("[relay] approval publish for {request_id}: {e}"),
        }
    }
    if let Some((title, hint)) = not_done {
        show_card_not_done(ctx, title, hint);
    }
    if ctx.personas.len() != personas_before {
        ctx.resubscribe_needed = true;
    }
}

/// A kind-1059 addressed to one of our masters: open it, read the note, and
/// put a RECEIVE card up. Every failure is silent, as vault delivery is --
/// an unsolicited event from anyone on the internet gets no diagnostics.
fn handle_note_wrap(ev: SignedEvent, ctx: &mut SignCtx) {
    if let Some(c) = ctx.catch_up.as_mut() {
        c.delivered += 1;
        c.oldest = c.oldest.min(ev.created_at);
    }
    // Decided across reboots, or already on a card / already junk this
    // boot. The catch-up REQ replays stored wraps on every connect and
    // settle, so this is the common path, and it runs before any decrypt.
    if ctx.wrap_ledger.decided(&ev.id) || ctx.wrap_seen.iter().any(|id| *id == ev.id) {
        return;
    }

    let Some(target_pk) = ev
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "p")
        .and_then(|t| hex_decode(&t[1]).ok())
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
    else {
        return;
    };
    let Some(midx) = masters::find_by_pubkey(ctx.masters, &target_pk) else {
        return;
    };
    let slot = ctx.masters[midx].slot;
    let secret = zeroize::Zeroizing::new(ctx.masters[midx].secret);
    let opened = match heartwood_common::nip59::unwrap(&ev, &secret) {
        Ok(o) => o,
        Err(e) => {
            log::info!("[relay] gift wrap {} not for us: {e}", &ev.id[..8.min(ev.id.len())]);
            remember_wrap(ctx, &ev.id);
            return;
        }
    };
    // Opened with the key it was addressed to, which is also the root of the
    // share a note paid to a key sits on: one this device does not
    // hold is refused here, before any card, and never comes back.
    let note = match heartwood_common::note_wrap::open_note_rumor(&opened.rumor, &secret) {
        Ok(n) => n,
        Err(e) => {
            log::info!("[relay] gift wrap {} is not a note: {e}", &ev.id[..8.min(ev.id.len())]);
            remember_wrap(ctx, &ev.id);
            return;
        }
    };
    // The locker refuses past its cap (the letterbox cap for a stranger,
    // the locker's own for a trusted sender); say so once, before the
    // owner is shown a card for money the device cannot keep. Not
    // remembered: the wrap is still on the relay, and the catch-up re-runs
    // when the wallet collects and makes room.
    if !crate::notes::has_room_for_wrap_from(&opened.sender) {
        log::warn!("[relay] note received with the letterbox full; dropped until there is room");
        ctx.wrap_retry_when_room = true;
        return;
    }

    let sender_hex = hex_encode(&opened.sender);
    let amount = heartwood_common::note_fmt::format_amount(note.amount_msat);

    // A trusted sender (a public mint the owner holds the button for once,
    // see common/src/trust.rs) is stored on arrival: a zap paid out as a
    // note should not need a human. The hold protected a slot, and the
    // letterbox cap above still does. Decided for the ledger as a hold
    // would be; a refusal by the locker is left undecided so the wrap
    // comes back once there is room.
    if crate::notes::is_trusted_sender(&opened.sender) {
        match crate::notes::receive_note(&note, &opened.sender) {
            Ok((id, created)) => {
                log::info!(
                    "[relay] note {id} received from trusted sender {} (new: {created}{})",
                    &sender_hex[..8],
                    if note.key.is_some() { ", paid to a key" } else { "" }
                );
                remember_wrap(ctx, &ev.id);
                if ctx.wrap_ledger.decide(&ev.id, ev.created_at) {
                    crate::notes::store_wrap_ledger(&ctx.wrap_ledger.encode());
                }
                if created && !screen_busy(ctx) {
                    if !ctx.display_on {
                        crate::oled::wake_display(ctx.display);
                        ctx.display_on = true;
                    }
                    let bare_host =
                        heartwood_common::note_fmt::elide_host(&note.host, TITLE_LINE_CHARS - 5);
                    crate::oled::show_change_done(
                        ctx.display,
                        &format!("{amount} received"),
                        &format!("from {bare_host}"),
                    );
                    ctx.last_activity = Instant::now();
                    if ctx.card_screen_hold.is_some() {
                        // Over a held result: the banner, then the result again.
                        interrupt_held_result(ctx, Duration::from_secs(3), false);
                    } else {
                        ctx.network_display_restore_at = Some(Instant::now() + Duration::from_secs(3));
                    }
                }
            }
            Err(e) => log::warn!("[relay] trusted note refused by the locker: {}", e.code()),
        }
        return;
    }

    // The host is the field that decides whether this note is worth
    // anything, and it is the field an attacker wants cut short: clipped at
    // the panel's edge, mint.forgesworn.dev and mint.forgesworn.evil.com
    // read the same. So drop the withdraw path, which carries no identity,
    // and give the host a line of its own when it cannot share one.
    // Shortened out of the middle of the hostname, the only part that
    // identifies nothing: the registrable domain and TLD stay (cutting them
    // is what makes a lookalike indistinguishable) and so does the withdraw
    // path, which is what tells two tenants of one mint apart. Shared with
    // the gated note cards in common/src/note_fmt.rs.
    let host = heartwood_common::note_fmt::elide_host(&note.host, TITLE_LINE_CHARS);
    let sender_short = format!("{}..{}", &sender_hex[..8], &sender_hex[56..]);
    let inline = format!("{amount} @ {host}");
    let title = if inline.chars().count() <= TITLE_LINE_CHARS {
        format!("{inline}\nfrom {sender_short}")
    } else {
        format!("{host}\n{amount} from {}", &sender_hex[..8])
    };
    queue_receive_card(
        ctx,
        slot,
        &target_pk,
        &opened.sender,
        &ev.id,
        title,
        // The rumor rides the ask the way a sign_event's event does: the
        // secret is re-read from it at resolution and zeroised there.
        opened.rumor.clone(),
        ev.created_at,
    );
}

/// Queue a RECEIVE card outside `queue_button_ask`: there is no client to
/// answer busy to, and a full queue simply drops the wrap (the wallet can
/// still collect it from the inbox relays).
#[allow(clippy::too_many_arguments)]
fn queue_receive_card(
    ctx: &mut SignCtx,
    slot: u8,
    target_pk: &[u8; 32],
    sender: &[u8; 32],
    wrap_id: &str,
    title: String,
    rumor: UnsignedEvent,
    created_at: u64,
) {
    use heartwood_common::approval_queue::{admit, Admission, AskKey};
    // One RECEIVE card at a time. Anyone on the internet can address a wrap
    // to a public npub, and the approval queue is shared with the owner's
    // own sign requests; a stranger must not be able to fill it.
    if ctx.button_cards.iter().any(|card| {
        card.asks
            .first()
            .is_some_and(|a| matches!(a.ask.card, crate::nip46_handler::AskCard::Receive { .. }))
    }) {
        // Not remembered: the catch-up after that card settles brings this
        // one back for its own card.
        log::info!("[relay] a note is already waiting on the button; wrap deferred");
        return;
    }
    // Keyed on the wrap id so two notes never collapse into one hold.
    let key = AskKey::new(
        slot,
        hex_encode(sender),
        hex_encode(target_pk),
        format!("receive:{}", &wrap_id[..16.min(wrap_id.len())]),
    );
    let weight = rumor.content.len() + 256;
    let held_bytes: usize = ctx
        .button_cards
        .iter()
        .flat_map(|card| card.asks.iter())
        .map(|ask| ask.weight)
        .sum();
    let open = ctx.button_cards.first();
    let admission = if held_bytes.saturating_add(weight) > CARD_BYTE_BUDGET {
        Admission::Busy
    } else {
        admit(
            open.map(|card| &card.key),
            open.map(|card| card.asks.len()).unwrap_or(0),
            ctx.button_cards.len().saturating_sub(1),
            &key,
        )
    };
    match admission {
        Admission::Busy | Admission::Collapse => {
            log::warn!("[relay] approval queue full; note wrap deferred");
        }
        Admission::Open | Admission::Wait => {
            log::info!("[relay] note received; waiting on the button");
            remember_wrap(ctx, wrap_id);
            ctx.button_cards.push(ButtonCard {
                key,
                target_pk: *target_pk,
                client_pubkey: *sender,
                asks: vec![ButtonAsk {
                    ask: crate::nip46_handler::DeferredAsk {
                        card: crate::nip46_handler::AskCard::Receive { title },
                        request: nip46::Nip46Request {
                            id: wrap_id.to_string(),
                            method: "heartwood_note_receive".to_string(),
                            params: Vec::new(),
                            heartwood: None,
                            legacy_client_pubkey: None,
                        },
                        event: Some(rumor),
                        identity: None,
                        resume: Default::default(),
                    },
                    created_at,
                    received_uptime: crate::uptime_s(),
                    weight,
                    audit: None,
                }],
                opened_at: None,
                armed: false,
                last_remaining: u32::MAX,
                last_pct: u32::MAX,
                page_gate: Default::default(),
                drawn_view: None,
                drawn_gen: None,
                words: Default::default(),
                refused: None,
            });
        }
    }
}

/// This boot has dealt with the wrap: on a card, or junk. RAM only.
fn remember_wrap(ctx: &mut SignCtx, wrap_id: &str) {
    if ctx.wrap_seen.iter().any(|id| id == wrap_id) {
        return;
    }
    if ctx.wrap_seen.len() >= SEEN_MAX {
        ctx.wrap_seen.remove(0);
    }
    ctx.wrap_seen.push(wrap_id.to_string());
}

/// Settle a RECEIVE card: store the note on a hold, forget it otherwise.
///
/// A hold or a decline is the owner's decision and goes to the ledger, so
/// no catch-up offers that wrap again. A lapse is nobody's decision: the
/// wrap is offered again after [`LAPSED_WRAP_RETRY`], so money that landed
/// while nobody was watching is not lost, and not a 30 s loop either.
/// Either way the catch-up re-runs now, for any wrap deferred behind this
/// card.
fn resolve_receive_card(ctx: &mut SignCtx, card: ButtonCard, outcome: &CardTick, on_screen: bool) {
    let sender = card.client_pubkey;
    // The key the wrap was opened with, which a note paid to a key is
    // derived from again here: the rumor rides the card, the key does not.
    let identity = masters::find_by_pubkey(ctx.masters, &card.target_pk)
        .map(|midx| zeroize::Zeroizing::new(ctx.masters[midx].secret));
    let mut ledger_changed = false;
    for mut ask in card.asks {
        let wrap_id = ask.ask.request.id.clone();
        match outcome {
            // A hold is recorded below, once the locker has the note: a
            // hold the locker refused must come back, not be written off.
            CardTick::Approved => {}
            CardTick::Denied => {
                ledger_changed |= ctx.wrap_ledger.decide(&wrap_id, ask.created_at);
            }
            _ => {
                if ctx.wrap_lapsed.len() >= LAPSED_WRAP_MAX {
                    let (old, _) = ctx.wrap_lapsed.remove(0);
                    ctx.wrap_seen.retain(|id| *id != old);
                }
                ctx.wrap_lapsed.push((wrap_id.clone(), Instant::now()));
            }
        }
        let Some(mut rumor) = ask.ask.event.take() else { continue };
        if matches!(outcome, CardTick::Approved) {
            let opened = match identity.as_deref() {
                Some(secret) => heartwood_common::note_wrap::open_note_rumor(&rumor, secret),
                None => Err("the identity it was sent to is no longer on this device"),
            };
            match opened {
                Ok(note) => {
                    match crate::notes::receive_note(&note, &sender) {
                        Ok((id, created)) => {
                            log::info!("[relay] note {id} received (new: {created})");
                            ledger_changed |= ctx.wrap_ledger.decide(&wrap_id, ask.created_at);
                            if on_screen {
                                let amount =
                                    heartwood_common::note_fmt::format_amount(note.amount_msat);
                                crate::oled::show_change_done(
                                    ctx.display,
                                    &format!("{amount} received"),
                                    "wallet collects it",
                                );
                            }
                        }
                        Err(e) => {
                            log::warn!("[relay] note receive refused: {}", e.code());
                            if on_screen {
                                crate::oled::show_error(ctx.display, "Note not kept");
                            }
                        }
                    }
                }
                Err(e) => log::warn!("[relay] note rumor unreadable at accept: {e}"),
            }
        } else if on_screen {
            match outcome {
                CardTick::Denied => crate::oled::show_denied(ctx.display),
                _ => crate::oled::show_request_expired(ctx.display),
            }
        }
        rumor.content.zeroize();
    }
    if ledger_changed {
        crate::notes::store_wrap_ledger(&ctx.wrap_ledger.encode());
    }
    ctx.resubscribe_needed = true;
    if on_screen {
        ctx.network_display_restore_at = Some(Instant::now() + Duration::from_secs(3));
    }
}

// ---------------------------------------------------------------------------
// Adding an unlock phone over the relay (enrol_unlock_phone)
// ---------------------------------------------------------------------------
//
// The cable twin is PHONE_UNLOCK_CMD {"op":"enrol"}, whose card blocks. Here
// the request becomes a card on the #64 queue, so the relay loop keeps
// serving while the owner walks to the board, and the answer is published to
// the device operator when the card resolves. An enrolment adds a persistent
// way to release the data key after a restart, so:
//
// - only the device operator may ask, never a per-identity delegate (checked
//   first, so a delegate learns nothing), and the operator must still be the
//   device operator at the press;
// - the request has already spent the one-time mutation challenge, so it can
//   raise one card at most, before or after a restart;
// - one enrolment waits at a time, and its enrolment key is used once;
// - the card leads with the request code, five words from the enrolment key,
//   which the owner compares with the phone that made the key (never with the
//   browser, which could have swapped the key), so they press for their own
//   phone and not one raced in;
// - the board is checked before the card and again at the press, and nothing
//   is written until then: a card that expires, is declined, or dies with a
//   restart leaves no trace but the used key and the spent challenge;
// - a press with no relay heard from lately adds nothing, and neither does
//   one whose answer would not fit the heap, since a record whose hand-off
//   cannot leave would be one nobody can use; if the answer still reaches no
//   live relay, the screen names the record to revoke instead of DONE.

/// Put an `enrol_unlock_phone` request on the button. `Err` is the refusal
/// the operator hears at once; `Ok` means the card will answer.
#[allow(clippy::too_many_arguments)]
fn queue_phone_enrol(
    ctx: &mut SignCtx,
    req: &serde_json::Value,
    request_id: &str,
    master_idx: usize,
    operator: &[u8; 32],
    is_device_op: bool,
    created_at: u64,
    received_uptime: u64,
) -> Result<(), String> {
    use heartwood_common::approval_queue::{admit, Admission, AskKey};
    use heartwood_common::phone_unlock::{self, PhoneCmd};

    let pending = ctx.button_cards.iter().any(|card| {
        card.asks
            .first()
            .is_some_and(|a| matches!(a.ask.card, crate::nip46_handler::AskCard::PhoneEnrol { .. }))
    });
    let master = &ctx.masters[master_idx];
    let master_slot = master.slot;
    let master_pk = master.pubkey;
    let operator_hex = hex_encode(operator);
    // Keyed on the enrolment key, so two enrolments never share one hold.
    let ask_key = |pk: &[u8; 32]| {
        AskKey::new(
            master_slot,
            operator_hex.clone(),
            hex_encode(&master_pk),
            format!("enrol:{}", &hex_encode(pk)[..16]),
        )
    };
    let weight = 256;
    let nvs = &mut *ctx.nvs;
    let masters = ctx.masters;
    let cards = &ctx.button_cards;
    // The order is the host-tested one (phone_unlock::admit_relay_enrol);
    // the mutation challenge was spent before this was called.
    let (enrol_pubkey, label) = phone_unlock::admit_relay_enrol(
        is_device_op,
        pending,
        || match PhoneCmd::from_mgmt(phone_unlock::ENROL_METHOD, req.get("params")) {
            Some(Ok(PhoneCmd::Enrol { enrol_pubkey, label })) => {
                Ok((enrol_pubkey, crate::phone_unlock_cmd::default_label(label)))
            }
            Some(Err(why)) => Err(why.to_string()),
            _ => Err("malformed enrol_unlock_phone request".into()),
        },
        |(_, label)| crate::phone_unlock_cmd::check_enrol(nvs, masters, label),
        |(pk, _)| {
            let held_bytes: usize = cards.iter().flat_map(|card| card.asks.iter()).map(|ask| ask.weight).sum();
            let open = cards.first();
            held_bytes.saturating_add(weight) <= CARD_BYTE_BUDGET
                && matches!(
                    admit(
                        open.map(|card| &card.key),
                        open.map(|card| card.asks.len()).unwrap_or(0),
                        cards.len().saturating_sub(1),
                        &ask_key(pk),
                    ),
                    Admission::Open | Admission::Wait
                )
        },
        // From here the key is spent whatever the card decides.
        |(pk, _)| crate::phone_unlock_cmd::claim_enrol_key(pk).is_ok(),
    )?;
    let key = ask_key(&enrol_pubkey);
    let words = phone_unlock::request_words(&enrol_pubkey);
    log::info!("[relay] enrol request {request_id} waiting on the button");
    ctx.button_cards.push(ButtonCard {
        key,
        target_pk: master_pk,
        client_pubkey: *operator,
        asks: vec![ButtonAsk {
            ask: crate::nip46_handler::DeferredAsk {
                card: crate::nip46_handler::AskCard::PhoneEnrol { enrol_pubkey, label, words },
                request: nip46::Nip46Request {
                    id: request_id.to_string(),
                    method: phone_unlock::ENROL_METHOD.to_string(),
                    params: Vec::new(),
                    heartwood: None,
                    legacy_client_pubkey: None,
                },
                event: None,
                identity: None,
                resume: Default::default(),
            },
            created_at,
            received_uptime,
            weight,
            audit: None,
        }],
        opened_at: None,
        armed: false,
        last_remaining: u32::MAX,
        last_pct: u32::MAX,
        page_gate: Default::default(),
        drawn_view: None,
        drawn_gen: None,
        words: Default::default(),
        refused: None,
    });
    Ok(())
}

/// Settle an enrol card and answer the device operator on kind 24134.
///
/// On a press, the configured sessions that count as live are noted ONCE,
/// and that one snapshot both gates the enrolment and counts the delivery, so
/// the two can never disagree. The board is read again and decided by
/// `relay_enrol_completion`; the hand-off is sealed in RAM and the record
/// written only if the answer carrying it fits the heap. The answer is then
/// offered to every configured session, and `phone_unlock::enrol_result`
/// decides the screen: the check code and the id to revoke if the phone never
/// shows it, or "Not sent" naming the record when no live session took it.
fn resolve_phone_enrol_card(
    ctx: &mut SignCtx,
    sessions: &mut [RelaySession],
    card: ButtonCard,
    outcome: &CardTick,
    on_screen: bool,
) {
    use heartwood_common::phone_unlock::{self, CardOutcome, EnrolResult};

    let outcome = match outcome {
        CardTick::Approved => CardOutcome::Approved,
        CardTick::Denied => CardOutcome::Denied,
        _ => CardOutcome::Expired,
    };
    let operator = card.client_pubkey;
    let Some(ask) = card.asks.into_iter().next() else { return };
    let crate::nip46_handler::AskCard::PhoneEnrol { enrol_pubkey, label, .. } = ask.ask.card else {
        return;
    };
    let request_id = ask.ask.request.id;
    // The answer is sealed by the identity the request was addressed to.
    let Some(midx) = masters::find_by_pubkey(ctx.masters, &card.target_pk) else {
        log::warn!("[relay] enrol card: its identity is gone; nothing added, nothing answered");
        if on_screen && outcome == CardOutcome::Approved {
            show_and_hold(ctx, HeldScreen::NotDone { title: "Identity removed", hint: "No phone added".into() });
        }
        return;
    };
    let signing_secret = zeroize::Zeroizing::new(ctx.masters[midx].secret);
    let Ok(conversation_key) = nip44::get_conversation_key(&signing_secret, &operator) else {
        log::warn!("[relay] enrol answer: conversation key failed; nothing added");
        if on_screen && outcome == CardOutcome::Approved {
            show_and_hold(ctx, HeldScreen::NotDone { title: "No phone added", hint: "see Sapwood".into() });
        }
        return;
    };
    let answer_json = |result: Result<serde_json::Value, String>| match result {
        Ok(value) => serde_json::json!({ "id": request_id, "result": value }).to_string(),
        Err(e) => serde_json::json!({ "id": request_id, "error": e }).to_string(),
    };

    // The one liveness snapshot: taken at the press, used for the gate and
    // for counting the delivery.
    let live: Vec<bool> = sessions.iter().map(session_live_for_answer).collect();
    let result: Result<phone_unlock::Enrolment, String> = match outcome {
        CardOutcome::Approved => {
            let operator_current = ctx.op_mgmt == Some(operator);
            let relay_live = live.iter().any(|l| *l);
            crate::phone_unlock_cmd::complete_enrol(
                ctx.nvs,
                ctx.masters,
                &enrol_pubkey,
                &label,
                |facts| phone_unlock::relay_enrol_completion(operator_current, relay_live, facts),
                // Checked before the record is written: an answer the heap
                // cannot carry must not leave a record behind it.
                |enrolment| {
                    response_transportable(answer_json(Ok(phone_unlock::enrolment_json(enrolment))).len())
                },
            )
        }
        CardOutcome::Denied => Err("declined on the board".into()),
        CardOutcome::Expired => Err("not confirmed on the board in time: start again on the phone".into()),
    };
    let added = result.as_ref().ok().map(|e| (e.id, phone_unlock::check_code(&e.ephemeral_pubkey)));
    if let (CardOutcome::Approved, Err(e)) = (outcome, &result) {
        log::warn!("[relay] enrol card pressed but no phone added: {e}");
    }
    let response_json = answer_json(result.map(|e| phone_unlock::enrolment_json(&e)));

    let held = Duration::from_secs(crate::uptime_s().saturating_sub(ask.received_uptime));
    let sealed = seal_reply(
        ctx.secp,
        &signing_secret,
        &conversation_key,
        &hex_encode(&operator),
        MGMT_KIND,
        reply_stamp(ctx, ask.created_at, held),
        response_json,
    );
    // Management answers go out on the configured relays only, never on a
    // relay a pairing pinned: that is where the operator listens, and the
    // management channel has no business on someone else's relay. Every one
    // of them is offered it; delivery counts only on one the snapshot found
    // live.
    let mut delivered = false;
    match &sealed {
        Ok(sealed) => {
            for (session, live) in sessions.iter_mut().zip(live.iter()) {
                if session.pinned {
                    continue;
                }
                match publish_sealed(&mut session.tls, sealed) {
                    Ok(()) => delivered |= *live,
                    Err(e) => log::warn!(
                        "[relay] {} would not take the enrol answer for {request_id}: {e}",
                        relay_host(&session.url)
                    ),
                }
            }
        }
        Err(e) => log::warn!("[relay] enrol answer for {request_id} not sealed: {e}"),
    }

    let screen = phone_unlock::enrol_result(outcome, added.as_ref().map(|(id, _)| *id), delivered);
    match screen {
        EnrolResult::Done { id } => log::info!("[relay] phone {id} added; answer sent for {request_id}"),
        // The record wraps the data key under a secret that left nowhere:
        // it unlocks nothing, but it takes a place until revoked.
        EnrolResult::NotSent { id } => {
            log::warn!("[relay] enrol answer for {request_id} not sent; revoke phone {id}")
        }
        _ => {}
    }
    if !on_screen {
        return;
    }
    // Every pressed outcome holds its screen until a press (`holds`).
    match screen {
        EnrolResult::Done { id } => {
            let check = added.map(|(_, check)| check).unwrap_or_default();
            show_and_hold(ctx, HeldScreen::PhoneAdded(crate::phone_unlock_cmd::Added { check, id }));
        }
        EnrolResult::NotSent { id } => {
            show_and_hold(ctx, HeldScreen::NotDone { title: "Not sent", hint: format!("revoke id {id}") })
        }
        EnrolResult::NotAdded => {
            show_and_hold(ctx, HeldScreen::NotDone { title: "No phone added", hint: "see Sapwood".into() })
        }
        EnrolResult::Declined => crate::oled::show_denied(ctx.display),
        EnrolResult::Expired => crate::oled::show_request_expired(ctx.display),
    }
}

/// Whether a session counts as able to carry an answer now: configured (not
/// pinned) and heard from within a ping interval plus the pong's grace
/// (`phone_unlock::heard_recently`). A socket whose uplink has gone quiet
/// still accepts writes into its buffer, so a write alone proves nothing.
fn session_live_for_answer(s: &RelaySession) -> bool {
    !s.pinned
        && heartwood_common::phone_unlock::heard_recently(
            s.last_rx.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
            PING_INTERVAL.as_millis() as u64,
        )
}

/// A result screen that holds the display, kept so it can be drawn again
/// after a signing confirmation that interrupts it.
enum HeldScreen {
    PhoneAdded(crate::phone_unlock_cmd::Added),
    NotDone { title: &'static str, hint: String },
}

impl HeldScreen {
    fn show(&self, display: &mut crate::oled::Display<'_>) {
        match self {
            HeldScreen::PhoneAdded(added) => added.show(display),
            HeldScreen::NotDone { title, hint } => crate::oled::show_not_done(display, title, hint),
        }
    }
}

/// A result screen holding the display (`phone_unlock::ResultHold`).
struct ScreenHold {
    since: Instant,
    state: heartwood_common::phone_unlock::ResultHold,
    screen: HeldScreen,
    /// When to draw the result again, after something drew over it
    /// ([`interrupt_held_result`]).
    redraw_at: Option<Instant>,
}

impl ScreenHold {
    fn elapsed_ms(&self) -> u64 {
        self.since.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }
}

/// Draw a result screen and hold it (`hold_card_screen`).
fn show_and_hold(ctx: &mut SignCtx, screen: HeldScreen) {
    screen.show(ctx.display);
    hold_card_screen(ctx, screen);
}

/// Keep `screen`, already drawn, until a fresh press: never less than
/// `phone_unlock::RESULT_HOLD_MS` against anything waiting for the screen,
/// and at most `phone_unlock::RESULT_HOLD_MAX_MS` (`ResultHold`). The idle
/// screen returns when the hold ends, not on a timer.
fn hold_card_screen(ctx: &mut SignCtx, screen: HeldScreen) {
    crate::button::clear_press_edge();
    ctx.card_screen_hold =
        Some(ScreenHold { since: Instant::now(), state: Default::default(), screen, redraw_at: None });
    ctx.last_activity = Instant::now();
    ctx.network_display_restore_at = None;
}

/// Advance a held result screen by one pass (`phone_unlock::ResultHold::step`)
/// and keep it lit. Runs at the top of every loop pass, whatever the network
/// is doing, and from `service_button`'s waits, so the hold always sees its
/// press, gives way to a queued card and runs out on time. True while it
/// still owns the screen.
fn service_card_screen_hold(ctx: &mut SignCtx) -> bool {
    use heartwood_common::phone_unlock::HoldStep;
    let waiting = !ctx.button_cards.is_empty();
    let Some(hold) = ctx.card_screen_hold.as_mut() else {
        return false;
    };
    let elapsed = hold.elapsed_ms();
    let down = crate::button::hold_ms() > 0;
    let b = ctx.buttons.b_pressed();
    if b {
        ctx.buttons.drain_b();
    }
    let pressed = crate::button::take_release().is_some() || b;
    if hold.state.step(elapsed, down, pressed, waiting) == HoldStep::Hold {
        // A held result is activity: the panel must not blank under it
        // (DISPLAY_TIMEOUT is 30 s; the hold can last minutes).
        ctx.last_activity = Instant::now();
        // Something drew over the result: an auto-approved signing's
        // confirmation (back once that has had its own hold), a cable
        // command, a network status or a note banner (back after
        // interrupt_held_result's delay).
        let confirm_done = ctx.display_on && crate::confirm::service(ctx.display);
        let due = hold.redraw_at.is_some_and(|at| Instant::now() >= at) && !crate::confirm::active();
        if ctx.display_on && (confirm_done || due) {
            hold.redraw_at = None;
            hold.screen.show(ctx.display);
        }
        return true;
    }
    // A card waiting for the screen draws itself; otherwise the idle
    // screen comes back now.
    release_card_screen_hold(ctx, (!waiting).then_some(Duration::ZERO));
    false
}

/// End a result hold. `restore_idle_after` puts the idle screen back that
/// long from now; `None` where something else is about to draw.
fn release_card_screen_hold(ctx: &mut SignCtx, restore_idle_after: Option<Duration>) {
    ctx.card_screen_hold = None;
    crate::button::clear_press_edge();
    ctx.button_settle = ctx.buttons.a.is_low();
    ctx.network_display_restore_at = restore_idle_after.map(|after| Instant::now() + after);
}

/// Clear the screen for a cable recovery card (`CableClaim::Recovery`) that
/// is about to go up, called by its arm in `poll_usb_frame` once the
/// handler's checks have passed: every relay card is answered Expired,
/// exactly as if its window had run (publishing what an expiry publishes on
/// the live sessions), and the latched press is cleared
/// (`phone_unlock::take_screen_for_recovery`, host-tested). A held result
/// stays: `poll_usb` draws it again after a recovery card that was denied or
/// timed out, so a "revoke id N" is never lost to one. The cable card arms
/// only once the button has been seen up (approval.rs, `button_arm`), so no
/// hold the owner began for a relay card can answer it: a takeover is never
/// a bait and switch.
fn take_screen_for_recovery(ctx: &mut SignCtx, sessions: &mut [RelaySession]) {
    let answered = heartwood_common::phone_unlock::take_screen_for_recovery(&mut RelayScreen { ctx, sessions });
    if answered > 0 {
        log::warn!("[relay] cable recovery command takes the screen: {answered} relay card(s) answered Expired");
    }
}

/// The WiFi loop's screen as a cable recovery card sees it
/// (`phone_unlock::RecoveryScreen`).
struct RelayScreen<'r, 'a, 'd, 'b, 's> {
    ctx: &'r mut SignCtx<'a, 'd, 'b>,
    sessions: &'s mut [RelaySession],
}

impl heartwood_common::phone_unlock::RecoveryScreen for RelayScreen<'_, '_, '_, '_, '_> {
    fn relay_cards(&self) -> usize {
        self.ctx.button_cards.len()
    }

    fn expire_front_card(&mut self) {
        resolve_button_card(self.ctx, self.sessions, 0, &CardTick::Expired);
    }

    fn clear_press(&mut self) {
        crate::button::clear_press_edge();
    }
}

/// Whether a cable command that puts up its own card must be refused with
/// "approval on screen": a card is up, or a result has been held for less
/// than `phone_unlock::RESULT_HOLD_MS` ([`screen_busy`]). Past that the
/// command runs over the top of the result, which is drawn again after it
/// (`poll_usb`), so a command that draws nothing, or is then refused, costs
/// the result nothing.
fn cable_card_refused(ctx: &SignCtx) -> bool {
    screen_busy(ctx)
}

/// What the owner is reading or deciding now: a card, or a result held for
/// less than `phone_unlock::RESULT_HOLD_MS`. Background work and unprompted
/// screens (a relay update round, a network status, a note banner) wait for
/// this, not for a result that may stay up for minutes; over an older result
/// they go ahead and it is drawn again after them.
fn screen_busy(ctx: &SignCtx) -> bool {
    // A front card whose window has passed is not waiting for anyone: its
    // expiry is only a tick away, and must not keep the cable refused while
    // the loop cannot tick (a relay redial, a WiFi rejoin).
    ctx.button_cards.first().is_some_and(|card| !card_overdue(card))
        || ctx
            .card_screen_hold
            .as_ref()
            .is_some_and(|hold| !heartwood_common::phone_unlock::ResultHold::yields(hold.elapsed_ms()))
}

/// Something drew over a held result: draw it again `after` from now.
/// `took_button`: the interruption was a card answered with the button, whose
/// release must not dismiss the result (`ResultHold::await_release`).
fn interrupt_held_result(ctx: &mut SignCtx, after: Duration, took_button: bool) {
    if let Some(hold) = ctx.card_screen_hold.as_mut() {
        hold.redraw_at = Some(Instant::now() + after);
        if took_button {
            hold.state.await_release();
            crate::button::clear_press_edge();
        }
    }
}

/// Build the kind-1059 for a `send`: the note as a rumor authored by the
/// served identity, sealed to `to`. Called from the note dispatch arm with
/// the secret the locker handed over for exactly this; the wrap is what the
/// client relays.
pub fn seal_note_wrap(
    secp: &Arc<Secp256k1<SignOnly>>,
    author_secret: &[u8; 32],
    secret: &[u8; 32],
    meta: &heartwood_common::note_store::NoteMeta,
    to: &[u8; 32],
) -> Result<serde_json::Value, &'static str> {
    let author_pk = Keypair::from_seckey_slice(secp, author_secret)
        .map_err(|_| "bad signing key")?
        .x_only_public_key()
        .0
        .serialize();
    let rumor = heartwood_common::note_wrap::build_note_rumor(
        &hex_encode(&author_pk),
        to,
        secret,
        &meta.host,
        meta.amount_msat,
        wall_clock_estimate(),
    );
    // No NIP-40 expiry: the recipient may not have a wallet yet, and the
    // wrap waiting on their inbox relay until they do is the point.
    let wrap = build_gift_wrap(secp, &rumor, author_secret, to, None)
        .map_err(|_| "gift wrap failed")?;
    serde_json::to_value(wrap).map_err(|_| "wrap serialisation failed")
}

/// Wall-clock reading for code that has no `SignCtx` in hand (the note
/// dispatch arm). Refreshed from the reply clock on every inbound event.
/// u32 because the Xtensa core has no 64-bit atomics; good until 2106.
static WALL_HINT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static WALL_HINT_UPTIME: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn note_wall_clock(ctx: &SignCtx) {
    let up = crate::uptime_s();
    let projected = ctx.reply_clock.projected(up);
    if projected > 0 {
        WALL_HINT.store(projected.min(u32::MAX as u64) as u32, std::sync::atomic::Ordering::Relaxed);
        WALL_HINT_UPTIME.store(up.min(u32::MAX as u64) as u32, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(crate) fn wall_clock_estimate() -> u64 {
    let hint = WALL_HINT.load(std::sync::atomic::Ordering::Relaxed) as u64;
    if hint == 0 {
        return 0;
    }
    let then = WALL_HINT_UPTIME.load(std::sync::atomic::Ordering::Relaxed) as u64;
    hint.saturating_add(crate::uptime_s().saturating_sub(then))
}

/// Service the interactive approval cards: one tick of the front card, and the
/// whole batch answered when it resolves. Called once per relay loop pass, so
/// the websocket, the USB cable and the other clients keep running underneath.
fn service_button_cards(ctx: &mut SignCtx, sessions: &mut [RelaySession]) {
    // An enrolment's result stays up until a press, or until it has stood
    // long enough for a card waiting here to take over
    // (service_card_screen_hold, at the top of every pass).
    if ctx.card_screen_hold.is_some() || ctx.button_cards.is_empty() {
        return;
    }

    // A LINK card the slot tables overtook is refused while it waits.
    site_link::refuse_stale(ctx);
    // A FULL ACCESS card a second bundle closed (review round W3), or a LINK
    // card a second ask or the slot tables closed, is answered with that
    // refusal before anything else, so the owner can never approve it.
    if let Some(index) = ctx.button_cards.iter().position(|card| card.refused.is_some()) {
        if let Some(refusal) = ctx.button_cards[index].refused {
            log::warn!("[relay] card closed: {}", refusal.message());
            resolve_button_card(ctx, sessions, index, &CardTick::Refused(refusal));
            return;
        }
    }

    // Anything that has waited past the queue TTL without reaching the screen
    // is answered where it stands, one per pass.
    let now = crate::uptime_s();
    let stale = ctx
        .button_cards
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, card)| {
            card.asks
                .first()
                .is_some_and(|ask| now.saturating_sub(ask.received_uptime) >= CARD_QUEUE_TTL_SECS)
        })
        .map(|(index, _)| index);
    if let Some(index) = stale {
        log::info!("[relay] approval ask timed out waiting for the screen");
        resolve_button_card(ctx, sessions, index, &CardTick::Expired);
        return;
    }

    // A FULL ACCESS refusal is still being read (review round 3, F1): the
    // front card waits to tick, and so to draw, without blocking the loop.
    // Its window runs on; when it draws again it is an overdraw, so its page
    // dwell starts afresh, and it was disarmed with the refusal.
    if ctx.refusal_shown_until.is_some_and(|until| Instant::now() < until) {
        return;
    }
    ctx.refusal_shown_until = None;

    let outcome = tick_button_card(ctx);
    if matches!(outcome, CardTick::Pending) {
        return;
    }
    resolve_button_card(ctx, sessions, 0, &outcome);
}

/// Draw the refusal for a FULL ACCESS card the one-card rule closed (review
/// round 3, S1), opened or still queued, or that closed without ever
/// reaching the screen (F2). It stays up for at least
/// [`REFUSAL_MIN_SHOWN`] before any card ticks again (F1). Over another
/// card on screen it is
/// an overdraw: that card draws itself again on its next pass, its page
/// starts its dwell afresh (`card_overdrawn`, `EnrolGate::restart_page`),
/// and it is disarmed, so a press under way across the refusal never
/// answers it; it arms again once the button has been seen up, as a card
/// that has just appeared does. Nothing holds the refusal beyond that: over a
/// live card it stays up until that card's first pass after the minimum.
fn show_full_access_blocked(ctx: &mut SignCtx) {
    show_card_blocked(ctx, "Pairing blocked", "2nd request");
}

/// The same refusal for any card closed unanswered, in its own words.
fn show_card_blocked(ctx: &mut SignCtx, title: &'static str, why: &'static str) {
    if !ctx.display_on {
        crate::oled::wake_display(ctx.display);
        ctx.display_on = true;
    }
    let over_card = match ctx.button_cards.first_mut() {
        Some(front) if front.opened_at.is_some() => {
            front.armed = false;
            crate::button::clear_press_edge();
            true
        }
        _ => false,
    };
    log::info!("[relay] {title} refusal drawn (over a card: {over_card})");
    show_card_not_done(ctx, title, why);
    ctx.refusal_shown_until = Some(Instant::now() + REFUSAL_MIN_SHOWN);
}

/// How long a FULL ACCESS refusal stays on the glass before a card may draw
/// over it (review round 3, F1): long enough to read two short lines.
const REFUSAL_MIN_SHOWN: Duration = Duration::from_millis(1500);

/// Replace APPROVED with NOT DONE and hold it long enough to read before the
/// idle screen returns.
fn show_card_not_done(ctx: &mut SignCtx, title: &str, hint: &str) {
    crate::oled::show_not_done(ctx.display, title, hint);
    ctx.last_activity = Instant::now();
    ctx.network_display_restore_at = Some(Instant::now() + Duration::from_secs(5));
}

/// True while an approval card, or a result screen held after one, owns the
/// screen and the button. A hold past its time never counts, even on a pass
/// that has not yet dropped it (`service_card_screen_hold`).
fn approval_card_open(ctx: &SignCtx) -> bool {
    !ctx.button_cards.is_empty()
        || ctx
            .card_screen_hold
            .as_ref()
            .is_some_and(|hold| !heartwood_common::phone_unlock::ResultHold::expired(hold.elapsed_ms()))
}

fn sign_audit_draft(
    req: &nip46::Nip46Request,
    label: String,
    client_hex: &str,
) -> Option<SignAuditDraft> {
    let method = req.method.clone();
    match method.as_str() {
        "sign_event" => {
            let kind = nip46::unsigned_event_kind(&req.params)?;
            let encoded_bytes = req
                .params
                .first()
                .and_then(|value| value.as_str())
                .map(str::len)
                .unwrap_or(0);
            // Preserve descriptive previews for normal notes, but never parse
            // and allocate a second copy of a large document just for audit UI.
            let preview = if encoded_bytes <= 2_048 {
                nip46::parse_unsigned_event(&req.params)
                    .ok()
                    .map(|event| nip46::event_display_summary(&event, 80).1)
                    .unwrap_or_else(|| format!("event content ({encoded_bytes} bytes)"))
            } else {
                format!("large event ({encoded_bytes} bytes)")
            };
            Some(SignAuditDraft {
                method,
                label,
                client: client_hex.to_string(),
                kind: Some(kind),
                preview,
                success_outcome: "signed".to_string(),
            })
        }
        "nip04_encrypt" | "nip04_decrypt" | "nip44_encrypt" | "nip44_decrypt" => {
            let peer = req
                .params
                .first()
                .and_then(|v| v.as_str())
                .filter(|s| s.len() >= 8)
                .map(|s| &s[..8])
                .unwrap_or("unknown");
            Some(SignAuditDraft {
                method,
                label,
                client: client_hex.to_string(),
                kind: None,
                preview: format!("peer {peer} - content redacted"),
                success_outcome: "ok".to_string(),
            })
        }
        _ => None,
    }
}

fn push_sign_audit(ctx: &mut SignCtx, draft: SignAuditDraft, response_json: &str) {
    let outcome = serde_json::from_str::<serde_json::Value>(response_json)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.as_str())
                .map(|e| format!("error: {e}"))
        })
        .unwrap_or_else(|| draft.success_outcome.clone());
    ctx.sign_audit_seq = ctx.sign_audit_seq.wrapping_add(1);
    if ctx.sign_audit.len() >= SIGN_AUDIT_MAX {
        ctx.sign_audit.remove(0);
    }
    ctx.sign_audit.push(SignAuditEntry {
        seq: ctx.sign_audit_seq,
        method: draft.method,
        label: draft.label,
        client: draft.client,
        kind: draft.kind,
        preview: draft.preview,
        outcome,
    });
}

fn sign_audit_json(ctx: &SignCtx) -> Vec<serde_json::Value> {
    // Report only the most recent window (chronological order preserved). The
    // full ring stays in RAM; capping what each poll transports is what keeps
    // the response under the heap guard on a fragmented no-PSRAM board.
    let skip = ctx.sign_audit.len().saturating_sub(SIGN_AUDIT_REPORT_MAX);
    ctx.sign_audit
        .iter()
        .skip(skip)
        .map(|a| {
            serde_json::json!({
                "seq": a.seq,
                "method": a.method,
                "label": a.label,
                "client": a.client,
                "kind": a.kind,
                "preview": a.preview,
                "outcome": a.outcome,
            })
        })
        .collect()
}

/// A get_status response stripped to the essentials: identity counts, uptime,
/// reset attribution, the crash breadcrumb and live heap health. It omits the
/// audit ring and relay lists — the large arrays whose re-encrypted, padded and
/// base64'd transport buffers are what abort the allocator on a fragmented
/// no-PSRAM heap. get_status is polled every few seconds, so the poll that
/// reports a starved heap must never itself be the allocation that reboots the
/// signer. `truncated` tells the manager the request log was omitted this poll.
///
/// `is_device_op` gates this exactly as the full reply does (`dispatch_mgmt`'s
/// `get_status` arm): a per-identity delegate never sees the device-wide
/// fields — `master_count`, `relay`, `crashed_during`, `at_rest`,
/// `unlock_phone_count`, `phone_relays` and the rest, even under heap
/// pressure. The fallback must never be a wider leak than the reply it
/// stands in for.
fn minimal_status_json(id: &str, ctx: &SignCtx, master_idx: usize, is_device_op: bool) -> String {
    let master_hex = hex_encode(&ctx.masters[master_idx].pubkey);
    let result = if is_device_op {
        // Plan G2: one call resolves both fields (mode from the wrap/marker,
        // count from `dk_ph`, and how the two combine) — see
        // `pin::at_rest_status` and `heartwood_common::at_rest_status::
        // resolve`, which this and `dispatch_mgmt`'s full reply both call
        // instead of each repeating the composition.
        let (at_rest, unlock_phone_count) = crate::pin::at_rest_status(ctx.nvs);
        // Plan G2's Sapwood follow-up: same idiom, same call site pattern as
        // `at_rest`/`unlock_phone_count` above; see `pin::phone_relay_status`.
        // `ctx.relays`, not a fresh net-config read: the list this relay loop
        // is actually running, with no extra heap parse on this low-heap path.
        let phone_relays = crate::pin::phone_relay_status(ctx.nvs, &ctx.relays, unlock_phone_count);
        serde_json::json!({
            "master_count": ctx.masters.len(),
            "master_npub_hex": master_hex,
            "mode": "wifi-standalone",
            "relay": ctx.relay_url,
            "uptime_s": crate::uptime_s(),
            "last_reset": crate::reset_reason_str(),
            "crashed_during": crate::crash_context(),
            "crash_detail": crate::crash_detail_value(),
            "free_heap": unsafe { esp_idf_svc::sys::esp_get_free_heap_size() },
            "largest_free_block": unsafe {
                esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
            } as u32,
            "log_quiet": crate::log_quiet::read(ctx.nvs),
            "at_rest": at_rest.wire(),
            "unlock_phone_count": unlock_phone_count,
            "phone_relays": phone_relays.wire(),
            "version": env!("CARGO_PKG_VERSION"),
            "board": crate::board::BOARD,
            "truncated": true,
        })
    } else {
        // Built from `heartwood_common::at_rest_status::
        // DELEGATE_STATUS_FALLBACK_KEYS`, not just typed out to match it: a
        // future key added to the constant without a matching arm here is a
        // panic, not a silent leak past the host-tested subset check on that
        // constant. The reduced shape a delegate's normal get_status reply
        // carries (`dispatch_mgmt`, `DELEGATE_STATUS_KEYS`) minus
        // `capabilities`, `slots` and `client_storage_ready` — the low-heap
        // path should not spend memory on the policy-engine calls those need
        // either.
        let mut fields = serde_json::Map::new();
        for key in heartwood_common::at_rest_status::DELEGATE_STATUS_FALLBACK_KEYS {
            let value = match *key {
                "master_npub_hex" => serde_json::Value::String(master_hex.clone()),
                "mode" => serde_json::Value::String("wifi-standalone".to_string()),
                "version" => serde_json::Value::String(env!("CARGO_PKG_VERSION").to_string()),
                "board" => serde_json::Value::String(crate::board::BOARD.to_string()),
                "truncated" => serde_json::Value::Bool(true),
                other => unreachable!(
                    "DELEGATE_STATUS_FALLBACK_KEYS names {other}, with no matching arm here"
                ),
            };
            fields.insert((*key).to_string(), value);
        }
        serde_json::Value::Object(fields)
    };
    serde_json::json!({ "id": id, "result": result }).to_string()
}

/// NIP-46 signing path (kind 24133): resolve the addressed identity → decrypt →
/// `handle_request` → re-encrypt → sign + publish. Mirrors the USB
/// `transport::handle_encrypted_request`, including per-persona routing.
fn handle_nip46_event(
    tls: &mut Tls,
    mut ev: SignedEvent,
    ctx: &mut SignCtx,
    target_pk: &[u8; 32],
) -> Result<(), String> {
    // When this request reached us, on the only monotonic counter the chip
    // has. Everything published below is stamped from it rather than from the
    // request's own `created_at`, so a reply held behind an approval window is
    // not backdated to the moment the ask arrived (#64).
    let received_uptime = crate::uptime_s();
    // Resolve the addressed identity to its signing key. A master signs with its
    // own secret; a persona re-derives its key from the owning master and uses
    // that key for BOTH the NIP-44 transport and the envelope signature — so one
    // connection == one identity, exactly as the USB path does. `label`/`mode`/
    // `slot` are the owning master's (personas share the master's policy slot).
    // All resolved values are owned, so no `ctx` borrow is held past this block.
    let (signing_secret, label, mode, slot, is_persona, persona_purpose) =
        if let Some(midx) = masters::find_by_pubkey(ctx.masters, target_pk) {
            let m = &ctx.masters[midx];
            (
                zeroize::Zeroizing::new(m.secret),
                m.label.clone(),
                m.mode,
                m.slot,
                false,
                None,
            )
        } else if let Some(pidx) = crate::personas::find_by_pubkey(ctx.personas, target_pk) {
            let p = &ctx.personas[pidx];
            let owning = match ctx.masters.iter().find(|m| m.slot == p.master_slot) {
                Some(m) => m,
                None => {
                    log::warn!(
                        "[relay] persona's owning master slot {} not loaded; ignoring",
                        p.master_slot
                    );
                    return Ok(());
                }
            };
            match crate::nip46_handler::derive_identity(
                &owning.secret,
                owning.mode,
                &p.purpose,
                p.index,
            ) {
                Ok((secret, _pk)) => (
                    secret,
                    // Cards name the identity served, not its owning master.
                    crate::nip46_handler::identity_label_for(ctx.personas, "", &p.pubkey, None),
                    owning.mode,
                    owning.slot,
                    true,
                    Some(p.purpose.clone()),
                ),
                Err(e) => {
                    log::error!("[relay] persona key derivation failed: {e}");
                    return Ok(());
                }
            }
        } else {
            log::warn!("[relay] EVENT not addressed to a known identity; ignoring");
            return Ok(());
        };

    // The event author is the remote client.
    let client_pubkey: [u8; 32] = match hex_decode(&ev.pubkey).ok().and_then(|v| v.try_into().ok())
    {
        Some(pk) => pk,
        None => {
            log::warn!("[relay] EVENT has invalid author pubkey; ignoring");
            return Ok(());
        }
    };

    // A persona connection must act AS the persona for every inner method, so
    // clear any session active-identity (set by a legacy heartwood_switch) that
    // would otherwise double-derive on top of the persona secret. Mirrors
    // transport::handle_encrypted_request.
    if is_persona {
        if let Some(session) = ctx.policy_engine.get_or_create_session(client_pubkey, slot) {
            session.active_identity = None;
        }
    }

    let conversation_key = match nip44::get_conversation_key(&signing_secret, &client_pubkey) {
        Ok(ck) => ck,
        Err(e) => {
            log::error!("[relay] conversation key: {e}");
            return Ok(());
        }
    };

    let plaintext = match nip44::decrypt(&conversation_key, &ev.content) {
        Ok(pt) => pt,
        Err(e) => {
            log::warn!("[relay] NIP-44 decrypt failed: {e}");
            return Ok(());
        }
    };
    // Signature verification and decryption are complete; release the large
    // base64 request envelope before parsing the inner request or signing it.
    drop(std::mem::take(&mut ev.content));
    log::info!(
        "[relay] decrypted request ({} bytes) from {}… for {}{}",
        plaintext.len(),
        &ev.pubkey[..ev.pubkey.len().min(8)],
        label,
        if is_persona { " (persona)" } else { "" }
    );
    // Refuse an over-budget request BEFORE serde_json sees it.
    //
    // The size guard in `handle_parsed_request` is too late to protect this:
    // parsing is what dies. NIP-46 carries the event as a JSON *string inside*
    // params, so every quote in it is escaped, and `serde_json::read::parse_escape`
    // unescapes into a Vec that grows by DOUBLING. A 16503-byte request asked for
    // 32878 bytes in one block, the allocation failed, and Rust's alloc-error
    // path aborts the chip — a reboot, not a refusal:
    //
    //     [relay] decrypted request (16503 bytes) ...
    //     memory allocation of 32878 bytes failed
    //     abort() was called
    //
    // It needs roughly 2x the plaintext contiguous, which is why this bites far
    // below any wire limit and why free heap looked ample (156 KB) at the time.
    // Observed from two different paired clients, so any app sending a largish
    // event could reboot the signer.
    //
    // Only kind-24133 reaches here; MGMT_KIND branched off earlier, so the ~17 KB
    // set_identity_meta path is unaffected by this bound.
    // Which budget applies depends on the encoding, so decide that first and
    // without parsing. The string form pays an unescape pass that grows a Vec by
    // doubling; the object form does not while nothing in it is escaped, and
    // only then can it be allowed a much larger event on the same board.
    // The larger ceiling needs BOTH halves, because there are two allocations of
    // about twice the content and each is fatal on its own:
    //
    //   - the request's unescape pass, avoided only by the object form;
    //   - the reply, which echoes the whole signed event back unless the client
    //     asked for the compact one. An 18432-byte event cleared the parse and
    //     then died on a 37270-byte response allocation.
    //
    // So a client gets the headroom only if it sends an object AND accepts the
    // compact reply. Either alone leaves one of the two costs in place.
    let ceiling = nip46::request_ceiling(
        &plaintext,
        crate::board::MAX_SIGN_BYTES,
        crate::board::MAX_SIGN_BYTES_OBJECT,
    );
    let request_budget = ceiling + heartwood_common::types::SIGN_RESPONSE_OVERHEAD;
    if plaintext.len() > request_budget {
        log::warn!(
            "[relay] request of {} bytes exceeds the {} byte {} parse budget; refusing",
            plaintext.len(),
            request_budget,
            if ceiling > crate::board::MAX_SIGN_BYTES { "object+compact" } else { "standard" }
        );
        // Scan the id out rather than parsing for it: parsing is the thing that
        // aborts. Without it the refusal reaches the client as silence, and an
        // app shows a timeout instead of "too large".
        let response = nip46::build_error_response(
            nip46::scan_rpc_id(&plaintext).unwrap_or("unknown"),
            -3,
            "request is too large for this signer",
        )
        .unwrap_or_default();
        drop(plaintext);
        return sign_and_publish(
            tls,
            ctx.secp,
            &signing_secret,
            &conversation_key,
            &ev.pubkey,
            NIP46_KIND,
            ctx.reply_clock
                .stamp(ev.created_at, received_uptime, crate::uptime_s()),
            response,
        );
    }
    let request = match nip46::parse_request(plaintext.as_bytes()) {
        Ok(request) => request,
        Err(e) => {
            log::warn!("[relay] failed to parse NIP-46 request: {e}");
            // Answer the request's own id, so the client can match the
            // refusal instead of waiting out its timeout.
            let response = nip46::build_invalid_request_response(
                nip46::recover_request_id(plaintext.as_bytes()).unwrap_or("unknown"),
                -3,
            );
            drop(plaintext);
            return sign_and_publish(
                tls,
                ctx.secp,
                &signing_secret,
                &conversation_key,
                &ev.pubkey,
                NIP46_KIND,
                ctx.reply_clock
                    .stamp(ev.created_at, received_uptime, crate::uptime_s()),
                response,
            );
        }
    };
    drop(plaintext);
    if is_waiting_bundle_copy(&ctx.button_cards, &ev.pubkey, target_pk, &request) {
        log::info!(
            "[relay] heartwood_approve_bundle {} is a copy of the bundle on its card; ignoring",
            request.id
        );
        return Ok(());
    }
    // A late copy of the bundle whose card just closed (the owner's bundle,
    // bridged by heartwoodd too, whose cable card blocked this loop while
    // the relay copy waited): no reply, no card, and the minute is not
    // restarted (review round 3, S2). The card's own reply answers this
    // request id; `shown recently` would race it to the phone.
    if crate::nip46_handler::is_closed_bundle_copy(&ev.pubkey, target_pk, &request) {
        log::info!(
            "[relay] heartwood_approve_bundle {} is a copy of the bundle whose card just closed; dropped",
            request.id
        );
        return Ok(());
    }
    // Site links (site links design 4.5) are answered here, where the card
    // queue and the relays are, before any tier or policy is looked at.
    if nip46::Nip46Method::from_str(&request.method).is_site_link() {
        return site_link::handle(
            tls,
            ctx,
            request,
            slot,
            target_pk,
            &client_pubkey,
            &ev.pubkey,
            &conversation_key,
            &signing_secret,
            ev.created_at,
            received_uptime,
        );
    }
    let audit = sign_audit_draft(
        &request,
        client_label(ctx, slot, &ev.pubkey),
        &ev.pubkey,
    );

    // Only connect binding and first-sign TOFU can change durable slot
    // authority. Snapshot those uncommon requests before dispatch so an NVS
    // failure can roll RAM back without cloning the slot table on every
    // unattended auto-sign. The tier is also what the C4 escalation gate and
    // the C5 outcome mapping key off, so compute it once here.
    let request_id = request.id.clone();
    let method_enum = nip46::Nip46Method::from_str(&request.method);
    let event_kind = if matches!(method_enum, nip46::Nip46Method::SignEvent) {
        nip46::unsigned_event_kind(&request.params)
    } else {
        None
    };
    // The same gate dispatch will apply, planned from the same facts, so
    // escalation, petitions, rollback and the notice's identity see the
    // identity and list-identities cards and not only the method policy.
    let login_challenge = matches!(method_enum, nip46::Nip46Method::SignEvent)
        && nip46::unsigned_event_is_login_challenge(&request.params);
    // The owner-status probe and narrow (one-hold pairing spec 4.1, 4.6) are
    // answered by the handler before any tier, with no card: planned as
    // automatic, so an escalate slot never parks them and a strict one never
    // petitions over them.
    let base_tier = if method_enum.answered_before_tier() {
        heartwood_common::policy::ApprovalTier::AutoApprove
    } else {
        ctx.policy_engine
            .check_for_event(slot, &ev.pubkey, &method_enum, event_kind, login_challenge)
    };
    let active_context = if request.heartwood.is_none() {
        crate::nip46_handler::resolve_active_context(
            ctx.policy_engine,
            ctx.identity_caches,
            Some(&client_pubkey),
            slot,
        )
    } else {
        None
    };
    let (tier, request_identity) = match crate::nip46_handler::plan_gate(
        ctx.policy_engine,
        slot,
        &ev.pubkey,
        true,
        &method_enum,
        &request.method,
        event_kind,
        base_tier,
        request.heartwood.is_some(),
        request.heartwood.as_ref().or(active_context.as_ref()),
        &signing_secret,
        mode,
        ctx.secp,
    ) {
        Ok((gate, identity)) => (heartwood_common::policy::gate_tier(gate, base_tier), identity),
        // Dispatch answers the derivation failure itself.
        Err(()) => (base_tier, None),
    };
    let owner_pairing = ctx
        .policy_engine
        .find_slot_by_pubkey(slot, &ev.pubkey)
        .is_some_and(heartwood_common::owner_pairing::is_owner_pairing);
    let slot_snapshot = if crate::nip46_handler::request_may_mutate_slot_state(&request, tier, owner_pairing) {
        let Some(snap) = ctx.policy_engine.try_snapshot_slot_state(slot) else {
            let err_json = nip46::build_error_response(
                &request_id,
                -4,
                "device low on memory; retry shortly",
            )
            .unwrap_or_default();
            return sign_and_publish(
                tls,
                ctx.secp,
                &signing_secret,
                &conversation_key,
                &ev.pubkey,
                NIP46_KIND,
                ctx.reply_clock
                    .stamp(ev.created_at, received_uptime, crate::uptime_s()),
                err_json,
            );
        };
        Some(snap)
    } else {
        None
    };

    // C4 escalation (schema §1.1): an interactive ask on an escalate-flagged
    // slot parks and notifies the guardian's phone instead of blocking the
    // relay loop on the physical button — the loop must stay live so a fast
    // verdict can complete the request within the client's wait. Non-flagged
    // slots keep today's button behaviour exactly.
    // A pinned method (a bearer-note disclosure or destruction) counts as
    // physical here even where the slot policy lifted its tier, because the
    // handler raises its card regardless. Without that, such a request on an
    // escalate slot fell through to a card on a board nobody is standing at
    // (#160).
    let escalate_slot = ctx
        .policy_engine
        .find_slot_by_pubkey(slot, &ev.pubkey)
        .is_some_and(|s| s.escalate);
    let route = heartwood_common::escalate::route_request(
        tier,
        method_enum.pinned_physical(),
        // A login challenge must be answered at the device, with its code on
        // screen; no guardian verdict may complete it.
        heartwood_common::escalate::device_only_request(method_enum.device_press_only(), login_challenge),
        escalate_slot,
    );
    if matches!(route, heartwood_common::escalate::Route::Refuse) {
        // A scalar hand-off or a wallet pairing: no verdict may complete it,
        // so parking it could only end in a card nobody presses, 30 s of a
        // held relay loop and the same refusal. Say so now instead (#160).
        log::warn!(
            "[relay] {} on an escalate slot: refused, it needs the device",
            request.method
        );
        let response = nip46::build_error_response(
            &request.id,
            -1,
            heartwood_common::escalate::DEVICE_APPROVAL_REQUIRED,
        )
        .unwrap_or_default();
        return sign_and_publish(
            tls,
            ctx.secp,
            &signing_secret,
            &conversation_key,
            &ev.pubkey,
            NIP46_KIND,
            ctx.reply_clock
                .stamp(ev.created_at, received_uptime, crate::uptime_s()),
            response,
        );
    }
    // A verdict answers a pinned note card only with that card's own preview
    // in the notice. A device that cannot build the preview (an unparseable
    // command, a note it no longer holds) keeps the card instead of asking
    // the guardian to approve a method name (#160).
    let park_card = if matches!(route, heartwood_common::escalate::Route::Park)
        && method_enum.verdict_may_answer_card()
    {
        let card = heartwood_common::note_cmd::note_cmd_for_method(&request.method, &request.params)
            .ok()
            .and_then(|cmd| crate::notes::relay_card(&cmd, Some(&*signing_secret)))
            .map(|(heading, detail)| (heading.to_string(), detail.replace('\n', " / ")));
        if card.is_none() {
            log::warn!(
                "[relay] {}: no card preview to show the guardian; keeping the device card",
                request.method
            );
        }
        card
    } else {
        None
    };
    let park_it = matches!(route, heartwood_common::escalate::Route::Park)
        && (park_card.is_some() || !method_enum.verdict_may_answer_card());
    if park_it {
        // The park is dispatched later, out of the verdict, so a session's
        // active identity is resolved into the request NOW: the notice names
        // the identity that context derives, and the completion must act as
        // exactly that one rather than as whatever the session has switched
        // to by then.
        let explicit_context = request.heartwood.is_some();
        let mut request = request;
        if request.heartwood.is_none() {
            request.heartwood = active_context;
        }
        let park = ParkedRequest {
            authority_epoch: ctx.policy_engine.approval_epoch(),
            park_id: ev.id.clone(),
            target_pk: *target_pk,
            client_pubkey,
            client_hex: ev.pubkey.clone(),
            created_at: ev.created_at,
            master_slot: slot,
            method: request.method.clone(),
            event_kind,
            identity: request_identity,
            explicit_context,
            card: park_card,
            parked_at: Instant::now(),
            request,
        };
        park_and_notify(tls, ctx, park);
        return Ok(());
    }

    // C4 petitions (schema §1.2): a strict deny on a petition-flagged slot
    // records the ask and notifies, low priority. The deny below stays
    // enforced — dispatch still answers "unauthorised" as it always did.
    if matches!(tier, heartwood_common::policy::ApprovalTier::Denied)
        && ctx
            .policy_engine
            .find_slot_by_pubkey(slot, &ev.pubkey)
            .is_some_and(|s| s.petition_on_deny)
    {
        petition_and_notify(
            tls,
            ctx,
            slot,
            &ev.pubkey,
            target_pk,
            &request.method,
            event_kind,
            ev.created_at,
        );
    }

    // C5 rail draft: extracted before dispatch consumes the params, emitted
    // after dispatch when the target is a dependant-tagged persona.
    let rail_draft = persona_purpose
        .as_deref()
        .filter(|purpose| heartwood_common::escalate::is_dependant_purpose(purpose))
        .and_then(|_| audit_rail_draft(&request));

    // Breadcrumb the in-flight request so a crash while handling it is
    // attributable on the next boot. Cleared right after the handler returns;
    // it only survives if the chip resets before that (panic/watchdog).
    {
        let mut crumb = format!("relay {}", request.method);
        if matches!(
            nip46::Nip46Method::from_str(&request.method),
            nip46::Nip46Method::SignEvent
        ) {
            if let Some(kind) = nip46::unsigned_event_kind(&request.params) {
                crumb.push_str(&format!(" kind {kind}"));
            }
        }
        // Free heap at request time distinguishes a big-response OOM from a
        // fragmentation crash on a small request — the field diagnostic.
        let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
        crumb.push_str(&format!(" from {} (heap {}k)", &ev.pubkey[..ev.pubkey.len().min(8)], free / 1024));
        crate::crash_crumb::set(&crumb);
    }

    // Dispatch — same handler as the USB path. sign_event is ButtonRequired
    // until the slot is physically button-upgraded; auto-approve covers the
    // safe methods and post-upgrade signing.
    //
    // Deferred, unlike the USB paths: an ask that needs the button comes back
    // here undispatched instead of holding this call — and the whole loop —
    // for the length of a window (#64). The card goes up, the loop carries on,
    // and the request is dispatched by `resolve_button_card` once the hold is
    // in hand.
    //
    // A bundle sees whether a FULL ACCESS card already waits (review round
    // W3, checked inside its validation, review round 2 S3), and one refused
    // for it closes that card.
    let waiting = full_access_waiting(ctx);
    let queue_busy = full_access_queue_busy(ctx);
    // NIP-46 switch_relays is answered here, from this loop's own relay list,
    // which the shared handler never sees: the configured relays for a client
    // with a slot on the addressed identity, "null" for anyone else and on a
    // network-trial boot (nip46::switch_relays_result). A request the gate
    // refused still goes to the handler, which answers "unauthorised" as
    // before; otherwise nothing is skipped but the handler's USB-path answer.
    let (dispatched, raced) = if request.method == "switch_relays"
        && !matches!(tier, heartwood_common::policy::ApprovalTier::Denied)
    {
        let client_has_slot = ctx.policy_engine.find_slot_by_pubkey(slot, &ev.pubkey).is_some();
        let result = nip46::switch_relays_result(
            &ctx.relays,
            client_has_slot,
            ctx.network_trial_id.is_some(),
        );
        (
            crate::nip46_handler::Dispatch::Answered(
                nip46::build_result_response(&request.id, &result).unwrap_or_default(),
            ),
            false,
        )
    } else {
        crate::nip46_handler::with_full_access_waiting(waiting, queue_busy, || {
            crate::nip46_handler::dispatch(
                request,
                None,
                None,
                &signing_secret,
                &label,
                mode,
                slot,
                ctx.secp,
                ctx.display,
                ctx.buttons,
                ctx.policy_engine,
                ctx.identity_caches,
                Some(&client_pubkey),
                ctx.nvs,
                ctx.personas,
                crate::nip46_handler::ApprovalDecision::Deferred,
            )
        })
    };
    if raced {
        refuse_waiting_full_access(ctx);
    }
    let mut response_json = match dispatched {
        crate::nip46_handler::Dispatch::Answered(json) => json,
        crate::nip46_handler::Dispatch::NeedsApproval(ask) => {
            return queue_button_ask(
                tls,
                ctx,
                *ask,
                slot,
                target_pk,
                &client_pubkey,
                &ev.pubkey,
                &conversation_key,
                &signing_secret,
                ev.created_at,
                received_uptime,
                audit,
            );
        }
    };
    if !ctx.policy_engine.persist_slots(ctx.nvs, slot) {
        if let Some(snapshot) = slot_snapshot {
            let rollback_durable = ctx
                .policy_engine
                .restore_slot_state_durably(ctx.nvs, snapshot);
            let error = if rollback_durable {
                log::error!(
                    "[relay] slot authority for NIP-46 request {request_id} was not durable; prior authority restored durably"
                );
                "client policy could not be saved; request was not applied"
            } else {
                log::error!(
                    "[relay] FATAL: slot authority for NIP-46 request {request_id} was not durable and prior authority could not be restored durably"
                );
                "fatal storage error: prior client policy could not be restored; take the device offline for USB recovery"
            };
            response_json = nip46::build_error_response(
                &request_id,
                -4,
                error,
            )
            .unwrap_or_default();
        }
    }
    if let Some(audit) = audit {
        push_sign_audit(ctx, audit, &response_json);
    }

    // C5 device audit rail: policy-decided outcomes on dependant-tagged
    // personas emit the gift-wrapped kind-31000 record the app's Activity
    // page already reads. Best effort — never fails the signing path.
    if let Some(draft) = rail_draft {
        let error = response_error_of(&response_json);
        if let Some(outcome) =
            heartwood_common::escalate::audit_outcome(tier, error.as_deref(), false)
        {
            let target_hex = hex_encode(target_pk);
            if let Err(e) =
                emit_audit_rail(tls, ctx, slot, &target_hex, &draft, outcome, ev.created_at)
            {
                log::warn!("[relay] audit rail: {e}");
            }
        }
    }

    // Persist any identities derived during this request (e.g. via
    // heartwood_derive_persona) to the registry, so they survive reboot and
    // become addressable by their own bunker URI. The dispatch site notices
    // the registry growing and refreshes the live `#p` subscriptions, so the
    // fresh persona is reachable without a reconnect.
    crate::transport::persist_fresh_identities(ctx.nvs, ctx.identity_caches, ctx.personas, slot);

    // Heap guard before the response re-encryption. Publishing re-encrypts the
    // response (NIP-44 pads to the next power of two), base64-encodes it, and
    // builds + signs the envelope — several transient buffers a few times the
    // response size. On a no-PSRAM board with a fragmented heap a large
    // response (e.g. a big nip44_decrypt plaintext, which nostr.com sends after
    // login) would abort the allocator, rebooting the signer. Rather than
    // crash, substitute a small error so the app sees a clean failure and the
    // signer stays up. Verified in the field by the crash breadcrumb naming
    // "relay nip44_decrypt".
    if !response_transportable(response_json.len()) {
        log::warn!(
            "[relay] response for {request_id} ({} B) too large for free heap; returning error instead of risking a crash",
            response_json.len()
        );
        response_json = nip46::build_error_response(
            &request_id,
            -4,
            "response too large for this signer's memory; the request was not completed",
        )
        .unwrap_or_default();
    }

    // The publish (re-encrypt + inline envelope sign) is the other crash-prone
    // step on a fragmented no-PSRAM heap, so keep the breadcrumb set across it.
    // handle_relay_msg clears the breadcrumb once the whole event is processed.
    sign_and_publish(
        tls,
        ctx.secp,
        &signing_secret,
        &conversation_key,
        &ev.pubkey,
        NIP46_KIND,
        ctx.reply_clock
            .stamp(ev.created_at, received_uptime, crate::uptime_s()),
        response_json,
    )
}

/// Relay-management path (kind 24134): authenticate the author against the
/// baked operator key, decrypt, replay-guard, dispatch, then sign + publish.
fn handle_mgmt_event(
    s: &mut RelaySession,
    ev: &SignedEvent,
    ctx: &mut SignCtx,
    master_idx: usize,
    pool: &mut RelayPool,
) -> Result<(), String> {
    // Receipt time on the monotonic counter, so an ack for a command that
    // stopped for the button (or completed a park) is not backdated (#64).
    let received_uptime = crate::uptime_s();
    // SECURITY CRUX: the command runs only if it comes from an operator
    // authorised for THIS identity — either the device-wide operator or the
    // per-identity operator this master was delegated to. NIP-44 (below) already
    // makes forgery impossible (a third party can't encrypt under the
    // master⇄operator conversation key without the operator secret); this author
    // gate is the explicit authority check on top. The rule itself,
    // `mgmt::is_authorised_operator`, is unit-tested on the host.
    let author: [u8; 32] = match hex_decode(&ev.pubkey).ok().and_then(|v| v.try_into().ok()) {
        Some(a) => a,
        None => return Ok(()),
    };
    let device_op = ctx.op_mgmt;
    let identity_op = ctx.masters[master_idx].operator;
    if !mgmt::is_authorised_operator(&author, identity_op.as_ref(), device_op.as_ref()) {
        log::warn!(
            "[relay] mgmt from unauthorised {}…; rejecting",
            &ev.pubkey[..ev.pubkey.len().min(16)]
        );
        return Ok(());
    }
    // Device-level actions (adding identities, delegating operators) stay with
    // the device operator; a delegated per-identity operator is confined to
    // managing the one identity it was granted.
    let is_device_op = device_op == Some(author);
    // The owner retains the legacy device-wide replay boundary. A delegated
    // per-identity operator gets an independent one, so its mutation cannot
    // make an owner's already-fetched challenge stale (or vice versa).
    let challenge_scope = if is_device_op {
        crate::management_challenge::Scope::Device
    } else {
        crate::management_challenge::Scope::Operator(author)
    };

    // Conversation key is master ⇄ the authenticated operator (device or the
    // per-identity delegate), so the response seals back to whoever sent the
    // command. Scope the borrow so `ctx` is free for the mutable dispatch below.
    let conversation_key = {
        let master = &ctx.masters[master_idx];
        match nip44::get_conversation_key(&master.secret, &author) {
            Ok(ck) => ck,
            Err(e) => {
                log::error!("[relay] mgmt conversation key: {e}");
                return Ok(());
            }
        }
    };

    let plaintext = match nip44::decrypt(&conversation_key, &ev.content) {
        Ok(pt) => pt,
        Err(e) => {
            log::warn!("[relay] mgmt NIP-44 decrypt failed: {e}");
            return Ok(());
        }
    };
    let req: serde_json::Value = match serde_json::from_str(&plaintext) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("[relay] mgmt request not JSON: {e}");
            return Ok(());
        }
    };
    // An avatar-carrying request is ~11KB of plaintext; free it before dispatch
    // rather than hold it through the NVS write on an already-tight heap.
    drop(plaintext);
    let id = req
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let method = req
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // The same encrypted management event may be delivered by both the
    // configured primary and an unrelated client-pinned relay. A pinned copy
    // must not enter the replay seen-set first and poison the later valid
    // primary delivery. Silently pre-gate it (and any non-candidate source)
    // before remembering the inner request id.
    if method == "commit_network_config" {
        if s.pinned {
            log::warn!(
                "[relay] ignoring network commit delivered by pinned relay {}",
                s.url
            );
            return Ok(());
        }
        if let Some(trial) = crate::net_config_store::read_trial(ctx.nvs) {
            if trial.phase == NetworkTrialPhase::Staged
                || (trial.phase == NetworkTrialPhase::Trying && trial.attempts == 0)
            {
                log::warn!("[relay] ignoring network commit before candidate boot");
                return Ok(());
            }
            if !network_commit_source_allowed(false, &s.url, &trial.candidate.relays) {
                log::warn!(
                    "[relay] ignoring network commit from non-candidate relay {}",
                    s.url
                );
                return Ok(());
            }
        }
    }

    // Duplicate-delivery guard. The id checked here is the *inner* request id —
    // it lives inside the NIP-44 ciphertext, so it cannot be forged or altered
    // without the operator secret. The persisted set is deliberately bounded;
    // the one-time mutation challenge below is the durable replay boundary once
    // an old id has been evicted. No wall-clock is needed.
    match mgmt::classify_replay(&id, &ctx.seen) {
        mgmt::Replay::Fresh => {}
        mgmt::Replay::Empty => {
            log::warn!("[relay] mgmt request with empty id; ignoring");
            return Ok(());
        }
        mgmt::Replay::Seen => {
            log::warn!("[relay] mgmt replay (id {id}); ignoring");
            return Ok(());
        }
    }
    mgmt::remember(&id, &mut ctx.seen, SEEN_MAX);
    log::info!("[relay] mgmt request: method={method} id={id} (operator authenticated)");

    // Breadcrumb the management op so a crash while handling it (e.g. an
    // identity-card render) is attributable on the next boot, not just the
    // NIP-46 signing path. Cleared after dispatch returns.
    crate::crash_crumb::set(&format!("relay mgmt {method}"));

    let dispatch_result = (|| {
        if mgmt::requires_mutation_challenge(&method) {
            let current = crate::management_challenge::current_scoped(
                ctx.nvs,
                challenge_scope,
                crate::management_challenge::EntropySource::RadioActive,
            )
            .map_err(|e| {
                log::error!("[relay] {e}");
                "management challenge unavailable; mutation was not applied".to_string()
            })?;
            let current_hex = hex_encode(&current);
            let supplied = req.get("mutation_challenge").and_then(|value| value.as_str());
            match mgmt::classify_mutation_challenge(&method, supplied, &current_hex) {
                mgmt::MutationChallenge::Current => {
                    crate::management_challenge::rotate_scoped(
                        ctx.nvs,
                        challenge_scope,
                        &current,
                        crate::management_challenge::EntropySource::RadioActive,
                    )
                    .map_err(|e| {
                        log::error!("[relay] {e}");
                        "management challenge could not be rotated; mutation was not applied"
                            .to_string()
                    })?;
                }
                mgmt::MutationChallenge::Missing => {
                    return Err("replay_safe_mutation_required: request get_management_challenge before changing the device".into());
                }
                mgmt::MutationChallenge::Malformed => {
                    return Err("invalid_management_challenge: expected 64 hex characters".into());
                }
                mgmt::MutationChallenge::Stale => {
                    return Err("stale_management_challenge: another manager changed the device; refresh state and retry".into());
                }
                mgmt::MutationChallenge::NotRequired => unreachable!(),
            }
        }
        // Adding an unlock phone waits on the button as a card, and the card
        // answers when it resolves (resolve_phone_enrol_card). The challenge
        // above is already spent, so this request can never raise a second.
        if method == heartwood_common::phone_unlock::ENROL_METHOD {
            return queue_phone_enrol(
                ctx,
                &req,
                &id,
                master_idx,
                &author,
                is_device_op,
                ev.created_at,
                received_uptime,
            )
            .map(|()| None);
        }
        // `list_clients` is serialised straight into one buffer of its exact
        // size rather than built as a `Value` tree and wrapped again: on the
        // no-PSRAM T-Display that tree was many times the reply, and a board
        // reset under this method's breadcrumb. `params.from` asks for one
        // page instead (`mgmt::list_clients_request`); either way the list is
        // the routed master's own table, behind the same operator gate.
        if method == "list_clients" {
            let master_slot = ctx.masters[master_idx].slot;
            let request = mgmt::list_clients_request(req.get("params")).map_err(str::to_string)?;
            return encode_list_clients(&id, ctx.policy_engine.list_slots(master_slot), request)
                .map(|reply| Some(MgmtReply::Encoded(reply)));
        }
        dispatch_mgmt(
            &method,
            &req,
            s,
            ctx,
            master_idx,
            pool,
            is_device_op,
            challenge_scope,
        )
        .map(|result| Some(MgmtReply::Value(result)))
    })();
    // The breadcrumb stays set across the response publish below too;
    // handle_relay_msg clears it once the whole event is processed.

    // Whether the method returned a result: a mutation that did has been
    // applied, which the low-memory error below must not deny.
    let succeeded = dispatch_result.is_ok();
    let response_json = match dispatch_result {
        // Held on a card: nothing is owed until it resolves.
        Ok(None) => return Ok(()),
        Ok(Some(MgmtReply::Value(result))) => {
            serde_json::json!({ "id": id, "result": result }).to_string()
        }
        Ok(Some(MgmtReply::Encoded(reply))) => reply,
        Err(e) => serde_json::json!({ "id": id, "error": e }).to_string(),
    };

    // Heap guard on the management publish, mirroring the NIP-46 sign path
    // above. Publishing re-encrypts, pads, base64-encodes and signs the response
    // — several transient buffers a few times its size — and on a fragmented
    // no-PSRAM heap a large one aborts the allocator and reboots the signer.
    // get_status is the offender: polled every few seconds, it carries the whole
    // audit ring plus relay lists (field-observed crash breadcrumb: "relay mgmt
    // get_status"). Rather than crash, degrade. For get_status, resend the vital
    // status without the heavy arrays, so the crash telemetry itself still
    // reaches the manager; for any other method, a clean error that says
    // whether a mutation was applied (`mgmt::low_memory_reply`).
    let response_json = if response_transportable(response_json.len()) {
        response_json
    } else if method == "get_status" {
        log::warn!(
            "[relay] get_status response ({} B) too large for free heap; sending minimal status",
            response_json.len()
        );
        minimal_status_json(&id, ctx, master_idx, is_device_op)
    } else {
        log::warn!(
            "[relay] mgmt {method} response ({} B) too large for free heap; returning error instead of risking a crash",
            response_json.len()
        );
        serde_json::json!({
            "id": id,
            "error": mgmt::low_memory_reply(&method, succeeded),
        })
        .to_string()
    };

    let stamped = ctx
        .reply_clock
        .stamp(ev.created_at, received_uptime, crate::uptime_s());
    let master = &ctx.masters[master_idx];
    sign_and_publish(
        &mut s.tls,
        ctx.secp,
        &master.secret,
        &conversation_key,
        &ev.pubkey,
        MGMT_KIND,
        stamped,
        response_json,
    )
}

/// What a management method answered: a `Value` the caller wraps with the
/// request id, or a reply already serialised whole (`list_clients`).
enum MgmtReply {
    Value(serde_json::Value),
    Encoded(String),
}

/// `list_clients` through `mgmt::encode_list_clients_reply`, its failures
/// turned into replies a manager already understands. The caller's
/// `response_transportable` guard still runs on the finished reply.
fn encode_list_clients(
    id: &str,
    slots: &[heartwood_common::policy::ConnectSlot],
    request: mgmt::ListClientsRequest,
) -> Result<String, String> {
    use heartwood_common::mgmt::{
        encode_list_clients_page, encode_list_clients_reply, ListClientsEncodeError, ListClientsRequest,
    };
    let encoded = match request {
        ListClientsRequest::Whole => encode_list_clients_reply(id, slots),
        ListClientsRequest::Page { from } => encode_list_clients_page(id, slots, from),
    };
    encoded.map_err(|e| match e {
        ListClientsEncodeError::TooLarge(n) => {
            log::warn!("[relay] list_clients reply would be at least {n} B, over the NIP-44 limit");
            format!(
                "client list too large for one reply (at least {n} bytes; the limit is {})",
                mgmt::NIP44_MAX_PLAINTEXT
            )
        }
        ListClientsEncodeError::OutOfMemory(n) => {
            log::warn!("[relay] list_clients: no {n} B block free; returning the low-memory error");
            mgmt::LOW_MEMORY_UNCHANGED.to_string()
        }
        ListClientsEncodeError::Encode => "list_clients reply could not be encoded".to_string(),
    })
}

/// The identity a pairing mint is addressed to (D2 persona-addressed
/// pairing). Resolved from an optional `params.identity`; absent means the
/// master, exactly the pre-D2 behaviour.
enum AddressedIdentity {
    Master,
    Persona {
        hex: String,
        purpose: String,
        index: u32,
    },
}

/// Resolve an optional `params.identity` (x-only hex) against the identities
/// THIS master serves — itself or one of its registry personas. An operator
/// can therefore never mint a URI pointing at a key the signer will not
/// answer for, and a persona of a *different* master is rejected rather than
/// silently cross-wired.
fn identity_param(
    req: &serde_json::Value,
    masters: &[crate::masters::LoadedMaster],
    personas: &[crate::personas::LoadedPersona],
    master_idx: usize,
) -> Result<AddressedIdentity, String> {
    let raw = match req.pointer("/params/identity").and_then(|v| v.as_str()) {
        None => return Ok(AddressedIdentity::Master),
        Some(s) => s,
    };
    let bytes: [u8; 32] = hex_decode(raw)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("identity must be 32-byte hex")?;
    let master = &masters[master_idx];
    if bytes == master.pubkey {
        return Ok(AddressedIdentity::Master);
    }
    match crate::personas::find_by_pubkey(personas, &bytes) {
        Some(pidx) if personas[pidx].master_slot == master.slot => {
            let p = &personas[pidx];
            Ok(AddressedIdentity::Persona {
                hex: hex_encode(&bytes),
                purpose: p.purpose.clone(),
                index: p.index,
            })
        }
        _ => Err("identity not served by this master".into()),
    }
}

/// Parse the v2 exact-policy envelope strictly. The versioned method name is
/// intentional: old firmware rejects it before mutation instead of silently
/// ignoring fields it does not understand and creating a broad signing slot.
fn exact_policy_from_request(req: &serde_json::Value) -> Result<ExactSlotPolicy, String> {
    let raw_methods = req
        .pointer("/params/policy/allowed_methods")
        .and_then(|value| value.as_array())
        .ok_or("v2 policy requires params.policy.allowed_methods")?;
    let mut methods = Vec::with_capacity(raw_methods.len());
    for value in raw_methods {
        methods.push(
            value
                .as_str()
                .ok_or("v2 policy allowed_methods must contain only strings")?
                .to_string(),
        );
    }

    let raw_kinds = req
        .pointer("/params/policy/allowed_kinds")
        .and_then(|value| value.as_array())
        .ok_or("v2 policy requires params.policy.allowed_kinds")?;
    let mut kinds = Vec::with_capacity(raw_kinds.len());
    for value in raw_kinds {
        kinds.push(
            value
                .as_u64()
                .ok_or("v2 policy allowed_kinds must contain only unsigned integers")?,
        );
    }

    let auto_approve = req
        .pointer("/params/policy/auto_approve")
        .and_then(|value| value.as_bool())
        .ok_or("v2 policy requires params.policy.auto_approve")?;

    let mut policy =
        validate_exact_slot_policy(methods, kinds, auto_approve).map_err(str::to_string)?;

    // Family-bunker C3 additive flags (escalation schema §1.5/§2.1):
    // optional, default false/absent — older operators that never send them
    // are byte-for-byte unaffected.
    policy.escalate = req
        .pointer("/params/policy/escalate")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.petition_on_deny = req
        .pointer("/params/policy/petition_on_deny")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.audit_child_wrap = req
        .pointer("/params/policy/audit_child_wrap")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.guardian_notice_wrap = req
        .pointer("/params/policy/guardian_notice_wrap")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    policy.bound_identity = req
        .pointer("/params/policy/bound_identity")
        .and_then(|value| value.as_str())
        .filter(|s| is_hex64(s))
        .map(|s| s.to_ascii_lowercase());
    Ok(policy)
}

/// Make a slot-authority mutation durable before its management response may
/// report success. The complete per-master snapshot closes partial rollback
/// gaps (including client keys moved out of another slot by uniqueness rules).
fn persist_slot_mutation_or_rollback(
    ctx: &mut SignCtx,
    master_slot: u8,
    snapshot: crate::policy::SlotStateSnapshot,
    action: &str,
) -> Result<(), String> {
    let persisted = ctx.policy_engine.try_persist_slots(ctx.nvs, master_slot);
    finish_slot_mutation(ctx, persisted, snapshot, action)
}

/// Save a mutation that only removes authority (a revoked pairing, client
/// key or identity grant, or narrowed permissions). Never rolled back on
/// failure, since that would re-authorise the revoked party; the error says
/// what a restart would find (`PolicyEngine::persist_revocation`).
fn persist_revocation(ctx: &mut SignCtx, master_slot: u8, action: &str) -> Result<(), String> {
    let outcome = ctx.policy_engine.persist_revocation(ctx.nvs, master_slot);
    if outcome != crate::policy::RevocationSave::Saved {
        log::error!("[relay] {action} not fully saved: {outcome:?}");
    }
    outcome.describe(action)
}

/// The management error for a slot index the master does not have. One copy
/// of the format for every method that takes a slot.
#[inline(never)]
fn no_such_slot(slot_index: u8) -> String {
    format!("no such slot: {slot_index}")
}

/// `revoke_client` for a pairing RAM no longer has. If flash still has it, an
/// earlier revocation's save failed (`RevocationSave::OnlyUntilRestart`), and
/// repeating the revocation saves it now. The credential is checked against
/// the stored copy, so a stale screen cannot confirm some other pairing's
/// revocation. Otherwise "no such slot", as before. Kept out of
/// `dispatch_mgmt`, which is already as large as the Xtensa debug build copes
/// with.
#[inline(never)]
fn save_unsaved_client_revocation(
    ctx: &mut SignCtx,
    req: &serde_json::Value,
    master_slot: u8,
    slot_index: u8,
    is_device_op: bool,
) -> Result<serde_json::Value, String> {
    let stored = ctx
        .policy_engine
        .unsaved_slot_revocation(ctx.nvs, master_slot, slot_index)
        .ok_or_else(|| no_such_slot(slot_index))?;
    let secret_fingerprint = require_expected_slot_fingerprint(req, &stored)?;
    ctx.policy_engine.mark_slots_unsaved();
    let saved = persist_revocation(ctx, master_slot, "client revocation");
    // The old table, slot secret included, is left as erased entries by the
    // rewrite; zero them whatever the save did.
    let scrub = crate::nvs_scrub::run("pairing revoke");
    saved?;
    log::info!("[relay] mgmt: saved the earlier revocation of client slot {slot_index} (operator)");
    Ok(client_revoked_reply(slot_index, secret_fingerprint, is_device_op, &scrub))
}

/// `revoke_client`'s reply, live or saving an earlier revocation.
#[inline(never)]
fn client_revoked_reply(
    slot_index: u8,
    secret_fingerprint: String,
    is_device_op: bool,
    scrub: &heartwood_common::nvs_scrub::ScrubReport,
) -> serde_json::Value {
    let mut reply = serde_json::json!({
        "slot_index": slot_index,
        "secret_fingerprint": secret_fingerprint,
        "revoked": true,
    });
    // The scrub covers the whole partition, every identity's entries
    // included, so only the device operator is told.
    if is_device_op {
        reply["scrub"] = scrub.to_json();
    }
    reply
}

/// `remove_authorized_pubkey` for a key the pairing no longer has in RAM. If
/// the stored copy of the same pairing still has it, an earlier removal's
/// save failed, and repeating the removal saves it now; otherwise
/// `authorized_pubkey_not_found`, as before.
#[inline(never)]
fn save_unsaved_key_removal(
    ctx: &mut SignCtx,
    master_slot: u8,
    slot_index: u8,
    pubkey: &str,
    secret_fingerprint: String,
) -> Result<serde_json::Value, String> {
    if !ctx.policy_engine.unsaved_key_removal(ctx.nvs, master_slot, slot_index, pubkey) {
        return Err("authorized_pubkey_not_found".into());
    }
    ctx.policy_engine.mark_slots_unsaved();
    let saved = persist_revocation(ctx, master_slot, "authorised client-key removal");
    let _ = crate::nvs_scrub::run("authorised key removal");
    saved?;
    Ok(key_removed_reply(slot_index, pubkey, secret_fingerprint))
}

/// `remove_authorized_pubkey`'s reply, live or saving an earlier removal.
#[inline(never)]
fn key_removed_reply(slot_index: u8, pubkey: &str, secret_fingerprint: String) -> serde_json::Value {
    serde_json::json!({
        "slot_index": slot_index,
        "pubkey": pubkey,
        "secret_fingerprint": secret_fingerprint,
        "removed": true,
    })
}

/// The reply when a nostrconnect pairing's save failed and was rolled back.
#[inline(never)]
fn nostrconnect_not_applied(why: crate::policy::SlotSaveError) -> String {
    if why == crate::policy::SlotSaveError::NoRoom {
        format!("{}; pairing was not applied", crate::policy::PAIRING_STORAGE_FULL)
    } else {
        "could not persist nostrconnect policy; pairing was not applied".into()
    }
}

fn finish_slot_mutation(
    ctx: &mut SignCtx,
    persisted: Result<(), crate::policy::SlotSaveError>,
    snapshot: crate::policy::SlotStateSnapshot,
    action: &str,
) -> Result<(), String> {
    let Err(why) = persisted else {
        return Ok(());
    };
    let master_slot = snapshot.master_slot();
    let restored = ctx.policy_engine.restore_slot_state_durably(ctx.nvs, snapshot);
    let advice = if ctx.policy_engine.restart_needed(master_slot) {
        format!("; {}", crate::policy::RESTART_ADVICE)
    } else {
        String::new()
    };
    if restored && why == crate::policy::SlotSaveError::NoRoom {
        // The growth gate refused before anything was written: say so, so a
        // client can tell "free some room" from a fault.
        log::warn!("[relay] {action} refused: not enough NVS room for another pairing");
        Err(format!("{}; {action} was not applied{advice}", crate::policy::PAIRING_STORAGE_FULL))
    } else if restored {
        log::error!("[relay] {action} was not durable; prior slot authority restored durably");
        Err(format!("could not persist {action}; request was not applied{advice}"))
    } else {
        log::error!(
            "[relay] FATAL: {action} failed and prior slot authority could not be restored durably"
        );
        Err(format!(
            "fatal storage error: could not restore prior client policy after {action}; take the device offline for USB recovery{advice}"
        ))
    }
}

/// Bind a numeric-slot management action to the credential the operator last
/// observed. Slot indices are reused after revocation, so the index alone is
/// not a stable identity: a delayed/stale UI action could otherwise target a
/// newly-created client that inherited the same index.
fn require_expected_slot_fingerprint(
    req: &serde_json::Value,
    slot: &heartwood_common::policy::ConnectSlot,
) -> Result<String, String> {
    let actual = mgmt::secret_fingerprint(&slot.secret);
    match mgmt::classify_credential_fingerprint(
        req.pointer("/params/expected_secret_fingerprint")
            .and_then(|value| value.as_str()),
        &actual,
    ) {
        mgmt::CredentialFingerprintMatch::Match => Ok(actual),
        mgmt::CredentialFingerprintMatch::Missing => {
            Err("expected_secret_fingerprint is required".into())
        }
        mgmt::CredentialFingerprintMatch::Malformed => Err(
            "invalid expected_secret_fingerprint: expected 64 lowercase hex characters".into(),
        ),
        mgmt::CredentialFingerprintMatch::Mismatch => {
            Err("stale_client_slot: slot credential changed; refresh clients and try again".into())
        }
    }
}

/// Execute one authenticated management method. Maps onto the same
/// connslot/policy operations as the USB path. `create_client` mirrors
/// `CONNSLOT_CREATE`; `list_identities` enumerates the served identities
/// (master + personas) with their bunker URIs for discovery; trust-root/seed
/// changes are deliberately NOT exposed.
fn dispatch_mgmt(
    method: &str,
    req: &serde_json::Value,
    // The session the command arrived on — `nostrconnect` publishes the connect
    // ACK on it when the client's relay is already served.
    s: &mut RelaySession,
    ctx: &mut SignCtx,
    master_idx: usize,
    // The other live sessions + pinned bookkeeping, for nostrconnect dial-out.
    pool: &mut RelayPool,
    // True when the authenticated author is the device-wide operator (not a
    // per-identity delegate). Gates identity-adding and delegation methods.
    is_device_op: bool,
    // The challenge scope was selected from the already-authenticated author
    // before decryption/dispatch; do not derive it from untrusted request data.
    challenge_scope: crate::management_challenge::Scope,
) -> Result<serde_json::Value, String> {
    // Extract owned master facts before borrowing policy_engine mutably.
    let master_slot = ctx.masters[master_idx].slot;
    let master_hex = hex_encode(&ctx.masters[master_idx].pubkey);

    match method {
        "get_management_challenge" => {
            let challenge = crate::management_challenge::current_scoped(
                ctx.nvs,
                challenge_scope,
                crate::management_challenge::EntropySource::RadioActive,
            )
            .map_err(|e| {
                log::error!("[relay] {e}");
                "management challenge unavailable".to_string()
            })?;
            Ok(serde_json::json!({
                "version": 1,
                "challenge": hex_encode(&challenge),
            }))
        }

        "get_network_config" => {
            if !is_device_op {
                return Err("reading the device network configuration is a device-level operation and requires the device operator".into());
            }
            // Capture the atomic marker before best-effort cleanup. Once this
            // exists, B and a committed outcome are authoritative even when
            // active/terminal NVS writes are temporarily unavailable.
            let committed_marker = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed);
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
            let persisted_terminal = crate::net_config_store::read_terminal(ctx.nvs);
            let terminal = match committed_marker.as_ref() {
                Some(marker) => persisted_terminal
                    .filter(|last| {
                        last.transaction_id == marker.transaction_id
                            && last.revision == marker.accepted_revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                    })
                    .or_else(|| {
                        Some(heartwood_common::net_config::NetworkTerminalRecord {
                            version: 1,
                            transaction_id: marker.transaction_id.clone(),
                            revision: marker.accepted_revision,
                            outcome:
                                heartwood_common::net_config::NetworkTerminalOutcome::Committed,
                        })
                    }),
                None => persisted_terminal,
            };
            if terminal.as_ref().map(|last| {
                last.outcome == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                    && ctx.network_trial_id.as_deref() == Some(last.transaction_id.as_str())
            }) == Some(true)
            {
                ctx.network_trial_id = None;
                ctx.network_trial_deadline = None;
            }
            let active = committed_marker
                .as_ref()
                .map(|trial| trial.candidate.clone())
                .or_else(|| {
                    crate::net_config_store::read_net_config(ctx.nvs).and_then(|raw| {
                        heartwood_common::net_config::parse_net_config(&raw).ok()
                    })
                })
                .ok_or("active network config unavailable")?;
            let active_json = serde_json::json!({
                "mode": active.mode,
                "ssid": active.ssid,
                "relays": active.relays,
                "password_set": !active.password.is_empty(),
                "networks": crate::net_config_store::redacted_networks(&active),
            });
            let terminal_transaction = terminal
                .as_ref()
                .map(|last| (last.transaction_id.as_str(), last.revision));
            let trial_json = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| {
                    trial.phase != NetworkTrialPhase::Committed
                        && terminal_transaction
                            != Some((trial.transaction_id.as_str(), trial.accepted_revision))
                })
                .map(|trial| {
                    serde_json::json!({
                        "transaction_id": trial.transaction_id,
                        "revision": trial.accepted_revision,
                        "phase": trial.phase,
                        "mode": trial.candidate.mode,
                        "ssid": trial.candidate.ssid,
                        "relays": trial.candidate.relays,
                        "password_set": !trial.candidate.password.is_empty(),
                        "networks": crate::net_config_store::redacted_networks(&trial.candidate),
                        "attempted": trial.attempts > 0,
                    })
                });
            let last_result = terminal.map(|last| {
                serde_json::json!({
                    "transaction_id": last.transaction_id,
                    "revision": last.revision,
                    "outcome": last.outcome,
                })
            });
            let revision = crate::net_config_store::reconcile_network_revision(ctx.nvs);
            Ok(serde_json::json!({
                "revision": revision,
                "active": active_json,
                "trial": trial_json,
                "last_result": last_result,
                // The network the station joined, as a position in `active`
                // (see NetworkRuntimeStatus::wifi_index). Only this field of
                // the runtime: the rest are cable diagnostics.
                "wifi_index": ctx.network_runtime.wifi_index,
            }))
        }

        "stage_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            let params: StageNetworkConfigParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("stage_network_config requires params")?,
            )
            .map_err(|e| format!("invalid stage_network_config params: {e}"))?;
            let committed_marker = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed);
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
            let active = committed_marker
                .map(|trial| trial.candidate)
                .or_else(|| {
                    crate::net_config_store::read_net_config(ctx.nvs).and_then(|raw| {
                        heartwood_common::net_config::parse_net_config(&raw).ok()
                    })
                })
                .ok_or("active network config unavailable")?;
            let candidate =
                apply_remote_net_config_patch(&active, &params.patch).map_err(str::to_string)?;
            let revision = crate::net_config_store::stage_trial(
                ctx.nvs,
                params.base_revision,
                &params.transaction_id,
                &candidate,
            )?;
            log::info!(
                "[relay] staged network trial {} at revision {}",
                params.transaction_id,
                revision
            );
            show_network_feedback(
                ctx,
                NetworkDisplayState::Saving,
                true,
                Some(Duration::from_secs(2)),
            );
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": revision,
                "phase": "staged",
                "staged": true,
            }))
        }

        "activate_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            if !network_activation_source_allowed(s.recv_timeout_on) {
                return Err(
                    "activate_network_config requires a relay session with bounded reads".into(),
                );
            }
            match masters::pin_unlock_required_after_reboot(ctx.nvs, ctx.masters) {
                Ok(false) => {}
                Ok(true) => {
                    return Err(
                        "activate_network_config unavailable: reboot requires local PIN unlock"
                            .into(),
                    );
                }
                Err(_) => {
                    return Err(
                        "activate_network_config unavailable: could not verify PIN reboot safety"
                            .into(),
                    );
                }
            }
            let params: NetworkConfigTransactionParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("activate_network_config requires params")?,
            )
            .map_err(|e| format!("invalid activate_network_config params: {e}"))?;
            crate::net_config_store::activate_trial(
                ctx.nvs,
                &params.transaction_id,
                params.revision,
            )?;
            let trial = crate::net_config_store::read_trial(ctx.nvs)
                .ok_or("network trial disappeared after activation")?;
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            log::info!(
                "[relay] activated network trial {} at revision {}; restart scheduled",
                params.transaction_id,
                trial.accepted_revision
            );
            show_network_feedback(ctx, NetworkDisplayState::JoiningWifi, true, None);
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": trial.accepted_revision,
                "phase": "trying",
                "rebooting": true,
            }))
        }

        "commit_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            let params: NetworkConfigTransactionParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("commit_network_config requires params")?,
            )
            .map_err(|e| format!("invalid commit_network_config params: {e}"))?;
            if let Some(marker) = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed)
            {
                if marker.transaction_id != params.transaction_id {
                    return Err("network transaction id mismatch".into());
                }
                if marker.accepted_revision != params.revision {
                    return Err("network transaction revision mismatch".into());
                }
                let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
                ctx.network_trial_id = None;
                ctx.network_trial_deadline = None;
                show_network_feedback(
                    ctx,
                    NetworkDisplayState::Online,
                    true,
                    Some(Duration::from_secs(2)),
                );
                return Ok(serde_json::json!({
                    "transaction_id": params.transaction_id,
                    "revision": params.revision,
                    "phase": "committed",
                    "committed": true,
                }));
            }
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs)?;
            let trial = match crate::net_config_store::read_trial(ctx.nvs) {
                Some(trial) => trial,
                None => {
                    if let Some(last) = crate::net_config_store::read_terminal(ctx.nvs) {
                        if last.transaction_id == params.transaction_id
                            && last.revision == params.revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                        {
                            ctx.network_trial_id = None;
                            ctx.network_trial_deadline = None;
                            show_network_feedback(
                                ctx,
                                NetworkDisplayState::Online,
                                true,
                                Some(Duration::from_secs(2)),
                            );
                            return Ok(serde_json::json!({
                                "transaction_id": params.transaction_id,
                                "revision": params.revision,
                                "phase": "committed",
                                "committed": true,
                            }));
                        }
                    }
                    return Err("no network trial pending".into());
                }
            };
            if trial.transaction_id != params.transaction_id {
                return Err("network transaction id mismatch".into());
            }
            if trial.accepted_revision != params.revision {
                return Err("network transaction revision mismatch".into());
            }
            if ctx.network_trial_id.as_deref() != Some(params.transaction_id.as_str())
                || trial.phase != NetworkTrialPhase::Trying
                || trial.attempts != 1
            {
                return Err("network trial is not active on this boot".into());
            }
            if !network_commit_source_allowed(s.pinned, &s.url, &trial.candidate.relays) {
                return Err("network commit must arrive through a candidate primary relay".into());
            }
            let revision = trial.accepted_revision;
            crate::net_config_store::commit_trial(
                ctx.nvs,
                &params.transaction_id,
                params.revision,
            )?;
            ctx.network_trial_id = None;
            ctx.network_trial_deadline = None;
            log::info!(
                "[relay] committed network trial {} at revision {}",
                params.transaction_id,
                revision
            );
            show_network_feedback(
                ctx,
                NetworkDisplayState::Online,
                true,
                Some(Duration::from_secs(2)),
            );
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": revision,
                "phase": "committed",
                "committed": true,
            }))
        }

        "abort_network_config" => {
            if !is_device_op {
                return Err("network configuration is a device-level operation and requires the device operator".into());
            }
            let params: NetworkConfigTransactionParams = serde_json::from_value(
                req.get("params")
                    .cloned()
                    .ok_or("abort_network_config requires params")?,
            )
            .map_err(|e| format!("invalid abort_network_config params: {e}"))?;
            if let Some(marker) = crate::net_config_store::read_trial(ctx.nvs)
                .filter(|trial| trial.phase == NetworkTrialPhase::Committed)
            {
                if marker.transaction_id != params.transaction_id {
                    return Err("network transaction id mismatch".into());
                }
                if marker.accepted_revision != params.revision {
                    return Err("network transaction revision mismatch".into());
                }
                let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs);
                ctx.network_trial_id = None;
                ctx.network_trial_deadline = None;
                return Err("network transaction is already committed".into());
            }
            let _ = crate::net_config_store::reconcile_terminal_state(ctx.nvs)?;
            let trial = match crate::net_config_store::read_trial(ctx.nvs) {
                Some(trial) => trial,
                None => {
                    if let Some(last) = crate::net_config_store::read_terminal(ctx.nvs) {
                        if last.transaction_id == params.transaction_id
                            && last.revision == params.revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Aborted
                        {
                            show_network_feedback(
                                ctx,
                                NetworkDisplayState::Cancelled,
                                true,
                                Some(Duration::from_secs(2)),
                            );
                            return Ok(serde_json::json!({
                                "transaction_id": params.transaction_id,
                                "revision": params.revision,
                                "phase": "aborted",
                                "aborted": true,
                                "rebooting": false,
                            }));
                        }
                        if last.transaction_id == params.transaction_id
                            && last.revision == params.revision
                            && last.outcome
                                == heartwood_common::net_config::NetworkTerminalOutcome::Committed
                        {
                            ctx.network_trial_id = None;
                            ctx.network_trial_deadline = None;
                            return Err("network transaction is already committed".into());
                        }
                    }
                    return Err("no network trial pending".into());
                }
            };
            if trial.transaction_id != params.transaction_id {
                return Err("network transaction id mismatch".into());
            }
            if trial.accepted_revision != params.revision {
                return Err("network transaction revision mismatch".into());
            }
            let revision = trial.accepted_revision;
            let live_candidate =
                ctx.network_trial_id.as_deref() == Some(params.transaction_id.as_str());
            crate::net_config_store::abort_trial(ctx.nvs, &params.transaction_id, params.revision)?;
            ctx.network_trial_id = None;
            ctx.network_trial_deadline = None;
            // Cancels a not-yet-fired activation restart. Only a device
            // currently running B needs to reboot back to A after abort.
            ctx.network_restart_at = live_candidate.then(|| Instant::now() + NETWORK_RESTART_DELAY);
            log::info!(
                "[relay] aborted network trial {} at revision {}",
                params.transaction_id,
                revision
            );
            show_network_feedback(
                ctx,
                if live_candidate {
                    NetworkDisplayState::RollingBack
                } else {
                    NetworkDisplayState::Cancelled
                },
                true,
                (!live_candidate).then_some(Duration::from_secs(2)),
            );
            Ok(serde_json::json!({
                "transaction_id": params.transaction_id,
                "revision": revision,
                "phase": "aborted",
                "aborted": true,
                "rebooting": live_candidate,
            }))
        }

        // Derive a named child identity from the ADDRESSED master's tree root
        // and store it as a new master. No key material crosses the wire — the
        // device already holds the root, the operator only names the branch —
        // so this is safe over WiFi where key IMPORT (provision) is not.
        // Mutation-challenge protected like every other mutation. A successful
        // store schedules the standard deferred restart so the relay
        // re-subscribes with the fresh master set after the response publishes.
        "derive_identity" => {
            if !is_device_op {
                return Err("derive_identity adds an identity and requires the device operator".into());
            }
            let name = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .ok_or("derive_identity requires params.name")?;
            heartwood_common::validate::validate_raw_derive_purpose(name)?;

            let parent = &ctx.masters[master_idx];
            if parent.locked {
                return Err("parent identity is PIN-locked".into());
            }
            let (child_secret, child_pubkey) =
                crate::nip46_handler::derive_identity(&parent.secret, parent.mode, name, 0)?;

            // Idempotent: the same name from the same root is the same key.
            if let Some(existing) = ctx.masters.iter().find(|m| m.pubkey == child_pubkey) {
                log::info!("[relay] mgmt: derive_identity '{name}' already in slot {}", existing.slot);
                return Ok(serde_json::json!({
                    "slot": existing.slot,
                    "label": existing.label,
                    "npub_hex": hex_encode(&existing.pubkey),
                    "parent_slot": master_slot,
                    "purpose": name,
                    "existing": true,
                }));
            }

            let stored = crate::provision::store_master(
                ctx.nvs,
                *child_secret,
                name.to_string(),
                heartwood_common::types::MasterMode::Bunker,
                ctx.secp,
            )?;
            log::info!(
                "[relay] mgmt: derived identity '{name}' from slot {master_slot} into slot {}",
                stored.slot
            );
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            Ok(serde_json::json!({
                "slot": stored.slot,
                "label": stored.label,
                "npub_hex": hex_encode(&stored.pubkey),
                "parent_slot": master_slot,
                "purpose": name,
                "existing": false,
                "note": "signer restarts shortly to serve the new identity",
            }))
        }

        // Provision a new master over the relay: the counterpart of the USB
        // PROVISION frame for operators managing a shelf signer remotely. The
        // secret arrives inside the NIP-44 envelope encrypted end-to-end under
        // the operator⇄master conversation key — the relay and every network
        // hop carry only ciphertext. Mutation-challenge protected; idempotent
        // by pubkey; a successful store schedules the deferred restart so the
        // relay re-subscribes with the fresh master set.
        "provision_identity" => {
            if !is_device_op {
                return Err("provision_identity adds an identity and requires the device operator".into());
            }
            let mode_byte = req
                .pointer("/params/mode")
                .and_then(|v| v.as_u64())
                .ok_or("provision_identity requires params.mode (0 bunker, 1 tree-mnemonic, 2 tree-nsec)")? as u8;
            let mode = heartwood_common::types::MasterMode::from_u8(mode_byte)
                .ok_or("unknown provision mode byte")?;
            let label = req
                .pointer("/params/label")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .ok_or("provision_identity requires params.label")?
                .to_string();
            let secret_hex = req
                .pointer("/params/secret_hex")
                .and_then(|v| v.as_str())
                .ok_or("provision_identity requires params.secret_hex")?;
            let mut secret: [u8; 32] = hex_decode(secret_hex)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("secret_hex must be 64 hex characters")?;

            let keypair = secp256k1::Keypair::from_seckey_slice(ctx.secp, &secret)
                .map_err(|_| "invalid secret key".to_string())?;
            let (xonly, _) = keypair.x_only_public_key();
            let pubkey = xonly.serialize();

            if let Some(existing) = ctx.masters.iter().find(|m| m.pubkey == pubkey) {
                secret.iter_mut().for_each(|b| *b = 0);
                log::info!("[relay] mgmt: provision_identity already in slot {}", existing.slot);
                return Ok(serde_json::json!({
                    "slot": existing.slot,
                    "label": existing.label,
                    "npub_hex": hex_encode(&existing.pubkey),
                    "existing": true,
                }));
            }

            let stored = crate::provision::store_master(ctx.nvs, secret, label, mode, ctx.secp)?;
            log::info!(
                "[relay] mgmt: provisioned '{}' into slot {} (mode {mode_byte})",
                stored.label,
                stored.slot
            );
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            Ok(serde_json::json!({
                "slot": stored.slot,
                "label": stored.label,
                "npub_hex": hex_encode(&stored.pubkey),
                "existing": false,
                "note": "signer restarts shortly to serve the new identity",
            }))
        }

        "create_client" | "create_client_v2" => {
            let is_v2 = method == "create_client_v2";
            let mut exact_policy = if is_v2 {
                Some(exact_policy_from_request(req)?)
            } else {
                None
            };
            // D2 persona-addressed mint: v2-only, so a legacy create_client
            // errors rather than silently minting a master-addressed slot
            // when the operator asked for a persona endpoint.
            if !is_v2 && req.pointer("/params/identity").is_some() {
                return Err("params.identity requires create_client_v2".into());
            }
            let addressed = identity_param(req, ctx.masters, ctx.personas, master_idx)?;
            let endpoint_hex = match &addressed {
                AddressedIdentity::Master => master_hex.clone(),
                AddressedIdentity::Persona { hex, .. } => hex.clone(),
            };
            // A persona-addressed slot defaults its child-wrap binding to the
            // addressed persona unless the operator bound something explicitly.
            if let (Some(policy), AddressedIdentity::Persona { hex, .. }) =
                (exact_policy.as_mut(), &addressed)
            {
                if policy.bound_identity.is_none() {
                    policy.bound_identity = Some(hex.clone());
                }
            }
            let label = req
                .pointer("/params/label")
                .and_then(|v| v.as_str())
                .unwrap_or("relay-client")
                .to_string();
            // The operator typed it: refused, not cut.
            heartwood_common::policy::check_slot_label(&label)?;

            // Fresh secrets need fresh entropy — fail closed like the USB
            // connslot path if the boot-time RNG self-test didn't pass.
            if !crate::entropy::rng_ok() {
                let why = crate::entropy::rng_refusal();
                log::error!("[relay] mgmt: create_client refused: {why}");
                return Err(why.into());
            }

            // Slot secret from the hardware RNG (never leaves except in the URI).
            let mut secret_bytes = [0u8; 32];
            crate::fill_random(&mut secret_bytes);
            let secret_hex = hex_encode(&secret_bytes);
            secret_bytes.iter_mut().for_each(|b| *b = 0);

            // Optional: grant signing authority in the same call so the operator
            // can provision a ready-to-sign shelf client in one round-trip. This
            // is the op_mgmt-authority-for-physical-button substitution.
            let auto_sign = exact_policy
                .as_ref()
                .map(|policy| policy.signing_approved)
                .unwrap_or_else(|| {
                    req.pointer("/params/approve_signing")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                });

            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
            let created = match exact_policy {
                Some(policy) => ctx.policy_engine.create_slot_with_exact_policy(
                    master_slot,
                    label.clone(),
                    secret_hex.clone(),
                    policy,
                ),
                None => {
                    ctx.policy_engine
                        .create_slot(master_slot, label.clone(), secret_hex.clone())
                }
            };
            match created {
                Some(index) => {
                    if auto_sign && !is_v2 {
                        ctx.policy_engine.upgrade_to_signing(master_slot, index);
                    }
                    persist_slot_mutation_or_rollback(
                        ctx,
                        master_slot,
                        slot_snapshot,
                        "client creation",
                    )?;
                    let bunker_uri =
                        mgmt::bunker_uri(&endpoint_hex, &ctx.relays, Some(&secret_hex));
                    log::info!(
                        "[relay] mgmt: created client slot {index} ({label}){}",
                        if auto_sign {
                            " [signing pre-approved]"
                        } else {
                            ""
                        }
                    );
                    let note = if auto_sign {
                        "signing pre-approved by operator — client auto-signs once it connects with the secret"
                    } else {
                        "first sign_event needs approval — call approve_signing or one physical PRG press"
                    };
                    let applied = ctx
                        .policy_engine
                        .list_slots(master_slot)
                        .iter()
                        .find(|slot| slot.slot_index == index);
                    let secret_fingerprint = mgmt::credential_fingerprint(&secret_hex);
                    Ok(serde_json::json!({
                        "slot_index": index,
                        "label": label,
                        "secret": secret_hex,
                        "secret_fingerprint": secret_fingerprint,
                        "npub_hex": endpoint_hex,
                        "bunker_uri": bunker_uri,
                        "signing_approved": auto_sign,
                        "policy_version": if is_v2 { Some(2u8) } else { None },
                        "allowed_methods": applied.map(|slot| slot.allowed_methods.clone()).unwrap_or_default(),
                        "allowed_kinds": applied.map(|slot| slot.allowed_kinds.clone()).unwrap_or_default(),
                        "auto_approve": applied.map(|slot| slot.auto_approve).unwrap_or(false),
                        "note": note,
                    }))
                }
                None => Err("create_slot failed (slot table full?)".into()),
            }
        }

        // Client-initiated pairing (nostrconnect://): the app already told us its
        // pubkey, relay and a one-time secret, so we bind a slot to that pubkey
        // and publish the connect ACK — a NIP-46 response whose result echoes the
        // secret. The ACK goes out on the relay the app listens on: a served
        // relay when they overlap, otherwise the signer DIALS the app's relay as
        // a pinned session (params.relay, capacity permitting) and keeps serving
        // it so the pairing outlives the handshake.
        // The device has no wall-clock, so the operator (SPA) supplies created_at.
        "nostrconnect" | "nostrconnect_v2" => {
            let is_v2 = method == "nostrconnect_v2";
            let mut exact_policy = if is_v2 {
                Some(exact_policy_from_request(req)?)
            } else {
                None
            };
            // D2 persona-addressed pairing: v2-only, same fail-closed rule as
            // create_client.
            if !is_v2 && req.pointer("/params/identity").is_some() {
                return Err("params.identity requires nostrconnect_v2".into());
            }
            let addressed = identity_param(req, ctx.masters, ctx.personas, master_idx)?;
            let endpoint_hex = match &addressed {
                AddressedIdentity::Master => master_hex.clone(),
                AddressedIdentity::Persona { hex, .. } => hex.clone(),
            };
            if let (Some(policy), AddressedIdentity::Persona { hex, .. }) =
                (exact_policy.as_mut(), &addressed)
            {
                if policy.bound_identity.is_none() {
                    policy.bound_identity = Some(hex.clone());
                }
            }
            let client_hex = req
                .pointer("/params/client_pubkey")
                .and_then(|v| v.as_str())
                .ok_or("nostrconnect requires params.client_pubkey")?;
            let client_bytes: [u8; 32] = hex_decode(client_hex)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("client_pubkey must be 32-byte hex")?;
            let secret = req
                .pointer("/params/secret")
                .and_then(|v| v.as_str())
                .ok_or("nostrconnect requires params.secret")?
                .to_string();
            let created_at = req
                .pointer("/params/created_at")
                .and_then(|v| v.as_u64())
                .ok_or("nostrconnect requires params.created_at")?;
            // The app's own name (the manager copies it from the
            // nostrconnect URI): cut to the cap, never a refused pairing.
            let label = heartwood_common::policy::truncate_slot_label(
                req.pointer("/params/label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("nostrconnect app"),
            )
            .to_string();
            let auto_sign = exact_policy
                .as_ref()
                .map(|policy| policy.signing_approved)
                .unwrap_or_else(|| {
                    req.pointer("/params/approve_signing")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                });
            let allowed_kinds: Vec<u64> = if let Some(policy) = &exact_policy {
                policy.allowed_kinds.clone()
            } else {
                req.pointer("/params/allowed_kinds")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|k| k.as_u64()).collect())
                    .unwrap_or_default()
            };
            // The app's relay from its nostrconnect URI. Optional: absent means
            // the SPA established overlap and the arriving session carries it.
            let client_relay = req
                .pointer("/params/relay")
                .and_then(|v| v.as_str())
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty());

            // Where will the ACK go? Resolve BEFORE creating the slot so a
            // failed dial leaves no half-paired state behind.
            enum AckTarget {
                Arriving,
                Other(usize),
                Dial(String),
            }
            // The named relay is where the APP listens — the ACK must land
            // there. The arriving session is only the OPERATOR's path to us;
            // being "in the primary rotation" is not enough, because the
            // rotation serves one relay at a time and the app may not watch
            // the one currently connected (seen live: ACK published to the
            // arriving session while the app listened elsewhere → the pairing
            // hung at 'verifying approval' despite a saved slot).
            let ack_target = match &client_relay {
                None => AckTarget::Arriving,
                Some(r) if same_relay(r, &s.url) => AckTarget::Arriving,
                Some(r) => match pool.others.iter().position(|o| same_relay(&o.url, r)) {
                    Some(i) => AckTarget::Other(i),
                    None => AckTarget::Dial(r.clone()),
                },
            };
            if let AckTarget::Dial(url) = &ack_target {
                if !url.starts_with("wss://") {
                    return Err("relay must be wss://".into());
                }
                // A secondary is redundancy (#92) and never blocks a pairing:
                // it is not counted, and gives up its slot below.
                let committed = usize::from(!s.secondary)
                    + pool.others.iter().filter(|o| !o.secondary).count();
                if committed >= MAX_SESSIONS {
                    return Err("relay_capacity: signer already serves its maximum relays".into());
                }
                // Given back before the guards below, so the heap it held
                // counts towards the dial. The loop re-dials it later.
                if let Some(pos) = pool.others.iter().position(|o| o.secondary) {
                    let yielded = pool.others.remove(pos);
                    log::info!("[relay] secondary {} yields its slot to a pairing", relay_host(&yielded.url));
                    ctx.network_runtime.secondary_index = None;
                }
                // A dial for a relay that is ALREADY pinned (session currently
                // down — a re-pair while the pinned link is between retries)
                // reuses that pin rather than counting as a new one; only a
                // dial for a different relay is capacity-checked. The adoption
                // block below updates the matching entry in place, so a slot
                // never gains a second PinnedRelay.
                let reusing_pin = pool.pinned.iter().any(|p| same_relay(&p.url, url));
                if !reusing_pin && pool.pinned.len() >= MAX_SESSIONS - 1 {
                    return Err("relay_capacity: a pinned relay is already configured".into());
                }
                // Operator-driven retries against a dead relay would otherwise
                // re-run the ~10s blocking dial back to back: the exponential
                // backoff only throttles the automatic reconnect loop, which
                // has no state until a pin actually lands.
                if let Some((u, t)) = &ctx.dial_cooldown {
                    if same_relay(u, url) && t.elapsed() < PINNED_BACKOFF {
                        return Err(
                            "relay_dial_failed: a dial to this relay just failed; retry shortly"
                                .into(),
                        );
                    }
                }
                // A session without a recv timeout blocks the loop on quiet
                // reads; a second socket would multiply that stall, so refuse
                // to grow the pool while any live session runs degraded.
                if !s.recv_timeout_on || pool.others.iter().any(|o| !o.recv_timeout_on) {
                    return Err(
                        "relay_dial_failed: signer relay link is degraded (no recv timeout)".into(),
                    );
                }
                // Heap guard: a second mbedTLS session needs ~40-50KB of often
                // fragmented heap, and an allocation failure deep inside the
                // TLS stack can abort the chip (observed as a reset on the
                // no-PSRAM T-Display, 2026-07-08). Refuse gracefully instead.
                let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
                let largest = unsafe {
                    esp_idf_svc::sys::heap_caps_get_largest_free_block(
                        esp_idf_svc::sys::MALLOC_CAP_8BIT,
                    )
                };
                if free < DIAL_MIN_FREE_HEAP || largest < DIAL_MIN_LARGEST_BLOCK {
                    return Err(format!(
                        "relay_dial_failed: not enough free memory for a second relay session (free {free} B, largest block {largest} B); pair on a shared relay instead"
                    ));
                }
            }

            // Re-pairing dedupe: a client retrying with the same keypair (or
            // pairing again after a reinstall) rebinds its existing slot rather
            // than minting a duplicate — retries must not fill the slot table.
            let existing_index = ctx
                .policy_engine
                .find_slot_by_pubkey(master_slot, client_hex)
                .map(|slot| slot.slot_index);
            // Capture the complete master table, not just the target. Pubkey
            // uniqueness can move this client out of another slot, so every
            // failed pairing path must restore the whole authority state.
            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);

            // Capacity check BEFORE the expensive dial, so a full table cannot
            // waste a complete TLS + WS handshake.
            if existing_index.is_none()
                && ctx.policy_engine.list_slots(master_slot).len()
                    >= heartwood_common::policy::MAX_CONNECT_SLOTS as usize
            {
                return Err("create_slot failed (slot table full)".into());
            }

            // Own the ACK authoring secret up front so publishing below needs
            // no live borrow of ctx while the slot table is mutated. The app
            // pins its signer from the ACK's author, so a persona-addressed
            // pairing must author as that persona — re-derived here; a master
            // pairing authors as the master exactly as before.
            let ack_secret: zeroize::Zeroizing<[u8; 32]> = match &addressed {
                AddressedIdentity::Master => {
                    zeroize::Zeroizing::new(ctx.masters[master_idx].secret)
                }
                AddressedIdentity::Persona { purpose, index, .. } => {
                    let owning = &ctx.masters[master_idx];
                    crate::nip46_handler::derive_identity(
                        &owning.secret,
                        owning.mode,
                        purpose,
                        *index,
                    )
                    .map_err(|e| format!("identity key derivation: {e}"))?
                    .0
                }
            };
            // Hex shape is not enough: validate/lift the x-only key and derive
            // the ACK conversation key before dialling or touching slot RAM.
            // No fallible key operation may strand an orphan authority change.
            let ck = nip44::get_conversation_key(&ack_secret, &client_bytes)
                .map_err(|e| format!("conversation key: {e}"))?;

            // Fresh secrets need fresh entropy — fail closed like the USB
            // connslot path if the boot-time RNG self-test didn't pass.
            if !crate::entropy::rng_ok() {
                let why = crate::entropy::rng_refusal();
                log::error!("[relay] nostrconnect refused: {why}");
                return Err(why.into());
            }

            // A slot secret is still minted (bunker parity), even though this slot
            // is bound by pubkey rather than by a secret handshake.
            let mut secret_bytes = [0u8; 32];
            crate::fill_random(&mut secret_bytes);
            let slot_secret = hex_encode(&secret_bytes);
            secret_bytes.iter_mut().for_each(|b| *b = 0);

            // Dial the app's relay first (when needed): the expensive, fallible
            // step. Only a successful dial mutates any state. Free-heap logging
            // brackets the dial while the two-session model beds in on the
            // no-PSRAM boards.
            let mut dialled: Option<RelaySession> = None;
            if let AckTarget::Dial(url) = &ack_target {
                let heap = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
                log::info!("[relay] nostrconnect: dialling client relay {url} (free heap {heap})");
                dialled = Some(match connect_relay(url, true, ctx) {
                    Ok(ns) => {
                        ctx.dial_cooldown = None;
                        // Arrived on the secondary: it closes as this step
                        // returns, so the new pin keeps the slot.
                        if s.secondary {
                            ctx.shed_secondary = true;
                        }
                        ns
                    }
                    Err(e) => {
                        ctx.dial_cooldown = Some((url.clone(), Instant::now()));
                        return Err(e);
                    }
                });
                let heap = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() };
                log::info!("[relay] nostrconnect: dial ok (free heap {heap})");
            }

            let index = match existing_index {
                Some(i) => {
                    // Rebind: v2 replaces the complete policy as one validated
                    // unit; legacy keeps its historical partial-kind behavior.
                    //
                    // One-hold pairing (review m6), a known operator-key gap
                    // accepted until spec stage 3: re-pairing the owner phone's
                    // own client key with `nostrconnect_v2` replaces an owner
                    // pairing's policy in one call. The slot becomes strict, so
                    // the owner mark and both gate rules go with it (fails
                    // closed for Rule V and Rule D), but Extra careful's kinds
                    // list is replaced by whatever the exact policy names, so
                    // it can widen in that one call. `update_slot`'s
                    // no-silent-widening rule (owner_pairing::update_slot_kinds)
                    // is not applied here on purpose: whoever holds the
                    // operator key can already drop the mark and widen in two
                    // calls. Behaviour unchanged; the stage 3 design covers it.
                    if let Some(policy) = &exact_policy {
                        ctx.policy_engine.update_slot(
                            master_slot,
                            i,
                            Some(label.clone()),
                            None,
                            None,
                            None,
                        );
                        if let Err(error) = ctx.policy_engine.set_exact_slot_policy(
                            master_slot,
                            i,
                            policy.allowed_methods.clone(),
                            policy.allowed_kinds.clone(),
                            policy.auto_approve,
                        ) {
                            ctx.policy_engine.restore_slot_state(slot_snapshot);
                            return Err(error);
                        }
                        ctx.policy_engine.set_slot_family_flags(
                            master_slot,
                            i,
                            policy.escalate,
                            policy.petition_on_deny,
                            policy.audit_child_wrap,
                            policy.guardian_notice_wrap,
                            policy.bound_identity.clone(),
                        );
                    } else {
                        ctx.policy_engine.update_slot(
                            master_slot,
                            i,
                            Some(label.clone()),
                            None,
                            if allowed_kinds.is_empty() {
                                None
                            } else {
                                Some(allowed_kinds.clone())
                            },
                            None,
                        );
                    }
                    log::info!("[relay] nostrconnect: rebinding existing slot {i}");
                    i
                }
                None => {
                    let i = if let Some(policy) = &exact_policy {
                        ctx.policy_engine.create_slot_with_exact_policy(
                            master_slot,
                            label.clone(),
                            slot_secret,
                            policy.clone(),
                        )
                    } else {
                        ctx.policy_engine
                            .create_slot(master_slot, label.clone(), slot_secret)
                    }
                    .ok_or("create_slot failed (slot table full?)")?;
                    ctx.policy_engine
                        .assign_pubkey_to_slot(master_slot, i, client_hex.to_string());
                    if !is_v2 && !allowed_kinds.is_empty() {
                        ctx.policy_engine.update_slot(
                            master_slot,
                            i,
                            None,
                            None,
                            Some(allowed_kinds.clone()),
                            None,
                        );
                    }
                    i
                }
            };
            if auto_sign && !is_v2 {
                ctx.policy_engine.upgrade_to_signing(master_slot, index);
            }

            // Publish the connect ACK to the app, authored by the addressed
            // identity.
            let mut id_bytes = [0u8; 8];
            crate::fill_random(&mut id_bytes);
            let ack =
                serde_json::json!({ "id": hex_encode(&id_bytes), "result": secret }).to_string();
            let joined_relay = dialled.is_some();
            let ack_tls = match (&ack_target, dialled.as_mut()) {
                (AckTarget::Other(i), _) => &mut pool.others[*i].tls,
                (_, Some(ns)) => &mut ns.tls,
                _ => &mut s.tls,
            };
            if let Err(e) = sign_and_publish(
                ack_tls,
                ctx.secp,
                &ack_secret,
                &ck,
                client_hex,
                NIP46_KIND,
                created_at,
                ack,
            ) {
                // The client never saw its secret and no slot write was
                // attempted, so restoring the complete RAM snapshot is enough.
                ctx.policy_engine.restore_slot_state(slot_snapshot);
                return Err(e);
            }

            // Persist a newly joined route before the slot authority that needs
            // it. If this write fails, NVS still contains the prior slot table,
            // so rolling RAM back is enough to keep the ACK from granting a
            // volatile/reboot-fragile pairing.
            let pinned_before = dialled.as_ref().map(|_| pool.pinned.clone());
            if let Some(ns) = dialled.as_ref() {
                match pool.pinned.iter_mut().find(|p| same_relay(&p.url, &ns.url)) {
                    Some(p) => {
                        p.ms = master_slot;
                        p.si = index;
                        p.connected();
                    }
                    None => pool.pinned.push(PinnedRelay {
                        url: ns.url.clone(),
                        ms: master_slot,
                        si: index,
                        next_attempt: Instant::now(),
                        fails: 0,
                    }),
                }
                if !save_pinned(ctx.nvs, pool.pinned) {
                    ctx.policy_engine.restore_slot_state(slot_snapshot);
                    let pin_rollback_durable = if let Some(before) = pinned_before.as_ref() {
                        *pool.pinned = before.clone();
                        save_pinned(ctx.nvs, pool.pinned)
                    } else {
                        true
                    };
                    return if pin_rollback_durable {
                        Err("could not persist the app relay; pairing was not applied".into())
                    } else {
                        Err("fatal storage error: could not restore the prior app relay configuration; take the device offline for USB recovery".into())
                    };
                }
            }

            // The app has received its ACK, but management does not report
            // success until the complete policy is durable. If NVS rejects the
            // write, restore RAM and the prior pin; boot-time pruning is an
            // additional fail-closed guard if pin rollback itself cannot write.
            if let Err(why) = ctx.policy_engine.try_persist_slots(ctx.nvs, master_slot) {
                let slot_rollback_durable = ctx
                    .policy_engine
                    .restore_slot_state_durably(ctx.nvs, slot_snapshot);
                let pin_rollback_durable = if let Some(before) = pinned_before.as_ref() {
                    *pool.pinned = before.clone();
                    save_pinned(ctx.nvs, pool.pinned)
                } else {
                    true
                };
                return if slot_rollback_durable && pin_rollback_durable {
                    Err(nostrconnect_not_applied(why))
                } else {
                    Err("fatal storage error: could not restore prior pairing state; take the device offline for USB recovery".into())
                };
            }

            // Both pin and policy are durable; only now adopt the live socket.
            if let Some(ns) = dialled {
                pool.others.push(ns);
                // Split the recv timeout across the grown session set. The
                // arriving session is not in `others`, hence the +1 and the
                // separate call on `s`.
                let n = (pool.others.len() + 1) as i64;
                for o in pool.others.iter_mut() {
                    if o.recv_timeout_on {
                        let _ = set_recv_timeout(&mut o.tls, RECV_TIMEOUT_MS / n);
                    }
                }
                if s.recv_timeout_on {
                    let _ = set_recv_timeout(&mut s.tls, RECV_TIMEOUT_MS / n);
                }
            }

            log::info!(
                "[relay] nostrconnect: bound slot {index} to client {}…, ACK published{}{}",
                &client_hex[..client_hex.len().min(16)],
                if joined_relay {
                    " [joined client relay]"
                } else {
                    ""
                },
                if auto_sign {
                    " [signing pre-approved]"
                } else {
                    ""
                }
            );
            let applied = ctx
                .policy_engine
                .find_slot_by_pubkey(master_slot, client_hex);
            Ok(serde_json::json!({
                "slot_index": index,
                "client_pubkey": client_hex,
                "identity": endpoint_hex,
                "secret_fingerprint": applied
                    .map(|slot| mgmt::secret_fingerprint(&slot.secret))
                    .unwrap_or_default(),
                "signing_approved": auto_sign,
                "joined_relay": joined_relay,
                "policy_version": if is_v2 { Some(2u8) } else { None },
                "allowed_methods": applied.map(|slot| slot.allowed_methods.clone()).unwrap_or_default(),
                "allowed_kinds": applied.map(|slot| slot.allowed_kinds.clone()).unwrap_or_default(),
                "auto_approve": applied.map(|slot| slot.auto_approve).unwrap_or(false),
                "note": if joined_relay {
                    "connect ACK published; the signer joined the app's relay and will keep serving it"
                } else {
                    "connect ACK published; the app is paired on this relay"
                },
            }))
        }

        "approve_signing" => {
            // Operator grants a slot signing authority — substitutes op_mgmt's
            // cryptographic authority for the physical button on the wifi tier
            // (see relay-mediated-management design). Destructive ops stay USB.
            let slot_index =
                req.pointer("/params/slot_index")
                    .and_then(|v| v.as_u64())
                    .ok_or("approve_signing requires params.slot_index")? as u8;
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, target)?;
            if target.strict_permissions {
                return Err(
                    "approve_signing is legacy-only; replace the exact v2 policy instead".into(),
                );
            }
            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
            if ctx
                .policy_engine
                .upgrade_to_signing(master_slot, slot_index)
            {
                persist_slot_mutation_or_rollback(
                    ctx,
                    master_slot,
                    slot_snapshot,
                    "signing approval",
                )?;
                log::info!("[relay] mgmt: slot {slot_index} upgraded to signing (operator)");
                Ok(serde_json::json!({
                    "slot_index": slot_index,
                    "secret_fingerprint": secret_fingerprint,
                    "signing_approved": true,
                }))
            } else {
                Err(no_such_slot(slot_index))
            }
        }

        "client_uri" => {
            let slot_index = req
                .pointer("/params/slot_index")
                .and_then(|v| v.as_u64())
                .ok_or("client_uri requires params.slot_index")? as u8;
            let slot = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|s| s.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, slot)?;
            // D2: optional persona-addressed URI for an existing slot. The
            // method name is unversioned, so older firmware ignores the
            // param — operators must gate on the `pairing_identity_v1`
            // capability before relying on it.
            let addressed = identity_param(req, ctx.masters, ctx.personas, master_idx)?;
            let endpoint_hex = match &addressed {
                AddressedIdentity::Master => master_hex.clone(),
                AddressedIdentity::Persona { hex, .. } => hex.clone(),
            };
            Ok(serde_json::json!({
                "slot_index": slot_index,
                "secret_fingerprint": secret_fingerprint,
                "identity": endpoint_hex,
                "bunker_uri": mgmt::bunker_uri(&endpoint_hex, &ctx.relays, Some(&heartwood_common::policy::key_hex(&slot.secret))),
            }))
        }

        // Enumerate every identity this master serves (itself + its personas)
        // with a ready-to-paste bunker URI — the wifi-standalone analogue of the
        // sidecar's `bunker-uris.json` manifest. Closes the discovery gap: the
        // operator no longer has to hand-build a persona URI from a known npub.
        //
        // Discovery only — the URIs carry NO secret. Authorisation is orthogonal:
        // the `#p` pubkey selects the signing identity, while a client is bound to
        // a policy slot by the per-client secret from `create_client`. (One secret
        // shared across identities would make distinct client keys collide on a
        // single slot.) Until a client is bound to a signing-approved slot the
        // first sign_event needs a physical PRG press; safe methods auto-approve.
        "list_identities" => {
            // EVERY identity the signer serves — all masters plus all derived
            // personas — not just the addressed one. The signer answers NIP-46
            // for all of them, so the operator's inventory should match; each
            // master is itself a management target (address it by its pubkey).
            // Precomputed to keep the policy-engine borrow out of the masters
            // iterator below.
            // A delegated per-identity operator sees only the identity it was
            // granted; the device operator sees the whole inventory.
            let app_counts: Vec<usize> = ctx
                .masters
                .iter()
                .filter(|m| is_device_op || m.slot == master_slot)
                .map(|m| ctx.policy_engine.list_slots(m.slot).len())
                .collect();
            let mut identities: Vec<serde_json::Value> = ctx
                .masters
                .iter()
                .filter(|m| is_device_op || m.slot == master_slot)
                .zip(app_counts)
                .map(|(m, apps)| {
                    let pk_hex = hex_encode(&m.pubkey);
                    let uri = mgmt::bunker_uri(&pk_hex, &ctx.relays, None);
                    serde_json::json!({
                        "label": m.label,
                        "kind": "master",
                        "slot": m.slot,
                        "npub_hex": pk_hex,
                        "bunker_uri": uri,
                        "addressed": m.slot == master_slot,
                        "apps": apps,
                        "operator": m.operator.map(|op| hex_encode(&op)),
                    })
                })
                .collect();
            let master_count = identities.len();
            for p in ctx.personas.iter() {
                if !(is_device_op || p.master_slot == master_slot) {
                    continue;
                }
                let pk_hex = hex_encode(&p.pubkey);
                let label = p.name.clone().unwrap_or_else(|| p.purpose.clone());
                let uri = mgmt::bunker_uri(&pk_hex, &ctx.relays, None);
                identities.push(serde_json::json!({
                    "label": label,
                    "kind": "persona",
                    "slot": p.master_slot,
                    "purpose": p.purpose.clone(),
                    "index": p.index,
                    "npub_hex": pk_hex,
                    "bunker_uri": uri,
                }));
            }
            let persona_count = identities.len() - master_count;
            log::info!("[relay] mgmt: list_identities → {master_count} master(s) + {persona_count} persona(s)");
            Ok(serde_json::json!({
                "identities": identities,
                "note": "discovery only — URIs carry no secret; for unattended signing bind a client with create_client (use its secret) or approve the first sign_event with a physical PRG press",
            }))
        }

        // Revoke a client slot (operator-authorised — same authority as create).
        "revoke_client" => {
            let slot_index =
                req.pointer("/params/slot_index")
                    .and_then(|v| v.as_u64())
                    .ok_or("revoke_client requires params.slot_index")? as u8;
            let Some(target) = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
            else {
                return save_unsaved_client_revocation(ctx, req, master_slot, slot_index, is_device_op);
            };
            let secret_fingerprint = require_expected_slot_fingerprint(req, target)?;
            if ctx.policy_engine.revoke_slot(master_slot, slot_index) {
                let saved = persist_revocation(ctx, master_slot, "client revocation");
                // The old table, slot secret included, is left as erased
                // entries by the rewrite; zero them whatever the save did.
                let scrub = crate::nvs_scrub::run("pairing revoke");
                saved?;
                log::info!("[relay] mgmt: revoked client slot {slot_index} (operator)");
                Ok(client_revoked_reply(slot_index, secret_fingerprint, is_device_op, &scrub))
            } else {
                Err(no_such_slot(slot_index))
            }
        }

        // Remove a dead remembered key while retaining the slot secret and
        // policy. The current key is live authority, so this method refuses it;
        // revoking the slot is the deliberate response to a compromised secret.
        "remove_authorized_pubkey" => {
            let slot_index = req
                .pointer("/params/slot_index")
                .and_then(|v| v.as_u64())
                .ok_or("remove_authorized_pubkey requires params.slot_index")? as u8;
            let pubkey = req
                .pointer("/params/pubkey")
                .and_then(|v| v.as_str())
                .ok_or("remove_authorized_pubkey requires params.pubkey")?;
            if pubkey.len() != 64
                || !pubkey
                    .as_bytes()
                    .iter()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Err("invalid_authorized_pubkey: expected 64 lowercase hex characters".into());
            }
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, target)?;
            match ctx
                .policy_engine
                .remove_authorized_pubkey(master_slot, slot_index, pubkey)
            {
                Some(heartwood_common::policy::RemoveAuthorizedPubkey::Removed) => {
                    let saved = persist_revocation(ctx, master_slot, "authorised client-key removal");
                    let _ = crate::nvs_scrub::run("authorised key removal");
                    saved?;
                    Ok(key_removed_reply(slot_index, pubkey, secret_fingerprint))
                }
                Some(heartwood_common::policy::RemoveAuthorizedPubkey::Current) => {
                    Err("current_authorized_pubkey: revoke the slot to remove its current key".into())
                }
                Some(heartwood_common::policy::RemoveAuthorizedPubkey::Missing) => {
                    save_unsaved_key_removal(ctx, master_slot, slot_index, pubkey, secret_fingerprint)
                }
                None => Err(no_such_slot(slot_index)),
            }
        }

        // Withdraw one identity approval (`params.identity`, a 64-hex pubkey,
        // an npub, or the 16-hex tag `list_clients` shows) from a slot, or
        // every one of them, leaving the pairing,
        // its methods, kinds, binding and client keys alone. Same authority as
        // `update_client` and `remove_authorized_pubkey`: an authorised
        // operator, the mutation challenge and the slot's credential
        // fingerprint, and no button, since it only ever narrows. The next
        // request as a withdrawn identity meets ALLOW AS again, a live
        // approve-once verdict for it is dropped, and an ask already waiting
        // on a card that relied on the approval is refused when it resumes
        // (`common::policy::resume_decision`). G4 also withdraws consent for
        // a bound identity; the binding still selects which identity is served.
        "revoke_client_identity" | "clear_client_identities" => {
            let clearing = method == "clear_client_identities";
            let slot_index = req
                .pointer("/params/slot_index")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| format!("{method} requires params.slot_index"))?
                as u8;
            let identity = if clearing {
                None
            } else {
                Some(
                    req.pointer("/params/identity")
                        .and_then(|v| v.as_str())
                        .ok_or("revoke_client_identity requires params.identity")?,
                )
            };
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            require_expected_slot_fingerprint(req, target)?;
            let client = req.pointer("/params/client_pubkey").map(|value| {
                let key = value.as_str().ok_or("invalid client_pubkey")?;
                if heartwood_common::policy::decode_client_key(key).is_none()
                    || !heartwood_common::policy::slot_authorizes(target, key)
                    || target.client_grants.is_none() {
                    return Err("unknown client credential");
                }
                Ok(key)
            }).transpose()?;
            let (revoked, changed) = match identity {
                Some(identity) => {
                    let (revoked, changed) = ctx
                        .policy_engine
                        .revoke_identity(master_slot, slot_index, identity, client)
                        .ok_or_else(|| no_such_slot(slot_index))??;
                    (Some(revoked), changed)
                }
                None => (
                    None,
                    ctx.policy_engine
                        .clear_identities(master_slot, slot_index, client)
                        .ok_or_else(|| no_such_slot(slot_index))?,
                ),
            };
            // Withdraw the live approve-once windows first, whatever the save
            // does: an unsaved revocation must not leave them running.
            let dropped =
                ctx.policy_engine
                    .drop_withdrawn_verdicts(master_slot, slot_index, revoked.as_ref());
            // Also when nothing changed but the table is unsaved: an
            // earlier withdrawal whose save failed is saved by repeating it.
            if changed || ctx.policy_engine.table_unsaved(ctx.nvs, master_slot) {
                ctx.policy_engine.mark_slots_unsaved();
                persist_revocation(ctx, master_slot, "identity approval revocation")?;
            }
            log::info!(
                "[relay] mgmt: {method} on slot {slot_index} (changed {changed}, verdicts dropped {dropped})"
            );
            let slot = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .ok_or_else(|| no_such_slot(slot_index))?;
            Ok(mgmt::identity_revocation_result(slot, changed, dropped))
        }

        // Update a client slot's label / policy. Legacy slots retain the
        // historical partial-update/sign_event filter. Strict slots merge
        // omitted fields with their current ceiling, then replace the complete
        // exact policy through the same validator used at v2 creation.
        "update_client" => {
            let slot_index =
                req.pointer("/params/slot_index")
                    .and_then(|v| v.as_u64())
                    .ok_or("update_client requires params.slot_index")? as u8;
            let target = ctx
                .policy_engine
                .list_slots(master_slot)
                .iter()
                .find(|slot| slot.slot_index == slot_index)
                .cloned()
                .ok_or_else(|| no_such_slot(slot_index))?;
            let secret_fingerprint = require_expected_slot_fingerprint(req, &target)?;
            let before = target.clone();
            let label = req
                .pointer("/params/label")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            // A rename the operator typed: refused, not cut. An update that
            // names no label leaves a stored one of any length alone.
            if let Some(label) = &label {
                heartwood_common::policy::check_slot_label(label)?;
            }
            let methods = if target.strict_permissions {
                match req.pointer("/params/allowed_methods") {
                    None => None,
                    Some(value) => {
                        let values = value
                            .as_array()
                            .ok_or("allowed_methods must be an array")?;
                        let mut parsed = Vec::with_capacity(values.len());
                        for value in values {
                            parsed.push(
                                value
                                    .as_str()
                                    .ok_or("allowed_methods must contain only strings")?
                                    .to_string(),
                            );
                        }
                        Some(parsed)
                    }
                }
            } else {
                req.pointer("/params/allowed_methods")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
            };
            let kinds = if target.strict_permissions {
                match req.pointer("/params/allowed_kinds") {
                    None => None,
                    Some(value) => {
                        let values = value
                            .as_array()
                            .ok_or("allowed_kinds must be an array")?;
                        let mut parsed = Vec::with_capacity(values.len());
                        for value in values {
                            parsed.push(
                                value
                                    .as_u64()
                                    .ok_or("allowed_kinds must contain only unsigned integers")?,
                            );
                        }
                        Some(parsed)
                    }
                }
            } else {
                req.pointer("/params/allowed_kinds")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_u64()).collect())
            };
            let auto = if target.strict_permissions {
                match req.pointer("/params/auto_approve") {
                    None => None,
                    Some(value) => Some(
                        value
                            .as_bool()
                            .ok_or("auto_approve must be a boolean")?,
                    ),
                }
            } else {
                req.pointer("/params/auto_approve")
                    .and_then(|v| v.as_bool())
            };
            let slot_snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
            let updated = if target.strict_permissions {
                ctx.policy_engine.set_exact_slot_policy(
                    master_slot,
                    slot_index,
                    methods.unwrap_or_else(|| target.allowed_methods.to_vec()),
                    kinds.unwrap_or(target.allowed_kinds),
                    auto.unwrap_or(target.auto_approve),
                )?;
                // Family-bunker C3 flags: absent params keep the slot's
                // existing values, matching the per-field merge rule above.
                ctx.policy_engine.set_slot_family_flags(
                    master_slot,
                    slot_index,
                    req.pointer("/params/escalate")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.escalate),
                    req.pointer("/params/petition_on_deny")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.petition_on_deny),
                    req.pointer("/params/audit_child_wrap")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.audit_child_wrap),
                    req.pointer("/params/guardian_notice_wrap")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(target.guardian_notice_wrap),
                    req.pointer("/params/bound_identity")
                        .and_then(|v| v.as_str())
                        .filter(|s| is_hex64(s))
                        .map(|s| s.to_ascii_lowercase())
                        .or(target.bound_identity),
                );
                ctx.policy_engine
                    .update_slot(master_slot, slot_index, label, None, None, None)
            } else {
                // Away approval: `escalate` is honoured on a legacy slot too,
                // as the cable's CONNSLOT_UPDATE already does, so a slot
                // flagged at the cable can be unflagged from the phone. Only
                // this one family flag; the others keep their strict-only
                // path. Parsed before anything changes, so a bad value
                // leaves the slot untouched.
                let escalate = match req.pointer("/params/escalate") {
                    None => None,
                    Some(value) => {
                        Some(value.as_bool().ok_or("escalate must be a boolean")?)
                    }
                };
                let updated = ctx
                    .policy_engine
                    .update_slot(master_slot, slot_index, label, methods, kinds, auto);
                if let Some(escalate) = escalate.filter(|e| updated && *e != target.escalate) {
                    ctx.policy_engine.set_slot_family_flags(
                        master_slot,
                        slot_index,
                        escalate,
                        target.petition_on_deny,
                        target.audit_child_wrap,
                        target.guardian_notice_wrap,
                        target.bound_identity.clone(),
                    );
                }
                updated
            };
            if updated {
                let narrowing = ctx
                    .policy_engine
                    .list_slots(master_slot)
                    .iter()
                    .find(|slot| slot.slot_index == slot_index)
                    .is_some_and(|after| heartwood_common::policy::narrows_only(&before, after));
                if narrowing {
                    // Only takes permissions away: saved as a revocation,
                    // never rolled back to the wider ones.
                    drop(slot_snapshot);
                    persist_revocation(ctx, master_slot, "client permission change")?;
                } else {
                    persist_slot_mutation_or_rollback(
                        ctx,
                        master_slot,
                        slot_snapshot,
                        "client update",
                    )?;
                }
                log::info!("[relay] mgmt: updated client slot {slot_index} (operator)");
                Ok(serde_json::json!({
                    "slot_index": slot_index,
                    "secret_fingerprint": secret_fingerprint,
                    "updated": true,
                }))
            } else {
                Err(no_such_slot(slot_index))
            }
        }

        // Delegate (or un-delegate) management of THIS identity to a
        // per-identity operator. Device-operator only: sharing an operator for
        // one identity must never let that delegate re-delegate or reach the
        // owner's other identities. Absent/empty operator clears the delegation,
        // returning the identity to device-operator-only management.
        "set_identity_operator" => {
            if !is_device_op {
                return Err(
                    "set_identity_operator requires the device operator".into(),
                );
            }
            let raw = req
                .pointer("/params/operator")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let new_op: Option<[u8; 32]> = match raw {
                None => None,
                Some(hex) => Some(
                    hex_decode(hex)
                        .ok()
                        .and_then(|v| v.try_into().ok())
                        .ok_or("operator must be 32-byte hex")?,
                ),
            };
            match &new_op {
                Some(op) => crate::masters::set_master_operator(ctx.nvs, master_slot, op)?,
                None => crate::masters::clear_master_operator(ctx.nvs, master_slot)?,
            }
            // The in-memory master list is immutable here; the delegation is
            // read at boot, so schedule the same restart that provisioning a
            // master uses to reload the roster with the new operator.
            ctx.network_restart_at = Some(Instant::now() + NETWORK_RESTART_DELAY);
            log::info!(
                "[relay] mgmt: identity slot {master_slot} operator {}",
                if new_op.is_some() { "delegated" } else { "cleared" }
            );
            Ok(serde_json::json!({
                "slot": master_slot,
                "delegated": new_op.is_some(),
                "note": "signer restarts shortly to apply the operator change",
            }))
        }

        // The cable-free twin of the USB SET_IDENTITY_META (0x5b) frame:
        // Sapwood resolves the kind-0 and shrinks the picture in-browser,
        // then hands over ready bytes (base64 inside the NIP-44 ciphertext):
        // Rgb565 (w*h*2) or RGB332 (w*h), the length picking the format. The
        // signer still never fetches or decodes images.
        "set_identity_meta" => {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            let name = req
                .pointer("/params/name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if name.is_empty() || name.len() > 255 {
                return Err("name must be 1-255 bytes".into());
            }
            let w = req
                .pointer("/params/w")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let h = req
                .pointer("/params/h")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if !(1..=255).contains(&w) || !(1..=255).contains(&h) {
                return Err("avatar dimensions must be 1-255".into());
            }
            let avatar = B64
                .decode(
                    req.pointer("/params/avatar_b64")
                        .and_then(|v| v.as_str())
                        .unwrap_or(""),
                )
                .map_err(|e| format!("avatar_b64: {e}"))?;
            if heartwood_common::identity_avatar::classify(w as u8, h as u8, avatar.len()).is_none() {
                return Err(format!("avatar length {} is neither w*h*2 nor w*h", avatar.len()));
            }
            crate::identity_meta::save(ctx.nvs, master_slot, name, w as u8, h as u8, &avatar)?;
            log::info!(
                "[relay] mgmt: identity meta stored for slot {master_slot}: '{name}' {w}x{h}"
            );
            // Refresh the single-master identity card, as the USB path does.
            // Redraw straight from the values in hand — reloading from NVS here
            // allocated a fresh avatar buffer at the request's peak heap use,
            // which is exactly when a fragmented mid-TLS heap says no.
            // Never wakes a blanked panel — operator config, not a user request.
            // Not over a card or a held result: the identity card would hide
            // the words the owner is reading.
            if ctx.masters.len() == 1 && ctx.display_on && !approval_card_open(ctx) {
                let npub = heartwood_common::encoding::encode_npub(&ctx.masters[0].pubkey);
                crate::oled::show_npub(
                    ctx.display,
                    Some(name),
                    &npub,
                    Some((w as u8, h as u8, avatar.as_slice())),
                );
            }
            Ok(serde_json::json!({ "ok": true, "name": name, "w": w, "h": h }))
        }

        // Runtime log verbosity. Quiet drops logging to warnings — on boards
        // whose activity LED is wired to the log UART (the T-Display's blue
        // light), this is the "turn the flashing light off" control. Persisted
        // and applied immediately; the confirmation logs at WARN so it is
        // visible either way.
        "set_log_level" => {
            if !is_device_op {
                return Err("changing the device log level is a device-level operation and requires the device operator".into());
            }
            let quiet = req
                .pointer("/params/quiet")
                .and_then(|v| v.as_bool())
                .ok_or("set_log_level requires params.quiet (bool)")?;
            crate::log_quiet::write(ctx.nvs, quiet)?;
            crate::log_quiet::apply(quiet);
            log::warn!(
                "[relay] logging set to {}",
                if quiet { "quiet (warnings only)" } else { "normal (info)" }
            );
            Ok(serde_json::json!({ "quiet": quiet }))
        }

        // Phones that can unlock this board. These three need no press;
        // enrol_unlock_phone never reaches here (handle_mgmt_event holds it on
        // a card, queue_phone_enrol). See phone_unlock_cmd.rs.
        "list_unlock_phones" | "revoke_unlock_phone" | "set_announce_operator" => {
            if !is_device_op {
                return Err(format!("{method} is a device-level operation and requires the device operator"));
            }
            let cmd = heartwood_common::phone_unlock::PhoneCmd::from_mgmt(method, req.get("params"))
                .unwrap_or(Err("unknown phone-unlock method"))?;
            crate::phone_unlock_cmd::run(cmd, ctx.nvs)
        }

        // Screen orientation: upright, or turned through 180 degrees.
        // Persisted and applied at once; grants nothing, so no press.
        "set_display_flip" => {
            if !is_device_op {
                return Err("turning the screen is a device-level operation and requires the device operator".into());
            }
            let flip = req
                .pointer("/params/flip")
                .and_then(|v| v.as_bool())
                .ok_or("set_display_flip requires params.flip (bool)")?;
            crate::display_flip::set(ctx.nvs, ctx.display, flip)?;
            Ok(serde_json::json!({ "flip": flip }))
        }

        "get_status" => {
            let capabilities = serde_json::json!([
                    // Screen orientation: USB frame 0x66 and set_display_flip.
                    "display_flip_v1",
                    // Phone unlock: USB frame 0x64 and the list/revoke/
                    // set_announce_operator management methods.
                    "phone_unlock_v1",
                    // Deleted NVS entries are zeroed at boot, after a phone
                    // or pairing revoke, an identity removal, a backup import
                    // and every at-rest change; revoke_unlock_phone (and
                    // revoke_client, to the device operator) answer with a
                    // `scrub` result.
                    "nvs_scrub_v1",
                    // enrol_unlock_phone: adding a phone over the relay, on
                    // a deferred card with the request code.
                    heartwood_common::phone_unlock::RELAY_ENROL_CAPABILITY,
                    "client_policy_v2",
                    // Schema addendum §1.5 family flags (escalate,
                    // petition_on_deny, audit_child_wrap, bound_identity)
                    // accepted on create_client_v2 / nostrconnect_v2 /
                    // update_client — the C3 compiler push feature-detects
                    // on this entry.
                    "client_policy_flags_v1",
                    // D2 persona-addressed pairing: create_client_v2 /
                    // nostrconnect_v2 / client_uri accept params.identity
                    // (an identity this master serves) and mint the pairing
                    // addressed to it, defaulting bound_identity to a persona
                    // endpoint.
                    "pairing_identity_v1",
                    // Exact v2 policies may name persona derivation, removal
                    // and rename. Legacy TOFU policies deliberately do not
                    // inherit those permissions.
                    "exact_persona_management_v1",
                    "atomic_nostrconnect_policy_v2",
                    "staged_network_config_v1",
                    "mutation_challenge_v1",
                    "resolve_approval_v1",
                    // Per-identity operator delegation: set_identity_operator
                    // scopes a shared operator key to a single identity; the
                    // device operator still manages every identity.
                    "per_identity_operator_v1",
                    // Bearer-note locker served over heartwood_note_*
                    // extensions (gated methods pinned always-button, held
                    // through the deferred-approval machinery).
                    "note_locker_v1",
                    // Bearer notes as gift wraps: heartwood_note_send seals
                    // on-device, and a kind-1059 to a master npub puts a
                    // RECEIVE card up.
                    "note_wrap_v1",
                    // LUD-26 shares, one string for the three methods that
                    // changed together: heartwood_note_address hands out
                    // share n's 65-byte cx1 (`share` required),
                    // heartwood_note_claim takes an optional `share` and finds
                    // a key on any share or legacy branch, and
                    // heartwood_note_address_proof signs register, update
                    // (sig and newsig on one hold) or unregister, by a share
                    // or a legacy branch on file, on a pinned ADDRESS PROOF
                    // card. Replaces note_address_proof_v1, whose message and
                    // whole-branch answer are gone.
                    "note_address_v2",
                    // revoke_client_identity / clear_client_identities withdraw
                    // identity approvals from a slot without revoking it.
                    "client_identity_revoke_v1",
                    "per_client_identity_consent_v1",
                    // WiFi relay loop: each live session must have its own
                    // probe delivered back or it is redialled; get_status
                    // reports `delivery_selfcheck`.
                    "relay_delivery_selfcheck_v1",
                    // Up to 32 pairings per identity, and list_clients (and
                    // the USB slot list) answer one page at a time when
                    // asked (`params.from`), with `next` naming the next.
                    mgmt::LIST_CLIENTS_PAGED_CAPABILITY,
                    // The cable's backup as a record stream (frames 0x68 to
                    // 0x6E), as FIRMWARE_INFO lists it, and its version 2,
                    // which carries the persona registry.
                    heartwood_common::backup_stream::BACKUP_STREAM_CAPABILITY,
                    heartwood_common::backup_stream::BACKUP_PERSONAS_CAPABILITY
            ]);
            // A delegate (per-identity operator) sees only what it needs to
            // feature-detect and manage its own identity — never the
            // device-wide audit ring, relay topology, storage inventory, an
            // enumeration of the owner's other identities, or the at-rest
            // mode, phone count and phone-relay-drift status below
            // (device-wide properties, not this identity's). Built from
            // `heartwood_common::at_rest_status::DELEGATE_STATUS_KEYS`, not
            // just typed out to match it, for the same reason
            // `minimal_status_json`'s fallback is: a key added here without
            // updating the constant is a panic, not a silent leak past the
            // host-tested subset check the fallback depends on.
            if !is_device_op {
                let mut fields = serde_json::Map::new();
                for key in heartwood_common::at_rest_status::DELEGATE_STATUS_KEYS {
                    let value = match *key {
                        "master_npub_hex" => serde_json::Value::String(master_hex.clone()),
                        "mode" => serde_json::Value::String("wifi-standalone".to_string()),
                        // The operator's list less the cable's backup
                        // (`at_rest_status::delegate_capability`).
                        "capabilities" => serde_json::Value::Array(
                            capabilities
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter(|c| {
                                    c.as_str().is_some_and(heartwood_common::at_rest_status::delegate_capability)
                                })
                                .cloned()
                                .collect(),
                        ),
                        "slots" => serde_json::json!(ctx.policy_engine.list_slots(master_slot).len()),
                        "client_storage_ready" => {
                            serde_json::json!(ctx.policy_engine.storage_ready(master_slot))
                        }
                        "version" => serde_json::Value::String(env!("CARGO_PKG_VERSION").to_string()),
                        "board" => serde_json::Value::String(crate::board::BOARD.to_string()),
                        other => unreachable!(
                            "DELEGATE_STATUS_KEYS names {other}, with no matching arm here"
                        ),
                    };
                    fields.insert((*key).to_string(), value);
                }
                return Ok(serde_json::Value::Object(fields));
            }
            let mut relays_live = vec![s.url.clone()];
            relays_live.extend(pool.others.iter().map(|o| o.url.clone()));
            // Plan G2: one call resolves both fields (mode from the
            // wrap/marker, count from `dk_ph`, and how the two combine) —
            // see `pin::at_rest_status` and `heartwood_common::
            // at_rest_status::resolve`. Never a phone id, label or hint.
            let (at_rest, unlock_phone_count) = crate::pin::at_rest_status(ctx.nvs);
            // Plan G2's Sapwood follow-up: "phones not yet told", the third
            // item on the follow-up list once #191 (relay update) and #192
            // (at-rest state) both merged. Same call-site pattern as
            // `at_rest`/`unlock_phone_count`; see `pin::phone_relay_status`.
            // `ctx.relays`, not a fresh net-config read: the list this relay
            // loop is actually running (same list `relays_at_boot` compared
            // against), and no extra heap parse per poll.
            let phone_relays = crate::pin::phone_relay_status(ctx.nvs, &ctx.relays, unlock_phone_count);
            let mut status = serde_json::json!({
                "master_count": ctx.masters.len(),
                "master_npub_hex": master_hex,
                "mode": "wifi-standalone",
                "relay": ctx.relay_url,
                "capabilities": capabilities,
                "relays_live": relays_live,
                "relays_pinned": pool.pinned.iter().map(|p| p.url.clone()).collect::<Vec<_>>(),
                "slots": ctx.policy_engine.list_slots(master_slot).len(),
                    "client_storage_ready": ctx.policy_engine.storage_ready(master_slot),
                "audit": sign_audit_json(ctx),
                // Reboot attribution: managers show "up 3h, last restart:
                // software" so a crash-reboot is visible instead of silently
                // wiping the RAM audit and looking like relay flakiness.
                "uptime_s": crate::uptime_s(),
                "last_reset": crate::reset_reason_str(),
                "crashed_during": crate::crash_context(),
                // Panic site or failed allocation behind that crash, from the
                // same final crumb window (heartwood_common::crash_record).
                "crash_detail": crate::crash_detail_value(),
                // Live memory health: total free and the largest single block.
                // A largest block much smaller than free means a fragmented
                // heap — the condition behind the bulk-decrypt crashes.
                "free_heap": unsafe { esp_idf_svc::sys::esp_get_free_heap_size() },
                "largest_free_block": unsafe {
                    esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT)
                } as u32,
                "log_quiet": crate::log_quiet::read(ctx.nvs),
                "display_flip": crate::display_flip::is_flipped(),
                // Identity & app storage share one NVS entry table; the
                // manager's storage gauge is driven from this (null when the
                // stats API fails, so "unknown" is not "empty").
                "nvs": crate::nvs_stats::as_json(),
                "max_personas": crate::personas::MAX_PERSONAS,
                // At-rest mode ("none"/"pin"/"vault"/"encrypted") and how
                // many phones can unlock this board (plan G2). Only reachable
                // here at all once genuinely unlocked — a locked board runs
                // `locked_relay_phase` instead, which never reaches
                // `dispatch_mgmt`; FIRMWARE_INFO is the surface that reports
                // this while locked (see its doc comment).
                "at_rest": at_rest.wire(),
                "unlock_phone_count": unlock_phone_count,
                "phone_relays": phone_relays.wire(),
                // Delivery self-check (heartwood_common::delivery_probe):
                // sessions redialled since boot because their own probes
                // stopped coming back, the current run of them with nothing
                // delivered in between, and the last one's evidence (host,
                // relay index, seconds since a delivered probe, last_rx age,
                // re-REQs, free/largest heap). Device-wide, so not in either
                // delegate shape.
                "delivery_selfcheck": {
                    "redials": ctx.selfcheck.redials(),
                    "streak": ctx.selfcheck.streak(),
                    "last_reason": ctx.selfcheck.last_reason(),
                },
                // Running firmware, so managers can show version state over
                // WiFi too — the FIRMWARE_INFO frame only answers over USB.
                "version": env!("CARGO_PKG_VERSION"),
                "board": crate::board::BOARD,
            });
            // Heap-fall diagnostics, inserted after the literal: inside the
            // `json!` they cost about 1.1 KB more app image than here.
            status["min_free_heap"] = unsafe { esp_idf_svc::sys::esp_get_minimum_free_heap_size() }.into();
            status["relay_connects"] = RELAY_CONNECTS.load(Ordering::Relaxed).into();
            // The pairing cap, for a manager to read rather than infer.
            status[mgmt::MAX_CLIENT_SLOTS_KEY] = heartwood_common::policy::MAX_CONNECT_SLOTS.into();
            status[heartwood_common::task_stacks::STACK_FREE_KEY] = stack_free();
            // Stored lengths of the largest hot blob and each cached picture
            // (`nvs_budget::BlobSizes`): lengths only, full reply only.
            status[heartwood_common::nvs_budget::BLOB_SIZES_KEY] =
                serde_json::from_str(&crate::nvs::blob_sizes(ctx.nvs).to_json(true))
                    .unwrap_or(serde_json::Value::Null);
            Ok(status)
        }

        // C4 verdict (schema §1.4). Every case resolves cleanly: an unknown
        // or reboot-cleared park is a no-op with an honest `applied`, never
        // an error. Single-guardian scope — only this master's parks resolve.
        "resolve_approval" => {
            let park_id = req
                .pointer("/params/park")
                .and_then(|v| v.as_str())
                .ok_or("resolve_approval requires params.park")?
                .to_string();
            let action_str = req
                .pointer("/params/action")
                .and_then(|v| v.as_str())
                .ok_or("resolve_approval requires params.action")?;
            let action = heartwood_common::escalate::parse_verdict_action(action_str)
                .ok_or("params.action must be approve-once, approve-remember or deny")?;
            let window = heartwood_common::escalate::clamp_window(
                req.pointer("/params/window").and_then(|v| v.as_u64()),
            );

            // A verdict resolves the park it names, on this master only.
            let park_idx = ctx.parks.iter().position(|p| {
                ctx.policy_engine.approval_is_current(p.authority_epoch) && heartwood_common::escalate::park_verdict_matches(
                    &p.park_id,
                    p.master_slot,
                    &park_id,
                    master_slot,
                )
            });
            let park_live = park_idx.is_some();
            let tombstone = ctx
                .park_tombstones
                .iter()
                .find(|t| {
                    ctx.policy_engine.approval_is_current(t.authority_epoch) && heartwood_common::escalate::park_verdict_matches(
                        &t.park_id,
                        t.master_slot,
                        &park_id,
                        master_slot,
                    )
                })
                .cloned();

            let mut completed = false;
            let mut allow_installed = false;
            let mut policy_written = false;
            match action {
                heartwood_common::escalate::VerdictAction::ApproveOnce => {
                    if let Some(idx) = park_idx {
                        let park = ctx.parks.remove(idx);
                        // complete_parked installs the allow first, so even a
                        // failed completion leaves the retry window in place.
                        allow_installed = true;
                        completed = complete_parked(&mut s.tls, ctx, park, window);
                    } else if let Some(t) = tombstone {
                        ctx.policy_engine.install_transient_allow(
                            master_slot,
                            t.client_hex,
                            t.key,
                            t.identity,
                            window,
                        );
                        allow_installed = true;
                    }
                }
                heartwood_common::escalate::VerdictAction::ApproveRemember => {
                    let policy = exact_policy_from_request(req)?;
                    let approved_identity = park_idx
                        .and_then(|idx| ctx.parks[idx].identity)
                        .or_else(|| tombstone.as_ref().and_then(|t| t.identity));
                    let client_hex = park_idx
                        .map(|idx| ctx.parks[idx].client_hex.clone())
                        .or_else(|| tombstone.as_ref().map(|t| t.client_hex.clone()));
                    if let Some(client_hex) = client_hex {
                        if let Some(slot_index) = ctx
                            .policy_engine
                            .find_slot_by_pubkey(master_slot, &client_hex)
                            .map(|slot| slot.slot_index)
                        {
                            let snapshot = ctx.policy_engine.snapshot_slot_state(master_slot);
                            ctx.policy_engine
                                .set_exact_slot_policy(
                                    master_slot,
                                    slot_index,
                                    policy.allowed_methods.clone(),
                                    policy.allowed_kinds.clone(),
                                    policy.auto_approve,
                                )
                                .map_err(|e| format!("policy write: {e}"))?;
                            ctx.policy_engine.set_slot_family_flags(
                                master_slot,
                                slot_index,
                                policy.escalate,
                                policy.petition_on_deny,
                                policy.audit_child_wrap,
                                policy.guardian_notice_wrap,
                                policy.bound_identity.clone(),
                            );
                            if let Some(identity) = approved_identity {
                                ctx.policy_engine.record_identity(master_slot, Ok(&client_hex), &identity);
                                let remembered = ctx.policy_engine.find_slot_by_pubkey(master_slot, &client_hex)
                                    .is_some_and(|slot| heartwood_common::policy::client_identity_approved(slot, Some(&client_hex), &identity));
                                if !remembered {
                                    ctx.policy_engine.restore_slot_state(snapshot);
                                    return Err("consent_capacity: remove an unused persona approval or choose approve-once".into());
                                }
                            }
                            persist_slot_mutation_or_rollback(
                                ctx,
                                master_slot,
                                snapshot,
                                "resolve_approval policy",
                            )?;
                            policy_written = true;
                        } else {
                            log::warn!(
                                "[relay] resolve_approval: client slot no longer exists"
                            );
                        }
                    }
                    if let Some(idx) = park_idx {
                        let mut park = ctx.parks.remove(idx);
                        // This same current request was just explicitly approved;
                        // policy replacement invalidated every other old park.
                        park.authority_epoch = ctx.policy_engine.approval_epoch();
                        // A short allow guarantees the completion dispatch is
                        // silent even where the written policy is narrower
                        // than this exact ask; the policy is the durable half.
                        completed = complete_parked(
                            &mut s.tls,
                            ctx,
                            park,
                            heartwood_common::escalate::WINDOW_DEFAULT_SECS,
                        );
                    }
                }
                heartwood_common::escalate::VerdictAction::Deny => {
                    if let Some(idx) = park_idx {
                        let park = ctx.parks.remove(idx);
                        deny_parked(&mut s.tls, ctx, park);
                    }
                }
            }
            ctx.park_tombstones.retain(|t| t.park_id != park_id);
            let applied = heartwood_common::escalate::applied_value(
                action,
                completed,
                allow_installed,
                policy_written,
            );
            Ok(serde_json::json!({
                "park": if park_live { "live" } else { "expired" },
                "applied": applied,
            }))
        }

        other => Err(format!("unknown method: {other}")),
    }
}

/// Re-encrypt `response_json` to `recipient_hex`, build + sign a `kind` envelope
/// authored by the resolved identity (master or persona), and publish it. The
/// author pubkey is recomputed from `signing_secret` (never trusted from input),
/// so the envelope is authored by the addressed identity itself. A transport
/// failure propagates.
#[allow(clippy::too_many_arguments)]
fn sign_and_publish(
    tls: &mut Tls,
    secp: &Arc<Secp256k1<SignOnly>>,
    signing_secret: &[u8; 32],
    conversation_key: &[u8; 32],
    recipient_hex: &str,
    kind: u64,
    created_at: u64,
    response_json: String,
) -> Result<(), String> {
    let signed = seal_reply(
        secp,
        signing_secret,
        conversation_key,
        recipient_hex,
        kind,
        created_at,
        response_json,
    )?;
    publish_sealed(tls, &signed)
}

/// Seal and sign a reply without sending it.
///
/// Split out of [`sign_and_publish`] so an approved answer can be built once
/// and then offered to more than one session, or held for the next one (#82).
/// What comes back is bound to `recipient_hex` twice over (the `p` tag and
/// the NIP-44 ciphertext, which only that client's conversation key opens), so
/// a sealed reply can never be re-addressed by whoever ends up publishing it.
fn seal_reply(
    secp: &Arc<Secp256k1<SignOnly>>,
    signing_secret: &[u8; 32],
    conversation_key: &[u8; 32],
    recipient_hex: &str,
    kind: u64,
    created_at: u64,
    response_json: String,
) -> Result<SignedEvent, String> {
    let response_len = response_json.len();
    crate::crash_crumb::set(&format!("relay encrypt kind {kind} {response_len}B"));
    let nonce = random_nonce_32();
    let ciphertext = nip44::encrypt_owned(conversation_key, response_json, &nonce)
        .map_err(|e| format!("encrypt: {e}"))?;
    crate::crash_crumb::set(&format!("relay envelope kind {kind}"));

    let keypair = Keypair::from_seckey_slice(secp, signing_secret)
        .map_err(|_| "invalid signing secret".to_string())?;
    let (xonly, _) = keypair.x_only_public_key();

    let unsigned = UnsignedEvent {
        pubkey: hex_encode(&xonly.serialize()),
        created_at,
        kind,
        tags: vec![vec!["p".to_string(), recipient_hex.to_string()]],
        content: ciphertext,
    };
    let event_id = nip46::compute_event_id(&unsigned);
    let sig = sign::sign_hash(secp, signing_secret, &event_id).map_err(|e| format!("sign: {e}"))?;

    Ok(SignedEvent {
        id: hex_encode(&event_id),
        pubkey: unsigned.pubkey,
        created_at: unsigned.created_at,
        kind: unsigned.kind,
        tags: unsigned.tags,
        content: unsigned.content,
        sig: hex_encode(&sig),
    })
}

/// Put an already-sealed reply on the wire.
fn publish_sealed(tls: &mut Tls, signed: &SignedEvent) -> Result<(), String> {
    let kind = signed.kind;
    let event_len = ws_send_event(tls, signed)?;
    log::info!(
        "[relay] published kind:{kind} response ({} bytes)",
        event_len
    );
    Ok(())
}

/// Publish an approved reply, or keep it for the next session (#82).
///
/// A reply is addressed to a client pubkey, not to a socket, so the session
/// the request arrived on is not the only one that can carry the answer and
/// its death is not a reason to throw the answer away. Every live session is
/// offered it (a second configured relay is one the client was handed in the
/// bunker URI, #92), and only if none will take it does it go to the RAM-only
/// outbox to wait for the next.
///
/// Called only for work the owner approved. A denial, an expiry or a refusal
/// is published the old way and lost if it cannot go out, which costs its
/// caller nothing it was not already going to get from a timeout.
/// An earned spend grant is armed only for the client the reply is actually
/// addressed to (#137).
///
/// The pending slot is claimed next to the dispatch that filled it, so these
/// two agree by construction. If they ever stop agreeing the plumbing is
/// wrong, and no grant is the right answer to that: it costs a card.
fn earned_for(
    earned: Option<heartwood_common::note_cmd::Earned>,
    client_pubkey: &[u8; 32],
) -> Option<heartwood_common::note_cmd::Earned> {
    earned.filter(|e| {
        let mine = e.client == heartwood_common::note_cmd::GrantClient::Relay(*client_pubkey);
        if !mine {
            log::error!("[relay] earned grant is not this reply's client; dropped");
        }
        mine
    })
}

#[allow(clippy::too_many_arguments)]
fn publish_reply_or_hold(
    sessions: &mut [RelaySession],
    ctx: &mut SignCtx,
    client_pubkey: &[u8; 32],
    master_slot: u8,
    request_id: &str,
    signed: SignedEvent,
    decision: heartwood_common::held_reply::Decision,
    earned: Option<heartwood_common::note_cmd::Earned>,
) {
    let earned = earned_for(earned, client_pubkey);
    for index in publish_order(sessions) {
        let session = &mut sessions[index];
        match publish_sealed(&mut session.tls, &signed) {
            Ok(()) => {
                // The `ck1` is on its way, so what the export earned is a
                // grant now and its window starts here (#137).
                if let Some(earned) = earned {
                    crate::notes::arm_earned_grant(earned);
                }
                return;
            }
            Err(e) => log::warn!(
                "[relay] {} would not take the reply for {request_id}: {e}",
                relay_host(&session.url)
            ),
        }
    }
    hold_reply(ctx, client_pubkey, master_slot, request_id, &signed, decision, earned);
}

/// Which sessions to offer a reply to, in order.
///
/// Configured relays first. Those are the list every bunker URI advertises, so
/// a client is listening on one of them; a pinned session belongs to whichever
/// pairing dialled it and is only worth trying when nothing configured is up.
/// The previous behaviour simply took session zero, whatever it was.
fn publish_order(sessions: &[RelaySession]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..sessions.len()).filter(|i| !sessions[*i].pinned).collect();
    order.extend((0..sessions.len()).filter(|i| sessions[*i].pinned));
    order
}

/// Put a sealed reply in the outbox for the next session (#82).
#[allow(clippy::too_many_arguments)]
fn hold_reply(
    ctx: &mut SignCtx,
    client_pubkey: &[u8; 32],
    master_slot: u8,
    request_id: &str,
    signed: &SignedEvent,
    decision: heartwood_common::held_reply::Decision,
    earned: Option<heartwood_common::note_cmd::Earned>,
) {
    use heartwood_common::held_reply::{Decision, HeldReply, HoldOutcome};

    // The note id travels with the reply and is armed on delivery, never
    // here (#137), and only ever for this reply's own client.
    let earned_note = earned_for(earned, client_pubkey).map(|e| e.id);

    if decision != Decision::Approved {
        // The queue refuses it anyway; skip the serialise.
        log::warn!("[relay] reply for {request_id} could not be published; not held (refused)");
        return;
    }
    let Ok(payload) = serde_json::to_string(&("EVENT", signed)) else {
        log::warn!("[relay] approved reply for {request_id} could not be held: serialise failed");
        return;
    };
    let now = crate::uptime_s() as u32;
    let outcome = ctx.held_replies.hold(
        HeldReply {
            client: *client_pubkey,
            master_slot,
            request_id: request_id.to_string(),
            payload,
            held_at: now,
            attempts: 0,
            earned: earned_note,
        },
        decision,
        now,
    );
    match outcome {
        HoldOutcome::Held { evicted } => {
            log::info!(
                "[relay] approved reply for {request_id} held for the next session ({} held, {} B)",
                ctx.held_replies.len(),
                ctx.held_replies.bytes()
            );
            for id in evicted {
                log::warn!("[relay] held reply for {id} evicted to make room");
            }
        }
        HoldOutcome::TooLarge => log::warn!(
            "[relay] approved reply for {request_id} is too large to hold; dropped"
        ),
        // Unreachable: refusals return above.
        HoldOutcome::Refused => {}
    }
}

/// Expire held replies, and offer what is left to a live session (#82).
///
/// The expiry runs whether or not anything is connected: the point of the
/// window is that a `ck1` does not sit in RAM waiting for a network that is
/// not coming back, and a device with no session is exactly the case where
/// nothing else would look at the outbox.
fn flush_held_replies(ctx: &mut SignCtx, sessions: &mut [RelaySession]) {
    let now = crate::uptime_s() as u32;
    let expired = ctx.held_replies.expire(now);
    if expired > 0 {
        log::warn!("[relay] {expired} approved reply(ies) expired undelivered");
    }
    if sessions.is_empty() || ctx.held_replies.is_empty() {
        return;
    }
    for _ in 0..heartwood_common::held_reply::HELD_REPLY_MAX {
        let Some(client) = ctx.held_replies.next_client(now) else {
            return;
        };
        let Some(reply) = ctx.held_replies.take(&client, now) else {
            return;
        };
        // The pairing this was approved for may have been revoked while the
        // device was off the air. An answer is not a capability a client keeps
        // after its slot goes.
        let client_hex = hex_encode(&reply.client);
        if ctx
            .policy_engine
            .find_slot_by_pubkey(reply.master_slot, &client_hex)
            .is_none()
        {
            log::warn!(
                "[relay] held reply for {} dropped: that client is no longer bound",
                reply.request_id
            );
            continue;
        }
        let mut sent = false;
        for index in publish_order(sessions) {
            if ws_send(&mut sessions[index].tls, OP_TEXT, reply.payload.as_bytes()).is_ok() {
                sent = true;
                break;
            }
        }
        if sent {
            log::info!(
                "[relay] held reply for {} delivered on a later session",
                reply.request_id
            );
            // Delivery, not the dispatch, is what earns the spend grant, and
            // the window starts now (#137). The client comes from the reply
            // that actually went out.
            if let Some(note_id) = reply.earned.as_deref() {
                crate::notes::arm_delivered_grant(note_id, &reply.client);
            }
            continue;
        }
        // Nothing live took it, so nothing live will take the rest either.
        let id = reply.request_id.clone();
        if !ctx.held_replies.requeue(reply) {
            log::warn!("[relay] held reply for {id} dropped: no session would take it");
        }
        return;
    }
}

/// Serialise and mask an EVENT command onto the socket. The generic `ws_send`
/// path first builds a JSON String and then copies it into a masked frame;
/// for a large NIP-46 response neither copy is needed.
fn ws_send_event(tls: &mut Tls, event: &SignedEvent) -> Result<usize, String> {
    ws_send_framed(tls, "EVENT", event)
}

/// A NIP-42 sign-in goes out as `["AUTH", <event>]`. Carried as an ordinary
/// EVENT instead, a relay written strictly from the NIP treats the 22242 as a
/// publish: it OKs it, never authenticates the connection, and closes the REQ
/// `auth-required:` again (strfry tolerates both, which hid this at bench).
fn ws_send_auth(tls: &mut Tls, event: &SignedEvent) -> Result<usize, String> {
    ws_send_framed(tls, "AUTH", event)
}

/// Serialise and mask one command frame straight onto the socket.
///
/// The frame goes out a 512-byte piece at a time (`heartwood_common::ws_frame`)
/// instead of as one masked copy. For a sealed reply that copy was a second
/// allocation the size of the ciphertext, beside the one the event already
/// holds, and on a fragmented no-PSRAM heap it aborted the allocator after
/// `response_transportable` had passed the reply: a T-Display panic asking
/// for 14,526 B under "relay envelope kind 24134". A send that fails part-way
/// leaves a partial frame on the socket, as a failed whole-frame write could,
/// so the session is not usable after an `Err`.
fn ws_send_framed(tls: &mut Tls, command: &'static str, event: &SignedEvent) -> Result<usize, String> {
    use heartwood_common::ws_frame::{event_payload_len, write_event_frame, CHUNK_LEN};

    let payload_len = event_payload_len(command, event).map_err(|e| format!("serialise: {e}"))?;
    crate::crash_crumb::set(&format!("relay websocket kind {} {}B", event.kind, payload_len));
    let mut piece = Vec::new();
    piece
        .try_reserve_exact(CHUNK_LEN)
        .map_err(|_| "ws send: no memory for the frame buffer".to_string())?;
    piece.resize(CHUNK_LEN, 0);
    let mask = esp_random().to_le_bytes();
    write_event_frame(command, event, payload_len, mask, &mut piece, |bytes| {
        tls.write_all(bytes)
    })
    .map_err(|e| format!("ws send: {e:?}"))?;
    Ok(payload_len)
}

fn snippet(raw: &[u8], n: usize) -> String {
    String::from_utf8_lossy(&raw[..raw.len().min(n)]).into_owned()
}

/// 32-byte random NIP-44 nonce via `fill_random` (true entropy in both tiers).
fn random_nonce_32() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    crate::fill_random(&mut nonce);
    nonce
}

// --- Minimal RFC 6455 over EspTls ---

const OP_TEXT: u8 = 0x1;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// A decoded inbound WebSocket message (owned, so handling it can borrow the
/// connection mutably to publish a reply without aliasing the read buffer).
enum WsMsg {
    Text(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
    Other,
}

fn ws_handshake(tls: &mut Tls, host: &str, started: Instant) -> Result<Option<u64>, String> {
    let mut socket_mode = NonblockingSocketGuard::enter(tls)
        .map_err(|e| format!("ws upgrade nonblocking setup: {e}"))?;
    let result = ws_handshake_nonblocking(tls, host, started);
    let restored = socket_mode
        .restore()
        .map_err(|e| format!("ws upgrade socket flags restore: {e}"));
    match (result, restored) {
        (Ok(clock), Ok(())) => Ok(clock),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(restore_error)) => Err(format!("{error}; {restore_error}")),
    }
}

fn ws_handshake_nonblocking(
    tls: &mut Tls,
    host: &str,
    started: Instant,
) -> Result<Option<u64>, String> {
    // A fixed Sec-WebSocket-Key is fine for a client that doesn't verify the
    // Accept header — security is TLS + NIP-44, not the WS nonce. (RFC example.)
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut unwritten = req.as_bytes();
    while !unwritten.is_empty() {
        ensure_upgrade_deadline(started)?;
        let result = tls.write(unwritten);
        match upgrade_io_action(started, &result) {
            DeadlineIoAction::Progress(written) => unwritten = &unwritten[written..],
            DeadlineIoAction::Retry => FreeRtos::delay_ms(5),
            DeadlineIoAction::Closed => return Err("ws req: zero-length write".into()),
            DeadlineIoAction::Failed => {
                let detail = result
                    .err()
                    .map(|error| format!("{error:?}"))
                    .unwrap_or_else(|| "unknown nonblocking write failure".into());
                return Err(format!("ws req: {detail}"));
            }
            DeadlineIoAction::DeadlineExceeded => {
                return Err("ws upgrade deadline exceeded".into());
            }
        }
    }

    // 4 KB, on the heap, because 1 KB was not enough for a real relay.
    //
    // Measured 2026-09-07 by sending this exact request to the four relays this
    // firmware ships pointed at: the upgrade response headers were 255, 623,
    // 748 and 1275 bytes. The 1275-byte one overflowed the old 1 KB stack array
    // before `\r\n\r\n` appeared, so the loop below hit "headers too large" and
    // that relay could NEVER be used -- on every boot, silently, with the
    // rotation quietly falling through to the next one. A relay behind a proxy
    // that adds a few headers is entirely ordinary; 1 KB was simply too tight.
    //
    // Heap rather than a bigger stack array: this runs on the relay task and
    // 4 KB is a meaningful slice of its stack, while the heap has room.
    //
    // Known and deliberately unchanged: bytes arriving after the header
    // terminator in the same read are discarded rather than handed to the
    // session's rx buffer. Harmless today because relays send nothing until we
    // publish a REQ, but it is a latent bug and not one to fix in the same
    // change as a buffer size.
    let mut buf = vec![0u8; 4096];
    let mut n = 0usize;
    loop {
        ensure_upgrade_deadline(started)?;
        let result = tls.read(&mut buf[n..]);
        let r = match upgrade_io_action(started, &result) {
            DeadlineIoAction::Progress(read) => read,
            DeadlineIoAction::Retry => {
                FreeRtos::delay_ms(5);
                continue;
            }
            DeadlineIoAction::Closed => return Err("ws handshake: eof".into()),
            DeadlineIoAction::Failed => {
                let detail = result
                    .err()
                    .map(|error| format!("{error:?}"))
                    .unwrap_or_else(|| "unknown nonblocking read failure".into());
                return Err(format!("ws resp: {detail}"));
            }
            DeadlineIoAction::DeadlineExceeded => {
                return Err("ws upgrade deadline exceeded".into());
            }
        };
        n += r;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if n == buf.len() {
            return Err("ws handshake: headers too large".into());
        }
    }
    let resp = core::str::from_utf8(&buf[..n]).unwrap_or("");
    if !resp.contains(" 101 ") {
        return Err(format!(
            "ws handshake not 101: {}",
            &resp[..resp.len().min(64)]
        ));
    }
    ensure_upgrade_deadline(started)?;
    Ok(server_date(resp))
}

/// The relay's own clock, out of the `Date` header of the upgrade response.
///
/// This is the signer's only trustworthy source of wall time: it has no RTC,
/// and RFC 9110 has every origin server with a clock stamp this on the
/// response. Absent or unparseable is not an error — the caller simply has no
/// clock from this relay and behaves as it did before it asked.
fn server_date(resp: &str) -> Option<u64> {
    resp.lines()
        .find(|line| line.len() > 5 && line[..5].eq_ignore_ascii_case("date:"))
        .and_then(|line| heartwood_common::http_date::parse_http_date(&line[5..]))
}

fn ensure_upgrade_deadline(started: Instant) -> Result<(), String> {
    if heartwood_common::deadline::remaining_timeout_ms(WS_UPGRADE_TIMEOUT, started.elapsed())
        .is_none()
    {
        Err("ws upgrade deadline exceeded".into())
    } else {
        Ok(())
    }
}

fn upgrade_io_action(
    started: Instant,
    result: &Result<usize, esp_idf_svc::sys::EspError>,
) -> DeadlineIoAction {
    let event = match result {
        Ok(transferred) => NonblockingIoEvent::Progress(*transferred),
        Err(error) if retryable_tls_io_error(&error) => NonblockingIoEvent::WouldBlock,
        Err(_) => NonblockingIoEvent::Failed,
    };
    deadline_io_action(WS_UPGRADE_TIMEOUT, started.elapsed(), event)
}

/// EspTls forwards negative raw ESP-IDF/mbedTLS read/write results unchanged.
/// WANT_READ/WANT_WRITE are already negative; errno constants are positive and
/// therefore match only in their negated form. Positive EWOULDBLOCK belongs to
/// EspTls's separate async-connect API and is not a read/write retry here.
fn retryable_tls_io_error(error: &esp_idf_svc::sys::EspError) -> bool {
    retryable_tls_io_code(
        error.code(),
        esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_READ,
        esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_WRITE,
        esp_idf_svc::sys::EAGAIN as i32,
        esp_idf_svc::sys::EWOULDBLOCK as i32,
    )
}

/// Send a masked client frame (RFC 6455 §5.3 mandates client→server masking).
fn ws_send(tls: &mut Tls, opcode: u8, payload: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode); // FIN + opcode
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len < 65536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask = esp_random().to_le_bytes();
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    tls.write_all(&frame).map_err(|e| format!("ws send: {e:?}"))
}

/// One timed read into the accumulation buffer. Returns the number of bytes
/// appended; `0` means the recv timeout fired with no data (a normal idle tick),
/// which lets the caller ping / check the silence deadline. A real socket error
/// or EOF propagates and triggers a reconnect.
fn pump(tls: &mut Tls, rx: &mut Vec<u8>) -> Result<usize, String> {
    // Rolling activity marker: this is where the loop spends its idle time
    // (blocked in the TLS read). If a panic strikes inside mbedTLS here — the
    // suspect for the healthy-memory crashes since dynamic buffers landed —
    // the next boot reports "relay reading" instead of a blank breadcrumb.
    crate::crash_crumb::set("relay reading");
    let mut tmp = [0u8; 1024];
    match tls.read(&mut tmp) {
        Ok(0) => Err("relay closed (eof)".into()),
        Ok(n) => {
            rx.extend_from_slice(&tmp[..n]);
            Ok(n)
        }
        Err(e) => {
            // SO_RCVTIMEO surfaces as WANT_READ/WANT_WRITE — not an error, just
            // "nothing yet". mbedTLS resumes any partial record on the next read.
            let c = e.code();
            if c == esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_READ
                || c == esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_WRITE
            {
                Ok(0)
            } else {
                Err(format!("ws read: {e:?}"))
            }
        }
    }
}

/// Pop one complete WebSocket frame from the front of `rx` if fully buffered.
/// `Ok(None)` means "need more bytes". An oversize frame is SKIPPED, not fatal —
/// see below. Server→client frames are unmasked per RFC 6455, but we honour the
/// mask bit.
///
/// `skip` carries the bytes still owed from an over-cap frame across calls,
/// since one can span several reads.
fn try_parse(rx: &mut Vec<u8>, skip: &mut usize) -> Result<Option<WsMsg>, String> {
    // Finish discarding an oversize frame before looking for the next header,
    // otherwise its body would be parsed as one.
    if *skip > 0 {
        let n = (*skip).min(rx.len());
        rx.drain(0..n);
        *skip -= n;
        if *skip > 0 {
            return Ok(None); // more of the doomed frame still to come
        }
    }
    if rx.len() < 2 {
        return Ok(None);
    }
    let opcode = rx[0] & 0x0F;
    let masked = rx[1] & 0x80 != 0;
    let mut len = (rx[1] & 0x7F) as usize;
    let mut off = 2;
    if len == 126 {
        if rx.len() < 4 {
            return Ok(None);
        }
        len = u16::from_be_bytes([rx[2], rx[3]]) as usize;
        off = 4;
    } else if len == 127 {
        if rx.len() < 10 {
            return Ok(None);
        }
        let declared = u64::from_be_bytes(rx[2..10].try_into().unwrap());
        // `usize` is 32 bits on this chip, so a declared length above u32 would
        // TRUNCATE — 0x1_0000_0000 would read as a 0-byte frame and desync the
        // stream against a body that is still arriving. No relay sends one
        // legitimately, so treat it as a broken peer rather than trying to
        // resync. Anything merely over the cap falls through to the skip below,
        // which is the path a >64KB event addressed to us takes.
        if declared > u32::MAX as u64 {
            return Err(format!("ws frame length {declared} is not credible"));
        }
        len = declared as usize;
        off = 10;
    }
    if len > MAX_WS_FRAME {
        // Drop the frame, KEEP the session.
        //
        // This used to return Err, which `session_step` propagates as "the
        // session is dead". That handed anyone a remote off-switch: the
        // subscription is `{"kinds":[24133],"#p":[<our pubkeys>]}`, and our
        // pubkey is public — it is the host of every bunker URI we issue. So
        // any unauthenticated party could publish an over-cap kind-24133 event
        // p-tagged to us and knock us off the relay, before a single byte was
        // decrypted or the sender was even looked at. The primary session then
        // fails over to a DIFFERENT relay (relay_idx advances) and a pinned one
        // backs off 15s doubling to 600s; either way the client watching the
        // old relay sees silence. Worse, the subscription is `limit:0` with no
        // `since`, so every request published during the gap is lost for good
        // rather than replayed on reconnect.
        //
        // Nothing about the STREAM is broken here, only this one message: the
        // header tells us exactly where the next frame starts. So skip it. The
        // body may not have arrived yet, hence `skip` carries the remainder.
        let total = off + if masked { 4 } else { 0 } + len;
        let n = total.min(rx.len());
        rx.drain(0..n);
        *skip = total - n;
        log::warn!("[relay] skipping oversize frame ({len}B > {MAX_WS_FRAME}B cap); session kept");
        // Counts as activity so the silence watchdog doesn't then trip, and
        // lets session_step reclaim any rx capacity the frame forced.
        return Ok(Some(WsMsg::Other));
    }
    let mask = if masked {
        if rx.len() < off + 4 {
            return Ok(None);
        }
        let m = [rx[off], rx[off + 1], rx[off + 2], rx[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    if rx.len() < off + len {
        return Ok(None); // payload not fully arrived yet
    }
    let mut payload = rx[off..off + len].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    rx.drain(0..off + len);
    Ok(Some(match opcode {
        OP_TEXT => WsMsg::Text(payload),
        OP_PING => WsMsg::Ping(payload),
        OP_PONG => WsMsg::Pong,
        OP_CLOSE => WsMsg::Close,
        _ => WsMsg::Other,
    }))
}

fn tls_socket_fd(tls: &Tls) -> Result<core::ffi::c_int, String> {
    use esp_idf_svc::sys;
    let mut fd: core::ffi::c_int = -1;
    let result = unsafe { sys::esp_tls_get_conn_sockfd(tls.context_handle() as *mut _, &mut fd) };
    if result != sys::ESP_OK || fd < 0 {
        Err(format!("get sockfd failed (err {result}, fd {fd})"))
    } else {
        Ok(fd)
    }
}

/// Scoped nonblocking mode for the HTTP Upgrade only. `lwip_fcntl(F_GETFL)`
/// gives us the socket's exact original flags; every exit explicitly restores
/// them, with Drop as a second best-effort guard if restoration itself fails.
struct NonblockingSocketGuard {
    fd: core::ffi::c_int,
    original_flags: core::ffi::c_int,
    restored: bool,
}

impl NonblockingSocketGuard {
    fn enter(tls: &Tls) -> Result<Self, String> {
        use esp_idf_svc::sys;
        let fd = tls_socket_fd(tls)?;
        let original_flags = unsafe { sys::lwip_fcntl(fd, sys::F_GETFL as i32, 0) };
        if original_flags < 0 {
            return Err(format!("fcntl F_GETFL failed (rc {original_flags})"));
        }
        let nonblocking_flags = original_flags | sys::O_NONBLOCK as i32;
        let result = unsafe { sys::lwip_fcntl(fd, sys::F_SETFL as i32, nonblocking_flags) };
        if result != 0 {
            return Err(format!("fcntl F_SETFL O_NONBLOCK failed (rc {result})"));
        }
        Ok(Self {
            fd,
            original_flags,
            restored: false,
        })
    }

    fn restore(&mut self) -> Result<(), String> {
        if self.restored {
            return Ok(());
        }
        let result = unsafe {
            esp_idf_svc::sys::lwip_fcntl(
                self.fd,
                esp_idf_svc::sys::F_SETFL as i32,
                self.original_flags,
            )
        };
        if result != 0 {
            return Err(format!("fcntl F_SETFL restore failed (rc {result})"));
        }
        self.restored = true;
        Ok(())
    }
}

impl Drop for NonblockingSocketGuard {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            log::error!("[relay] TLS socket flag restore failed: {error}");
        }
    }
}

/// Apply a receive timeout to the live TLS socket so the steady-state relay
/// pump periodically returns to its ping, silence, trial, and USB work.
fn set_socket_timeout(
    tls: &mut Tls,
    option: i32,
    option_name: &str,
    ms: i64,
) -> Result<(), String> {
    use esp_idf_svc::sys;
    let fd = tls_socket_fd(tls)?;
    let tv = sys::timeval {
        tv_sec: (ms / 1000) as _,
        tv_usec: ((ms % 1000) * 1000) as _,
    };
    let rc = unsafe {
        sys::lwip_setsockopt(
            fd,
            sys::SOL_SOCKET as i32,
            option,
            &tv as *const _ as *const core::ffi::c_void,
            core::mem::size_of::<sys::timeval>() as sys::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!("setsockopt {option_name} failed (rc {rc})"));
    }
    Ok(())
}

fn set_recv_timeout(tls: &mut Tls, ms: i64) -> Result<(), String> {
    set_socket_timeout(tls, esp_idf_svc::sys::SO_RCVTIMEO as i32, "SO_RCVTIMEO", ms)
}

fn set_send_timeout(tls: &mut Tls, ms: i64) -> Result<(), String> {
    set_socket_timeout(tls, esp_idf_svc::sys::SO_SNDTIMEO as i32, "SO_SNDTIMEO", ms)
}

fn esp_random() -> u32 {
    unsafe { esp_idf_svc::sys::esp_random() }
}
