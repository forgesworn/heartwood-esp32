// common/src/types.rs
//
// Shared types and constants for heartwood-esp32.
#[allow(unused_imports)]
use alloc::{format, string::{String, ToString}, vec, vec::Vec};


use zeroize::Zeroize;

/// HMAC domain prefix: "nsec-tree\0" as bytes.
pub const DOMAIN_PREFIX: &[u8] = b"nsec-tree\0";

/// BIP-32 derivation path for mnemonic root.
/// Matches heartwood-core exactly.
pub const MNEMONIC_PATH: &str = "m/44'/1237'/727'/0'/0'";

/// Serial provisioning magic bytes ("HW").
pub const MAGIC_BYTES: [u8; 2] = [0x48, 0x57];

/// Serial ACK byte.
pub const ACK: u8 = 0x06;

/// Serial NACK byte.
pub const NACK: u8 = 0x15;

/// Total provisioning frame length: 2 magic + 32 secret + 4 CRC32.
pub const PROVISION_FRAME_LEN: usize = 38;

// --- Frame protocol (Phase 3) ---
pub const FRAME_TYPE_PROVISION: u8 = 0x01;
pub const FRAME_TYPE_NIP46_REQUEST: u8 = 0x02;
pub const FRAME_TYPE_NIP46_RESPONSE: u8 = 0x03;
pub const FRAME_TYPE_ACK: u8 = 0x06;
pub const FRAME_TYPE_NACK: u8 = 0x15;

// --- Phase 4: multi-master + transport ---
pub const FRAME_TYPE_PROVISION_REMOVE: u8 = 0x04;
pub const FRAME_TYPE_PROVISION_LIST: u8 = 0x05;
pub const FRAME_TYPE_PROVISION_LIST_RESPONSE: u8 = 0x07;
pub const FRAME_TYPE_ENCRYPTED_REQUEST: u8 = 0x10;
pub const FRAME_TYPE_ENCRYPTED_RESPONSE: u8 = 0x11;
pub const FRAME_TYPE_POLICY_PUSH: u8 = 0x20;
pub const FRAME_TYPE_SESSION_AUTH: u8 = 0x21;
pub const FRAME_TYPE_SESSION_ACK: u8 = 0x22;
/// host -> device: end the authenticated bridge session. Payload: the 32-byte
/// bridge secret, so only the holder can log it out (no one else can knock a
/// working bridge off). ACK when the session was ended, NACK otherwise. A host
/// sends it before letting go of the port; heartwoodd, which holds its session
/// for life, never does.
pub const FRAME_TYPE_SESSION_END: u8 = 0x2D;
pub const FRAME_TYPE_SET_BRIDGE_SECRET: u8 = 0x23;
pub const FRAME_TYPE_FACTORY_RESET: u8 = 0x24;
pub const FRAME_TYPE_SET_PIN: u8 = 0x25;
pub const FRAME_TYPE_PIN_UNLOCK: u8 = 0x26;

// --- Phase 5: policy management ---
pub const FRAME_TYPE_POLICY_LIST_REQUEST: u8 = 0x27;  // host -> device: payload = master_slot (1 byte)
pub const FRAME_TYPE_POLICY_LIST_RESPONSE: u8 = 0x28; // device -> host: payload = JSON Vec<ClientPolicy>
pub const FRAME_TYPE_POLICY_REVOKE: u8 = 0x29;        // host -> device: payload = master_slot (1) + client_pubkey_hex (64 bytes ASCII)
pub const FRAME_TYPE_POLICY_UPDATE: u8 = 0x2A;        // host -> device: payload = master_slot (1) + JSON ClientPolicy
pub const FRAME_TYPE_BUNKER_URI_REQUEST: u8 = 0x2B;   // host -> device: payload = master_slot (1) + relay_urls (JSON string array)
pub const FRAME_TYPE_BUNKER_URI_RESPONSE: u8 = 0x2C;  // device -> host: payload = complete bunker:// URI with secret

// --- Phase 6: per-client connection slots ---
pub const FRAME_TYPE_CONNSLOT_CREATE: u8 = 0x40;           // host -> device: master_slot (1) + label (JSON string)
pub const FRAME_TYPE_CONNSLOT_CREATE_RESP: u8 = 0x41;      // device -> host: slot_index (1) + JSON { secret_hex, bunker_uri }
pub const FRAME_TYPE_CONNSLOT_LIST: u8 = 0x42;             // host -> device: master_slot (1), or master_slot (1) + from (1) for one page
pub const FRAME_TYPE_CONNSLOT_LIST_RESP: u8 = 0x43;        // device -> host: JSON array of slot summaries (secrets redacted), or a page {"clients":[...],"next":N|null}
pub const FRAME_TYPE_CONNSLOT_UPDATE: u8 = 0x44;           // host -> device: master_slot (1) + JSON ConnectSlot (partial)
pub const FRAME_TYPE_CONNSLOT_UPDATE_RESP: u8 = 0x45;      // device -> host: ok/err JSON
pub const FRAME_TYPE_CONNSLOT_REVOKE: u8 = 0x46;           // host -> device: master_slot (1) + slot_index (1)
pub const FRAME_TYPE_CONNSLOT_REVOKE_RESP: u8 = 0x47;      // device -> host: ok/err JSON
pub const FRAME_TYPE_CONNSLOT_URI: u8 = 0x48;              // host -> device: master_slot (1) + slot_index (1) + relay_urls (JSON)
pub const FRAME_TYPE_CONNSLOT_URI_RESP: u8 = 0x49;         // device -> host: complete bunker:// URI with secret

// --- Phase 7: backup/restore ---
pub const FRAME_TYPE_BACKUP_EXPORT_REQUEST: u8 = 0x50;   // host -> device: empty payload (one frame, answered 0x51), or [0x01] for a record stream (answered 0x68 by firmware advertising backup_stream_v1; older firmware ignores the byte and answers 0x51)
pub const FRAME_TYPE_BACKUP_EXPORT_RESPONSE: u8 = 0x51;  // device -> host: JSON BackupPayload
pub const FRAME_TYPE_BACKUP_IMPORT_REQUEST: u8 = 0x52;   // host -> device: JSON BackupPayload (matched masters only)
pub const FRAME_TYPE_BACKUP_IMPORT_RESPONSE: u8 = 0x53;  // device -> host: 0x01 success / [0x00, code] failure (backup::ImportRefusal); also ends a streamed import

// Backup as a record stream (backup_stream.rs, docs/2026-12-04-chunked-backup-design.md).
// Bridge authentication on every frame, as 0x50/0x52.
pub const FRAME_TYPE_BACKUP_STREAM_BEGIN: u8 = 0x68;     // device -> host: [ver=1][session 8][records u16][bytes u32][sha256 32][budget u16], after the export card's hold
pub const FRAME_TYPE_BACKUP_CHUNK_REQUEST: u8 = 0x69;    // host -> device: [session 8][from u16]; from = 0xFFFF ends the session (answered ACK)
pub const FRAME_TYPE_BACKUP_CHUNK: u8 = 0x6A;            // device -> host: [session 8][from u16][next u16][records...]; next = 0xFFFF after the last record
pub const FRAME_TYPE_BACKUP_IMPORT_BEGIN: u8 = 0x6B;     // host -> device: [ver=1][records u16][bytes u32][sha256 32]; answered 0x6C, or 0x53 refusing
pub const FRAME_TYPE_BACKUP_IMPORT_ACK: u8 = 0x6C;       // device -> host: [session 8][next u16][budget u16]
pub const FRAME_TYPE_BACKUP_IMPORT_CHUNK: u8 = 0x6D;     // host -> device: [session 8][from u16][records...]; answered 0x6C, or 0x53 refusing
pub const FRAME_TYPE_BACKUP_IMPORT_COMMIT: u8 = 0x6E;    // host -> device: [session 8]; checks the stream, puts up the RESTORE card, answers 0x53

// Network / connectivity (WiFi-standalone mode)
pub const FRAME_TYPE_SET_NET_CONFIG: u8 = 0x54;  // host -> device: JSON NetConfig {ssid,password,relays,mode}; reply ACK/NACK. Accepted before the first identity exists too (provision-wait, #66) — a staged wifi config takes effect when the first identity lands.
pub const FRAME_TYPE_WIFI_SCAN_REQUEST: u8 = 0x55;   // host -> device: empty payload; device scans nearby 2.4 GHz APs (reply 0x56, or NACK if it cannot scan)
pub const FRAME_TYPE_WIFI_SCAN_RESPONSE: u8 = 0x56;  // device -> host: JSON [{ssid,rssi,channel,auth,band24}] (strongest first, one per SSID) for the SSID picker
pub const FRAME_TYPE_GENERATE_IDENTITY: u8 = 0x57;   // host -> device: optional [label_len][label][payload_words?] — payload is 12 (default) or 24 BIP-39 words; device plays the entropy game, self-generates, shows 19/31 typed ForgeSworn recovery words, stores it, replies ACK. Recovery words are NEVER sent to the host.
pub const FRAME_TYPE_RESTORE_IDENTITY: u8 = 0x58;    // host -> device: optional [label_len][label][word_count?]; typed counts are 19/22/25/28/31 and explicit legacy BIP-39 counts are 12/15/18/21/24 (absent defaults to 12). Device drives on-screen entry, validates checksum/fingerprint, stores it, replies ACK/NACK. Words are entered ON the device and NEVER sent to the host.
pub const FRAME_TYPE_FIRMWARE_INFO: u8 = 0x59;       // host -> device: empty; read-only version query. Safe (no secrets) so it is also served in WiFi mode.
pub const FRAME_TYPE_FIRMWARE_INFO_RESPONSE: u8 = 0x5A; // device -> host: JSON { version, board }
pub const FRAME_TYPE_SET_IDENTITY_META: u8 = 0x5B;   // host -> device: pre-resized display metadata for one identity, so the signer never fetches/decodes images itself. Payload: [pubkey 32][w 1][h 1][name_len 1][name UTF-8][avatar]. The avatar's byte length picks its pixel format: w*h*2 is Rgb565 big-endian, w*h is RGB332 (one byte a pixel, RRRGGGBB, row-major); any other length is NACKed. Either is stored at one byte a pixel (identity_avatar::encode_stored). Reply ACK/NACK.
pub const FRAME_TYPE_GET_NET_CONFIG: u8 = 0x5C;      // host -> device: empty; local read-only redacted network/operator state
pub const FRAME_TYPE_GET_NET_CONFIG_RESPONSE: u8 = 0x5D; // device -> host: JSON {revision,mode,ssid,relays,password_set,op_mgmt}
pub const FRAME_TYPE_PATCH_NET_CONFIG: u8 = 0x5E;    // host -> device: JSON LocalNetConfigPatch; physical confirmation; reply ACK/NACK
pub const FRAME_TYPE_SET_OPERATOR: u8 = 0x5F;        // host -> device: base_revision u32 BE + x-only pubkey 32; physical confirmation; reply ACK/NACK, then reboot
pub const FRAME_TYPE_DERIVE_IDENTITY: u8 = 0x60;     // host -> device: [parent_slot u8][name utf8...]; device derives the nsec-tree child at purpose = name, index 0 from that master's tree root and stores it as a new bunker-mode master labelled with the name. No secret enters or leaves the host. Reply 0x61 or NACK.
pub const FRAME_TYPE_DERIVE_IDENTITY_RESPONSE: u8 = 0x61; // device -> host: JSON { slot, label, npub, parent_slot, purpose, existing } — existing=true when the same child was already provisioned (idempotent re-derive)
pub const FRAME_TYPE_VAULT_SET: u8 = 0x62;      // host -> device: 32-byte binary vault key, or empty to disable. Physical button confirmation; re-encrypts every master seed under the vault key (or restores plaintext on empty). Reply ACK/NACK. See docs/specs/2026-08-08-encrypted-at-rest-unlock-design.md
pub const FRAME_TYPE_VAULT_UNLOCK: u8 = 0x63;   // host -> device: 32-byte binary vault key. Requires bridge session authentication. Unlocks a locked device (decrypts seeds into RAM). NACK on wrong key — deliberately NOT tied into the PIN wipe counter.
pub const FRAME_TYPE_PHONE_UNLOCK_CMD: u8 = 0x64; // host -> device: one phone-unlock JSON command ({"op":"enrol"|"list"|"revoke"|"set_announce_operator",...}, common::phone_unlock::PhoneCmd). Requires bridge session authentication; enrol also needs the board unlocked with at-rest encryption on, relays configured, and a physical press. Reply 0x65 or NACK with a reason.
pub const FRAME_TYPE_PHONE_UNLOCK_RESP: u8 = 0x65; // device -> host: the JSON answer. enrol: {id, ephemeral_pubkey, sealed} (NIP-44 to the phone's enrolment key); list: {phones:[{id,label}], max, announce_operator}.
/// host -> device: screen orientation. Empty payload asks; [0] upright, [1]
/// turned through 180 degrees (needs an authenticated bridge session).
pub const FRAME_TYPE_DISPLAY_FLIP: u8 = 0x66;
/// device -> host: [1] when the screen is flipped, [0] when upright.
pub const FRAME_TYPE_DISPLAY_FLIP_RESP: u8 = 0x67;

// --- Bearer-note locker (LUD-25 note custody; see note_store / note_cmd and docs/plans/2026-08-18-note-locker-goal.md) ---
pub const FRAME_TYPE_NOTE_CMD: u8 = 0x70;  // host -> device: one lnurl-vault-protocol JSON command object (note_cmd::handle_note_cmd). Locked device answers get_info only and NACKs the rest with reason "locked". WiFi-standalone tier NACKs this frame ("use heartwood_note_* over the relay") — there the locker is served as NIP-46 extensions whose gated methods ride the deferred-approval machinery.
pub const FRAME_TYPE_NOTE_RESP: u8 = 0x71; // device -> host: the matching JSON response object; always answered, never silent — the client's only long timeout is the physical-confirm one.
/// host -> device: empty. Asks for what an operator-approved move of USB
/// management needs (common::usb_move). Answered 0x73 by firmware listing
/// `usb_move_v1`; older firmware NACKs. No bridge session needed.
pub const FRAME_TYPE_USB_MOVE_CHALLENGE: u8 = 0x72;
/// device -> host: [flags u8][challenge 32][operator 32]. Flags: 0x01 the
/// operator key is required to move USB management, 0x02 an operator is
/// configured (the operator field is zero otherwise).
pub const FRAME_TYPE_USB_MOVE_CHALLENGE_RESP: u8 = 0x73;
/// host -> device: [new bridge secret 32][BIP-340 signature 64] by the
/// operator over usb_move::move_digest(challenge, secret). Verified, then a
/// button hold, then the secret replaces the stored one and any bridge
/// session ends. Reply ACK, or NACK with a reason.
pub const FRAME_TYPE_USB_MOVE: u8 = 0x74;
/// host -> device: [on u8][BIP-340 signature 64] by the operator over
/// usb_move::setting_digest(challenge, on). Verified, then a button hold,
/// then "require the operator key to move USB management" is set. Reply ACK,
/// or NACK with a reason.
pub const FRAME_TYPE_USB_MOVE_SETTING: u8 = 0x75;

// --- OTA frame types ---
pub const FRAME_TYPE_OTA_BEGIN: u8 = 0x30;
pub const FRAME_TYPE_OTA_CHUNK: u8 = 0x31;
pub const FRAME_TYPE_OTA_FINISH: u8 = 0x32;
pub const FRAME_TYPE_OTA_STATUS: u8 = 0x33;

// --- Envelope signing (NIP-46 outer event signed on-device) ---
//
// host -> device:
//   FRAME_TYPE_SIGN_ENVELOPE (0x34) payload layout:
//     [master_pubkey_32][client_pubkey_32][created_at_u64_be_8][ciphertext_bytes...]
//
//   The device finds the master by pubkey, builds a canonical NIP-46
//   kind:24133 envelope event (pubkey = master_pubkey, p-tag = client_pubkey,
//   content = ciphertext as-is), computes the event id, signs with the
//   matching master secret, and returns a fully serialised signed event.
//
//   Requires bridge session authentication (same as ENCRYPTED_REQUEST).
//   The device restricts this frame to kind:24133 and uses its own copy
//   of the master pubkey so the host cannot coerce the device into signing
//   an arbitrary event; the host-provided master_pubkey is only used as a
//   lookup key, not written into the event.
//
// device -> host:
//   FRAME_TYPE_SIGN_ENVELOPE_RESPONSE (0x35) payload: UTF-8 JSON of the
//   serialised signed event, ready to publish to relays verbatim.
pub const FRAME_TYPE_SIGN_ENVELOPE: u8 = 0x34;
pub const FRAME_TYPE_SIGN_ENVELOPE_RESPONSE: u8 = 0x35;

// OTA status codes (payload byte 0 of OTA_STATUS frame)
pub const OTA_STATUS_READY: u8 = 0x00;
pub const OTA_STATUS_CHUNK_OK: u8 = 0x01;
pub const OTA_STATUS_VERIFIED: u8 = 0x02;
pub const OTA_STATUS_ERR_HASH: u8 = 0x10;
pub const OTA_STATUS_ERR_SIZE: u8 = 0x11;
pub const OTA_STATUS_ERR_WRITE: u8 = 0x12;
pub const OTA_STATUS_ERR_NOT_STARTED: u8 = 0x13;
// The image is not signed by the release key (or the host sent the legacy
// unsigned OTA_BEGIN to signature-enforcing firmware).
pub const OTA_STATUS_ERR_SIG: u8 = 0x14;

pub const MAX_PAYLOAD_SIZE: usize = 32768;
pub const FRAME_HEADER_SIZE: usize = 5; // 2 magic + 1 type + 2 length
pub const FRAME_OVERHEAD: usize = FRAME_HEADER_SIZE + 4; // header + CRC32

/// Bytes a `sign_event` response adds on top of the event content: the event
/// id (64 hex), signature (128 hex), pubkey (64 hex), created_at, kind, the
/// empty tag array, the NIP-46 `{"id":...,"result":"..."}` wrapper, and the
/// JSON escaping of the inner event string. Rounded up with headroom.
pub const SIGN_RESPONSE_OVERHEAD: usize = 512;

/// Largest event content that can be signed and returned over the USB frame
/// transport. Bound by the response frame, which is the larger of the pair
/// because it carries the id and signature the request did not.
///
/// This is a STRUCTURAL limit, not a memory one. A device can still refuse a
/// smaller event when its heap is fragmented; see `response_transportable` in
/// the firmware's relay module for the runtime guard.
pub const MAX_SIGN_CONTENT_USB: usize = MAX_PAYLOAD_SIZE - SIGN_RESPONSE_OVERHEAD;

/// Largest event content that can be signed and returned over the relay
/// (WiFi-standalone NIP-46) transport.
///
/// Much smaller than the USB figure because both directions are NIP-44
/// encrypted and base64'd before being wrapped in a kind:24133 event and
/// pushed through a WebSocket frame, against the firmware's 32768-byte
/// inbound cap.
///
/// **This value is measured, not derived.** Deriving it from the response side
/// alone gave 20480, and that was wrong: the request is the larger of the two,
/// because NIP-46 carries the event as a JSON *string inside* the params
/// array, so the event's own quotes are escaped a second time before the whole
/// request is padded, encrypted and base64'd.
///
/// It was then 16384 for a day, on the strength of that size signing twice on a
/// **freshly booted** device. That was too high, and the failure mode was a
/// reboot. The binding limit is not the wire at all — it is PARSING. Unescaping
/// the inner event string grows a Vec by doubling, so a 16503-byte request asks
/// for 32878 bytes in one contiguous block; when that fails, Rust's alloc-error
/// path aborts the chip. Free heap looked ample (156 KB) each time, because what
/// runs out is one large block, not the total.
///
/// Measured on a V4 over a relay on 2026-08-06, with the crash confirmed over
/// USB by `last_reset`/uptime rather than inferred from client silence:
///
/// | Content | Attempts | Signed |
/// |---------|----------|--------|
/// | 12288   | 6        | 6      |
/// | 14336   | 4        | 4      |
/// | 16384   | 3        | 1, aborting the chip on the failures |
///
/// 12288 is chosen over the 14336 that also passed, because the failure is
/// heap-state dependent and 14336 doubles to ~29 KB — close enough to the 32 KB
/// that demonstrably fails that it buys no margin. Requests above the budget are
/// now refused before serde_json sees them.
///
/// Do not raise it back on the strength of arithmetic, or of a fresh-boot
/// measurement, without re-running scripts/relay-size-sweep.mjs against a signer
/// that has been up for a while AND watching `last_reset` over USB.
///
/// Ladder and workings: docs/plans/2026-08-06-message-size-limits.md
/// Measurements: docs/BENCH-2026-08-06-message-sizes.md
pub const MAX_SIGN_CONTENT_RELAY: usize = 12288;

/// Largest event content signable over the relay when the client sends
/// `params[0]` as a JSON **object** instead of the stringified form NIP-46
/// specifies.
///
/// The 12288 above is not a hardware limit, it is an ENCODING limit. Almost all
/// of it is spent unescaping an event that was escaped a second time purely to
/// be carried as a string, and that unescape is what doubles a Vec and aborts
/// the chip. Send the event as an object and the pass does not happen, so the
/// same board carries considerably more.
///
/// `parse_unsigned_event` and `unsigned_event_kind` have always accepted either
/// form, so this costs a client one change and no negotiation. What the signer
/// must not do is apply the string-form budget to it, hence the separate value
/// and `nip46::params_first_is_object` to choose between them before parsing.
///
/// Bounded now by TRANSPORT rather than parsing: the request is NIP-44 padded
/// and base64'd (4/3) inside a kind:24133 event against the 32768-byte inbound
/// WebSocket cap, and the response carries the signed event back the same way.
///
/// Escape-free requests only. The sweep's content was a run of one letter, so
/// nothing in its requests was escaped; an escape anywhere puts the unescape
/// pass back (a newline in a note is enough), and `nip46::request_ceiling`
/// grants this ceiling only to a request with no backslash in it. Extending it
/// to escaped content needs a sweep with escape-rich content on a board that
/// has been up for a while, as the standard ceiling's note above says.
///
/// Measured on a V4 over a relay on 2026-08-06, 0 crashes: 12288, 14336, 16384
/// and 18432 all signed, and 18432 went 5 for 5 in about a second each. 16384 is
/// the size that reliably ABORTED the chip in the string form, which is the
/// clearest statement of how much of the old ceiling was encoding.
///
/// 20480 is deliberately not the value here even though it is the next padding
/// step: its request reaches 33288 B, past the 32768 cap, so it is discarded at
/// the WebSocket layer and can never arrive. Advertising it would be a lie.
/// Raising this further needs the response to shrink, since at 18432 the reply
/// is already 27396 B against the same cap.
///
/// Measurements: docs/BENCH-2026-08-06-message-sizes.md
///
/// Bytes are only half the limit. An event of many short tags costs almost
/// three times the memory of one text the same length, so a request inside
/// either figure can still be refused for want of heap: see
/// `common::request_cost`.
pub const MAX_SIGN_CONTENT_RELAY_OBJECT: usize = 18432;

/// Provisioning mode for a master secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MasterMode {
    /// Raw nsec stored as-is — vanilla NIP-46, no tree derivation.
    Bunker = 0,
    /// BIP-39 mnemonic → derived root secret.
    TreeMnemonic = 1,
    /// Existing nsec → HMAC → tree root.
    TreeNsec = 2,
}

impl MasterMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Bunker),
            1 => Some(Self::TreeMnemonic),
            2 => Some(Self::TreeNsec),
            _ => None,
        }
    }

    pub fn is_tree(&self) -> bool {
        matches!(self, Self::TreeMnemonic | Self::TreeNsec)
    }

    /// Version of the nsec-tree derivation applied to the stored secret.
    /// Bunker secrets are used directly and therefore have no derivation.
    pub const fn derivation_version(self) -> u8 {
        match self {
            Self::Bunker => 0,
            Self::TreeMnemonic | Self::TreeNsec => 1,
        }
    }
}

/// Public metadata for a provisioned master (no secret material).
#[cfg(feature = "nip46")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MasterInfo {
    pub slot: u8,
    pub label: String,
    pub mode: u8,
    /// 0 means no derivation; 1 is the frozen nsec-tree v1 derivation.
    #[serde(default)]
    pub derivation_version: u8,
    pub npub: String,
}

/// Master tree root. Owns the secret; zeroised automatically when dropped
/// via the `Zeroizing` wrapper. Call `destroy()` for explicit early cleanup.
pub struct TreeRoot {
    secret: zeroize::Zeroizing<[u8; 32]>,
    pub master_npub: String,
}

impl TreeRoot {
    pub fn new(secret: zeroize::Zeroizing<[u8; 32]>, master_npub: String) -> Self {
        Self { secret, master_npub }
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Explicitly destroy the root, zeroising the secret.
    pub fn destroy(mut self) {
        self.secret.zeroize();
    }
}

/// A derived child identity.
pub struct Identity {
    pub npub: String,
    pub private_key: zeroize::Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
    pub purpose: String,
    pub index: u32,
}

impl Identity {
    /// Zero the private key bytes.
    pub fn zeroize(&mut self) {
        self.private_key.zeroize();
    }
}

/// Whether a USB frame's handler in the WiFi-standalone loop (relay.rs
/// `poll_usb_frame`) may put up a button card of its own. The relay loop holds
/// cards of its own too, and the button is one: a cable card answered while a
/// relay card waits leaves its hold behind (the sampler latches the release
/// with the whole press), which the relay card would then read as its own
/// approval. So every frame that may raise a card is refused "approval on
/// screen" while a relay card is up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CableCard {
    /// Never raises a card (answers, NACKs, or draws without the button).
    Never,
    /// May raise a card; refused while a relay card is up.
    Always,
    /// May raise a card, and is the owner's way back from a board the
    /// relays are holding (a bad network, a factory reset, a firmware fix):
    /// it takes the screen over instead of waiting behind a relay card, which
    /// anyone can keep up by publishing to the board. The relay cards are
    /// answered Expired first, and the cable card arms only once the button
    /// has been seen up, so no hold made for the relay card can answer it.
    Recovery,
    /// SET_NET_CONFIG: [`CableCard::Recovery`] when the new config keeps the
    /// stored operator, otherwise [`CableCard::Always`]. A whole-config
    /// replacement can name another operator, and handing relay management
    /// to a new key is no recovery the owner needs to force past a relay
    /// card (`net_config::set_net_config_keeps_operator`).
    RecoveryIfOperatorKept,
    /// Raises a card only for one command in its payload
    /// (PHONE_UNLOCK_CMD's `enrol`).
    IfEnrol,
}

/// [`CableCard`] for `frame_type`, as the WiFi-standalone loop handles it.
/// Every arm there that hands the handler the buttons (or the whole context)
/// must be classified; ui-preview's tests read relay.rs and check it.
pub fn cable_frame_card(frame_type: u8) -> CableCard {
    match frame_type {
        FRAME_TYPE_NIP46_REQUEST
        | FRAME_TYPE_ENCRYPTED_REQUEST
        | FRAME_TYPE_SET_BRIDGE_SECRET
        | FRAME_TYPE_SET_OPERATOR
        | FRAME_TYPE_SET_PIN
        | FRAME_TYPE_VAULT_SET
        | FRAME_TYPE_CONNSLOT_UPDATE
        | FRAME_TYPE_BACKUP_EXPORT_REQUEST
        | FRAME_TYPE_BACKUP_IMPORT_REQUEST
        | FRAME_TYPE_BACKUP_IMPORT_COMMIT
        | FRAME_TYPE_PROVISION
        | FRAME_TYPE_GENERATE_IDENTITY
        | FRAME_TYPE_RESTORE_IDENTITY
        | FRAME_TYPE_DERIVE_IDENTITY
        | FRAME_TYPE_PROVISION_REMOVE
        | FRAME_TYPE_USB_MOVE
        | FRAME_TYPE_USB_MOVE_SETTING => CableCard::Always,
        FRAME_TYPE_FACTORY_RESET | FRAME_TYPE_PATCH_NET_CONFIG | FRAME_TYPE_OTA_BEGIN => {
            CableCard::Recovery
        }
        FRAME_TYPE_SET_NET_CONFIG => CableCard::RecoveryIfOperatorKept,
        FRAME_TYPE_PHONE_UNLOCK_CMD => CableCard::IfEnrol,
        _ => CableCard::Never,
    }
}

#[cfg(test)]
mod cable_card_tests {
    use super::*;

    #[test]
    fn every_frame_that_can_raise_a_card_is_named() {
        let always = [
            FRAME_TYPE_NIP46_REQUEST,
            FRAME_TYPE_ENCRYPTED_REQUEST,
            FRAME_TYPE_SET_BRIDGE_SECRET,
            FRAME_TYPE_SET_OPERATOR,
            FRAME_TYPE_SET_PIN,
            FRAME_TYPE_VAULT_SET,
            FRAME_TYPE_CONNSLOT_UPDATE,
            FRAME_TYPE_BACKUP_EXPORT_REQUEST,
            FRAME_TYPE_BACKUP_IMPORT_REQUEST,
            FRAME_TYPE_BACKUP_IMPORT_COMMIT,
            FRAME_TYPE_PROVISION,
            FRAME_TYPE_GENERATE_IDENTITY,
            FRAME_TYPE_RESTORE_IDENTITY,
            FRAME_TYPE_DERIVE_IDENTITY,
            FRAME_TYPE_PROVISION_REMOVE,
            FRAME_TYPE_USB_MOVE,
            FRAME_TYPE_USB_MOVE_SETTING,
        ];
        // The owner's way back from a board the relays are holding hostage:
        // these take the screen over rather than wait behind a relay card.
        // PATCH_NET_CONFIG cannot touch the operator; SET_NET_CONFIG can, so
        // it is a recovery only when it keeps the one stored.
        let recovery = [FRAME_TYPE_FACTORY_RESET, FRAME_TYPE_PATCH_NET_CONFIG, FRAME_TYPE_OTA_BEGIN];
        for t in 0..=u8::MAX {
            let expected = if always.contains(&t) {
                CableCard::Always
            } else if recovery.contains(&t) {
                CableCard::Recovery
            } else if t == FRAME_TYPE_SET_NET_CONFIG {
                CableCard::RecoveryIfOperatorKept
            } else if t == FRAME_TYPE_PHONE_UNLOCK_CMD {
                CableCard::IfEnrol
            } else {
                CableCard::Never
            };
            assert_eq!(cable_frame_card(t), expected, "frame 0x{t:02x}");
        }
        // Answers, reads and frames that draw without the button never
        // raise one; nor does the USB note surface, NACKed in this loop.
        for t in [
            FRAME_TYPE_FIRMWARE_INFO,
            FRAME_TYPE_SET_IDENTITY_META,
            FRAME_TYPE_DISPLAY_FLIP,
            FRAME_TYPE_OTA_CHUNK,
            FRAME_TYPE_OTA_FINISH,
            FRAME_TYPE_NOTE_CMD,
            FRAME_TYPE_CONNSLOT_LIST,
            FRAME_TYPE_WIFI_SCAN_REQUEST,
            // The backup stream: only COMMIT puts up a card (the export's
            // card is 0x50's). A chunk request, BEGIN and a chunk never do.
            FRAME_TYPE_BACKUP_CHUNK_REQUEST,
            FRAME_TYPE_BACKUP_IMPORT_BEGIN,
            FRAME_TYPE_BACKUP_IMPORT_CHUNK,
            FRAME_TYPE_USB_MOVE_CHALLENGE,
        ] {
            assert_eq!(cable_frame_card(t), CableCard::Never, "frame 0x{t:02x}");
        }
    }
}
