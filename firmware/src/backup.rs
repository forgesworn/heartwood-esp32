// firmware/src/backup.rs
//
// Backup export and import handlers for the ESP32.

use esp_idf_svc::nvs::{EspNvs, NvsDefault};
use zeroize::Zeroize;

use heartwood_common::backup::{
    ExportEncodeError, ExportMaster, ExportPersona, ExportView, ImportRefusal, NoteInventoryEntry,
    BACKUP_NACK_DECLINED,
};
use heartwood_common::backup_stream::{self as stream, ChunkAsk, ExportBegin, ExportStreamError, ServeError};
use heartwood_common::hex::hex_encode;
use heartwood_common::types::{
    FRAME_TYPE_ACK, FRAME_TYPE_BACKUP_CHUNK, FRAME_TYPE_BACKUP_EXPORT_RESPONSE, FRAME_TYPE_BACKUP_IMPORT_RESPONSE,
    FRAME_TYPE_BACKUP_IMPORT_ACK, FRAME_TYPE_BACKUP_STREAM_BEGIN, FRAME_TYPE_NACK,
};

use crate::masters::LoadedMaster;
use crate::personas::LoadedPersona;
use crate::policy::{BackupApply, PolicyEngine};
use crate::protocol;
use crate::serial::SerialPort;
use crate::session;

/// What an export session keeps between its card and its last chunk: the
/// inventory the card counted (the `I` record sends that same inventory,
/// at most 16 entries) and the card's summary for the closing screen.
pub struct ExportData {
    inventory: Vec<NoteInventoryEntry>,
    unreadable: u32,
    summary: String,
    /// The stream version the request asked for (1, or 2 with the persona
    /// registry), and the registry entries the card said it could not read.
    version: u8,
    personas_unreadable: u32,
}

/// The board's one backup transfer (an export or an import), RAM only.
pub type BackupSessions = stream::StreamSessions<ExportData>;

/// Milliseconds since boot, the session clock.
pub fn now_ms() -> u64 {
    crate::uptime_ms()
}

/// Handle BACKUP_EXPORT_REQUEST (0x50).
///
/// An empty payload (or any but `[0x01]` and `[0x02]`) is the one-frame
/// export, exactly as before: all master metadata, connection slots (with
/// secrets), and the bridge secret as one BackupPayload JSON in 0x51.
/// `[0x01]` asks for the record stream instead (`handle_stream_export`),
/// and `[0x02]` for stream version 2, which carries the persona registry
/// as well (no private key: purpose, index, label and pubkey). Either way a
/// new request ends any backup transfer still open.
///
/// Bearer notes ride along as a non-spendable INVENTORY only (#86): the
/// public commitment each mint already files a note under, plus amount,
/// mint, state and timestamps. No `k1`, no note key, nothing from which
/// either can be derived. Restoring this file cannot move a satoshi, it can
/// only tell you what a dead board took with it.
#[allow(clippy::too_many_arguments)]
pub fn handle_export(
    usb: &mut SerialPort<'_>,
    request: &[u8],
    loaded_masters: &[LoadedMaster],
    loaded_personas: &[LoadedPersona],
    policy_engine: &PolicyEngine,
    nvs: &EspNvs<NvsDefault>,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    sessions: &mut BackupSessions,
) {
    sessions.end();
    let version = match request {
        [v] if *v == stream::EXPORT_STREAM_REQUEST || *v == stream::EXPORT_PERSONAS_REQUEST => Some(*v),
        _ => None,
    };
    let registry = if version == Some(stream::STREAM_VERSION_PERSONAS) {
        let Ok(stored) = crate::personas::read_count_strict(nvs) else {
            refuse(
                usb,
                display,
                crate::personas::REGISTRY_NEEDS_RESTART.as_bytes(),
                "Persona storage\nRestart board",
            );
            return;
        };
        Some(registry_counts(stored, loaded_masters, loaded_personas))
    } else {
        None
    };
    let (note_inventory, unreadable_notes, summary) = export_summary(loaded_masters, policy_engine, registry);
    if let Some(version) = version {
        handle_stream_export(
            usb,
            loaded_masters,
            loaded_personas,
            policy_engine,
            nvs,
            display,
            buttons,
            sessions,
            ExportData {
                inventory: note_inventory,
                unreadable: unreadable_notes,
                summary,
                version,
                personas_unreadable: registry.map_or(0, |(_, unread)| unread),
            },
        );
        return;
    }
    // Sized before the card, so an export one frame cannot carry is refused
    // before anyone holds the button for it. A count, not a build: nothing
    // the size of the export is allocated to learn that it is too large.
    let metadata = export_metadata(loaded_masters);
    let masters = export_masters(&metadata, policy_engine, &[]);
    let placeholder = redacted_placeholder(nvs);
    let counted = heartwood_common::backup::export_len(&ExportView {
        device_id: &placeholder,
        masters: &masters,
        bridge_secret: &placeholder,
        note_inventory: &note_inventory,
        note_inventory_unreadable: unreadable_notes,
        redacted: true,
        stream_version: stream::STREAM_VERSION,
        personas_unreadable: 0,
    });
    let counted = match counted {
        Ok(len) if heartwood_common::backup::export_fits_one_frame(len) => len,
        Ok(len) => {
            log::warn!("Backup export: {len} bytes, over one frame; refused before the card");
            refuse(usb, display, heartwood_common::backup::EXPORT_TOO_LARGE, "Backup too large\nfor one frame");
            return;
        }
        Err(e) => {
            log::error!("Backup export could not be sized: {e:?}");
            refuse(usb, display, b"export failed on the board", "Backup export\nfailed");
            return;
        }
    };

    let result = crate::approval::run_approval_loop(
        display,
        buttons,
        30,
        |d, remaining| {
            let msg = format!("Export backup?\n{summary}");
            crate::oled::show_change_approval(d, &msg, remaining, 30);
        },
    );

    if !matches!(result, crate::approval::ApprovalResult::Approved) {
        log::info!("Backup export denied by user");
        protocol::write_frame(usb, FRAME_TYPE_NACK, BACKUP_NACK_DECLINED);
        return;
    }

    // The device_id fingerprint and the bridge secret for the payload.
    let (device_id, mut bridge_hex) = bridge_fields(nvs);

    // created_at = 0; heartwoodd sets the real timestamp on the Pi side.
    // Written straight from the tables into one buffer reserved fallibly at
    // the counted length plus the frame (`backup::encode_export`), then
    // framed in place: no clone of any table, no second copy for the frame.
    let encoded = heartwood_common::backup::encode_export(
        &ExportView {
            device_id: &device_id,
            masters: &masters,
            bridge_secret: bridge_hex.as_str(),
            note_inventory: &note_inventory,
            // Carried in the FILE, not only in the log above: an export
            // taken on a locked board would otherwise be byte-identical to
            // one taken on an empty locker, and "I could not see N of them"
            // is a different statement from "there were none".
            note_inventory_unreadable: unreadable_notes,
            redacted: false,
            // The one-frame JSON never carries the registry.
            stream_version: stream::STREAM_VERSION,
            personas_unreadable: 0,
        },
        counted,
    );
    bridge_hex.zeroize();

    match encoded {
        Ok(json) => {
            if json.len() != counted {
                log::warn!("Backup export: {} bytes against {counted} counted", json.len());
            }
            log::info!("Backup export: {} masters, {} bytes", masters.len(), json.len());
            protocol::write_owned_frame(usb, FRAME_TYPE_BACKUP_EXPORT_RESPONSE, json);
            // Repaint, or the OLED is left on the approval card forever: the
            // operator sees "approved" and nothing else, reads the device as
            // hung, and reaches for the power. handle_import has always closed
            // with "Restore complete"; export was the odd one out.
            crate::oled::show_change_done(display, "Backup exported", &summary);
            esp_idf_hal::delay::FreeRtos::delay_ms(1200);
        }
        // A backstop: the count before the card refuses these already.
        Err(ExportEncodeError::TooLarge) => {
            log::warn!("Backup export: over one frame after the hold; refused");
            refuse(usb, display, heartwood_common::backup::EXPORT_TOO_LARGE, "Backup too large\nfor one frame");
        }
        Err(ExportEncodeError::LowMemory) => {
            log::warn!("Backup export: no {counted}-byte block; refused");
            refuse(usb, display, b"low memory", "Backup export\nlow memory");
        }
        Err(ExportEncodeError::Encode) => {
            log::error!("Backup export serialisation failed");
            refuse(usb, display, b"export failed on the board", "Backup export\nfailed");
        }
    }
}

/// The inventory an export carries and the card's summary of it: read
/// BEFORE the card, so the operator is told what is actually about to
/// leave, including that some notes could not be read.
fn export_summary(
    loaded_masters: &[LoadedMaster],
    policy_engine: &PolicyEngine,
    registry: Option<(usize, u32)>,
) -> (Vec<NoteInventoryEntry>, u32, String) {
    let total_slots: usize = loaded_masters
        .iter()
        .map(|m| policy_engine.list_slots(m.slot).len())
        .sum();
    let (note_inventory, unreadable_notes) = crate::notes::backup_inventory();
    let unreadable_notes = u32::try_from(unreadable_notes).unwrap_or(u32::MAX);
    if unreadable_notes > 0 {
        log::warn!(
            "[backup] {unreadable_notes} note record(s) unreadable this boot \
             (sealed or unindexed); the exported inventory is incomplete"
        );
    }
    // The card is two lines and the narrowest panel fits 25 glyphs on the
    // second, so the clauses are built in priority order and the softest one
    // is dropped rather than truncated (`backup::export_summary`, checked on
    // every panel by ui-preview). A version 2 export counts the personas it
    // carries, and its UNREAD counts registry entries it could not read as
    // well as notes: a file that is silently incomplete is the failure this
    // exists to prevent. docs/SECURITY-MODEL.md spells the contents out.
    let (personas, unreadable) = match registry {
        Some((exported, unread)) => (Some(exported), unreadable_notes.saturating_add(unread)),
        None => (None, unreadable_notes),
    };
    let summary = heartwood_common::backup::export_summary(
        loaded_masters.len(),
        total_slots,
        personas,
        note_inventory.len(),
        unreadable,
    );
    (note_inventory, unreadable_notes, summary)
}

/// The registry entries a version 2 export carries (those whose identity is
/// loaded) and those it cannot (the stored count less those: a chunk that
/// would not read, or an identity that is not loaded). Read-only.
fn registry_counts(stored: u8, loaded_masters: &[LoadedMaster], loaded_personas: &[LoadedPersona]) -> (usize, u32) {
    let selection = export_selection(loaded_masters, loaded_personas);
    let exported = selection.iter().filter(|carried| **carried).count();
    // A repeated key is carried once, and is not unreadable: the entry is
    // read, it is the same key.
    let readable = loaded_personas
        .iter()
        .filter(|p| loaded_masters.iter().any(|m| m.slot == p.master_slot) && exportable(p))
        .count();
    if readable > exported {
        log::warn!("[backup] {} persona registry entr(ies) repeat a key and are exported once", readable - exported);
    }
    let unreadable = usize::from(stored).saturating_sub(readable);
    if unreadable > 0 {
        log::warn!("[backup] {unreadable} persona registry entr(ies) cannot be exported this boot");
    }
    (exported, u32::try_from(unreadable).unwrap_or(u32::MAX))
}

/// The device id and bridge secret a placeholder stands for in a redacted
/// view (sized before the card): 64 zeroes when the board has a bridge
/// secret, else nothing, the lengths the real ones have.
fn redacted_placeholder(nvs: &EspNvs<NvsDefault>) -> String {
    let bridge_present = session::read_bridge_secret(nvs).map(|mut secret| secret.zeroize()).is_some();
    if bridge_present { "0".repeat(64) } else { String::new() }
}

/// The device id, SHA-256 of the bridge secret (a non-secret fingerprint),
/// and the bridge secret as hex; both empty when the board has none.
fn bridge_fields(nvs: &EspNvs<NvsDefault>) -> (String, zeroize::Zeroizing<String>) {
    match session::read_bridge_secret(nvs) {
        Some(mut secret) => {
            use sha2::{Digest, Sha256};
            let device_id = hex_encode(&Sha256::digest(secret));
            let hex = zeroize::Zeroizing::new(hex_encode(&secret));
            secret.zeroize();
            (device_id, hex)
        }
        None => (String::new(), zeroize::Zeroizing::new(String::new())),
    }
}

/// The record stream's export after a request for it: the stream measured
/// over the redacted view before the card (a pairing too large to travel
/// is refused by name, before anyone holds the button), the card, the
/// stream measured again over the real view, which must have the same
/// records and bytes, then a random session and BACKUP_STREAM_BEGIN (0x68).
/// The host pulls the chunks (`handle_chunk_request`). Nothing here holds
/// more than one record of the backup at a time.
#[allow(clippy::too_many_arguments)]
fn handle_stream_export(
    usb: &mut SerialPort<'_>,
    loaded_masters: &[LoadedMaster],
    loaded_personas: &[LoadedPersona],
    policy_engine: &PolicyEngine,
    nvs: &EspNvs<NvsDefault>,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    sessions: &mut BackupSessions,
    data: ExportData,
) {
    let metadata = export_metadata(loaded_masters);
    let personas = export_personas(&metadata, loaded_personas, data.version);
    let masters = export_masters(&metadata, policy_engine, &personas);
    let placeholder = redacted_placeholder(nvs);
    let before = stream::export_manifest(&ExportView {
        device_id: &placeholder,
        masters: &masters,
        bridge_secret: &placeholder,
        note_inventory: &data.inventory,
        note_inventory_unreadable: data.unreadable,
        redacted: true,
        stream_version: data.version,
        personas_unreadable: data.personas_unreadable,
    });
    let before = match before {
        Ok((manifest, _)) => manifest,
        Err(e) => {
            refuse_stream(usb, display, e);
            return;
        }
    };

    let result = crate::approval::run_approval_loop(display, buttons, 30, |d, remaining| {
        let msg = format!("Export backup?\n{}", data.summary);
        crate::oled::show_change_approval(d, &msg, remaining, 30);
    });
    if !matches!(result, crate::approval::ApprovalResult::Approved) {
        log::info!("Backup export denied by user");
        protocol::write_frame(usb, FRAME_TYPE_NACK, BACKUP_NACK_DECLINED);
        return;
    }

    let (device_id, bridge_hex) = bridge_fields(nvs);
    let after = stream::export_manifest(&ExportView {
        device_id: &device_id,
        masters: &masters,
        bridge_secret: bridge_hex.as_str(),
        note_inventory: &data.inventory,
        note_inventory_unreadable: data.unreadable,
        redacted: false,
        stream_version: data.version,
        personas_unreadable: data.personas_unreadable,
    });
    drop(bridge_hex);
    let manifest = match after {
        // The card covered this many records and bytes; a change while it
        // was up (a pairing saved, a label renamed) is not exported.
        Ok((manifest, _)) if manifest.records == before.records && manifest.bytes == before.bytes => manifest,
        Ok(_) => {
            log::warn!("Backup export: the tables changed while the card was up");
            refuse(usb, display, stream::NACK_CHANGED, "Backup changed\nexport again");
            return;
        }
        Err(e) => {
            refuse_stream(usb, display, e);
            return;
        }
    };
    let mut session: stream::SessionId = [0; stream::SESSION_ID_LEN];
    crate::fill_random(&mut session);
    log::info!("Backup export: streaming {} records, {} bytes", manifest.records, manifest.bytes);
    crate::oled::show_change_done(display, "Sending backup", &data.summary);
    let version = data.version;
    sessions.start_export(session, manifest, data, now_ms());
    let begin = ExportBegin { version, session, manifest, budget: stream::EXPORT_BUDGET };
    protocol::write_frame(usb, FRAME_TYPE_BACKUP_STREAM_BEGIN, &begin.encode());
}

/// Refuse a streamed export that cannot be written, naming a pairing too
/// large to travel.
fn refuse_stream(usb: &mut SerialPort<'_>, display: &mut crate::oled::Display<'_>, e: ExportStreamError) {
    match e {
        ExportStreamError::RecordTooLarge { master_slot, slot_index } => {
            log::warn!("Backup export: identity {master_slot} slot {slot_index:?} too large for a frame; refused");
            let reason = stream::record_too_large_reason(master_slot, slot_index);
            refuse(usb, display, reason.as_bytes(), "Pairing too large\nto back up");
        }
        ExportStreamError::TooLarge => {
            log::warn!("Backup export: too many records for a stream; refused");
            refuse(usb, display, b"backup too large", "Backup too large");
        }
        ExportStreamError::LowMemory => refuse(usb, display, b"low memory", "Backup export\nlow memory"),
        ExportStreamError::BadCursor | ExportStreamError::Encode | ExportStreamError::TooManyPersonas => {
            log::error!("Backup export: the stream could not be written ({e:?})");
            refuse(usb, display, b"export failed on the board", "Backup export\nfailed");
        }
    }
}

/// Handle BACKUP_CHUNK_REQUEST (0x69): serve the export session's chunk
/// from the asked record, after checking that the stream is still the one
/// the card approved (`serve_export_chunk`, which re-counts and re-hashes
/// it); a request from the end of the stream closes the session with ACK.
/// A request naming no live session is NACKed and touches nothing.
/// `screen_free`: nothing else is on the panel (the WiFi loop passes false
/// while a relay card or a fresh result is up), so the closing screen may
/// be drawn; the frames are answered the same either way.
#[allow(clippy::too_many_arguments)]
pub fn handle_chunk_request(
    usb: &mut SerialPort<'_>,
    payload: &[u8],
    loaded_masters: &[LoadedMaster],
    loaded_personas: &[LoadedPersona],
    policy_engine: &PolicyEngine,
    nvs: &EspNvs<NvsDefault>,
    display: &mut crate::oled::Display<'_>,
    sessions: &mut BackupSessions,
    screen_free: bool,
) {
    let (from, served) = match sessions.chunk_request(payload) {
        ChunkAsk::Unknown => {
            protocol::write_frame(usb, FRAME_TYPE_NACK, stream::NACK_SESSION_UNKNOWN);
            return;
        }
        ChunkAsk::End(data) => {
            log::info!("Backup export: stream delivered");
            protocol::write_frame(usb, FRAME_TYPE_ACK, &[]);
            if screen_free {
                crate::oled::show_change_done(display, "Backup exported", &data.summary);
                esp_idf_hal::delay::FreeRtos::delay_ms(1200);
            }
            return;
        }
        ChunkAsk::Serve { from, session, manifest, data } => {
            let metadata = export_metadata(loaded_masters);
            let personas = export_personas(&metadata, loaded_personas, data.version);
            let masters = export_masters(&metadata, policy_engine, &personas);
            let (device_id, bridge_hex) = bridge_fields(nvs);
            let view = ExportView {
                device_id: &device_id,
                masters: &masters,
                bridge_secret: bridge_hex.as_str(),
                note_inventory: &data.inventory,
                note_inventory_unreadable: data.unreadable,
                redacted: false,
                stream_version: data.version,
                personas_unreadable: data.personas_unreadable,
            };
            (from, stream::serve_export_chunk(&view, &session, &manifest, from))
        }
    };
    match served {
        Ok(chunk) => {
            if protocol::write_owned_frame_bytes(usb, FRAME_TYPE_BACKUP_CHUNK, chunk) {
                sessions.served(from, now_ms());
            }
        }
        Err(ServeError::Changed) => {
            sessions.end();
            log::warn!("Backup export: the tables changed mid-stream; session ended");
            if screen_free {
                refuse(usb, display, stream::NACK_CHANGED, "Backup changed\nexport again");
            } else {
                protocol::write_frame(usb, FRAME_TYPE_NACK, stream::NACK_CHANGED);
            }
        }
        Err(ServeError::Chunk(ExportStreamError::BadCursor)) => {
            protocol::write_frame(usb, FRAME_TYPE_NACK, stream::NACK_BAD_CURSOR);
        }
        // The session stays: the host may ask again once the heap recovers.
        Err(ServeError::Chunk(ExportStreamError::LowMemory)) => {
            log::warn!("Backup export: no room for a chunk; the host may retry");
            protocol::write_frame(usb, FRAME_TYPE_NACK, b"low memory");
        }
        Err(ServeError::Chunk(e)) => {
            sessions.end();
            log::error!("Backup export: a chunk could not be written ({e:?}); session ended");
            protocol::write_frame(usb, FRAME_TYPE_NACK, b"export failed on the board");
        }
    }
}

/// Every loaded master's metadata for an export, its public key as hex.
fn export_metadata(loaded_masters: &[LoadedMaster]) -> Vec<(&LoadedMaster, String)> {
    loaded_masters.iter().map(|m| (m, hex_encode(&m.pubkey))).collect()
}

/// Each loaded identity's registry entries, in registry order, for a
/// version 2 export (none for any other): borrowed from the in-RAM
/// registry, so nothing secret and no copy of a string.
/// Whether an entry is written to an export: one a restore takes back
/// (`backup::exportable_persona`). An entry registered before purposes were
/// validated is counted unreadable instead, so it never makes the whole
/// export refuse to import.
fn exportable(p: &LoadedPersona) -> bool {
    heartwood_common::backup::exportable_persona(&p.purpose, p.name.as_deref())
}

/// Which of `loaded_personas` an export carries
/// (`backup::export_selection`): an exportable entry of a loaded identity,
/// each key once. One selection drives the card's count, the header and the
/// stream, so they agree.
fn export_selection(loaded_masters: &[LoadedMaster], loaded_personas: &[LoadedPersona]) -> Vec<bool> {
    let entries: Vec<(u8, [u8; 32], bool)> =
        loaded_personas.iter().map(|p| (p.master_slot, p.pubkey, exportable(p))).collect();
    let loaded: Vec<u8> = loaded_masters.iter().map(|m| m.slot).collect();
    heartwood_common::backup::export_selection(&entries, &loaded)
}

fn export_personas<'a>(
    metadata: &[(&LoadedMaster, String)],
    loaded_personas: &'a [LoadedPersona],
    version: u8,
) -> Vec<Vec<ExportPersona<'a>>> {
    if version != stream::STREAM_VERSION_PERSONAS {
        return Vec::new();
    }
    let loaded: Vec<(u8, [u8; 32], bool)> =
        loaded_personas.iter().map(|p| (p.master_slot, p.pubkey, exportable(p))).collect();
    let slots: Vec<u8> = metadata.iter().map(|(m, _)| m.slot).collect();
    let selection = heartwood_common::backup::export_selection(&loaded, &slots);
    metadata
        .iter()
        .map(|(m, _)| {
            loaded_personas
                .iter()
                .zip(&selection)
                .filter(|(p, carried)| **carried && p.master_slot == m.slot)
                .map(|(p, _)| ExportPersona { purpose: &p.purpose, index: p.index, name: p.name.as_deref(), pubkey: p.pubkey })
                .collect()
        })
        .collect()
}

/// The export's masters, each borrowing its pairing table from the engine
/// and its registry entries from `personas` (by position; none past its end).
fn export_masters<'a>(
    metadata: &'a [(&'a LoadedMaster, String)],
    policy_engine: &'a PolicyEngine,
    personas: &'a [Vec<ExportPersona<'a>>],
) -> Vec<ExportMaster<'a>> {
    metadata
        .iter()
        .enumerate()
        .map(|(i, (m, pubkey))| ExportMaster {
            slot: m.slot,
            label: &m.label,
            mode: m.mode as u8,
            derivation_version: m.derivation_version,
            pubkey,
            table: policy_engine.list_slots(m.slot),
            personas: personas.get(i).map_or(&[], Vec::as_slice),
        })
        .collect()
}

fn refuse(usb: &mut SerialPort<'_>, display: &mut crate::oled::Display<'_>, reason: &[u8], screen: &str) {
    protocol::write_frame(usb, FRAME_TYPE_NACK, reason);
    crate::oled::show_error(display, screen);
    esp_idf_hal::delay::FreeRtos::delay_ms(1500);
}

/// Handle BACKUP_IMPORT_REQUEST (0x52).
///
/// Receives a BackupPayload JSON with pre-matched masters (heartwoodd
/// already filtered to only include masters whose pubkeys match the
/// device's current provisioned masters). Shows a summary on the OLED,
/// waits for physical button confirmation, then writes to NVS. The record
/// stream (0x6B to 0x6E) stages the same content record by record and then
/// runs the same code from `restore_staged` on.
///
/// Authority is never imported as-is (FW-H2):
/// - every slot is re-validated through `sanitise_imported_slot`, the
///   same validator the management API uses — a backup carrying methods or
///   kind ceilings no signed-in path could have installed is refused whole;
/// - `signing_approved` is forced false and `sign_event`/kind ceilings are
///   stripped, so a backup restores PAIRINGS, never silent signing — each
///   slot re-earns signing from the physical button (legacy slots) or the
///   authenticated operator (strict slots);
/// - a carried bridge secret is installed only under its own distinct
///   approval prompt, never by the slot-restore hold.
///
/// The wire format is unchanged: older hosts and backups round-trip, the
/// signing grant simply does not survive the restore.
///
/// A carried note inventory (#86) is looked at and dropped. It is a record of
/// what a board held, not a means of getting it back: restoring a bearer
/// secret onto a second board is a double spend, so the locker is never read,
/// written or consulted here, and no code path from this function reaches it.
#[allow(clippy::too_many_arguments)]
pub fn handle_import(
    usb: &mut SerialPort<'_>,
    payload_bytes: &[u8],
    loaded_masters: &[LoadedMaster],
    loaded_personas: &mut Vec<LoadedPersona>,
    policy_engine: &mut PolicyEngine,
    nvs: &mut EspNvs<NvsDefault>,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    match heartwood_common::backup::stage_one_frame_import(payload_bytes) {
        Ok(staged) => restore_staged(usb, staged, loaded_masters, loaded_personas, policy_engine, nvs, display, buttons),
        Err(code) => {
            log::warn!("Backup import refused before the card: {code:?}");
            protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &code.response());
        }
    }
}

/// Whether the heap can take a staging step of about `bytes` (the record
/// stream asks before each one it can size): the free heap must keep
/// [`IMPORT_HEAP_FLOOR`] beside it for the rest of the board (a TLS session
/// on the WiFi tier), and the largest block must take the step's own
/// allocation. Figures not bench-run.
struct BoardHeap;

/// Free heap an import leaves for everything else while it stages.
const IMPORT_HEAP_FLOOR: usize = 12 * 1024;

impl stream::HeapRoom for BoardHeap {
    fn room_for(&self, bytes: usize) -> bool {
        // SAFETY: read-only heap statistics.
        let free = unsafe { esp_idf_svc::sys::esp_get_free_heap_size() } as usize;
        let largest = unsafe { esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT) };
        free >= bytes.saturating_add(IMPORT_HEAP_FLOOR) && largest >= bytes.min(16 * 1024)
    }

    /// A record's parse: one block for its longest string, whatever its
    /// size (an ordinary record is under 1 KB; a hostile 30 KB label is
    /// refused here rather than failing an allocation mid-parse).
    fn block_for(&self, bytes: usize) -> bool {
        // SAFETY: read-only heap statistics.
        let largest = unsafe { esp_idf_svc::sys::heap_caps_get_largest_free_block(esp_idf_svc::sys::MALLOC_CAP_8BIT) };
        largest >= bytes
    }
}

/// Handle BACKUP_IMPORT_BEGIN (0x6B): end anything open, then stage a new
/// stream under a random session if its declaration is sound and the heap
/// can take it. Answers BACKUP_IMPORT_ACK (0x6C) with the session, or a
/// 0x53 refusal. Writes nothing and draws nothing.
pub fn handle_import_begin(usb: &mut SerialPort<'_>, payload: &[u8], sessions: &mut BackupSessions) {
    let mut session: stream::SessionId = [0; stream::SESSION_ID_LEN];
    crate::fill_random(&mut session);
    let reply = sessions.begin_import(payload, session, &BoardHeap, now_ms());
    write_import_reply(usb, reply);
}

/// Handle BACKUP_IMPORT_CHUNK (0x6D): stage its records if it is sent from
/// the record the board expects next (a resend or a chunk ahead is ACKed
/// with where to resume). A refusal ends the session. Writes nothing and
/// draws nothing.
pub fn handle_import_chunk(usb: &mut SerialPort<'_>, payload: &[u8], sessions: &mut BackupSessions) {
    let reply = sessions.import_chunk(payload, &BoardHeap, now_ms());
    write_import_reply(usb, reply);
}

fn write_import_reply(usb: &mut SerialPort<'_>, reply: stream::ImportReply) {
    match reply {
        stream::ImportReply::Ack(ack) => protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_ACK, &ack),
        stream::ImportReply::Refused(code) => {
            log::warn!("Backup import stream refused: {code:?}");
            protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &code.response());
        }
        stream::ImportReply::Unknown => protocol::write_frame(usb, FRAME_TYPE_NACK, stream::NACK_SESSION_UNKNOWN),
    }
}

/// Handle BACKUP_IMPORT_COMMIT (0x6E): the stream must have arrived whole,
/// as declared (records, bytes, SHA-256), and in the one-frame import's
/// shape. Then the same checks, RESTORE card and apply as 0x52
/// (`restore_staged`), answering 0x53. The session ends either way.
#[allow(clippy::too_many_arguments)]
pub fn handle_import_commit(
    usb: &mut SerialPort<'_>,
    payload: &[u8],
    loaded_masters: &[LoadedMaster],
    loaded_personas: &mut Vec<LoadedPersona>,
    policy_engine: &mut PolicyEngine,
    nvs: &mut EspNvs<NvsDefault>,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
    sessions: &mut BackupSessions,
) {
    match sessions.commit(payload) {
        stream::CommitReply::Staged(staged) => {
            restore_staged(usb, staged, loaded_masters, loaded_personas, policy_engine, nvs, display, buttons)
        }
        stream::CommitReply::Refused(code) => {
            log::warn!("Backup import stream refused at commit: {code:?}");
            protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &code.response());
        }
        stream::CommitReply::Unknown => protocol::write_frame(usb, FRAME_TYPE_NACK, stream::NACK_SESSION_UNKNOWN),
    }
}

/// The check after the RESTORE card's hold (owner decision 3, moved after
/// the hold on 2026-12-04): every carried persona re-derived under its
/// identity in that identity's own mode, each identity's tree root derived
/// once (`persona_root`) and zeroised when the check ends. A locked or
/// missing identity derives nothing, so its personas refuse (code 12).
fn verify_staged_personas(
    plan: &heartwood_common::backup::RestorePlan,
    loaded_masters: &[LoadedMaster],
) -> Result<(), ImportRefusal> {
    let root_of = |device_slot: u8| {
        loaded_masters
            .iter()
            .find(|m| m.slot == device_slot && !m.locked)
            .and_then(|m| heartwood_common::derive::persona_root(&m.secret, m.mode.is_tree()).ok())
    };
    let derives = |root: Option<&heartwood_common::types::TreeRoot>, persona: &heartwood_common::backup::StagedPersona| {
        root.is_some_and(|root| heartwood_common::derive::derives_to(root, &persona.purpose, persona.index, &persona.pubkey))
    };
    // One root per identity, in a list sized once and never grown, so no
    // reallocation leaves a copy of a root behind; each is zeroised when the
    // list drops. A slot past its room (none: every carried identity is a
    // loaded one) is derived for that persona alone.
    let mut roots: Vec<(u8, Option<heartwood_common::types::TreeRoot>)> = Vec::with_capacity(loaded_masters.len());
    plan.verify_personas(|device_slot, persona| {
        if let Some((_, root)) = roots.iter().find(|(slot, _)| *slot == device_slot) {
            return derives(root.as_ref(), persona);
        }
        if roots.len() < roots.capacity() {
            roots.push((device_slot, root_of(device_slot)));
            return derives(roots[roots.len() - 1].1.as_ref(), persona);
        }
        derives(root_of(device_slot).as_ref(), persona)
    })
}

/// A staged restore, from either path, from the shared checks on: grants
/// migrated, duplicates refused, identities matched (`plan_restore`), the
/// carried personas re-derived and the registry's room checked (a version 2
/// stream only; codes 12 and 13, before the card), the RESTORE card, the
/// registry's additions committed then the tables applied with rollback
/// across masters (`personas::restore_with` over
/// `PolicyEngine::apply_backup_restore`), then the bridge secret under its
/// own card. Answers 0x53.
#[allow(clippy::too_many_arguments)]
fn restore_staged(
    usb: &mut SerialPort<'_>,
    staged: heartwood_common::backup::StagedImport,
    loaded_masters: &[LoadedMaster],
    loaded_personas: &mut Vec<LoadedPersona>,
    policy_engine: &mut PolicyEngine,
    nvs: &mut EspNvs<NvsDefault>,
    display: &mut crate::oled::Display<'_>,
    buttons: &crate::button::Buttons<'_>,
) {
    // Note inventory: shape-checked for the log, then dropped. Nothing below
    // this point touches it, and nothing anywhere touches the note locker.
    let inventory = staged.inventory;
    if inventory.entries > 0 {
        log::info!(
            "Backup import: ignoring a {}-entry note inventory ({} malformed{}); \
             notes are never restored",
            inventory.entries,
            inventory.malformed,
            if inventory.over_cap { ", over cap" } else { "" },
        );
    }
    if inventory.unreadable_field {
        log::info!(
            "Backup import: the note inventory is in no shape this firmware reads; \
             ignoring it. Identities and app slots are unaffected."
        );
    }
    if inventory.unreadable_notes > 0 {
        log::info!(
            "Backup import: the exporting board could not read {} of its own notes; \
             its inventory is incomplete by that many",
            inventory.unreadable_notes
        );
    }
    log::info!(
        "Backup restore requires renewed persona consent; {} signing grants stripped",
        staged.signing_stripped
    );

    if staged.personas_unreadable > 0 {
        log::info!(
            "Backup import: the exporting board could not read {} of its persona registry entries; \
             they are not in this backup",
            staged.personas_unreadable
        );
    }

    let device: Vec<(u8, [u8; 32])> = loaded_masters.iter().map(|m| (m.slot, m.pubkey)).collect();
    let mut plan = match heartwood_common::backup::plan_restore(staged, &device) {
        Ok(plan) => plan,
        Err(code) => {
            log::warn!("Backup import refused: {code:?}");
            protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &code.response());
            return;
        }
    };

    // The carried personas (stream version 2), before the card: what the
    // board already serves keeps its own entry and label (by key); the rest
    // must fit the registry and the flash beside the tables the hold writes
    // next, and any plaintext entries stored past the count must be exactly
    // what this restore writes there (`personas::restore_room`, comparing
    // them with what the host sent), or code 13. Nothing is derived here: whether a
    // key is this identity's persona is checked only after the hold
    // (`verify_staged_personas`), so no answer depends on it without a
    // press. Nothing is written either way.
    let room = usize::from(crate::personas::MAX_PERSONAS.saturating_sub(crate::personas::read_count(nvs)));
    let mut restart_first = false;
    let checked = plan
        .plan_personas(|key| crate::personas::contains_pubkey(loaded_personas, key), room)
        .and_then(|()| {
            let writes_tables = plan.writes_tables(|device_slot| policy_engine.restore_replaces(device_slot));
            let floor = if writes_tables { plan.largest_table_record() } else { 0 };
            crate::personas::restore_room(nvs, &plan.additions, floor).map_err(|e| {
                log::warn!("Backup import: the registry cannot take the personas: {e}");
                restart_first = e == crate::personas::RESTORE_RESTART_FIRST;
                ImportRefusal::PersonaRoom
            })
        })
        // Their places in RAM, reserved before the card: once the count is
        // committed nothing may fail for want of heap.
        .and_then(|()| loaded_personas.try_reserve(plan.additions.len()).map_err(|_| ImportRefusal::LowMemory));
    if let Err(code) = checked {
        log::warn!("Backup import refused before the card: {code:?}");
        if restart_first {
            // Code 13's words cannot say it, so the board does: an earlier
            // restore's count could not be read back, and only a restart
            // settles what the registry holds. Pairings alone still restore.
            crate::oled::show_error(display, "Restart board\nthen restore");
            esp_idf_hal::delay::FreeRtos::delay_ms(2500);
        }
        protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &code.response());
        return;
    }

    // Content summary on the OLED before the hold (FW-H2). The card renders
    // at most two ~25-glyph lines. An identity is emptied when the backup
    // holds none of its pairings and the board holds some or cannot read its
    // table (a quarantined one, which the restore's recovery erases), so that
    // needs the card as much as pairings to write do. With no card there is
    // nothing to write: every table in the plan is empty over an empty,
    // readable one, so the restore itself is skipped, and only the bridge
    // secret's own card below can change anything.
    let prompt = plan.prompt(|device_slot| policy_engine.restore_replaces(device_slot));
    if let Some(prompt) = &prompt {
        let result = crate::approval::run_approval_loop(display, buttons, 30, |d, remaining| {
            crate::oled::show_change_approval(d, prompt, remaining, 30);
        });
        if !matches!(result, crate::approval::ApprovalResult::Approved) {
            log::info!("Backup import denied by user");
            protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &ImportRefusal::Declined.response());
            return;
        }
        // After the hold, before any write: every carried persona must
        // re-derive under this board's identity in its own mode (code 12,
        // nothing written; a locked identity cannot derive and refuses too).
        if let Err(code) = verify_staged_personas(&plan, loaded_masters) {
            log::warn!("Backup import refused after the hold: {code:?}");
            crate::oled::show_error(display, "Restore refused\nPersonas differ");
            esp_idf_hal::delay::FreeRtos::delay_ms(2500);
            protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &code.response());
            return;
        }
    }

    // The registry first, then the tables (owner decision 2): the
    // additions commit with one count write, and a table apply that fails
    // puts the count back. A restore that only adds personas writes no
    // table, as a restore with no card writes nothing.
    let writes_tables = plan.writes_tables(|device_slot| policy_engine.restore_replaces(device_slot));
    let heartwood_common::backup::RestorePlan { restores, bridge_secret, additions, .. } = plan;
    let added = additions.len();
    if prompt.is_some() {
        let tables: Vec<(u8, Vec<heartwood_common::policy::ConnectSlot>)> = if writes_tables {
            restores.into_iter().map(|(device_slot, table)| (device_slot, table.into_vec())).collect()
        } else {
            drop(restores);
            Vec::new()
        };
        let outcome = crate::personas::restore_with(nvs, &additions, |nvs| {
            if !writes_tables {
                return Ok(());
            }
            match policy_engine.apply_backup_restore(nvs, tables) {
                BackupApply::Applied => Ok(()),
                failed => Err(failed),
            }
        });
        // The answer and whether the additions are served come from what
        // flash holds after the attempt (`backup::restore_answer`, pure and
        // host-tested): code 8 only when the board is exactly as it was,
        // and the personas served exactly when the count on flash is new.
        use heartwood_common::backup::{RegistryEnd, RestoreTables};
        let (tables, registry) = match outcome {
            crate::personas::RegistryRestore::Applied(()) => (RestoreTables::Applied, RegistryEnd::NEW),
            crate::personas::RegistryRestore::RegistryFailed { end } => (RestoreTables::NotRun, end),
            crate::personas::RegistryRestore::ThenFailed { value, end } => (
                match value {
                    BackupApply::StorageFault => RestoreTables::Unverified,
                    _ => RestoreTables::RolledBack,
                },
                end,
            ),
        };
        let answer = heartwood_common::backup::restore_answer(tables, registry);
        // Read before the additions move into RAM: whether the same
        // backup's retry must wait for a restart.
        let retry_blocked = answer.refusal.is_some() && crate::personas::retry_needs_restart(nvs, &additions);
        if answer.registry_new {
            // Served from now on: into RAM only once flash holds them, so
            // the relay loop's next re-subscribe adds them to its `#p` filter.
            // The places were reserved before the card.
            loaded_personas.extend(additions.into_iter().map(|(master_slot, p)| LoadedPersona {
                master_slot,
                purpose: p.purpose,
                index: p.index,
                name: p.name,
                pubkey: p.pubkey,
            }));
        }
        if let Some(code) = answer.refusal {
            crate::nvs_scrub::run("backup import");
            // Ending (b), entries this restore wrote left past a count that
            // is back, is cleared by retrying the same backup (design 7.9
            // item 14), after a restart when a key that retry writes is
            // blocked this boot; every other code 9 keeps its screen.
            use heartwood_common::backup::RestoreFailureScreen as S;
            let screen = heartwood_common::backup::restore_failure_screen(tables, registry, retry_blocked);
            crate::oled::show_error(display, match screen {
                Some(S::StorageError) => "Restore failed\nStorage error",
                Some(S::RetryRestore) => "Restore failed\nRetry the restore",
                Some(S::RestartThenRetry) => "Restart board\nthen retry",
                _ => "Storage fault\nUse USB recovery",
            });
            // Long enough to read: it flashed past before Sapwood repainted.
            esp_idf_hal::delay::FreeRtos::delay_ms(2500);
            protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &code.response());
            return;
        }
    } else {
        drop(restores);
    }

    // Restore the bridge secret only under its OWN distinct approval: it
    // decides who can open an authenticated USB session at all, so it must
    // never ride the slot-restore hold (FW-H2). Denial skips the secret but
    // keeps the restored slots. `plan_restore` has already dropped a secret
    // `bridge_secret_bytes` cannot decode, so a non-empty one decodes.
    let replace_allowed = heartwood_common::usb_move::plain_replacement_allowed(
        crate::usb_move::requires_operator(nvs),
        session::read_bridge_secret(nvs).is_some(),
    );
    if !replace_allowed && heartwood_common::backup::bridge_secret_bytes(&bridge_secret).is_some() {
        // The owner requires the operator key to move USB management, and a
        // restore must not become a way round that.
        log::info!("Backup import: bridge secret kept (the operator key is required to move USB management)");
    }
    if let Some(secret_bytes) = heartwood_common::backup::bridge_secret_bytes(&bridge_secret).filter(|_| replace_allowed) {
        let action = if session::read_bridge_secret(nvs).is_some() {
            "Replace bridge\nsecret?"
        } else {
            "Set bridge\nsecret?"
        };
        let result = crate::approval::run_approval_loop(display, buttons, 30, |d, remaining| {
            crate::oled::show_change_approval(d, action, remaining, 30);
        });
        if matches!(result, crate::approval::ApprovalResult::Approved) {
            match session::write_bridge_secret(nvs, &secret_bytes) {
                Ok(()) => log::info!("Backup import: bridge secret restored"),
                Err(e) => log::error!("Backup import: failed to write bridge secret: {e}"),
            }
        } else {
            log::info!("Backup import: bridge secret skipped (denied by user)");
        }
    }
    drop(bridge_secret);

    // Zero any superseded pairing tables, persona chunks or secrets the restore
    // replaced or rolled back.
    crate::nvs_scrub::run("backup import");

    log::info!("Backup import complete; {added} persona(s) added");
    let done = match (writes_tables, added) {
        (_, 0) => "App pairings imported",
        (false, _) => "Personas added",
        (true, _) => "Pairings, personas added",
    };
    crate::oled::show_change_done(display, "Restore complete", done);
    esp_idf_hal::delay::FreeRtos::delay_ms(1500);
    protocol::write_frame(usb, FRAME_TYPE_BACKUP_IMPORT_RESPONSE, &[0x01]);
}
