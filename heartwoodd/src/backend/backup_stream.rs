// heartwoodd/src/backend/backup_stream.rs
//
// Hard mode's backup over the cable, written over one frame exchange so the
// whole walk is testable against a board built from heartwood-common's own
// codec. The serial backend holds the port for the whole transfer and
// supplies the exchange (`serial.rs`, `PortExchange`).
//
// Export: BACKUP_EXPORT_REQUEST with [0x01]. A board that streams answers
// BACKUP_STREAM_BEGIN (0x68) and the host pulls every chunk, closes the
// session and checks the SHA-256 manifest before parsing anything. A board
// that does not answers the one-frame export (0x51), exactly as it answers
// an empty request, so the reply's type says which it was: nothing is
// dropped and nothing falls back silently.
//
// Import: a board that lists `backup_stream_v1` in FIRMWARE_INFO always
// gets the record stream (0x6B, 0x6D, 0x6E); any other gets the one frame
// (0x52), and a backup too large for that is refused by name.

use heartwood_common::backup::{BackupPayload, ImportRefusal};
use heartwood_common::backup_stream::{
    self as stream, assemble_export, chunk_ranges, decode_export_chunk, decode_import_ack, encode_chunk_request,
    encode_import_begin, encode_import_chunk, import_stream, ExportBegin, ExportStreamError, END_OF_STREAM,
    IMPORT_BUDGET,
};
use heartwood_common::frame::Frame;
use heartwood_common::types::*;
use zeroize::Zeroizing;

use super::BackendError;

/// One request frame out, one answer back, as `send_and_receive` does it: a
/// frame of one of the `expected` types, or the NACK's error.
pub(crate) trait Exchange {
    fn exchange(&mut self, frame_type: u8, payload: &[u8], expected: &[u8], timeout_secs: u64) -> Result<Frame, BackendError>;
    /// Wait before asking again (a board short of memory, or a card on its
    /// screen). Tests do not wait.
    fn pause(&mut self, ms: u64);
}

/// How long the export request waits: the board's card is up for 30 s.
const EXPORT_REQUEST_SECS: u64 = 40;
/// How long a chunk request or import chunk waits: no card, one frame.
const CHUNK_SECS: u64 = 10;
/// How long COMMIT waits: the RESTORE card and the bridge-secret card can
/// each stand 30 s, as the one-frame import's 90 s allows.
const COMMIT_SECS: u64 = 90;
/// Times a chunk is asked for again after "low memory" (the board keeps the
/// session), and the pause between.
const LOW_MEMORY_RETRIES: usize = 3;
const LOW_MEMORY_PAUSE_MS: u64 = 500;
/// Times COMMIT is sent again while a relay card holds the board's screen
/// ("approval on screen"), and the pause between: 90 s in all, long enough
/// for a 45 s enrolment card and the 20 s its result holds the screen, or a
/// card already queued (whose queue TTL is 90 s). Each refused COMMIT keeps
/// the board's staging for the next one (`StreamSessions::commit_deferred`),
/// within the session's three-minute cap (`SESSION_MAX_MS`).
const COMMIT_RETRIES: usize = 45;
const COMMIT_PAUSE_MS: u64 = 2_000;

/// The board's NACK when a card of its own is on screen.
const APPROVAL_ON_SCREEN: &str = "approval on screen";

fn internal(why: impl Into<String>) -> BackendError {
    BackendError::Internal(why.into())
}

/// Whether the board lists `backup_stream_v1` in FIRMWARE_INFO. A board
/// that NACKs FIRMWARE_INFO, or answers it without the list, does not.
pub(crate) fn board_streams(e: &mut dyn Exchange) -> Result<bool, BackendError> {
    let info = match e.exchange(FRAME_TYPE_FIRMWARE_INFO, &[], &[FRAME_TYPE_FIRMWARE_INFO_RESPONSE], CHUNK_SECS) {
        Ok(info) => info,
        Err(BackendError::Refused(_)) => return Ok(false),
        Err(BackendError::Internal(m)) if m == "ESP32 sent NACK" => return Ok(false),
        Err(other) => return Err(other),
    };
    let info: serde_json::Value =
        serde_json::from_slice(&info.payload).map_err(|e| internal(format!("firmware info JSON parse failed: {e}")))?;
    Ok(info[stream::FIRMWARE_INFO_CAPABILITIES_KEY]
        .as_array()
        .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some(stream::BACKUP_STREAM_CAPABILITY))))
}

/// The whole export, streamed if the board streams, else its one frame.
pub(crate) fn export(e: &mut dyn Exchange) -> Result<BackupPayload, BackendError> {
    let first = e.exchange(
        FRAME_TYPE_BACKUP_EXPORT_REQUEST,
        &[stream::EXPORT_STREAM_REQUEST],
        &[FRAME_TYPE_BACKUP_STREAM_BEGIN, FRAME_TYPE_BACKUP_EXPORT_RESPONSE],
        EXPORT_REQUEST_SECS,
    )?;
    if first.frame_type == FRAME_TYPE_BACKUP_EXPORT_RESPONSE {
        // A board from before the stream: the whole export, as ever.
        let json = Zeroizing::new(first.payload);
        return serde_json::from_slice(&json).map_err(|e| internal(format!("backup export JSON parse failed: {e}")));
    }
    let begin = ExportBegin::decode(&first.payload).ok_or_else(|| internal("backup stream: unreadable BEGIN"))?;
    let manifest = begin.manifest;
    let mut records = Zeroizing::new(Vec::new());
    let mut from = 0u16;
    while from != END_OF_STREAM {
        let chunk = request_chunk(e, &begin.session, from)?;
        let (session, at, next, body) =
            decode_export_chunk(&chunk.payload).ok_or_else(|| internal("backup stream: unreadable chunk"))?;
        if session != begin.session || at != from {
            return Err(internal("backup stream: a chunk for another session or record"));
        }
        if next != END_OF_STREAM && next <= from {
            return Err(internal("backup stream: the cursor does not move forwards"));
        }
        if records.len() + body.len() > manifest.bytes as usize {
            return Err(internal("backup stream: more bytes than the board declared"));
        }
        records.extend_from_slice(body);
        let mut payload = chunk.payload;
        zeroize::Zeroize::zeroize(&mut payload);
        from = next;
    }
    // Close the session. The stream is already whole: a board that has
    // since ended it (its 30 s idle end) is not a failure.
    match e.exchange(
        FRAME_TYPE_BACKUP_CHUNK_REQUEST,
        &encode_chunk_request(&begin.session, END_OF_STREAM),
        &[FRAME_TYPE_ACK],
        CHUNK_SECS,
    ) {
        Ok(_) | Err(BackendError::Refused(_)) => {}
        Err(other) => return Err(other),
    }
    // The manifest first, then the parse: nothing is read from a stream
    // that is not the one the board declared.
    assemble_export(&records, &manifest, begin.version).map_err(|e| internal(format!("backup stream failed its check: {e:?}")))
}

/// One chunk, asked again after "low memory" a few times.
fn request_chunk(e: &mut dyn Exchange, session: &stream::SessionId, from: u16) -> Result<Frame, BackendError> {
    let mut tries = 0;
    loop {
        match e.exchange(
            FRAME_TYPE_BACKUP_CHUNK_REQUEST,
            &encode_chunk_request(session, from),
            &[FRAME_TYPE_BACKUP_CHUNK],
            CHUNK_SECS,
        ) {
            Err(BackendError::Refused(r)) if r == "low memory" && tries < LOW_MEMORY_RETRIES => {
                tries += 1;
                e.pause(LOW_MEMORY_PAUSE_MS);
            }
            other => return other,
        }
    }
}

/// Restore `payload` (the identities this board holds): the record stream
/// when `streams`, else the one frame.
pub(crate) fn import(e: &mut dyn Exchange, payload: &BackupPayload, streams: bool) -> Result<(), BackendError> {
    if !streams {
        return import_one_frame(e, payload);
    }
    let (records, manifest) = import_stream(payload).map_err(|e| match e {
        ExportStreamError::RecordTooLarge { master_slot, slot_index } => {
            BackendError::Refused(stream::record_too_large_reason(master_slot, slot_index))
        }
        other => internal(format!("backup stream could not be built: {other:?}")),
    })?;
    let records = Zeroizing::new(records);
    let reply = e.exchange(
        FRAME_TYPE_BACKUP_IMPORT_BEGIN,
        &encode_import_begin(&manifest),
        &[FRAME_TYPE_BACKUP_IMPORT_ACK, FRAME_TYPE_BACKUP_IMPORT_RESPONSE],
        CHUNK_SECS,
    )?;
    if reply.frame_type == FRAME_TYPE_BACKUP_IMPORT_RESPONSE {
        return import_answer(&reply.payload);
    }
    let (session, mut next, budget) =
        decode_import_ack(&reply.payload).ok_or_else(|| internal("backup stream: unreadable ACK"))?;
    let budget = usize::from(budget.clamp(1, IMPORT_BUDGET));
    let ranges = chunk_ranges(&records, budget);
    let mut sends = 0usize;
    while next < manifest.records {
        let (from, range) = ranges
            .iter()
            .find(|(from, _)| *from == next)
            .ok_or_else(|| internal("backup stream: the board asked to resume inside a chunk"))?;
        sends += 1;
        if sends > 2 * ranges.len() {
            return Err(internal("backup stream: the transfer is not progressing"));
        }
        let mut frame = encode_import_chunk(&session, *from, &records[range.clone()]);
        let reply = e.exchange(
            FRAME_TYPE_BACKUP_IMPORT_CHUNK,
            &frame,
            &[FRAME_TYPE_BACKUP_IMPORT_ACK, FRAME_TYPE_BACKUP_IMPORT_RESPONSE],
            CHUNK_SECS,
        );
        zeroize::Zeroize::zeroize(&mut frame);
        let reply = reply?;
        if reply.frame_type == FRAME_TYPE_BACKUP_IMPORT_RESPONSE {
            return import_answer(&reply.payload);
        }
        let (acked, at, _) = decode_import_ack(&reply.payload).ok_or_else(|| internal("backup stream: unreadable ACK"))?;
        if acked != session {
            return Err(internal("backup stream: an ACK for another session"));
        }
        next = at;
    }
    let mut tries = 0;
    loop {
        match e.exchange(FRAME_TYPE_BACKUP_IMPORT_COMMIT, &session, &[FRAME_TYPE_BACKUP_IMPORT_RESPONSE], COMMIT_SECS) {
            Ok(reply) => return import_answer(&reply.payload),
            Err(BackendError::Refused(r)) if r == APPROVAL_ON_SCREEN && tries < COMMIT_RETRIES => {
                tries += 1;
                e.pause(COMMIT_PAUSE_MS);
            }
            Err(other) => return Err(other),
        }
    }
}

/// The one-frame import (0x52), for a board that does not stream. A backup
/// one frame cannot carry is refused by name rather than sent in part.
fn import_one_frame(e: &mut dyn Exchange, payload: &BackupPayload) -> Result<(), BackendError> {
    let json = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|e| internal(format!("backup import serialise failed: {e}")))?,
    );
    if json.len() > MAX_PAYLOAD_SIZE {
        return Err(BackendError::Refused(IMPORT_TOO_LARGE.into()));
    }
    // 90-second timeout -- the device can show two sequential 30 s
    // physical-hold prompts on import (slot summary, then bridge-secret
    // replacement), and a slow owner must not overrun the host wait.
    let reply = e.exchange(FRAME_TYPE_BACKUP_IMPORT_REQUEST, &json, &[FRAME_TYPE_BACKUP_IMPORT_RESPONSE], COMMIT_SECS)?;
    import_answer(&reply.payload)
}

/// The refusal for a backup too large for a board without the stream.
pub(crate) const IMPORT_TOO_LARGE: &str = "backup too large for this firmware's one-frame import; update the board";

/// BACKUP_IMPORT_RESPONSE (0x53): `[0x01]` restored; the owner declining
/// (code 7) is UserCancelled (409), as it always was; any other refusal
/// code is the board refusing, Refused (422) with its words. A bare
/// non-success answer (older firmware) keeps its old mapping.
pub(crate) fn import_answer(payload: &[u8]) -> Result<(), BackendError> {
    match payload {
        [0x01, ..] => Ok(()),
        [0x00, code, ..] if *code == ImportRefusal::Declined as u8 => Err(BackendError::UserCancelled),
        [0x00, code, ..] => Err(BackendError::Refused(import_refusal_words(*code))),
        _ => Err(BackendError::UserCancelled),
    }
}

/// The words for a 0x53 refusal code.
pub(crate) fn import_refusal_words(code: u8) -> String {
    let words = match code {
        c if c == ImportRefusal::Malformed as u8 => "backup not readable by this firmware",
        c if c == ImportRefusal::NothingToRestore as u8 => "backup holds nothing to restore",
        c if c == ImportRefusal::TooManySlots as u8 => "backup holds more pairings for one identity than the board does",
        c if c == ImportRefusal::InvalidSlot as u8 => "backup holds a pairing that fails the board's policy checks",
        c if c == ImportRefusal::DuplicateIdentity as u8 => "backup holds the same identity twice",
        c if c == ImportRefusal::NoMatchingIdentity as u8 => "no identity in the backup is on this board",
        c if c == ImportRefusal::StorageFailed as u8 => "board could not save the pairings; nothing was changed",
        c if c == ImportRefusal::StorageFault as u8 => "board storage fault; the restore could not be undone",
        c if c == ImportRefusal::TransferIncomplete as u8 => "backup transfer incomplete; nothing was changed",
        c if c == ImportRefusal::LowMemory as u8 => "board low on memory; nothing was changed",
        other => return format!("restore refused (code {other})"),
    };
    words.to_string()
}

#[cfg(test)]
#[path = "backup_stream_tests.rs"]
mod tests;
