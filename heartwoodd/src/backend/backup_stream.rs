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
//
// Personas (stream version 2): only a board that also lists
// `backup_personas_v1` is asked for `[0x02]` and sent a version 2 stream.
// Any other board gets exactly what it got before personas existed: the
// export request `[0x01]` (beta.45 answers anything else in one frame),
// and an import with every persona list dropped, the count left out
// reported to the caller (`ImportOutcome`).

use heartwood_common::backup::{BackupPayload, ImportRefusal, MAX_BACKUP_PERSONAS};
use heartwood_common::backup_stream::{
    self as stream, assemble_export, chunk_ranges, decode_export_chunk, decode_import_ack, encode_chunk_request,
    encode_import_begin, encode_import_begin_v2, encode_import_chunk, import_stream_for, ExportBegin,
    ExportStreamError, END_OF_STREAM, IMPORT_BUDGET, STREAM_VERSION, STREAM_VERSION_PERSONAS,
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

/// What the board's backup speaks, from FIRMWARE_INFO's capability list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BoardBackup {
    /// `backup_stream_v1`: the record stream.
    pub streams: bool,
    /// `backup_personas_v1` as well: stream version 2, with the persona
    /// registry. Never set without `streams`.
    pub personas: bool,
}

/// What a restore did beyond the board's answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ImportOutcome {
    /// Readable personas the backup held that were not sent, because the
    /// board cannot restore the registry. Zero when they were sent.
    pub personas_left_out: usize,
    /// Readable personas sent to the board (stream version 2), which it
    /// added unless it served them already. Zero when none were sent.
    pub personas_sent: usize,
}

/// The refusal for a backup with more personas than one restore carries
/// ([`MAX_BACKUP_PERSONAS`]). Ends in [`RESTORE_WITHOUT_PERSONAS`], as code
/// 12's words do: the host's cue to offer the restore without them.
pub(crate) const TOO_MANY_PERSONAS: &str =
    "backup holds more personas than one restore carries; restore without personas";
/// The ending of every refusal the restore without personas answers: the
/// contract Sapwood matches, pinned by the tests.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const RESTORE_WITHOUT_PERSONAS: &str = "restore without personas";

/// The board's backup capabilities. A board that NACKs FIRMWARE_INFO, or
/// answers it without the list, has neither.
pub(crate) fn board_backup(e: &mut dyn Exchange) -> Result<BoardBackup, BackendError> {
    let info = match e.exchange(FRAME_TYPE_FIRMWARE_INFO, &[], &[FRAME_TYPE_FIRMWARE_INFO_RESPONSE], CHUNK_SECS) {
        Ok(info) => info,
        Err(BackendError::Refused(_)) => return Ok(BoardBackup::default()),
        Err(BackendError::Internal(m)) if m == "ESP32 sent NACK" => return Ok(BoardBackup::default()),
        Err(other) => return Err(other),
    };
    let info: serde_json::Value =
        serde_json::from_slice(&info.payload).map_err(|e| internal(format!("firmware info JSON parse failed: {e}")))?;
    let lists = |name: &str| {
        info[stream::FIRMWARE_INFO_CAPABILITIES_KEY]
            .as_array()
            .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some(name)))
    };
    let streams = lists(stream::BACKUP_STREAM_CAPABILITY);
    Ok(BoardBackup { streams, personas: streams && lists(stream::BACKUP_PERSONAS_CAPABILITY) })
}

/// The whole export: stream version 2 if the board carries personas,
/// version 1 if it streams, else (a board from before the stream answers
/// the version 1 request so) its one frame.
pub(crate) fn export(e: &mut dyn Exchange, board: BoardBackup) -> Result<BackupPayload, BackendError> {
    let request = if board.personas { stream::EXPORT_PERSONAS_REQUEST } else { stream::EXPORT_STREAM_REQUEST };
    let first = e.exchange(
        FRAME_TYPE_BACKUP_EXPORT_REQUEST,
        &[request],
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

/// Restore `payload` (the identities this board holds): stream version 2
/// with its personas when the board carries them, else without them, by
/// the record stream when the board streams, else the one frame.
pub(crate) fn import(e: &mut dyn Exchange, payload: &BackupPayload, board: BoardBackup) -> Result<ImportOutcome, BackendError> {
    if !board.personas {
        let (bare, left_out) = payload.without_personas();
        if board.streams {
            import_stream_walk(e, &bare, STREAM_VERSION)?;
        } else {
            import_one_frame(e, &bare)?;
        }
        return Ok(ImportOutcome { personas_left_out: left_out, personas_sent: 0 });
    }
    import_stream_walk(e, payload, STREAM_VERSION_PERSONAS)?;
    let personas_sent = payload.masters.iter().filter_map(|m| m.personas.as_ref()).map(|l| l.entries().len()).sum();
    Ok(ImportOutcome { personas_left_out: 0, personas_sent })
}

/// The record stream walk in `version`: BEGIN (version 2 declaring its
/// persona count), every chunk, COMMIT.
fn import_stream_walk(e: &mut dyn Exchange, payload: &BackupPayload, version: u8) -> Result<(), BackendError> {
    let (records, manifest, personas) = import_stream_for(payload, version).map_err(|e| match e {
        ExportStreamError::RecordTooLarge { master_slot, slot_index } => {
            BackendError::Refused(stream::record_too_large_reason(master_slot, slot_index))
        }
        ExportStreamError::TooManyPersonas => BackendError::Refused(TOO_MANY_PERSONAS.into()),
        other => internal(format!("backup stream could not be built: {other:?}")),
    })?;
    debug_assert!(usize::from(personas) <= MAX_BACKUP_PERSONAS);
    let records = Zeroizing::new(records);
    let begin = if version == STREAM_VERSION_PERSONAS {
        encode_import_begin_v2(&manifest, personas).to_vec()
    } else {
        encode_import_begin(&manifest).to_vec()
    };
    let reply = e.exchange(
        FRAME_TYPE_BACKUP_IMPORT_BEGIN,
        &begin,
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
        // Sapwood's contract: these two words, and TOO_MANY_PERSONAS, end in
        // RESTORE_WITHOUT_PERSONAS, the cue to offer the restore without
        // them (code 13 too: a backup from a larger board must still
        // restore its pairings onto a smaller one).
        c if c == ImportRefusal::PersonaMismatch as u8 => {
            "backup holds a persona this board's identity does not derive; restore without personas"
        }
        c if c == ImportRefusal::PersonaRoom as u8 => {
            "board has no room for the backup's personas, or its persona storage needs repair or a restart (follow the board's screen); restore without personas"
        }
        other => return format!("restore refused (code {other})"),
    };
    words.to_string()
}

/// How long the identity list read after a restore waits. A timeout
/// loses the serial session, which then has to be opened again, so this
/// read, which the restore does not need, is given far longer than the
/// board takes (it answers PROVISION_LIST at once once 0x53 is out).
const LIST_SECS: u64 = 30;

/// Every signing pubkey PROVISION_LIST names (masters and personas), for
/// the relay loop's subscription after a restore has added personas. A row
/// whose `npub` does not decode is skipped.
pub(crate) fn signing_pubkeys(e: &mut dyn Exchange) -> Result<Vec<[u8; 32]>, BackendError> {
    let reply = e.exchange(FRAME_TYPE_PROVISION_LIST, &[], &[FRAME_TYPE_PROVISION_LIST_RESPONSE], LIST_SECS)?;
    let rows: Vec<serde_json::Value> =
        serde_json::from_slice(&reply.payload).map_err(|e| internal(format!("provision list JSON parse failed: {e}")))?;
    Ok(listed_keys(&rows))
}

/// The keys a PROVISION_LIST answer names (each row's `npub`; a row whose
/// `npub` does not decode is skipped).
pub(crate) fn listed_keys(rows: &[serde_json::Value]) -> Vec<[u8; 32]> {
    rows.iter()
        .filter_map(|row| row.get("npub").and_then(|v| v.as_str()))
        .filter_map(heartwood_common::encoding::decode_npub)
        .collect()
}

/// Whether a restore that went through can have given the board a signing
/// key it did not have, so that the identity list is worth reading again:
/// personas were sent (not left out, `without_personas` or an older board),
/// and at least one of them is not among the keys the board last listed
/// (`known`; a merge only adds, so a carried key it named already is not
/// new). A carried pubkey that is not 64 hex digits never reached the board.
pub(crate) fn restore_may_add_keys(payload: &BackupPayload, outcome: ImportOutcome, known: &[[u8; 32]]) -> bool {
    outcome.personas_sent > 0
        && payload
            .masters
            .iter()
            .filter_map(|m| m.personas.as_ref())
            .flat_map(|l| l.entries())
            .filter_map(|p| heartwood_common::hex::hex_decode(&p.pubkey).ok()?.try_into().ok())
            .any(|key: [u8; 32]| !known.contains(&key))
}

/// Whether to read the identity list again after an import that answered
/// `result`: a restore that succeeded and may have added keys
/// ([`restore_may_add_keys`]), and also one the board refused code 9 after
/// personas went to it. Code 9 covers a restore whose count could not be put
/// back, where the board serves the additions (firmware
/// `backup::restore_answer`, ending (c)); without the read the relay loop
/// would not subscribe for them until heartwoodd restarted. Any other
/// refusal changed no registry.
pub(crate) fn reread_identities(
    payload: &BackupPayload,
    board: BoardBackup,
    result: &Result<ImportOutcome, BackendError>,
    known: &[[u8; 32]],
) -> bool {
    let outcome = match result {
        Ok(outcome) => *outcome,
        Err(BackendError::Refused(words))
            if board.personas && *words == import_refusal_words(ImportRefusal::StorageFault as u8) =>
        {
            let personas_sent = payload.masters.iter().filter_map(|m| m.personas.as_ref()).map(|l| l.entries().len()).sum();
            ImportOutcome { personas_left_out: 0, personas_sent }
        }
        Err(_) => return false,
    };
    restore_may_add_keys(payload, outcome, known)
}

#[cfg(test)]
#[path = "backup_stream_tests.rs"]
mod tests;
