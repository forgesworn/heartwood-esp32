// common/src/backup_stream.rs
//
// A backup carried over USB as a stream of whole records, a frame at a time
// (docs/2026-12-04-chunked-backup-design.md). The one-frame export (0x51)
// and import (0x52) hold the whole plaintext at once, which a T-Display at
// the family target (three identities, 50 pairings, about 53 KB of JSON)
// cannot; this never holds more than one record and one chunk on the board,
// plus, on import, the staged tables the restore will install.
//
// The FILE is unchanged: the host reassembles the records into the v1
// `BackupPayload` JSON and seals it in the v1 envelope as before, so every
// backup restores on every host and board it did before.
//
// A record is `[tag u8][len u16 BE][len bytes of JSON]`:
//
//   H  {"v":1,"created_at":0,"device_id","bridge_secret","masters":N,
//       "note_inventory_unreadable":U}   (U omitted when 0)
//   M  {"slot","label","mode","derivation_version","pubkey","slots":n}
//   S  one ConnectSlot, exactly as the v1 file writes it
//   I  the note_inventory array (export always; import optional, dropped)
//
// in the order H, then per identity M and its n S records, then I.
//
// Stream version 2 (docs/2026-12-04-persona-registry-backup-design.md) adds
// the persona registry: per identity `M` gains `"personas":p` and its `p`
// `P` records come between it and its `S` records:
//
//   P  {"purpose","index","name"?,"pubkey"}   one registry entry
//
// and `H` gains `"personas_unreadable":u` (omitted when 0). A host asks for
// it with export request `[0x02]` and declares it with a 41-byte import
// BEGIN carrying the persona count, only when the board lists
// `backup_personas_v1`: a version 1 board reads `P` as malformed and an
// unknown export request as the one-frame export. Version 1 is unchanged
// and still accepted.
#[allow(unused_imports)]
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backup::{
    admit_imported_slot, check_imported_slot_count, inspect_inventory, BackupMaster, BackupPayload,
    ImportRefusal, InventoryReport, NoteInventory, StagedImport, StagedMaster, StagedPersona,
};
use crate::policy::ConnectSlot;
use crate::types::MAX_PAYLOAD_SIZE;

/// The capability a board that streams advertises, in FIRMWARE_INFO's
/// `capabilities` array and in `get_status.capabilities`. Without it a host
/// assumes the one-frame backup.
pub const BACKUP_STREAM_CAPABILITY: &str = "backup_stream_v1";

/// The capability a board that carries the persona registry in its stream
/// (version 2) advertises, beside [`BACKUP_STREAM_CAPABILITY`]. A host sends
/// `[0x02]` and a version 2 import only to a board that lists it.
pub const BACKUP_PERSONAS_CAPABILITY: &str = "backup_personas_v1";

/// FIRMWARE_INFO's key for its capability array.
pub const FIRMWARE_INFO_CAPABILITIES_KEY: &str = "capabilities";

/// Stream version 1: no persona registry. In BEGIN (both ways), `H.v` and
/// the export request byte.
pub const STREAM_VERSION: u8 = 1;
/// Stream version 2: version 1 plus the persona registry (`P` records).
pub const STREAM_VERSION_PERSONAS: u8 = 2;

/// Whether this firmware reads and writes stream version `v`.
pub fn known_version(v: u8) -> bool {
    v == STREAM_VERSION || v == STREAM_VERSION_PERSONAS
}

/// BACKUP_EXPORT_REQUEST's payload asking for a version 1 record stream.
/// An empty payload (or any byte this firmware does not know) is the
/// one-frame export, as every firmware before this answered it.
pub const EXPORT_STREAM_REQUEST: u8 = STREAM_VERSION;
/// BACKUP_EXPORT_REQUEST's payload asking for a version 2 record stream.
pub const EXPORT_PERSONAS_REQUEST: u8 = STREAM_VERSION_PERSONAS;

pub const TAG_HEADER: u8 = b'H';
pub const TAG_MASTER: u8 = b'M';
pub const TAG_SLOT: u8 = b'S';
pub const TAG_INVENTORY: u8 = b'I';
/// One persona registry entry: stream version 2 only. Version 1 neither
/// writes nor accepts it (an importer reads it as malformed).
pub const TAG_PERSONA: u8 = b'P';

/// The shortest `P` record any writer can make: its header and
/// `{"purpose":"x","index":0,"pubkey":"<64 hex>"}`, the three fields it
/// must carry at their shortest. The admission check counts a declared
/// persona's record as at least this long.
pub const MIN_PERSONA_RECORD: usize = RECORD_HEADER + 101;

/// The longest `P` record an importer reads, its header included: the
/// longest a writer makes (a 128-byte purpose and a 64-byte label of bytes
/// JSON escapes six-fold, the largest index and the key: 1,274 bytes) with
/// room for whitespace. A longer one is malformed before it is parsed.
pub const MAX_PERSONA_RECORD: usize = 1_536;

/// Tag and length ahead of every record's JSON.
pub const RECORD_HEADER: usize = 3;
pub const SESSION_ID_LEN: usize = 8;
/// A session id: random per transfer, never stored.
pub type SessionId = [u8; SESSION_ID_LEN];

/// `[session 8][from u16][next u16]` ahead of an export chunk's records.
pub const EXPORT_CHUNK_HEADER: usize = SESSION_ID_LEN + 4;
/// `[session 8][from u16]` ahead of an import chunk's records.
pub const IMPORT_CHUNK_HEADER: usize = SESSION_ID_LEN + 2;
/// The `from` of a chunk request that ends an export session, and the
/// `next` of the chunk that carries the last record.
pub const END_OF_STREAM: u16 = 0xFFFF;
/// Most records a stream may have (`END_OF_STREAM` is not an index).
pub const MAX_RECORDS: u16 = END_OF_STREAM - 1;

/// Bytes an export chunk is filled to (records only), unless its first
/// record alone is larger. Phase C's page budget.
pub const EXPORT_BUDGET: u16 = 8_192;
/// Bytes an import chunk may carry (records only), unless its one record is
/// larger: under the 4,096-byte UART receive ring of the T-Display and both
/// Heltecs (`board.rs`), so a chunk that lands while the WiFi loop is busy is
/// not lost to an overrun.
pub const IMPORT_BUDGET: u16 = 3_072;

/// The largest record, its header included, that one frame carries in
/// either direction (the export chunk's header is the larger). A pairing
/// whose record is larger (only a label stored before phase C's 64-byte cap
/// can make one) cannot be exported or imported, and is refused by name.
pub const MAX_RECORD: usize = MAX_PAYLOAD_SIZE - EXPORT_CHUNK_HEADER;

/// A session ends after this long with no progress: an export chunk served
/// from further on than any before it, an import chunk that moved the
/// cursor, or (in the WiFi loop) a COMMIT refused because a relay card held
/// the screen.
pub const SESSION_IDLE_MS: u64 = 30_000;

/// And after this long however it is going, counted from the export's hold
/// or the import's BEGIN. A session keeps the WiFi loop from dialling a
/// second relay or going home, and anyone who can publish to the board can
/// keep a relay card up, so no one session may outlive this. (A
/// bridge-authenticated host can still open a new one, with a fresh BEGIN,
/// as often as it likes: within "USB is physical", and not capped here.) Three minutes is the
/// family stream (about 110 KB, some ten seconds of bytes at the V3 bridge's
/// 115,200 baud, a few times that for the board to stage it) with room to
/// spare, plus the 90 s a host goes on offering COMMIT while a relay card
/// holds the screen: a 45 s enrolment card and the 20 s its result is held
/// fit, as does a card already queued (its queue TTL is 90 s).
pub const SESSION_MAX_MS: u64 = 180_000;

/// NACK reason for a chunk request, chunk or commit naming no live session.
pub const NACK_SESSION_UNKNOWN: &[u8] = b"backup session unknown";
/// NACK reason when the tables changed under an export session; it ends.
pub const NACK_CHANGED: &[u8] = b"backup changed; export again";
/// NACK reason for a chunk request past the last record (the session stays).
pub const NACK_BAD_CURSOR: &[u8] = b"bad backup cursor";

/// The NACK reason for an export whose one pairing cannot travel in a
/// frame, naming it: `backup pairing too large: identity <m> slot <i>`.
pub fn record_too_large_reason(master_slot: u8, slot_index: Option<u8>) -> String {
    match slot_index {
        Some(index) => format!("backup pairing too large: identity {master_slot} slot {index}"),
        None => format!("backup identity too large: identity {master_slot}"),
    }
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

/// What a stream declares before its first record: the export's BEGIN
/// (0x68) and the import's BEGIN (0x6B) both carry it. `sha256` covers the
/// whole canonical stream, every record's header and JSON in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Manifest {
    pub records: u16,
    pub bytes: u32,
    pub sha256: [u8; 32],
}

/// BACKUP_STREAM_BEGIN (0x68): `[ver][session 8][records u16][bytes u32]
/// [sha256 32][budget u16]`, 49 bytes, `ver` 1 or 2 as the request asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportBegin {
    /// [`STREAM_VERSION`] or [`STREAM_VERSION_PERSONAS`].
    pub version: u8,
    pub session: SessionId,
    pub manifest: Manifest,
    pub budget: u16,
}

pub const EXPORT_BEGIN_LEN: usize = 1 + SESSION_ID_LEN + 2 + 4 + 32 + 2;

impl ExportBegin {
    pub fn encode(&self) -> [u8; EXPORT_BEGIN_LEN] {
        let mut out = [0u8; EXPORT_BEGIN_LEN];
        out[0] = self.version;
        out[1..9].copy_from_slice(&self.session);
        out[9..11].copy_from_slice(&self.manifest.records.to_be_bytes());
        out[11..15].copy_from_slice(&self.manifest.bytes.to_be_bytes());
        out[15..47].copy_from_slice(&self.manifest.sha256);
        out[47..49].copy_from_slice(&self.budget.to_be_bytes());
        out
    }

    /// `None` for another version or length: a host refuses what it cannot
    /// read rather than guessing.
    pub fn decode(p: &[u8]) -> Option<Self> {
        if p.len() != EXPORT_BEGIN_LEN || !known_version(p[0]) {
            return None;
        }
        let records = u16::from_be_bytes([p[9], p[10]]);
        if records == 0 || records > MAX_RECORDS {
            return None;
        }
        Some(ExportBegin {
            version: p[0],
            session: p[1..9].try_into().ok()?,
            manifest: Manifest {
                records,
                bytes: u32::from_be_bytes(p[11..15].try_into().ok()?),
                sha256: p[15..47].try_into().ok()?,
            },
            budget: u16::from_be_bytes([p[47], p[48]]),
        })
    }
}

/// BACKUP_CHUNK_REQUEST (0x69): `[session 8][from u16]`.
pub fn encode_chunk_request(session: &SessionId, from: u16) -> [u8; SESSION_ID_LEN + 2] {
    let mut out = [0u8; SESSION_ID_LEN + 2];
    out[..8].copy_from_slice(session);
    out[8..].copy_from_slice(&from.to_be_bytes());
    out
}

pub fn decode_chunk_request(p: &[u8]) -> Option<(SessionId, u16)> {
    if p.len() != SESSION_ID_LEN + 2 {
        return None;
    }
    Some((p[..8].try_into().ok()?, u16::from_be_bytes([p[8], p[9]])))
}

/// BACKUP_CHUNK (0x6A): `[session 8][from u16][next u16][records...]`.
/// Returns the session, `from`, `next` and the records.
pub fn decode_export_chunk(p: &[u8]) -> Option<(SessionId, u16, u16, &[u8])> {
    if p.len() < EXPORT_CHUNK_HEADER {
        return None;
    }
    Some((
        p[..8].try_into().ok()?,
        u16::from_be_bytes([p[8], p[9]]),
        u16::from_be_bytes([p[10], p[11]]),
        &p[EXPORT_CHUNK_HEADER..],
    ))
}

/// BACKUP_IMPORT_BEGIN (0x6B): `[ver=1][records u16][bytes u32][sha256 32]`,
/// 39 bytes.
pub const IMPORT_BEGIN_LEN: usize = 1 + 2 + 4 + 32;

pub fn encode_import_begin(manifest: &Manifest) -> [u8; IMPORT_BEGIN_LEN] {
    let mut out = [0u8; IMPORT_BEGIN_LEN];
    out[0] = STREAM_VERSION;
    out[1..3].copy_from_slice(&manifest.records.to_be_bytes());
    out[3..7].copy_from_slice(&manifest.bytes.to_be_bytes());
    out[7..39].copy_from_slice(&manifest.sha256);
    out
}

/// BACKUP_IMPORT_BEGIN for stream version 2: version 1's 39 bytes with
/// `ver` = 2 and then `[personas u16]`, the number of `P` records the
/// stream carries, 41 bytes. The count is declared so that BEGIN's
/// admission ([`import_admission_bytes_for`]) can price them: a staged
/// persona costs more of its record than a staged pairing does.
pub const IMPORT_BEGIN_V2_LEN: usize = IMPORT_BEGIN_LEN + 2;

/// What an import BEGIN declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportBegin {
    pub version: u8,
    pub manifest: Manifest,
    /// `P` records to come: always 0 in version 1.
    pub personas: u16,
}

impl ImportBegin {
    /// A version 1 BEGIN's declaration: no personas.
    pub const fn v1(manifest: Manifest) -> Self {
        ImportBegin { version: STREAM_VERSION, manifest, personas: 0 }
    }
}

/// The version 2 BEGIN, 41 bytes.
pub fn encode_import_begin_v2(manifest: &Manifest, personas: u16) -> [u8; IMPORT_BEGIN_V2_LEN] {
    let mut out = [0u8; IMPORT_BEGIN_V2_LEN];
    out[..IMPORT_BEGIN_LEN].copy_from_slice(&encode_import_begin(manifest));
    out[0] = STREAM_VERSION_PERSONAS;
    out[IMPORT_BEGIN_LEN..].copy_from_slice(&personas.to_be_bytes());
    out
}

/// An import BEGIN the board can stage: version 1 in 39 bytes or version 2
/// in 41, at least the header record, at most [`MAX_RECORDS`], at least a
/// header's bytes, and (version 2) no more personas than
/// [`crate::backup::MAX_BACKUP_PERSONAS`] or than the records leave room
/// for. Anything else is [`ImportRefusal::Malformed`].
pub fn decode_import_begin(p: &[u8]) -> Result<ImportBegin, ImportRefusal> {
    let (version, personas) = match (p.first(), p.len()) {
        (Some(&STREAM_VERSION), IMPORT_BEGIN_LEN) => (STREAM_VERSION, 0u16),
        (Some(&STREAM_VERSION_PERSONAS), IMPORT_BEGIN_V2_LEN) => {
            (STREAM_VERSION_PERSONAS, u16::from_be_bytes([p[IMPORT_BEGIN_LEN], p[IMPORT_BEGIN_LEN + 1]]))
        }
        _ => return Err(ImportRefusal::Malformed),
    };
    let records = u16::from_be_bytes([p[1], p[2]]);
    let bytes = u32::from_be_bytes([p[3], p[4], p[5], p[6]]);
    if records == 0 || records > MAX_RECORDS || (bytes as usize) < usize::from(records) * RECORD_HEADER {
        return Err(ImportRefusal::Malformed);
    }
    // Every persona is a record of its own, after the header and its
    // identity's: a count the records cannot hold describes another stream.
    if usize::from(personas) > crate::backup::MAX_BACKUP_PERSONAS
        || (personas > 0 && usize::from(personas) + 2 > usize::from(records))
    {
        return Err(ImportRefusal::Malformed);
    }
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&p[7..39]);
    Ok(ImportBegin { version, manifest: Manifest { records, bytes, sha256 }, personas })
}

/// BACKUP_IMPORT_ACK (0x6C): `[session 8][next u16][budget u16]`.
pub const IMPORT_ACK_LEN: usize = SESSION_ID_LEN + 4;

pub fn encode_import_ack(session: &SessionId, next: u16, budget: u16) -> [u8; IMPORT_ACK_LEN] {
    let mut out = [0u8; IMPORT_ACK_LEN];
    out[..8].copy_from_slice(session);
    out[8..10].copy_from_slice(&next.to_be_bytes());
    out[10..12].copy_from_slice(&budget.to_be_bytes());
    out
}

pub fn decode_import_ack(p: &[u8]) -> Option<(SessionId, u16, u16)> {
    if p.len() != IMPORT_ACK_LEN {
        return None;
    }
    Some((p[..8].try_into().ok()?, u16::from_be_bytes([p[8], p[9]]), u16::from_be_bytes([p[10], p[11]])))
}

/// BACKUP_IMPORT_CHUNK (0x6D): `[session 8][from u16][records...]`.
pub fn encode_import_chunk(session: &SessionId, from: u16, records: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(IMPORT_CHUNK_HEADER + records.len());
    out.extend_from_slice(session);
    out.extend_from_slice(&from.to_be_bytes());
    out.extend_from_slice(records);
    out
}

pub fn decode_import_chunk(p: &[u8]) -> Option<(SessionId, u16, &[u8])> {
    if p.len() < IMPORT_CHUNK_HEADER {
        return None;
    }
    Some((p[..8].try_into().ok()?, u16::from_be_bytes([p[8], p[9]]), &p[IMPORT_CHUNK_HEADER..]))
}

/// BACKUP_IMPORT_COMMIT (0x6E): `[session 8]`.
pub fn decode_commit(p: &[u8]) -> Option<SessionId> {
    p.try_into().ok()
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// Why a run of record bytes did not split into records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Truncated;

/// The records in `bytes`, each `(tag, json)`, in order; an `Err` (and the
/// end) where a record runs past the bytes.
pub fn records(bytes: &[u8]) -> impl Iterator<Item = Result<(u8, &[u8]), Truncated>> {
    let mut rest = bytes;
    core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        if rest.len() < RECORD_HEADER {
            rest = &[];
            return Some(Err(Truncated));
        }
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        if rest.len() < RECORD_HEADER + len {
            rest = &[];
            return Some(Err(Truncated));
        }
        let tag = rest[0];
        let body = &rest[RECORD_HEADER..RECORD_HEADER + len];
        rest = &rest[RECORD_HEADER + len..];
        Some(Ok((tag, body)))
    })
}

/// Append one record to `out`.
pub fn push_record(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

#[derive(Serialize)]
struct HeaderOut<'a> {
    v: u8,
    created_at: u64,
    device_id: &'a str,
    bridge_secret: &'a str,
    masters: usize,
    #[serde(skip_serializing_if = "is_zero")]
    note_inventory_unreadable: u32,
    /// Version 2 only, and omitted when 0.
    #[serde(skip_serializing_if = "is_zero")]
    personas_unreadable: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct MasterOut<'a> {
    slot: u8,
    label: &'a str,
    mode: u8,
    derivation_version: u8,
    pubkey: &'a str,
    /// Version 2 only (`Some`, 0 included): the `P` records that follow.
    #[serde(skip_serializing_if = "Option::is_none")]
    personas: Option<usize>,
    slots: usize,
}

/// `P`, written from either side: `pubkey` is 64 lowercase hex.
#[derive(Serialize)]
struct PersonaOut<'a> {
    purpose: &'a str,
    index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    pubkey: &'a str,
}

/// 32 bytes as 64 lowercase hex digits, on the stack.
fn hex_key(key: &[u8; 32]) -> [u8; 64] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, b) in key.iter().enumerate() {
        out[2 * i] = DIGITS[usize::from(b >> 4)];
        out[2 * i + 1] = DIGITS[usize::from(b & 0x0f)];
    }
    out
}

/// A JSON string read to at most `N` bytes: the length is checked before
/// anything is copied, so an over-long string costs no allocation of its
/// own (serde_json's scratch for an escaped one is bounded by the record,
/// which [`MAX_PERSONA_RECORD`] bounds before the parse).
struct Bounded<const N: usize>(String);

impl<'de, const N: usize> Deserialize<'de> for Bounded<N> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<const N: usize>;
        impl<'de, const N: usize> serde::de::Visitor<'de> for V<N> {
            type Value = Bounded<N>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "a string of at most {N} bytes")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Bounded<N>, E> {
                if v.len() > N {
                    return Err(E::custom("string too long"));
                }
                let mut out = String::new();
                out.try_reserve_exact(v.len()).map_err(|_| E::custom("no room"))?;
                out.push_str(v);
                Ok(Bounded(out))
            }
        }
        d.deserialize_str(V::<N>)
    }
}

/// `P` as a reader takes it, strictly (a board's import and a host's read
/// of a board's export alike): every string bounded as it is read, then
/// [`PersonaIn::checked`].
#[derive(Deserialize)]
struct PersonaIn {
    purpose: Bounded<{ crate::persona_pack::MAX_PURPOSE_LEN }>,
    index: u32,
    #[serde(default)]
    name: Option<Bounded<{ crate::persona_pack::MAX_NAME_LEN }>>,
    pubkey: Bounded<64>,
}

impl PersonaIn {
    /// The record, if it is longer than no writer makes it, parses, and
    /// holds an entry a registry can take ([`BackupPersona::well_formed`]'s
    /// rules): the purpose and label as strings, the key decoded.
    fn read(body: &[u8]) -> Option<(String, u32, Option<String>, [u8; 32], String)> {
        if RECORD_HEADER + body.len() > MAX_PERSONA_RECORD {
            return None;
        }
        let p: PersonaIn = serde_json::from_slice(body).ok()?;
        let key = crate::backup::lower_hex_key(&p.pubkey.0)?;
        crate::validate::validate_purpose(&p.purpose.0).ok()?;
        if p.name.as_ref().is_some_and(|n| n.0.is_empty()) {
            return None;
        }
        Some((p.purpose.0, p.index, p.name.map(|n| n.0), key, p.pubkey.0))
    }
}

/// `H` as a reader takes it. Only `v`, `bridge_secret` and `masters` are
/// required; an importer reads nothing else but the lenient inventory
/// count, and a host rebuilding v1 takes `created_at` and `device_id` too.
#[derive(Deserialize)]
struct HeaderIn {
    v: u8,
    #[serde(default)]
    created_at: u64,
    #[serde(default)]
    device_id: String,
    bridge_secret: String,
    masters: u32,
    #[serde(default, deserialize_with = "crate::backup::lenient_count")]
    note_inventory_unreadable: u32,
    /// Version 2's unreadable registry count; a version 1 reader drops it,
    /// as beta.45 ignored any field it did not know.
    #[serde(default, deserialize_with = "crate::backup::lenient_count")]
    personas_unreadable: u32,
}

/// `M` as a reader takes it. `slots` is read wide so a count past the cap
/// is refused as too many slots, not as a malformed number.
#[derive(Deserialize)]
struct MasterIn {
    slot: u8,
    #[serde(default)]
    label: String,
    #[serde(default)]
    mode: u8,
    #[serde(default)]
    derivation_version: u8,
    pubkey: String,
    /// Version 2's `P` count, read wide so a count past every cap is
    /// malformed rather than a number serde refuses. Ignored by version 1.
    #[serde(default)]
    personas: u32,
    slots: u32,
}

// ---------------------------------------------------------------------------
// Export: the board's side
// ---------------------------------------------------------------------------

/// Record `n` of an export, found by walking the table lengths: the cursor
/// is computed, never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportItem {
    Header,
    Master(usize),
    /// Version 2: identity `m`'s registry entry `p`.
    Persona(usize, usize),
    Slot(usize, usize),
    Inventory,
}

/// The `P` records identity `master` writes in `view`'s stream version.
fn exported_personas<'v>(
    view: &crate::backup::ExportView<'v>,
    master: &crate::backup::ExportMaster<'v>,
) -> &'v [crate::backup::ExportPersona<'v>] {
    if view.stream_version == STREAM_VERSION_PERSONAS {
        master.personas
    } else {
        &[]
    }
}

/// How many records `view` exports: `H`, each master's `M`, its personas
/// (version 2) and its slots, `I`.
pub fn export_record_count(view: &crate::backup::ExportView<'_>) -> usize {
    2 + view.masters.iter().map(|m| 1 + exported_personas(view, m).len() + m.table.len()).sum::<usize>()
}

pub fn export_item(view: &crate::backup::ExportView<'_>, mut n: usize) -> Option<ExportItem> {
    if n == 0 {
        return Some(ExportItem::Header);
    }
    n -= 1;
    for (m, master) in view.masters.iter().enumerate() {
        if n == 0 {
            return Some(ExportItem::Master(m));
        }
        let personas = exported_personas(view, master).len();
        if n <= personas {
            return Some(ExportItem::Persona(m, n - 1));
        }
        if n <= personas + master.table.len() {
            return Some(ExportItem::Slot(m, n - 1 - personas));
        }
        n -= 1 + personas + master.table.len();
    }
    (n == 0).then_some(ExportItem::Inventory)
}

/// Why an export stream could not be counted or a chunk written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportStreamError {
    /// One record is past [`MAX_RECORD`]: identity `master_slot`, its slot
    /// `slot_index` (`None`: the identity's own record).
    RecordTooLarge { master_slot: u8, slot_index: Option<u8> },
    /// More records than [`MAX_RECORDS`], or bytes past `u32`.
    TooLarge,
    /// No block for the chunk.
    LowMemory,
    /// `from` is not a record of this stream.
    BadCursor,
    /// `serde_json` refused (it does not, for these types).
    Encode,
    /// A host's import carries more personas than any board's registry
    /// ([`crate::backup::MAX_BACKUP_PERSONAS`]).
    TooManyPersonas,
}

/// Append record `item` of `view` to `out`: its header and its JSON,
/// through serde_json's `Vec<u8>` writer, the one the export and the rest of
/// the firmware already write through. Returns the record's length. On an
/// error nothing is left appended (and what was written is zeroised).
#[cfg(any(test, feature = "std"))]
pub fn append_export_record(
    view: &crate::backup::ExportView<'_>,
    item: ExportItem,
    out: &mut Vec<u8>,
) -> Result<usize, ExportStreamError> {
    let start = out.len();
    let written = write_record_body(view, item, out);
    let len = out.len() - start;
    let fits = written.and_then(|()| if len > MAX_RECORD { Err(too_large(view, item)) } else { Ok(()) });
    if let Err(e) = fits {
        zeroize::Zeroize::zeroize(&mut out[start..]);
        out.truncate(start);
        return Err(e);
    }
    let body = (len - RECORD_HEADER) as u16;
    out[start + 1..start + 3].copy_from_slice(&body.to_be_bytes());
    Ok(len)
}

#[cfg(any(test, feature = "std"))]
fn too_large(view: &crate::backup::ExportView<'_>, item: ExportItem) -> ExportStreamError {
    match item {
        ExportItem::Master(m) => ExportStreamError::RecordTooLarge { master_slot: view.masters[m].slot, slot_index: None },
        ExportItem::Slot(m, s) => ExportStreamError::RecordTooLarge {
            master_slot: view.masters[m].slot,
            slot_index: Some(view.masters[m].table[s].slot_index),
        },
        ExportItem::Header | ExportItem::Persona(..) | ExportItem::Inventory => ExportStreamError::TooLarge,
    }
}

#[cfg(any(test, feature = "std"))]
fn write_record_body(
    view: &crate::backup::ExportView<'_>,
    item: ExportItem,
    out: &mut Vec<u8>,
) -> Result<(), ExportStreamError> {
    let encode = |_| ExportStreamError::Encode;
    match item {
        ExportItem::Header => {
            out.extend_from_slice(&[TAG_HEADER, 0, 0]);
            serde_json::to_writer(
                &mut *out,
                &HeaderOut {
                    v: view.stream_version,
                    created_at: 0,
                    device_id: view.device_id,
                    bridge_secret: view.bridge_secret,
                    masters: view.masters.len(),
                    note_inventory_unreadable: view.note_inventory_unreadable,
                    personas_unreadable: if view.stream_version == STREAM_VERSION_PERSONAS {
                        view.personas_unreadable
                    } else {
                        0
                    },
                },
            )
            .map_err(encode)
        }
        ExportItem::Master(m) => {
            let master = &view.masters[m];
            if RECORD_HEADER + crate::policy::json_string_len(master.label) > MAX_RECORD {
                return Err(too_large(view, item));
            }
            out.extend_from_slice(&[TAG_MASTER, 0, 0]);
            serde_json::to_writer(
                &mut *out,
                &MasterOut {
                    slot: master.slot,
                    label: master.label,
                    mode: master.mode,
                    derivation_version: master.derivation_version,
                    pubkey: master.pubkey,
                    personas: (view.stream_version == STREAM_VERSION_PERSONAS).then_some(master.personas.len()),
                    slots: master.table.len(),
                },
            )
            .map_err(encode)
        }
        ExportItem::Persona(m, p) => {
            let persona = &view.masters[m].personas[p];
            // The registry caps both strings, so this never refuses; checked
            // at their escaped length all the same, before a copy is written.
            let floor = crate::policy::json_string_len(persona.purpose)
                + persona.name.map_or(0, crate::policy::json_string_len);
            if RECORD_HEADER + floor > MAX_PERSONA_RECORD {
                return Err(ExportStreamError::TooLarge);
            }
            let key = hex_key(&persona.pubkey);
            out.extend_from_slice(&[TAG_PERSONA, 0, 0]);
            serde_json::to_writer(
                &mut *out,
                &PersonaOut {
                    purpose: persona.purpose,
                    index: persona.index,
                    name: persona.name,
                    pubkey: core::str::from_utf8(&key).map_err(|_| ExportStreamError::Encode)?,
                },
            )
            .map_err(encode)
        }
        ExportItem::Slot(m, s) => {
            let slot = &view.masters[m].table[s];
            // The JSON carries at least the label and method names at their
            // escaped length (`policy::slot_json_floor`, less the owner names
            // the export strips): a label stored before the cap that could
            // never fit, control bytes included, is refused before a copy of
            // it is written.
            let floor = crate::policy::slot_json_floor(
                slot,
                &[crate::owner_pairing::OWNER_MARK, crate::owner_pairing::BUNDLE_METHOD],
            );
            if RECORD_HEADER + floor > MAX_RECORD {
                return Err(too_large(view, item));
            }
            out.extend_from_slice(&[TAG_SLOT, 0, 0]);
            serde_json::to_writer(&mut *out, &crate::backup::ExportSlot { slot, redacted: view.redacted }).map_err(encode)
        }
        ExportItem::Inventory => {
            out.extend_from_slice(&[TAG_INVENTORY, 0, 0]);
            serde_json::to_writer(&mut *out, view.note_inventory).map_err(encode)
        }
    }
}

/// The export's manifest, and its largest record: one pass over every
/// record through one scratch buffer, the length of the largest record and
/// zeroised after each, and no buffer the size of the backup. Run over the
/// redacted view before the card (every record's length is the same either
/// way, so a pairing too large to travel is refused before anyone holds the
/// button), and over the real one after it and before every chunk, so a
/// session ends the moment what it serves stops being what the card
/// approved.
#[cfg(any(test, feature = "std"))]
pub fn export_manifest(view: &crate::backup::ExportView<'_>) -> Result<(Manifest, usize), ExportStreamError> {
    let count = export_record_count(view);
    if count > usize::from(MAX_RECORDS) {
        return Err(ExportStreamError::TooLarge);
    }
    let mut scratch: Vec<u8> = Vec::new();
    let mut hasher = Sha256::new();
    let mut bytes: u64 = 0;
    let mut largest = 0usize;
    for n in 0..count {
        let item = export_item(view, n).ok_or(ExportStreamError::Encode)?;
        zeroize::Zeroize::zeroize(&mut scratch);
        if let Err(e) = append_export_record(view, item, &mut scratch) {
            zeroize::Zeroize::zeroize(&mut scratch);
            return Err(e);
        }
        hasher.update(&scratch);
        bytes += scratch.len() as u64;
        largest = largest.max(scratch.len());
    }
    zeroize::Zeroize::zeroize(&mut scratch);
    let bytes = u32::try_from(bytes).map_err(|_| ExportStreamError::TooLarge)?;
    Ok((Manifest { records: count as u16, bytes, sha256: hasher.finalize().into() }, largest))
}

/// BACKUP_CHUNK's payload from record `from`: whole records filled to
/// `budget` (a first record past it travels alone), written straight into
/// ONE buffer reserved fallibly up front at `budget` plus `largest` (the
/// manifest pass's largest record) plus the frame's overhead, so no record
/// ever grows it and the firmware frames it in place. A record that takes
/// the chunk past the budget is taken back out (and zeroised) and starts
/// the next chunk.
#[cfg(any(test, feature = "std"))]
pub fn encode_export_chunk(
    view: &crate::backup::ExportView<'_>,
    session: &SessionId,
    from: u16,
    budget: usize,
    largest: usize,
) -> Result<Vec<u8>, ExportStreamError> {
    let count = export_record_count(view);
    if usize::from(from) >= count || from == END_OF_STREAM {
        return Err(ExportStreamError::BadCursor);
    }
    let room = EXPORT_CHUNK_HEADER + budget + largest + crate::types::FRAME_OVERHEAD;
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(room).map_err(|_| ExportStreamError::LowMemory)?;
    out.extend_from_slice(session);
    out.extend_from_slice(&from.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    let mut n = usize::from(from);
    while n < count {
        let before = out.len();
        // Never written past `largest`, so never past the reservation: the
        // loop only goes on while the chunk is within its budget.
        let item = export_item(view, n).ok_or(ExportStreamError::Encode)?;
        let len = match append_export_record(view, item, &mut out) {
            Ok(len) if len <= largest => len,
            Ok(_) => {
                // Larger than the manifest pass found: the tables moved.
                zeroize::Zeroize::zeroize(&mut out);
                return Err(ExportStreamError::BadCursor);
            }
            Err(e) => {
                zeroize::Zeroize::zeroize(&mut out);
                return Err(e);
            }
        };
        if n != usize::from(from) && before - EXPORT_CHUNK_HEADER + len > budget {
            zeroize::Zeroize::zeroize(&mut out[before..]);
            out.truncate(before);
            break;
        }
        n += 1;
        if out.len() - EXPORT_CHUNK_HEADER >= budget {
            break;
        }
    }
    let next = if n == count { END_OF_STREAM } else { n as u16 };
    out[10..12].copy_from_slice(&next.to_be_bytes());
    Ok(out)
}

// ---------------------------------------------------------------------------
// Export: the host's side
// ---------------------------------------------------------------------------

/// Why a host would not accept an export stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamFormatError {
    /// The records, bytes or SHA-256 differ from BEGIN's.
    ManifestMismatch,
    /// A record runs past its chunk, an unknown tag, a record out of order
    /// or one whose JSON this reader cannot take.
    Malformed(&'static str),
}

/// Check a whole export stream against its manifest, then rebuild the v1
/// `BackupPayload` from its records: `H` gives `created_at`, `device_id`,
/// `bridge_secret` and `note_inventory_unreadable` (and, version 2,
/// `persona_registry_unreadable`); each `M` a master whose
/// `connection_slots` are its `S` records and (version 2) whose `personas`
/// are its `P` records; `I` the `note_inventory`. `version` is BEGIN's,
/// which `H.v` must equal. The digest is checked over the bytes as
/// received, before any is parsed.
pub fn assemble_export(stream: &[u8], manifest: &Manifest, version: u8) -> Result<BackupPayload, StreamFormatError> {
    if !known_version(version) {
        return Err(StreamFormatError::Malformed("stream version"));
    }
    let v2 = version == STREAM_VERSION_PERSONAS;
    let digest: [u8; 32] = Sha256::digest(stream).into();
    let count = records(stream).count();
    if stream.len() != manifest.bytes as usize || count != usize::from(manifest.records) || digest != manifest.sha256 {
        return Err(StreamFormatError::ManifestMismatch);
    }
    let malformed = StreamFormatError::Malformed;
    let mut payload: Option<BackupPayload> = None;
    let mut masters_left = 0usize;
    let mut slots_left = 0usize;
    let mut personas_left = 0usize;
    let mut personas_total = 0usize;
    let mut inventory_seen = false;
    for record in records(stream) {
        let (tag, body) = record.map_err(|_| malformed("record runs past the stream"))?;
        if inventory_seen {
            return Err(malformed("a record after the inventory"));
        }
        match tag {
            TAG_HEADER => {
                if payload.is_some() {
                    return Err(malformed("a second header"));
                }
                let h: HeaderIn = serde_json::from_slice(body).map_err(|_| malformed("header"))?;
                if h.v != version {
                    return Err(malformed("header version"));
                }
                masters_left = h.masters as usize;
                payload = Some(BackupPayload {
                    created_at: h.created_at,
                    device_id: h.device_id,
                    masters: Vec::new(),
                    bridge_secret: h.bridge_secret,
                    note_inventory: None,
                    note_inventory_unreadable: h.note_inventory_unreadable,
                    persona_registry_unreadable: if v2 { h.personas_unreadable } else { 0 },
                });
            }
            TAG_MASTER => {
                let p = payload.as_mut().ok_or(malformed("a master before the header"))?;
                if slots_left != 0 || personas_left != 0 || masters_left == 0 {
                    return Err(malformed("a master out of place"));
                }
                let m: MasterIn = serde_json::from_slice(body).map_err(|_| malformed("master"))?;
                masters_left -= 1;
                slots_left = m.slots as usize;
                personas_left = if v2 { m.personas as usize } else { 0 };
                personas_total = personas_total.saturating_add(personas_left);
                if personas_total > crate::backup::MAX_BACKUP_PERSONAS {
                    return Err(malformed("too many personas"));
                }
                p.masters.push(BackupMaster {
                    slot: m.slot,
                    label: m.label,
                    mode: m.mode,
                    derivation_version: m.derivation_version,
                    pubkey: m.pubkey,
                    connection_slots: Vec::new(),
                    personas: v2.then(|| crate::backup::PersonaList::Entries(Vec::new())),
                });
            }
            TAG_PERSONA if v2 => {
                let p = payload.as_mut().ok_or(malformed("a persona before the header"))?;
                let master = p.masters.last_mut().filter(|_| personas_left > 0).ok_or(malformed("a persona out of place"))?;
                let (purpose, index, name, _, pubkey) = PersonaIn::read(body).ok_or(malformed("persona"))?;
                if let Some(crate::backup::PersonaList::Entries(list)) = master.personas.as_mut() {
                    list.push(crate::backup::BackupPersona { purpose, index, name, pubkey });
                }
                personas_left -= 1;
            }
            TAG_SLOT => {
                let p = payload.as_mut().ok_or(malformed("a slot before the header"))?;
                if personas_left != 0 {
                    return Err(malformed("a slot before the last persona"));
                }
                let master = p.masters.last_mut().filter(|_| slots_left > 0).ok_or(malformed("a slot out of place"))?;
                let slot: ConnectSlot = serde_json::from_slice(body).map_err(|_| malformed("slot"))?;
                master.connection_slots.push(slot);
                slots_left -= 1;
            }
            TAG_INVENTORY => {
                let p = payload.as_mut().ok_or(malformed("an inventory before the header"))?;
                if slots_left != 0 || personas_left != 0 || masters_left != 0 {
                    return Err(malformed("an inventory before the last pairing"));
                }
                p.note_inventory = Some(serde_json::from_slice(body).map_err(|_| malformed("inventory"))?);
                inventory_seen = true;
            }
            _ => return Err(malformed("unknown record")),
        }
    }
    if slots_left != 0 || personas_left != 0 || masters_left != 0 {
        return Err(malformed("the stream ends before its last pairing"));
    }
    payload.ok_or(malformed("no header"))
}

// ---------------------------------------------------------------------------
// Import: the host's side
// ---------------------------------------------------------------------------

/// The record stream a host sends to restore `payload` (its matched
/// identities), and its manifest: `H`, each master's `M` and `S` records,
/// and `I` when the payload carries an inventory (the board looks at it and
/// drops it). Errors only on a record one frame cannot carry. Version 1:
/// the payload's personas are not written ([`import_stream_for`]).
pub fn import_stream(payload: &BackupPayload) -> Result<(Vec<u8>, Manifest), ExportStreamError> {
    import_stream_for(payload, STREAM_VERSION).map(|(stream, manifest, _)| (stream, manifest))
}

/// [`import_stream`] in stream `version`, and the number of `P` records
/// written (BEGIN version 2 declares it, [`encode_import_begin_v2`]).
/// Version 2 writes each identity's readable personas after its `M` (an
/// unreadable list as none) and the unreadable registry count in `H`; more
/// than [`crate::backup::MAX_BACKUP_PERSONAS`] in all is
/// [`ExportStreamError::TooManyPersonas`], for the host to offer the
/// restore without them.
pub fn import_stream_for(payload: &BackupPayload, version: u8) -> Result<(Vec<u8>, Manifest, u16), ExportStreamError> {
    if !known_version(version) {
        return Err(ExportStreamError::Encode);
    }
    let v2 = version == STREAM_VERSION_PERSONAS;
    fn carried(m: &BackupMaster, v2: bool) -> &[crate::backup::BackupPersona] {
        match (&m.personas, v2) {
            (Some(list), true) => list.entries(),
            _ => &[],
        }
    }
    let persona_count: usize = payload.masters.iter().map(|m| carried(m, v2).len()).sum();
    if persona_count > crate::backup::MAX_BACKUP_PERSONAS {
        return Err(ExportStreamError::TooManyPersonas);
    }
    let mut out = Vec::new();
    let mut count = 0usize;
    let mut push = |out: &mut Vec<u8>, tag: u8, body: Vec<u8>, too_large: ExportStreamError| {
        if RECORD_HEADER + body.len() > MAX_RECORD {
            return Err(too_large);
        }
        push_record(out, tag, &body);
        count += 1;
        Ok(())
    };
    let header = serde_json::to_vec(&HeaderOut {
        v: version,
        created_at: payload.created_at,
        device_id: &payload.device_id,
        bridge_secret: &payload.bridge_secret,
        masters: payload.masters.len(),
        note_inventory_unreadable: payload.note_inventory_unreadable,
        personas_unreadable: if v2 { payload.persona_registry_unreadable } else { 0 },
    })
    .map_err(|_| ExportStreamError::Encode)?;
    push(&mut out, TAG_HEADER, header, ExportStreamError::TooLarge)?;
    for m in &payload.masters {
        let body = serde_json::to_vec(&MasterOut {
            slot: m.slot,
            label: &m.label,
            mode: m.mode,
            derivation_version: m.derivation_version,
            pubkey: &m.pubkey,
            personas: v2.then(|| carried(m, v2).len()),
            slots: m.connection_slots.len(),
        })
        .map_err(|_| ExportStreamError::Encode)?;
        push(&mut out, TAG_MASTER, body, ExportStreamError::RecordTooLarge { master_slot: m.slot, slot_index: None })?;
        for persona in carried(m, v2) {
            let body = serde_json::to_vec(&PersonaOut {
                purpose: &persona.purpose,
                index: persona.index,
                name: persona.name.as_deref(),
                pubkey: &persona.pubkey,
            })
            .map_err(|_| ExportStreamError::Encode)?;
            if RECORD_HEADER + body.len() > MAX_PERSONA_RECORD {
                return Err(ExportStreamError::TooLarge);
            }
            push(&mut out, TAG_PERSONA, body, ExportStreamError::TooLarge)?;
        }
        for s in &m.connection_slots {
            let body = serde_json::to_vec(s).map_err(|_| ExportStreamError::Encode)?;
            let too_large = ExportStreamError::RecordTooLarge { master_slot: m.slot, slot_index: Some(s.slot_index) };
            push(&mut out, TAG_SLOT, body, too_large)?;
        }
    }
    if let Some(inventory) = &payload.note_inventory {
        let body = serde_json::to_vec(inventory).map_err(|_| ExportStreamError::Encode)?;
        push(&mut out, TAG_INVENTORY, body, ExportStreamError::TooLarge)?;
    }
    if count > usize::from(MAX_RECORDS) {
        return Err(ExportStreamError::TooLarge);
    }
    let bytes = u32::try_from(out.len()).map_err(|_| ExportStreamError::TooLarge)?;
    let manifest = Manifest { records: count as u16, bytes, sha256: Sha256::digest(&out).into() };
    Ok((out, manifest, persona_count as u16))
}

/// The chunks a host sends a stream in: `(first record, byte range)`, each
/// whole records filled to `budget`, a record past it alone.
pub fn chunk_ranges(stream: &[u8], budget: usize) -> Vec<(u16, core::ops::Range<usize>)> {
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut first = 0u16;
    let mut n = 0u16;
    let mut at = 0usize;
    for record in records(stream) {
        let Ok((_, body)) = record else { break };
        let len = RECORD_HEADER + body.len();
        if at > start && at - start + len > budget {
            chunks.push((first, start..at));
            start = at;
            first = n;
        }
        at += len;
        n += 1;
    }
    if at > start {
        chunks.push((first, start..at));
    }
    chunks
}

// ---------------------------------------------------------------------------
// Import: the board's side
// ---------------------------------------------------------------------------

/// Whether the heap can take an allocation of about `bytes` now. The board
/// asks before every staging step whose size it can know (the staged list of
/// identities, each identity's table, each record's parse), so running short
/// mid-transfer is a refusal ([`ImportRefusal::LowMemory`]) with nothing
/// changed, not an allocation failure. serde's own allocations while parsing
/// a record are still infallible. What bounds them is the readers, not this
/// question: every list in a record is read to a fixed limit (a pairing's
/// methods, kinds and client keys, `slot_codec`), and the lenient fields
/// (the inventory, the header's unreadable count) are read without building
/// a tree, so a record's parse allocates little beyond copies of its own
/// strings (`common/tests/backup_record_memory.rs` measures hostile
/// records). A string can be as long as the record, so the board also asks
/// for one block of twice the record ([`HeapRoom::block_for`]).
pub trait HeapRoom {
    fn room_for(&self, bytes: usize) -> bool;
    /// Whether one contiguous block of `bytes` can be had now. A record's
    /// parse asks for twice the record's length: a single string in it (a
    /// label, say) is one allocation of up to its length, plus serde's
    /// scratch buffer when it holds escapes, which grows by doubling. Only
    /// the board has blocks to ask about; a host probe counts totals.
    fn block_for(&self, bytes: usize) -> bool {
        let _ = bytes;
        true
    }
}

/// Room the board wants before it accepts an import's BEGIN: about half the
/// declared bytes (staged tables are 0.41 to 0.49 of the records' JSON,
/// measured in `tests/backup_memory.rs` on a 64-bit host, less on the
/// board's 32-bit one, since signing and kind lists are stripped), plus
/// this, for one import chunk's frame and a record's parse. The firmware's
/// [`HeapRoom`] keeps its own floor for everything else on top, so this is
/// not a second margin for that. At the family target (about 46 KB of
/// records) BEGIN asks for about 27 KB, and with the firmware's 12 KiB floor
/// wants about 39 KB free. An estimate, not bench-run.
pub const IMPORT_ADMISSION_RESERVE: usize = 4 * 1024;

/// What BEGIN asks [`HeapRoom::room_for`] for, for `declared_bytes` of
/// records.
pub fn import_admission_bytes(declared_bytes: u32) -> usize {
    import_admission_bytes_for(declared_bytes, 0)
}

/// What a staged persona can hold beyond the half of its record that
/// `bytes / 2` already counts for it. A record whose purpose and label take
/// `s` bytes is at least `MIN_PERSONA_RECORD - 1 + s` long (JSON escapes
/// only lengthen a string, and a label adds its own key), and stages as
/// [`crate::backup::STAGED_PERSONA_BASE`] plus `s`; so the staged form less
/// half the record is at most `BASE + (s - 103) / 2`, largest at the caps
/// (`s` = 192). A pairing's record stages in under half of itself, a
/// persona's in up to 0.87 of itself (the design's measurement), which is
/// why version 2 declares the count.
pub const STAGED_PERSONA_EXTRA: usize = crate::backup::STAGED_PERSONA_BASE
    + (crate::persona_pack::MAX_PURPOSE_LEN + crate::persona_pack::MAX_NAME_LEN + 1 - (MIN_PERSONA_RECORD - 1)) / 2;

/// What a BEGIN declaring `declared_bytes` of records, `personas` of them
/// `P` records, asks [`HeapRoom::room_for`] for: half the bytes, each
/// persona's [`STAGED_PERSONA_EXTRA`], and [`IMPORT_ADMISSION_RESERVE`].
/// `common/tests/persona_backup_memory.rs` holds the staged peak under it.
pub fn import_admission_bytes_for(declared_bytes: u32, personas: u16) -> usize {
    (declared_bytes as usize) / 2 + usize::from(personas) * STAGED_PERSONA_EXTRA + IMPORT_ADMISSION_RESERVE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Header,
    /// Expecting an identity's `M` (or, once every one has come, `I`).
    Master,
    /// Version 2: expecting `left` more `P` for the last identity, then its
    /// `slots` `S`.
    Personas { left: usize, slots: usize },
    /// Expecting this many more `S` for the last identity.
    Slots(usize),
    /// After `I`: nothing more may come.
    Done,
}

/// A streamed restore as it arrives: a sequential record cursor, the bytes
/// and SHA-256 of every record accepted, and the staged tables. It holds no
/// record's bytes once parsed, writes nothing anywhere, and refuses with the
/// 0x53 code a one-frame import would answer for the same content.
pub struct ImportStager {
    declared: Manifest,
    version: u8,
    /// `P` records BEGIN declared, and those the `M` records have promised
    /// so far (never more than declared).
    personas_declared: usize,
    personas_promised: usize,
    next: u16,
    bytes: u32,
    hasher: Sha256,
    phase: Phase,
    masters_declared: usize,
    staged: StagedImport,
}

impl ImportStager {
    /// A stager for a stream BEGIN declared, if the heap can take it
    /// ([`import_admission_bytes_for`]).
    pub fn begin(begin: ImportBegin, room: &dyn HeapRoom) -> Result<Self, ImportRefusal> {
        if !room.room_for(import_admission_bytes_for(begin.manifest.bytes, begin.personas)) {
            return Err(ImportRefusal::LowMemory);
        }
        Ok(ImportStager {
            declared: begin.manifest,
            version: begin.version,
            personas_declared: usize::from(begin.personas),
            personas_promised: 0,
            next: 0,
            bytes: 0,
            hasher: Sha256::new(),
            phase: Phase::Header,
            masters_declared: 0,
            staged: StagedImport {
                masters: Vec::new(),
                bridge_secret: zeroize::Zeroizing::new(String::new()),
                signing_stripped: 0,
                inventory: InventoryReport::default(),
                personas_unreadable: 0,
            },
        })
    }

    /// The next record the stager expects: the only cursor.
    pub fn next(&self) -> u16 {
        self.next
    }

    /// Take one BACKUP_IMPORT_CHUNK's records, sent from record `from`.
    /// `Ok(next)`: the cursor after them. A chunk not sent from `next` (a
    /// resend after a lost ACK, or a host ahead of the board) is not looked
    /// at, and `Ok(next)` tells the host where to resume. `Err`: the whole
    /// transfer is refused, and the stager must be dropped.
    pub fn push_chunk(&mut self, from: u16, chunk: &[u8], room: &dyn HeapRoom) -> Result<u16, ImportRefusal> {
        if from != self.next {
            return Ok(self.next);
        }
        for record in records(chunk) {
            let (tag, body) = record.map_err(|_| ImportRefusal::Malformed)?;
            self.accept(tag, body, room)?;
        }
        Ok(self.next)
    }

    fn accept(&mut self, tag: u8, body: &[u8], room: &dyn HeapRoom) -> Result<(), ImportRefusal> {
        // More records or bytes than declared: the stream is not the one
        // BEGIN described, and staging it further is wasted heap.
        let len = (RECORD_HEADER + body.len()) as u32;
        if self.next >= self.declared.records || self.bytes.saturating_add(len) > self.declared.bytes {
            return Err(ImportRefusal::TransferIncomplete);
        }
        self.hasher.update([tag]);
        self.hasher.update((body.len() as u16).to_be_bytes());
        self.hasher.update(body);
        self.next += 1;
        self.bytes += len;
        // A persona record longer than any writer makes is refused before
        // anything is asked or parsed for it.
        if tag == TAG_PERSONA && len as usize > MAX_PERSONA_RECORD {
            return Err(ImportRefusal::Malformed);
        }
        // Room to parse it: the JSON's own size again for the parsed form,
        // with the same again for serde's transients.
        if !room.room_for(2 * body.len()) || !room.block_for(2 * body.len()) {
            return Err(ImportRefusal::LowMemory);
        }
        let v2 = self.version == STREAM_VERSION_PERSONAS;
        match (tag, self.phase) {
            (TAG_HEADER, Phase::Header) => {
                let h: HeaderIn = serde_json::from_slice(body).map_err(|_| ImportRefusal::Malformed)?;
                if h.v != self.version {
                    return Err(ImportRefusal::Malformed);
                }
                if v2 {
                    self.staged.personas_unreadable = h.personas_unreadable;
                }
                // Each identity is a record of its own, so a header naming
                // more than the stream holds describes some other stream.
                // And no more identities than a file is read with.
                if h.masters >= u32::from(self.declared.records) || h.masters as usize > crate::backup::MAX_BACKUP_IDENTITIES {
                    return Err(ImportRefusal::Malformed);
                }
                let masters = h.masters as usize;
                if !room.room_for(masters.saturating_mul(core::mem::size_of::<StagedMaster>())) {
                    return Err(ImportRefusal::LowMemory);
                }
                self.staged.masters.try_reserve_exact(masters).map_err(|_| ImportRefusal::LowMemory)?;
                self.masters_declared = masters;
                *self.staged.bridge_secret = h.bridge_secret;
                self.staged.inventory = inspect_inventory(None, h.note_inventory_unreadable);
                self.phase = Phase::Master;
            }
            (TAG_MASTER, Phase::Master) if self.staged.masters.len() < self.masters_declared => {
                let m: MasterIn = serde_json::from_slice(body).map_err(|_| ImportRefusal::Malformed)?;
                check_imported_slot_count(m.slots as usize)?;
                let slots = m.slots as usize;
                if !room.room_for(slots * core::mem::size_of::<ConnectSlot>()) {
                    return Err(ImportRefusal::LowMemory);
                }
                let mut connection_slots = crate::backup::StagedSlots::default();
                connection_slots.try_reserve_exact(slots).map_err(|_| ImportRefusal::LowMemory)?;
                // Version 1 ignores the field, as beta.45 did; a `P` after it
                // is malformed all the same.
                let personas = if v2 { m.personas as usize } else { 0 };
                if personas > self.personas_declared - self.personas_promised {
                    return Err(ImportRefusal::Malformed);
                }
                self.personas_promised += personas;
                if !room.room_for(personas * core::mem::size_of::<StagedPersona>()) {
                    return Err(ImportRefusal::LowMemory);
                }
                let mut staged_personas = Vec::new();
                staged_personas.try_reserve_exact(personas).map_err(|_| ImportRefusal::LowMemory)?;
                self.staged.masters.push(StagedMaster {
                    slot: m.slot,
                    pubkey: m.pubkey,
                    connection_slots,
                    personas: staged_personas,
                });
                self.phase = match (personas, slots) {
                    (0, 0) => Phase::Master,
                    (0, slots) => Phase::Slots(slots),
                    (left, slots) => Phase::Personas { left, slots },
                };
            }
            (TAG_PERSONA, Phase::Personas { left, slots }) => {
                let (purpose, index, name, pubkey, _) = PersonaIn::read(body).ok_or(ImportRefusal::Malformed)?;
                // Reserved at the declared count, which this stays within.
                let master = self.staged.masters.last_mut().ok_or(ImportRefusal::Malformed)?;
                master.personas.push(StagedPersona { purpose, index, name, pubkey });
                self.phase = match (left, slots) {
                    (1, 0) => Phase::Master,
                    (1, slots) => Phase::Slots(slots),
                    (left, slots) => Phase::Personas { left: left - 1, slots },
                };
            }
            (TAG_SLOT, Phase::Slots(left)) => {
                let mut slot: ConnectSlot = serde_json::from_slice(body).map_err(|_| ImportRefusal::Malformed)?;
                let stripped = admit_imported_slot(&mut slot).inspect_err(|_| zeroize::Zeroize::zeroize(&mut slot.secret))?;
                self.staged.signing_stripped += usize::from(stripped);
                // Reserved at the declared count, which this stays within:
                // the push never grows the table.
                self.staged.masters.last_mut().ok_or(ImportRefusal::Malformed)?.connection_slots.push(slot);
                self.phase = if left == 1 { Phase::Master } else { Phase::Slots(left - 1) };
            }
            (TAG_INVENTORY, Phase::Master) if self.staged.masters.len() == self.masters_declared => {
                // Read as a one-frame import reads the field, leniently, and
                // dropped: only its counts are kept.
                let inventory: NoteInventory = serde_json::from_slice(body).map_err(|_| ImportRefusal::Malformed)?;
                self.staged.inventory = inspect_inventory(Some(&inventory), self.staged.inventory.unreadable_notes);
                self.phase = Phase::Done;
            }
            // Out of order, after the inventory, an unknown tag (the reserved
            // persona tag included), or more identities than the header
            // declared.
            _ => return Err(ImportRefusal::Malformed),
        }
        Ok(())
    }

    /// COMMIT: the stream must be exactly what BEGIN declared (records,
    /// bytes and SHA-256, else [`ImportRefusal::TransferIncomplete`]) and
    /// whole (every declared identity and pairing, else
    /// [`ImportRefusal::Malformed`]). Then the staged restore goes on to the
    /// same checks and card a one-frame import meets.
    pub fn finish(self) -> Result<StagedImport, ImportRefusal> {
        let digest: [u8; 32] = self.hasher.finalize().into();
        if self.next != self.declared.records || self.bytes != self.declared.bytes || digest != self.declared.sha256 {
            return Err(ImportRefusal::TransferIncomplete);
        }
        let whole = match self.phase {
            Phase::Master => self.staged.masters.len() == self.masters_declared,
            Phase::Done => true,
            Phase::Header | Phase::Personas { .. } | Phase::Slots(_) => false,
        };
        // As many personas as BEGIN declared (its admission priced them), no
        // key twice, and none that is one of the stream's own identities: a
        // registry entry is a derived key, never a master.
        if !whole || self.personas_promised != self.personas_declared || !distinct_persona_keys(&self.staged) {
            return Err(ImportRefusal::Malformed);
        }
        Ok(self.staged)
    }
}

/// Whether no two staged personas share a key and none is an identity's.
/// At most [`crate::backup::MAX_BACKUP_PERSONAS`] of them: pairwise, with
/// nothing allocated.
fn distinct_persona_keys(staged: &StagedImport) -> bool {
    let keys = || staged.masters.iter().flat_map(|m| m.personas.iter().map(|p| &p.pubkey));
    for (i, key) in keys().enumerate() {
        if keys().skip(i + 1).any(|other| other == key) {
            return false;
        }
        if staged.masters.iter().any(|m| crate::backup::lower_hex_key(&m.pubkey).as_ref() == Some(key)) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Sessions: the board's one transfer at a time
// ---------------------------------------------------------------------------

/// What a chunk request asks of an export session.
pub enum ChunkAsk<'s, T> {
    /// No live export session has this id: NACK [`NACK_SESSION_UNKNOWN`].
    Unknown,
    /// The host has the whole stream (`from` = [`END_OF_STREAM`]): the
    /// session is over, and its data is handed back. Answer ACK.
    End(T),
    /// Serve the chunk from `from` ([`serve_export_chunk`]).
    Serve { from: u16, session: SessionId, manifest: Manifest, data: &'s T },
}

/// The answer to an import chunk or BEGIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportReply {
    /// NACK [`NACK_SESSION_UNKNOWN`]; any live session is untouched.
    Unknown,
    /// BACKUP_IMPORT_ACK (0x6C).
    Ack([u8; IMPORT_ACK_LEN]),
    /// BACKUP_IMPORT_RESPONSE (0x53) refusing; the session is over.
    Refused(ImportRefusal),
}

/// The answer to an import COMMIT.
pub enum CommitReply {
    Unknown,
    /// The whole stream arrived as declared: on to the shared checks, card
    /// and apply. The session is over.
    Staged(StagedImport),
    Refused(ImportRefusal),
}

enum Live<T> {
    Idle,
    Export { session: SessionId, manifest: Manifest, data: T },
    Import { session: SessionId, stager: ImportStager },
}

/// The board's backup transfer: none, one export or one import, RAM only.
/// A new export request or import BEGIN replaces whatever was open, a
/// session ends after [`SESSION_IDLE_MS`] with no frame for it, and every
/// frame must carry the session's random id, so chunks of two transfers
/// never meet. `T` is what the firmware keeps for an export (the inventory
/// the card counted).
pub struct StreamSessions<T> {
    live: Live<T>,
    /// Last progress ([`SESSION_IDLE_MS`]).
    last_ms: u64,
    /// When the session opened ([`SESSION_MAX_MS`]).
    started_ms: u64,
    /// The furthest export chunk served, so a chunk asked for again does
    /// not count as progress.
    served_from: Option<u16>,
}

impl<T> Default for StreamSessions<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> StreamSessions<T> {
    pub const fn new() -> Self {
        StreamSessions { live: Live::Idle, last_ms: 0, started_ms: 0, served_from: None }
    }

    pub fn is_idle(&self) -> bool {
        matches!(self.live, Live::Idle)
    }

    /// An import is staged (the WiFi loop holds off a secondary relay
    /// session while one is, so staging and a third TLS session never
    /// compete).
    pub fn import_open(&self) -> bool {
        matches!(self.live, Live::Import { .. })
    }

    /// End whatever is open: a new backup request of either kind, or the
    /// end of an import. True when something was.
    pub fn end(&mut self) -> bool {
        !matches!(core::mem::replace(&mut self.live, Live::Idle), Live::Idle)
    }

    /// End a session with no progress for [`SESSION_IDLE_MS`], or open for
    /// [`SESSION_MAX_MS`]. True when one ended.
    pub fn expire(&mut self, now_ms: u64) -> bool {
        if !self.is_idle()
            && (now_ms.saturating_sub(self.last_ms) >= SESSION_IDLE_MS
                || now_ms.saturating_sub(self.started_ms) >= SESSION_MAX_MS)
        {
            return self.end();
        }
        false
    }

    fn open(&mut self, live: Live<T>, now_ms: u64) {
        self.live = live;
        self.last_ms = now_ms;
        self.started_ms = now_ms;
        self.served_from = None;
    }

    /// Open an export session after the hold, replacing anything open.
    pub fn start_export(&mut self, session: SessionId, manifest: Manifest, data: T, now_ms: u64) {
        self.open(Live::Export { session, manifest, data }, now_ms);
    }

    /// A BACKUP_CHUNK_REQUEST (0x69). Asking is not progress: the caller
    /// reports a chunk it wrote with [`StreamSessions::served`].
    pub fn chunk_request(&mut self, payload: &[u8]) -> ChunkAsk<'_, T> {
        let Some((asked, from)) = decode_chunk_request(payload) else {
            return ChunkAsk::Unknown;
        };
        if !matches!(&self.live, Live::Export { session, .. } if *session == asked) {
            return ChunkAsk::Unknown;
        }
        if from == END_OF_STREAM {
            return match core::mem::replace(&mut self.live, Live::Idle) {
                Live::Export { data, .. } => ChunkAsk::End(data),
                _ => ChunkAsk::Unknown,
            };
        }
        match &self.live {
            Live::Export { session, manifest, data } => ChunkAsk::Serve { from, session: *session, manifest: *manifest, data },
            _ => ChunkAsk::Unknown,
        }
    }

    /// The export chunk from record `from` went out. Progress, and so a
    /// fresh [`SESSION_IDLE_MS`], only when it starts further on than any
    /// chunk before it: the same chunk asked for again (a lost reply, a
    /// retry after "low memory") is not.
    pub fn served(&mut self, from: u16, now_ms: u64) {
        if matches!(self.live, Live::Export { .. }) && self.served_from.is_none_or(|furthest| from > furthest) {
            self.served_from = Some(from);
            self.last_ms = now_ms;
        }
    }

    /// BACKUP_IMPORT_BEGIN (0x6B): replaces anything open, then declares a
    /// new stream under `session` (random, from the caller) if the heap can
    /// stage it.
    pub fn begin_import(&mut self, payload: &[u8], session: SessionId, room: &dyn HeapRoom, now_ms: u64) -> ImportReply {
        self.end();
        let stager = match decode_import_begin(payload).and_then(|begin| ImportStager::begin(begin, room)) {
            Ok(stager) => stager,
            Err(code) => return ImportReply::Refused(code),
        };
        self.open(Live::Import { session, stager }, now_ms);
        ImportReply::Ack(encode_import_ack(&session, 0, IMPORT_BUDGET))
    }

    /// BACKUP_IMPORT_CHUNK (0x6D). Only a chunk that moves the cursor is
    /// progress: one sent from anywhere else, or carrying no record, is
    /// answered with the cursor and leaves the idle clock alone.
    pub fn import_chunk(&mut self, payload: &[u8], room: &dyn HeapRoom, now_ms: u64) -> ImportReply {
        let Some((asked, from, chunk)) = decode_import_chunk(payload) else {
            return ImportReply::Unknown;
        };
        let Live::Import { session, stager } = &mut self.live else {
            return ImportReply::Unknown;
        };
        if *session != asked {
            return ImportReply::Unknown;
        }
        let before = stager.next();
        match stager.push_chunk(from, chunk, room) {
            Ok(next) => {
                if next > before {
                    self.last_ms = now_ms;
                }
                ImportReply::Ack(encode_import_ack(&asked, next, IMPORT_BUDGET))
            }
            Err(code) => {
                self.end();
                ImportReply::Refused(code)
            }
        }
    }

    /// A BACKUP_IMPORT_COMMIT (0x6E) the WiFi loop refused because a relay
    /// card holds the screen: when it names the open import, the staging is
    /// kept for the host's next COMMIT with a fresh [`SESSION_IDLE_MS`],
    /// though never past [`SESSION_MAX_MS`]. True when it named it.
    pub fn commit_deferred(&mut self, payload: &[u8], now_ms: u64) -> bool {
        let named = decode_commit(payload)
            .is_some_and(|asked| matches!(&self.live, Live::Import { session, .. } if *session == asked));
        if named {
            self.last_ms = now_ms;
        }
        named
    }

    /// BACKUP_IMPORT_COMMIT (0x6E). Ends the session whatever it finds.
    pub fn commit(&mut self, payload: &[u8]) -> CommitReply {
        let Some(asked) = decode_commit(payload) else {
            return CommitReply::Unknown;
        };
        if !matches!(&self.live, Live::Import { session, .. } if *session == asked) {
            return CommitReply::Unknown;
        }
        match core::mem::replace(&mut self.live, Live::Idle) {
            Live::Import { stager, .. } => match stager.finish() {
                Ok(staged) => CommitReply::Staged(staged),
                Err(code) => CommitReply::Refused(code),
            },
            _ => CommitReply::Unknown,
        }
    }
}

/// Why an export session could not serve a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeError {
    /// What the tables export now is not what the session's manifest (and
    /// so the card) covered: NACK [`NACK_CHANGED`] and end the session.
    Changed,
    /// The chunk could not be written; the session stays, and the host may
    /// ask again ([`ExportStreamError::BadCursor`] is NACKed
    /// [`NACK_BAD_CURSOR`], the rest `low memory`).
    Chunk(ExportStreamError),
}

/// Serve one chunk of an export session: count and hash the whole stream
/// again (one scratch buffer, no copy of the backup) and refuse if anything
/// in it changed since the hold, then write the chunk. Every change is
/// caught, whichever path made it (a pairing saved, a label renamed, an
/// identity added, the bridge secret replaced), with nothing to keep in step
/// with the write paths; the host's own digest check is the backstop.
#[cfg(any(test, feature = "std"))]
pub fn serve_export_chunk(
    view: &crate::backup::ExportView<'_>,
    session: &SessionId,
    manifest: &Manifest,
    from: u16,
) -> Result<Vec<u8>, ServeError> {
    let largest = match export_manifest(view) {
        Ok((now, largest)) if now == *manifest => largest,
        Ok(_) | Err(ExportStreamError::RecordTooLarge { .. }) | Err(ExportStreamError::TooLarge) => {
            return Err(ServeError::Changed)
        }
        Err(e) => return Err(ServeError::Chunk(e)),
    };
    encode_export_chunk(view, session, from, usize::from(EXPORT_BUDGET), largest).map_err(ServeError::Chunk)
}

#[cfg(test)]
#[path = "backup_stream_tests.rs"]
mod tests;
