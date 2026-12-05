// heartwoodd/src/backend/backup_stream_tests.rs
//
// The host's backup walk against a board made from heartwood-common's own
// codec: the stream sessions, export encoder, import stager and shared
// restore checks the firmware runs. Dummy keys only.

use super::*;
use crate::backend::serial::nack_error;
use heartwood_common::backup::{
    encode_export, export_len, plan_restore, stage_one_frame_import, BackupPersona, ExportMaster, ExportPersona,
    ExportView, PersonaList, StagedImport,
};
use heartwood_common::backup_stream::{
    decode_import_begin, serve_export_chunk, ChunkAsk, CommitReply, HeapRoom, ImportReply, ServeError,
    StreamSessions, IMPORT_BEGIN_LEN, IMPORT_BEGIN_V2_LEN,
};
use heartwood_common::hex::hex_encode;
use heartwood_common::pairing_record::tables_identical;
use heartwood_common::policy::{ConnectSlot, CONNECT_SAFE_METHODS};

fn key(seed: u8, salt: u8) -> [u8; 32] {
    let mut k = [seed; 32];
    k[0] = salt;
    k[31] = seed.wrapping_add(1);
    k
}

fn slot(master: u8, index: u8) -> ConnectSlot {
    let b = master.wrapping_mul(32).wrapping_add(index);
    let json = serde_json::json!([{
        "slot_index": index,
        "label": format!("app {index} on identity {master}, a fairly long label"),
        "secret": hex_encode(&key(b, 0x5e)), // pragma: allow-secret
        "allowed_methods": CONNECT_SAFE_METHODS,
        "auto_approve": true,
    }]);
    let mut table: Vec<ConnectSlot> = serde_json::from_value(json).unwrap();
    table.pop().unwrap()
}

/// A persona on a board: what its registry holds.
#[derive(Clone, Debug, PartialEq)]
struct Persona {
    purpose: String,
    index: u32,
    name: Option<String>,
    pubkey: [u8; 32],
}

/// The key `(purpose, index)` "derives to" under identity `m` on these
/// boards: the mock's stand-in for `derive::derives_to`, so a file whose
/// key was changed fails the check before the card as the firmware's does.
fn persona_key(m: u8, purpose: &str, index: u32) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([m]);
    h.update(purpose.as_bytes());
    h.update(index.to_be_bytes());
    h.finalize().into()
}

fn persona(m: u8, n: u32) -> Persona {
    let purpose = format!("nostr:persona:p{n}");
    Persona { pubkey: persona_key(m, &purpose, n), name: Some(format!("persona {n} of {m}")), purpose, index: n }
}

struct Plenty;
impl HeapRoom for Plenty {
    fn room_for(&self, _: usize) -> bool {
        true
    }
}

/// A board: its identities' tables and keys, whether its firmware streams,
/// and the faults a test asks of it.
#[derive(Default)]
struct Board {
    streams: bool,
    /// Lists `backup_personas_v1` (firmware from 2026-12-04).
    carries_personas: bool,
    tables: Vec<Vec<ConnectSlot>>,
    keys: Vec<[u8; 32]>,
    /// Each identity's persona registry.
    registry: Vec<Vec<Persona>>,
    /// Free places in the registry (the firmware's MAX_PERSONAS less its count).
    room: usize,
    /// Registry entries the board could not read, for an export's H record.
    unreadable: u32,
    /// The payload of every frame sent, beside `sent`'s types.
    payloads: Vec<Vec<u8>>,
    /// The stream version of the export session in progress.
    export_version: u8,
    /// RESTORE cards raised (each one held unless `decline`).
    cards: usize,
    sessions: StreamSessions<()>,
    sent: Vec<u8>,
    chunk_requests: usize,
    /// Rename a pairing as this chunk request arrives.
    change_at: Option<usize>,
    /// Flip a byte in the records of this chunk.
    corrupt_at: Option<usize>,
    /// Never answer this chunk request.
    lose_at: Option<usize>,
    /// Answer this many chunk requests "low memory" first.
    low_memory: usize,
    /// Answer this many commits "approval on screen" first.
    screen_busy: usize,
    decline: bool,
}

const BRIDGE: &str = "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"; // pragma: allow-secret
const DEVICE_ID: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"; // pragma: allow-secret

impl Board {
    fn new(streams: bool, per_master: &[u8]) -> Board {
        Board {
            streams,
            tables: per_master.iter().enumerate().map(|(m, &n)| (0..n).map(|i| slot(m as u8, i)).collect()).collect(),
            keys: (0..per_master.len()).map(|m| key(m as u8, 0xaa)).collect(),
            registry: vec![Vec::new(); per_master.len()],
            room: 64,
            ..Board::default()
        }
    }

    /// Today's firmware: streams, carries personas, and holds `personas[m]`
    /// of them under identity `m`.
    fn current(per_master: &[u8], personas: &[u32]) -> Board {
        let mut b = Board::new(true, per_master);
        b.carries_personas = true;
        for (m, &n) in personas.iter().enumerate() {
            b.registry[m] = (0..n).map(|i| persona(m as u8, i)).collect();
        }
        b.room = 64 - b.registry.iter().map(Vec::len).sum::<usize>();
        b
    }

    fn with_view<R>(&self, version: u8, f: impl FnOnce(&ExportView<'_>) -> R) -> R {
        let labels: Vec<String> = (0..self.tables.len()).map(|m| format!("Identity {m}")).collect();
        let pubkeys: Vec<String> = self.keys.iter().map(|k| hex_encode(k)).collect();
        let v2 = version == stream::STREAM_VERSION_PERSONAS;
        let personas: Vec<Vec<ExportPersona<'_>>> = self
            .registry
            .iter()
            .map(|list| {
                list.iter()
                    .filter(|_| v2)
                    .map(|p| ExportPersona { purpose: &p.purpose, index: p.index, name: p.name.as_deref(), pubkey: p.pubkey })
                    .collect()
            })
            .collect();
        let masters: Vec<ExportMaster<'_>> = self
            .tables
            .iter()
            .enumerate()
            .map(|(m, t)| ExportMaster {
                personas: &personas[m],
                slot: m as u8,
                label: &labels[m],
                mode: 1,
                derivation_version: 1,
                pubkey: &pubkeys[m],
                table: t,
            })
            .collect();
        f(&ExportView {
            stream_version: version,
            personas_unreadable: if v2 { self.unreadable } else { 0 },
            device_id: DEVICE_ID,
            masters: &masters,
            bridge_secret: BRIDGE,
            note_inventory: &[],
            note_inventory_unreadable: 0,
            redacted: false,
        })
    }

    fn restore(&mut self, staged: Result<StagedImport, ImportRefusal>) -> (u8, Vec<u8>) {
        let device: Vec<(u8, [u8; 32])> = self.keys.iter().enumerate().map(|(m, k)| (m as u8, *k)).collect();
        let mut plan = match staged.and_then(|s| plan_restore(s, &device)) {
            Ok(plan) => plan,
            Err(code) => return (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, code.response().to_vec()),
        };
        // As firmware `restore_staged` runs it: the plan before the card
        // (keys and counts only), the card, then after its hold the
        // re-derivation, before anything is written.
        let registry = &self.registry;
        if let Err(code) = plan.plan_personas(|pk| registry.iter().flatten().any(|p| p.pubkey == *pk), self.room) {
            return (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, code.response().to_vec());
        }
        let tables = &self.tables;
        if plan.prompt(|m| tables.get(usize::from(m)).is_some_and(|t| !t.is_empty())).is_none() {
            // No card: nothing is written and nothing is checked.
            return (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, vec![0x01]);
        }
        self.cards += 1;
        if self.decline {
            return (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, ImportRefusal::Declined.response().to_vec());
        }
        let keys = self.keys.clone();
        let verified = plan.verify_personas(|slot, p| {
            keys.get(usize::from(slot)).is_some() && p.pubkey == persona_key(slot, &p.purpose, p.index)
        });
        if let Err(code) = verified {
            return (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, code.response().to_vec());
        }
        // The registry before the tables (one commit point; its rollback
        // is the firmware harness's to prove).
        for (m, p) in std::mem::take(&mut plan.additions) {
            self.registry[usize::from(m)].push(Persona { purpose: p.purpose, index: p.index, name: p.name, pubkey: p.pubkey });
            self.room -= 1;
        }
        for (m, table) in plan.restores {
            self.tables[usize::from(m)] = table.into_vec();
        }
        (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, vec![0x01])
    }

    fn answer(&mut self, frame_type: u8, payload: &[u8]) -> Result<(u8, Vec<u8>), BackendError> {
        let nack = |why: &[u8]| Ok((FRAME_TYPE_NACK, why.to_vec()));
        match frame_type {
            FRAME_TYPE_FIRMWARE_INFO => {
                let info = match (self.streams, self.carries_personas) {
                    (true, true) => serde_json::json!({
                        "version": "current",
                        "capabilities": [stream::BACKUP_STREAM_CAPABILITY, stream::BACKUP_PERSONAS_CAPABILITY]
                    }),
                    (true, false) => serde_json::json!({ "version": "beta.45", "capabilities": [stream::BACKUP_STREAM_CAPABILITY] }),
                    _ => serde_json::json!({ "version": "old" }),
                };
                Ok((FRAME_TYPE_FIRMWARE_INFO_RESPONSE, info.to_string().into_bytes()))
            }
            FRAME_TYPE_PROVISION_LIST => {
                let mut rows: Vec<serde_json::Value> = self
                    .keys
                    .iter()
                    .enumerate()
                    .map(|(m, k)| serde_json::json!({ "slot": m, "npub": heartwood_common::encoding::encode_npub(k) }))
                    .collect();
                for (m, list) in self.registry.iter().enumerate() {
                    rows.extend(list.iter().map(|p| {
                        serde_json::json!({ "slot": m, "npub": heartwood_common::encoding::encode_npub(&p.pubkey), "persona": true })
                    }));
                }
                Ok((FRAME_TYPE_PROVISION_LIST_RESPONSE, serde_json::to_vec(&rows).unwrap()))
            }
            FRAME_TYPE_BACKUP_EXPORT_REQUEST
                if self.streams
                    && (payload == [stream::EXPORT_STREAM_REQUEST]
                        || (self.carries_personas && payload == [stream::EXPORT_PERSONAS_REQUEST])) =>
            {
                self.export_version = payload[0];
                let (manifest, _) = self.with_view(self.export_version, |v| stream::export_manifest(v)).unwrap();
                let session = [7u8; 8];
                self.sessions.start_export(session, manifest, (), 0);
                let begin = ExportBegin { version: self.export_version, session, manifest, budget: stream::EXPORT_BUDGET };
                Ok((FRAME_TYPE_BACKUP_STREAM_BEGIN, begin.encode().to_vec()))
            }
            // Every firmware before the stream answers any request this way,
            // and beta.45 any but [0x01].
            FRAME_TYPE_BACKUP_EXPORT_REQUEST => {
                let json = self.with_view(stream::STREAM_VERSION, |v| encode_export(v, export_len(v).unwrap())).unwrap();
                Ok((FRAME_TYPE_BACKUP_EXPORT_RESPONSE, json.into_bytes()))
            }
            FRAME_TYPE_BACKUP_CHUNK_REQUEST if self.streams => {
                self.chunk_requests += 1;
                let n = self.chunk_requests;
                if self.lose_at == Some(n) {
                    return Err(BackendError::DeviceTimeout);
                }
                if self.low_memory > 0 {
                    self.low_memory -= 1;
                    return nack(b"low memory");
                }
                if self.change_at == Some(n) {
                    self.tables[0][0].label = "renamed while exporting".into();
                }
                let served = {
                    let Board { sessions, .. } = self;
                    match sessions.chunk_request(payload) {
                        ChunkAsk::Unknown => return nack(stream::NACK_SESSION_UNKNOWN),
                        ChunkAsk::End(()) => return Ok((FRAME_TYPE_ACK, Vec::new())),
                        ChunkAsk::Serve { from, session, manifest, .. } => (from, session, manifest),
                    }
                };
                let (from, session, manifest) = served;
                match self.with_view(self.export_version, |v| serve_export_chunk(v, &session, &manifest, from)) {
                    Ok(mut chunk) => {
                        if self.corrupt_at == Some(n) {
                            let last = chunk.len() - 2;
                            chunk[last] ^= 0x01;
                        }
                        Ok((FRAME_TYPE_BACKUP_CHUNK, chunk))
                    }
                    Err(ServeError::Changed) => {
                        self.sessions.end();
                        nack(stream::NACK_CHANGED)
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
            FRAME_TYPE_BACKUP_IMPORT_BEGIN if self.streams => {
                // beta.45 knows only the version 1 BEGIN.
                if !self.carries_personas && decode_import_begin(payload).map_or(true, |b| b.version != stream::STREAM_VERSION) {
                    return Ok((FRAME_TYPE_BACKUP_IMPORT_RESPONSE, ImportRefusal::Malformed.response().to_vec()));
                }
                Ok(reply(self.sessions.begin_import(payload, [9; 8], &Plenty, 0)))
            }
            FRAME_TYPE_BACKUP_IMPORT_CHUNK if self.streams => Ok(reply(self.sessions.import_chunk(payload, &Plenty, 0))),
            FRAME_TYPE_BACKUP_IMPORT_COMMIT if self.streams => {
                if self.screen_busy > 0 {
                    self.screen_busy -= 1;
                    return nack(b"approval on screen");
                }
                match self.sessions.commit(payload) {
                    CommitReply::Staged(staged) => Ok(self.restore(Ok(staged))),
                    CommitReply::Refused(code) => Ok((FRAME_TYPE_BACKUP_IMPORT_RESPONSE, code.response().to_vec())),
                    CommitReply::Unknown => nack(stream::NACK_SESSION_UNKNOWN),
                }
            }
            FRAME_TYPE_BACKUP_IMPORT_REQUEST => {
                let staged = stage_one_frame_import(payload);
                Ok(self.restore(staged))
            }
            // An older firmware's fall-through.
            _ => nack(b"unknown frame"),
        }
    }
}

fn reply(r: ImportReply) -> (u8, Vec<u8>) {
    match r {
        ImportReply::Ack(ack) => (FRAME_TYPE_BACKUP_IMPORT_ACK, ack.to_vec()),
        ImportReply::Refused(code) => (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, code.response().to_vec()),
        ImportReply::Unknown => (FRAME_TYPE_NACK, stream::NACK_SESSION_UNKNOWN.to_vec()),
    }
}

impl Exchange for Board {
    fn exchange(&mut self, frame_type: u8, payload: &[u8], expected: &[u8], _timeout: u64) -> Result<Frame, BackendError> {
        self.sent.push(frame_type);
        self.payloads.push(payload.to_vec());
        let (t, p) = self.answer(frame_type, payload)?;
        if expected.contains(&t) {
            Ok(Frame { frame_type: t, payload: p })
        } else if t == FRAME_TYPE_NACK {
            Err(nack_error(&p))
        } else {
            // send_and_receive would keep hunting until its deadline.
            Err(BackendError::DeviceTimeout)
        }
    }

    fn pause(&mut self, _ms: u64) {}
}

/// A board that streams, without personas: beta.45.
const STREAMS: BoardBackup = BoardBackup { streams: true, personas: false };

/// The export as `SerialBackend::backup_export` runs it: the capability
/// probe, then the walk it chooses.
fn export_from(e: &mut dyn Exchange) -> Result<BackupPayload, BackendError> {
    let board = board_backup(e)?;
    export(e, board)
}

fn value(p: &BackupPayload) -> serde_json::Value {
    serde_json::to_value(p).unwrap()
}

#[test]
fn a_streamed_export_is_the_one_frame_export_record_for_record() {
    let mut new = Board::new(true, &[20, 12, 9]);
    let streamed = export_from(&mut new).unwrap();
    let chunks = new.sent.iter().filter(|&&t| t == FRAME_TYPE_BACKUP_CHUNK_REQUEST).count();
    assert!(chunks >= 3, "a multi-chunk export ({chunks} requests, the last closing the session)");
    assert!(new.sessions.is_idle(), "the host closed the session");
    let mut old = Board::new(false, &[20, 12, 9]);
    let whole = export_from(&mut old).unwrap();
    assert_eq!(
        old.sent,
        [FRAME_TYPE_FIRMWARE_INFO, FRAME_TYPE_BACKUP_EXPORT_REQUEST],
        "an older board answers the request in one frame"
    );
    assert_eq!(value(&streamed), value(&whole));
}

#[test]
fn a_table_changed_mid_export_ends_it_and_nothing_is_returned() {
    let mut b = Board::new(true, &[20, 12]);
    b.change_at = Some(2);
    assert!(matches!(export_from(&mut b), Err(BackendError::Refused(r)) if r == "backup changed; export again"));
}

#[test]
fn a_stream_that_fails_its_digest_is_refused_before_it_is_parsed() {
    let mut b = Board::new(true, &[20, 12]);
    b.corrupt_at = Some(2);
    assert!(matches!(export_from(&mut b), Err(BackendError::Internal(m)) if m.contains("failed its check")));
}

#[test]
fn a_lost_chunk_fails_the_export_whole() {
    let mut b = Board::new(true, &[20, 12]);
    b.lose_at = Some(2);
    assert!(matches!(export_from(&mut b), Err(BackendError::DeviceTimeout)));
}

#[test]
fn a_chunk_refused_for_low_memory_is_asked_for_again() {
    let mut b = Board::new(true, &[20]);
    b.low_memory = LOW_MEMORY_RETRIES;
    assert!(export_from(&mut b).is_ok());
    let mut b = Board::new(true, &[20]);
    b.low_memory = LOW_MEMORY_RETRIES + 1;
    assert!(matches!(export_from(&mut b), Err(BackendError::Refused(r)) if r == "low memory"));
}

#[test]
fn a_declined_export_is_the_owner_saying_no() {
    // The board's decline NACK, as it reaches the walk.
    struct Declines;
    impl Exchange for Declines {
        fn exchange(&mut self, _: u8, _: &[u8], _: &[u8], _: u64) -> Result<Frame, BackendError> {
            Err(nack_error(heartwood_common::backup::BACKUP_NACK_DECLINED))
        }
        fn pause(&mut self, _: u64) {}
    }
    assert!(matches!(export_from(&mut Declines), Err(BackendError::UserCancelled)));
}

/// The backup a donor board exports, to restore onto another with the same
/// identities.
fn donor_backup(per_master: &[u8]) -> BackupPayload {
    export_from(&mut Board::new(true, per_master)).unwrap()
}

#[test]
fn a_streamed_import_leaves_the_tables_a_one_frame_import_leaves() {
    let backup = donor_backup(&[20, 12, 9]);
    let mut new = Board::new(true, &[0, 3, 0]);
    let streams = board_backup(&mut new).unwrap();
    assert_eq!(streams, STREAMS);
    import(&mut new, &backup, streams).unwrap();
    assert!(new.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_BEGIN) && !new.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_REQUEST));
    assert!(new.sent.iter().filter(|&&t| t == FRAME_TYPE_BACKUP_IMPORT_CHUNK).count() >= 3);
    let mut old = Board::new(false, &[0, 3, 0]);
    let streams = board_backup(&mut old).unwrap();
    assert_eq!(streams, BoardBackup::default());
    import(&mut old, &backup, streams).unwrap();
    assert!(old.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_REQUEST) && !old.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_BEGIN));
    for (a, b) in new.tables.iter().zip(&old.tables) {
        assert!(tables_identical(a, b));
    }
    assert_eq!(new.tables[0].len(), 20);
}

#[test]
fn a_board_without_the_stream_is_never_sent_a_backup_too_large_for_its_frame() {
    let backup = donor_backup(&[32, 32, 32]);
    let mut old = Board::new(false, &[0, 0, 0]);
    let streams = board_backup(&mut old).unwrap();
    assert!(matches!(import(&mut old, &backup, streams), Err(BackendError::Refused(r)) if r == IMPORT_TOO_LARGE));
    assert!(!old.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_REQUEST));
    assert!(old.tables.iter().all(|t| t.is_empty()));
    // The same backup streams onto a board that can take it.
    let mut new = Board::new(true, &[0, 0, 0]);
    import(&mut new, &backup, STREAMS).unwrap();
    assert_eq!(new.tables.iter().map(Vec::len).collect::<Vec<_>>(), [32, 32, 32]);
}

#[test]
fn declines_and_refusals_keep_their_answers_and_change_nothing() {
    let backup = donor_backup(&[6]);
    let mut b = Board::new(true, &[2]);
    let before = b.tables.clone();
    b.decline = true;
    assert!(matches!(import(&mut b, &backup, STREAMS), Err(BackendError::UserCancelled)));
    assert!(tables_identical(&b.tables[0], &before[0]));
    // A board holding none of the backup's identities: the board's refusal.
    let mut other = Board::new(true, &[2]);
    other.keys = vec![key(9, 0xaa)];
    assert!(matches!(
        import(&mut other, &backup, STREAMS),
        Err(BackendError::Refused(r)) if r == import_refusal_words(ImportRefusal::NoMatchingIdentity as u8)
    ));
}

#[test]
fn a_commit_refused_while_a_card_is_up_is_sent_again() {
    let backup = donor_backup(&[6]);
    let mut b = Board::new(true, &[0]);
    b.screen_busy = 2;
    import(&mut b, &backup, STREAMS).unwrap();
    assert_eq!(b.sent.iter().filter(|&&t| t == FRAME_TYPE_BACKUP_IMPORT_COMMIT).count(), 3);
    assert_eq!(b.tables[0].len(), 6);
}

#[test]
fn the_import_answer_keeps_the_owner_apart_from_the_board() {
    assert!(import_answer(&[0x01]).is_ok());
    assert!(matches!(import_answer(&ImportRefusal::Declined.response()), Err(BackendError::UserCancelled)));
    for code in [1u8, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 200] {
        assert!(matches!(import_answer(&[0x00, code]), Err(BackendError::Refused(_))), "code {code}");
    }
    // An older firmware's bare answer keeps its old mapping.
    assert!(matches!(import_answer(&[0x00]), Err(BackendError::UserCancelled)));
}

// ---------------------------------------------------------------------------
// Personas (stream version 2)
// ---------------------------------------------------------------------------

fn sent_payload(b: &Board, frame_type: u8) -> Vec<&[u8]> {
    b.sent.iter().zip(&b.payloads).filter(|(t, _)| **t == frame_type).map(|(_, p)| p.as_slice()).collect()
}

fn carried(p: &BackupPayload) -> Vec<usize> {
    p.masters.iter().map(|m| m.personas.as_ref().map_or(0, |l| l.entries().len())).collect()
}

#[test]
fn the_export_asks_for_personas_only_of_a_board_that_lists_them() {
    let mut current = Board::current(&[3, 2], &[4, 1]);
    current.unreadable = 2;
    let backup = export_from(&mut current).unwrap();
    assert_eq!(sent_payload(&current, FRAME_TYPE_BACKUP_EXPORT_REQUEST), [&[stream::EXPORT_PERSONAS_REQUEST][..]]);
    assert_eq!(carried(&backup), [4, 1]);
    assert_eq!(backup.persona_registry_unreadable, 2);
    let names: Vec<_> = backup.masters[0].personas.as_ref().unwrap().entries().iter().map(|p| p.name.clone()).collect();
    assert_eq!(names[0].as_deref(), Some("persona 0 of 0"), "labels are carried");
    // beta.45 streams and is asked [0x01], exactly as before.
    let mut beta45 = Board::new(true, &[3, 2]);
    beta45.registry = Board::current(&[3, 2], &[4, 1]).registry;
    let backup = export_from(&mut beta45).unwrap();
    assert_eq!(sent_payload(&beta45, FRAME_TYPE_BACKUP_EXPORT_REQUEST), [&[stream::EXPORT_STREAM_REQUEST][..]]);
    assert_eq!(carried(&backup), [0, 0]);
}

#[test]
fn a_restore_adds_the_personas_a_board_lacks_and_reads_its_identities_again() {
    let backup = export_from(&mut Board::current(&[3, 2], &[4, 2])).unwrap();
    // The new board already holds persona 0 of identity 0, under its own label.
    let mut b = Board::current(&[0, 0], &[0, 0]);
    let mut own = persona(0, 0);
    own.name = Some("the board's own label".into());
    b.registry[0].push(own.clone());
    b.room -= 1;
    let board = board_backup(&mut b).unwrap();
    assert_eq!(board, BoardBackup { streams: true, personas: true });
    let listed_before = signing_pubkeys(&mut b).unwrap();
    let outcome = import(&mut b, &backup, board).unwrap();
    assert_eq!(outcome, ImportOutcome { personas_left_out: 0, personas_sent: 6 });
    assert!(restore_may_add_keys(&backup, outcome, &listed_before), "five keys were new");
    let begin = sent_payload(&b, FRAME_TYPE_BACKUP_IMPORT_BEGIN);
    assert_eq!(begin.len(), 1);
    assert_eq!(begin[0].len(), IMPORT_BEGIN_V2_LEN);
    assert_eq!(decode_import_begin(begin[0]).unwrap().personas, 6, "BEGIN declares every carried persona");
    assert_eq!(b.registry[0].len(), 4, "only the three it lacked were added");
    assert_eq!(b.registry[0][0], own, "the board's label wins");
    assert_eq!(b.registry[1].len(), 2);
    assert_eq!(b.tables.iter().map(Vec::len).collect::<Vec<_>>(), [3, 2]);
    // Decision 13: the list read again names the restored personas.
    let keys = signing_pubkeys(&mut b).unwrap();
    for p in b.registry.iter().flatten() {
        assert!(keys.contains(&p.pubkey));
    }
    assert_eq!(keys.len(), 2 + 6);

    // Review item 5: the same restore again adds nothing, so the list is
    // not read again; nor after one without personas, nor on a board that
    // could not take them.
    let outcome = import(&mut b, &backup, board).unwrap();
    assert!(!restore_may_add_keys(&backup, outcome, &keys), "every carried key was listed");
    let (bare, _) = backup.without_personas();
    let outcome = import(&mut b, &bare, board).unwrap();
    assert_eq!(outcome, ImportOutcome { personas_left_out: 0, personas_sent: 0 });
    assert!(!restore_may_add_keys(&bare, outcome, &[]));
    let mut beta45 = Board::new(true, &[0, 0]);
    let board = board_backup(&mut beta45).unwrap();
    let outcome = import(&mut beta45, &backup, board).unwrap();
    assert!(!restore_may_add_keys(&backup, outcome, &[]), "nothing was sent");
}

#[test]
fn a_board_that_cannot_take_personas_restores_the_rest_and_says_how_many_it_left() {
    let backup = export_from(&mut Board::current(&[3], &[5])).unwrap();
    let before = serde_json::to_vec(&backup.without_personas().0).unwrap();
    // beta.45: the version 1 stream, byte for byte what it was sent before.
    let mut beta45 = Board::new(true, &[0]);
    let board = board_backup(&mut beta45).unwrap();
    assert_eq!(import(&mut beta45, &backup, board).unwrap(), ImportOutcome { personas_left_out: 5, personas_sent: 0 });
    let begin = sent_payload(&beta45, FRAME_TYPE_BACKUP_IMPORT_BEGIN);
    assert_eq!(begin[0].len(), IMPORT_BEGIN_LEN);
    let (_, manifest) = stream::import_stream(&backup.without_personas().0).unwrap();
    assert_eq!(begin[0], encode_import_begin(&manifest), "the version 1 stream of the file without personas");
    assert!(beta45.registry[0].is_empty());
    assert_eq!(beta45.tables[0].len(), 3);
    // Before the stream: the one frame, without any persona list.
    let mut old = Board::new(false, &[0]);
    let board = board_backup(&mut old).unwrap();
    assert_eq!(import(&mut old, &backup, board).unwrap(), ImportOutcome { personas_left_out: 5, personas_sent: 0 });
    assert_eq!(sent_payload(&old, FRAME_TYPE_BACKUP_IMPORT_REQUEST), [before.as_slice()]);
}

#[test]
fn a_persona_that_does_not_derive_refuses_the_whole_restore_until_it_is_left_out() {
    let mut backup = export_from(&mut Board::current(&[3], &[3])).unwrap();
    if let Some(PersonaList::Entries(list)) = backup.masters[0].personas.as_mut() {
        list[1].pubkey = hex_encode(&persona_key(0, "nostr:persona:someone else", 1));
    }
    let mut b = Board::current(&[1], &[0]);
    let (tables, registry) = (b.tables.clone(), b.registry.clone());
    let board = board_backup(&mut b).unwrap();
    let refused = import(&mut b, &backup, board);
    let words = import_refusal_words(ImportRefusal::PersonaMismatch as u8);
    assert!(matches!(&refused, Err(BackendError::Refused(r)) if *r == words), "{refused:?}");
    assert!(words.ends_with(RESTORE_WITHOUT_PERSONAS));
    // The card was raised and held (no answer before a press), and the
    // check after it wrote nothing.
    assert_eq!(b.cards, 1, "the mismatch is answered only after a held card");
    assert!(tables_identical(&b.tables[0], &tables[0]));
    assert_eq!(b.registry, registry, "nothing written");
    // The restore without personas.
    let (bare, left_out) = backup.without_personas();
    assert_eq!(left_out, 3);
    assert_eq!(import(&mut b, &bare, board).unwrap(), ImportOutcome::default());
    assert_eq!(b.tables[0].len(), 3);
    assert!(b.registry[0].is_empty());
}

#[test]
fn a_registry_without_room_refuses_before_anything_is_written() {
    let backup = export_from(&mut Board::current(&[2], &[5])).unwrap();
    let mut b = Board::current(&[0], &[0]);
    b.room = 4;
    let board = board_backup(&mut b).unwrap();
    let refused = import(&mut b, &backup, board);
    let words = import_refusal_words(ImportRefusal::PersonaRoom as u8);
    assert!(matches!(&refused, Err(BackendError::Refused(r)) if *r == words), "{refused:?}");
    assert_eq!(b.cards, 0, "room is refused before the card");
    assert!(words.ends_with(RESTORE_WITHOUT_PERSONAS), "a larger board's backup still restores its pairings");
    assert!(b.tables[0].is_empty() && b.registry[0].is_empty());
    // Room for the five it lacks is enough, whatever the file carries.
    b.room = 5;
    import(&mut b, &backup, board).unwrap();
    assert_eq!(b.registry[0].len(), 5);
}

#[test]
fn more_personas_than_one_restore_carries_are_refused_before_the_board_is_asked() {
    let mut backup = export_from(&mut Board::current(&[1], &[0])).unwrap();
    let many: Vec<BackupPersona> = (0..65u32)
        .map(|n| {
            let p = persona(0, n);
            BackupPersona { purpose: p.purpose, index: p.index, name: p.name, pubkey: hex_encode(&p.pubkey) }
        })
        .collect();
    backup.masters[0].personas = Some(PersonaList::Entries(many));
    let mut b = Board::current(&[0], &[0]);
    let board = board_backup(&mut b).unwrap();
    assert!(matches!(import(&mut b, &backup, board), Err(BackendError::Refused(r)) if r == TOO_MANY_PERSONAS));
    assert_eq!(b.sent, [FRAME_TYPE_FIRMWARE_INFO], "nothing but the probe");
    assert!(TOO_MANY_PERSONAS.ends_with(RESTORE_WITHOUT_PERSONAS));
    let (bare, _) = backup.without_personas();
    import(&mut b, &bare, board).unwrap();
}

#[test]
fn a_restore_of_personas_alone_is_a_restore() {
    let backup = export_from(&mut Board::current(&[0], &[2])).unwrap();
    let mut b = Board::current(&[0], &[0]);
    let board = board_backup(&mut b).unwrap();
    import(&mut b, &backup, board).unwrap();
    assert_eq!(b.registry[0].len(), 2);
    // Restored again it adds nothing and raises no card, so writes nothing.
    import(&mut b, &backup, board).unwrap();
    assert_eq!(b.registry[0].len(), 2);
}

/// Code 9 after personas went to the board may leave them served (the count
/// could not be put back), so the identity list is read again then too; no
/// other refusal, nor code 9 without personas sent, nor one whose keys were
/// all listed, spends the read (#331 review).
#[test]
fn a_storage_fault_after_personas_reads_the_identities_again() {
    let backup = export_from(&mut Board::current(&[3, 2], &[4, 2])).unwrap();
    let mut b = Board::current(&[0, 0], &[0, 0]);
    let board = board_backup(&mut b).unwrap();
    let refused = |code: ImportRefusal| Err(BackendError::Refused(import_refusal_words(code as u8)));
    assert!(reread_identities(&backup, board, &refused(ImportRefusal::StorageFault), &[]), "code 9 with personas sent");
    for code in [ImportRefusal::StorageFailed, ImportRefusal::PersonaRoom, ImportRefusal::PersonaMismatch, ImportRefusal::Declined] {
        assert!(!reread_identities(&backup, board, &refused(code), &[]), "{code:?}");
    }
    assert!(!reread_identities(&backup, board, &Err(BackendError::UserCancelled), &[]));
    let older = BoardBackup { streams: true, personas: false };
    assert!(!reread_identities(&backup, older, &refused(ImportRefusal::StorageFault), &[]), "no personas went");
    let (bare, _) = backup.without_personas();
    assert!(!reread_identities(&bare, board, &refused(ImportRefusal::StorageFault), &[]), "a bare file");
    let every: Vec<[u8; 32]> = Board::current(&[3, 2], &[4, 2]).registry.iter().flatten().map(|p| p.pubkey).collect();
    assert!(!reread_identities(&backup, board, &refused(ImportRefusal::StorageFault), &every), "every key listed");
    // A success still follows `restore_may_add_keys`.
    let sent = Ok(ImportOutcome { personas_left_out: 0, personas_sent: 6 });
    assert!(reread_identities(&backup, board, &sent, &[]));
    assert!(!reread_identities(&backup, board, &sent, &every));
}
