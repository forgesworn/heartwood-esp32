// heartwoodd/src/backend/backup_stream_tests.rs
//
// The host's backup walk against a board made from heartwood-common's own
// codec: the stream sessions, export encoder, import stager and shared
// restore checks the firmware runs. Dummy keys only.

use super::*;
use crate::backend::serial::nack_error;
use heartwood_common::backup::{
    encode_export, export_len, plan_restore, stage_one_frame_import, ExportMaster, ExportView, StagedImport,
};
use heartwood_common::backup_stream::{
    serve_export_chunk, ChunkAsk, CommitReply, HeapRoom, ImportReply, ServeError, StreamSessions,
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
    tables: Vec<Vec<ConnectSlot>>,
    keys: Vec<[u8; 32]>,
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
            ..Board::default()
        }
    }

    fn with_view<R>(&self, f: impl FnOnce(&ExportView<'_>) -> R) -> R {
        let labels: Vec<String> = (0..self.tables.len()).map(|m| format!("Identity {m}")).collect();
        let pubkeys: Vec<String> = self.keys.iter().map(|k| hex_encode(k)).collect();
        let masters: Vec<ExportMaster<'_>> = self
            .tables
            .iter()
            .enumerate()
            .map(|(m, t)| ExportMaster {
                personas: &[],
                slot: m as u8,
                label: &labels[m],
                mode: 1,
                derivation_version: 1,
                pubkey: &pubkeys[m],
                table: t,
            })
            .collect();
        f(&ExportView {
            stream_version: heartwood_common::backup_stream::STREAM_VERSION,
            personas_unreadable: 0,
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
        let plan = match staged.and_then(|s| plan_restore(s, &device)) {
            Ok(plan) => plan,
            Err(code) => return (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, code.response().to_vec()),
        };
        if self.decline {
            return (FRAME_TYPE_BACKUP_IMPORT_RESPONSE, ImportRefusal::Declined.response().to_vec());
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
                let info = if self.streams {
                    serde_json::json!({ "version": "new", "capabilities": [stream::BACKUP_STREAM_CAPABILITY] })
                } else {
                    serde_json::json!({ "version": "old" })
                };
                Ok((FRAME_TYPE_FIRMWARE_INFO_RESPONSE, info.to_string().into_bytes()))
            }
            FRAME_TYPE_BACKUP_EXPORT_REQUEST if self.streams && payload == [stream::EXPORT_STREAM_REQUEST] => {
                let (manifest, _) = self.with_view(|v| stream::export_manifest(v)).unwrap();
                let session = [7u8; 8];
                self.sessions.start_export(session, manifest, (), 0);
                let begin = ExportBegin { version: heartwood_common::backup_stream::STREAM_VERSION, session, manifest, budget: stream::EXPORT_BUDGET };
                Ok((FRAME_TYPE_BACKUP_STREAM_BEGIN, begin.encode().to_vec()))
            }
            // Every firmware before the stream answers any request this way.
            FRAME_TYPE_BACKUP_EXPORT_REQUEST => {
                let json = self.with_view(|v| encode_export(v, export_len(v).unwrap())).unwrap();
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
                match self.with_view(|v| serve_export_chunk(v, &session, &manifest, from)) {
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

fn value(p: &BackupPayload) -> serde_json::Value {
    serde_json::to_value(p).unwrap()
}

#[test]
fn a_streamed_export_is_the_one_frame_export_record_for_record() {
    let mut new = Board::new(true, &[20, 12, 9]);
    let streamed = export(&mut new).unwrap();
    let chunks = new.sent.iter().filter(|&&t| t == FRAME_TYPE_BACKUP_CHUNK_REQUEST).count();
    assert!(chunks >= 3, "a multi-chunk export ({chunks} requests, the last closing the session)");
    assert!(new.sessions.is_idle(), "the host closed the session");
    let mut old = Board::new(false, &[20, 12, 9]);
    let whole = export(&mut old).unwrap();
    assert_eq!(old.sent, [FRAME_TYPE_BACKUP_EXPORT_REQUEST], "an older board answers the request in one frame");
    assert_eq!(value(&streamed), value(&whole));
}

#[test]
fn a_table_changed_mid_export_ends_it_and_nothing_is_returned() {
    let mut b = Board::new(true, &[20, 12]);
    b.change_at = Some(2);
    assert!(matches!(export(&mut b), Err(BackendError::Refused(r)) if r == "backup changed; export again"));
}

#[test]
fn a_stream_that_fails_its_digest_is_refused_before_it_is_parsed() {
    let mut b = Board::new(true, &[20, 12]);
    b.corrupt_at = Some(2);
    assert!(matches!(export(&mut b), Err(BackendError::Internal(m)) if m.contains("failed its check")));
}

#[test]
fn a_lost_chunk_fails_the_export_whole() {
    let mut b = Board::new(true, &[20, 12]);
    b.lose_at = Some(2);
    assert!(matches!(export(&mut b), Err(BackendError::DeviceTimeout)));
}

#[test]
fn a_chunk_refused_for_low_memory_is_asked_for_again() {
    let mut b = Board::new(true, &[20]);
    b.low_memory = LOW_MEMORY_RETRIES;
    assert!(export(&mut b).is_ok());
    let mut b = Board::new(true, &[20]);
    b.low_memory = LOW_MEMORY_RETRIES + 1;
    assert!(matches!(export(&mut b), Err(BackendError::Refused(r)) if r == "low memory"));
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
    assert!(matches!(export(&mut Declines), Err(BackendError::UserCancelled)));
}

/// The backup a donor board exports, to restore onto another with the same
/// identities.
fn donor_backup(per_master: &[u8]) -> BackupPayload {
    export(&mut Board::new(true, per_master)).unwrap()
}

#[test]
fn a_streamed_import_leaves_the_tables_a_one_frame_import_leaves() {
    let backup = donor_backup(&[20, 12, 9]);
    let mut new = Board::new(true, &[0, 3, 0]);
    let streams = board_streams(&mut new).unwrap();
    assert!(streams);
    import(&mut new, &backup, streams).unwrap();
    assert!(new.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_BEGIN) && !new.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_REQUEST));
    assert!(new.sent.iter().filter(|&&t| t == FRAME_TYPE_BACKUP_IMPORT_CHUNK).count() >= 3);
    let mut old = Board::new(false, &[0, 3, 0]);
    let streams = board_streams(&mut old).unwrap();
    assert!(!streams);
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
    let streams = board_streams(&mut old).unwrap();
    assert!(matches!(import(&mut old, &backup, streams), Err(BackendError::Refused(r)) if r == IMPORT_TOO_LARGE));
    assert!(!old.sent.contains(&FRAME_TYPE_BACKUP_IMPORT_REQUEST));
    assert!(old.tables.iter().all(|t| t.is_empty()));
    // The same backup streams onto a board that can take it.
    let mut new = Board::new(true, &[0, 0, 0]);
    import(&mut new, &backup, true).unwrap();
    assert_eq!(new.tables.iter().map(Vec::len).collect::<Vec<_>>(), [32, 32, 32]);
}

#[test]
fn declines_and_refusals_keep_their_answers_and_change_nothing() {
    let backup = donor_backup(&[6]);
    let mut b = Board::new(true, &[2]);
    let before = b.tables.clone();
    b.decline = true;
    assert!(matches!(import(&mut b, &backup, true), Err(BackendError::UserCancelled)));
    assert!(tables_identical(&b.tables[0], &before[0]));
    // A board holding none of the backup's identities: the board's refusal.
    let mut other = Board::new(true, &[2]);
    other.keys = vec![key(9, 0xaa)];
    assert!(matches!(
        import(&mut other, &backup, true),
        Err(BackendError::Refused(r)) if r == import_refusal_words(ImportRefusal::NoMatchingIdentity as u8)
    ));
}

#[test]
fn a_commit_refused_while_a_card_is_up_is_sent_again() {
    let backup = donor_backup(&[6]);
    let mut b = Board::new(true, &[0]);
    b.screen_busy = 2;
    import(&mut b, &backup, true).unwrap();
    assert_eq!(b.sent.iter().filter(|&&t| t == FRAME_TYPE_BACKUP_IMPORT_COMMIT).count(), 3);
    assert_eq!(b.tables[0].len(), 6);
}

#[test]
fn the_import_answer_keeps_the_owner_apart_from_the_board() {
    assert!(import_answer(&[0x01]).is_ok());
    assert!(matches!(import_answer(&ImportRefusal::Declined.response()), Err(BackendError::UserCancelled)));
    for code in [1u8, 2, 3, 4, 5, 6, 8, 9, 10, 11, 200] {
        assert!(matches!(import_answer(&[0x00, code]), Err(BackendError::Refused(_))), "code {code}");
    }
    // An older firmware's bare answer keeps its old mapping.
    assert!(matches!(import_answer(&[0x00]), Err(BackendError::UserCancelled)));
}
