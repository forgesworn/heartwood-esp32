// heartwoodd/src/pin.rs
//
// The boot PIN, sent when HEARTWOOD_PIN is set: at start-up, and when the signer
// comes back locked.
//
// The signer counts a PIN before it checks it, keeps the count through a
// restart, and erases itself on the fifth wrong one. heartwoodd runs under a
// supervisor that starts it again whenever it exits, so a wrong PIN sent at
// every start would erase the signer unattended. Hence two rules:
//
//   * Ask first. The PIN goes only to a signer that says it is locked. An open
//     one answers PIN_UNLOCK with the same bare NACK as a wrong PIN.
//   * Remember. The try is written to <data-dir>/pin-refused before the PIN is
//     sent, so being killed halfway still counts. A refused PIN is not sent
//     again, and one that got no answer goes out at most twice. Only the signer
//     accepting this PIN clears that. Finding it open does not: a phone can
//     unlock it, and it keeps its count when one does.
//
// Neither makes a wrong PIN free. The signer does not say how many tries are
// left, so one send can still be the fifth.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use heartwood_common::frame::{self, Frame};
use heartwood_common::hex::hex_encode;
use heartwood_common::types::*;

use crate::serial::RawSerial;

/// Filename of the record inside the data dir.
const RECORD_FILENAME: &str = "pin-refused";

/// How long the signer gets. Tests shorten these.
pub struct Waits {
    /// To say whether it is locked: it may only just have been plugged in.
    pub answer: Duration,
    /// Before asking again. A signer that is still starting loses the question.
    pub ask_again: Duration,
    /// For one key stretch: about 29 s without the SHA accelerator.
    pub stretch: Duration,
    /// Silence that means nothing more is on its way.
    pub quiet: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            answer: Duration::from_secs(60),
            ask_again: Duration::from_secs(5),
            stretch: Duration::from_secs(30),
            quiet: Duration::from_secs(1),
        }
    }
}

/// How the signer stands once the PIN has been dealt with.
#[derive(Debug, PartialEq)]
pub enum Lock {
    /// It took the PIN, or needed none.
    Open,
    /// Still locked. The text tells the operator why, and what to do.
    Locked(String),
}

/// Unlock the signer with the boot PIN, if it is locked and this PIN may still be
/// tried. `secrets` are the daemon's own, the bunker secret first: the record is
/// keyed with the first, and read back with whichever made it.
///
/// `Err` means the signer stopped answering, so nothing after this can work.
pub fn unlock(
    port: &mut RawSerial,
    pin: &str,
    secrets: &[[u8; 32]],
    data_dir: &Path,
    waits: &Waits,
) -> Result<Lock, String> {
    let file = RecordFile(data_dir.join(RECORD_FILENAME));
    let path = file.0.display().to_string();
    let withheld =
        |why: String| Ok(Lock::Locked(format!("HEARTWOOD_PIN was not sent: {why} The signer stays locked.")));

    let mut link = Link::new(port, waits);
    let identities = match link.ask()? {
        Some(Signer::Locked { identities }) => identities,
        Some(Signer::Open) => return Ok(Lock::Open),
        None => {
            return Err(format!(
                "the signer did not say within {} s whether it is locked, so HEARTWOOD_PIN was not sent",
                waits.answer.as_secs()
            ))
        }
    };

    if !(4..=8).contains(&pin.len()) || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return withheld("it is not 4 to 8 digits.".into());
    }
    let Some(secret) = secrets.first() else {
        return withheld("there is no bunker or bridge secret to keep a record of it with.".into());
    };
    let before = match file.read() {
        Ok(record) => record,
        Err(e) => {
            return withheld(format!(
                "{e}, so this PIN may have been refused before. If you are sure it is right, delete that \
                 file and restart heartwoodd."
            ))
        }
    };
    let unanswered = match tries_so_far(before.as_ref(), pin, secrets, &path) {
        Ok(n) => n,
        Err(why) => return withheld(why),
    };
    let sent = Record::new(pin, secret, Outcome::Sent(unanswered + 1));
    if let Err(e) = file.write(&sent) {
        return withheld(format!("{e}. Without a record, every restart could use another of the five tries."));
    }

    // One stretch for each identity, and up to three more: a stale wrapper, and
    // the two that move old seeds under a data key.
    let limit = waits.stretch * (identities + 4);
    link.send(FRAME_TYPE_PIN_UNLOCK, pin.as_bytes())?;
    let Some(reply) = link.reply(Instant::now() + limit)? else {
        return Err(format!(
            "the signer did not answer the boot PIN within {} s. It may have used one of the five tries",
            limit.as_secs()
        ));
    };

    if reply.frame_type == FRAME_TYPE_ACK {
        log::info!("The signer accepted the boot PIN");
        file.put_back(None);
        // Firmware from before the data key re-seals its notes before it answers
        // anything else, and an earlier question can still be answered "locked".
        let give_up = Instant::now() + limit;
        loop {
            match link.ask()? {
                Some(Signer::Open) => return Ok(Lock::Open),
                _ if Instant::now() >= give_up => {
                    return Err(format!(
                        "the signer accepted the boot PIN but did not say it was unlocked within {} s",
                        limit.as_secs()
                    ))
                }
                _ => std::thread::sleep(waits.quiet),
            }
        }
    }

    // Refused without being tried, which costs nothing.
    if reply.payload.starts_with(b"storage_full") {
        file.put_back(before.as_ref());
        return Ok(Lock::Locked(format!(
            "PIN not tried: the signer answered \"{}\". It stays locked.",
            String::from_utf8_lossy(&reply.payload)
        )));
    }

    // A bare NACK is a wrong PIN, unless a phone or the operator got there first. If
    // it is open now, that may also have happened since, so this try still counts.
    match link.ask()? {
        Some(Signer::Open) => Ok(Lock::Open),
        Some(Signer::Locked { .. }) => {
            if let Err(e) = file.write(&Record { outcome: Outcome::Refused, ..sent }) {
                log::error!("{e}");
            }
            Ok(Lock::Locked(format!(
                "The signer refused HEARTWOOD_PIN and stays locked. This PIN will not be sent again, because \
                 the fifth wrong one erases the signer. Correct it and restart heartwoodd. If the signer's \
                 PIN has been changed to match, delete {path} first."
            )))
        }
        None => Err("the signer refused the boot PIN, then stopped answering".into()),
    }
}

// ---------------------------------------------------------------------------
// Talking to the signer
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
enum Signer {
    /// Unlocked, or holding no identity to unlock.
    Open,
    Locked { identities: u32 },
}

/// The port while nothing else uses it, with whatever has been read and not yet used.
pub(crate) struct Link<'a> {
    port: &'a mut RawSerial,
    seen: Vec<u8>,
    waits: &'a Waits,
}

impl<'a> Link<'a> {
    pub(crate) fn new(port: &'a mut RawSerial, waits: &'a Waits) -> Self {
        Self { port, seen: Vec::new(), waits }
    }

    pub(crate) fn send(&mut self, frame_type: u8, payload: &[u8]) -> Result<(), String> {
        let bytes = frame::build_frame(frame_type, payload).map_err(|e| format!("frame build failed: {e:?}"))?;
        self.port.write_frame_paced(&bytes).map_err(|e| format!("serial write failed: {e}"))
    }

    /// Whether the signer is locked, or `None` if it does not say in time.
    fn ask(&mut self) -> Result<Option<Signer>, String> {
        // Every release answers PROVISION_LIST, locked or not.
        let give_up = Instant::now() + self.waits.answer;
        let mut earlier = 0;
        let mut rows = loop {
            self.send(FRAME_TYPE_PROVISION_LIST, &[])?;
            if let Some(rows) = self.rows(give_up.min(Instant::now() + self.waits.ask_again))? {
                break rows;
            }
            if Instant::now() >= give_up {
                return Ok(None);
            }
            earlier += 1;
        };
        // The earlier questions may be answered as well. Left unread, each of those
        // would pass for the answer to a later one. The last is the newest.
        for _ in 0..earlier {
            match self.rows(Instant::now() + self.waits.quiet)? {
                Some(newer) => rows = newer,
                None => break,
            }
        }

        let identities: Vec<&Value> = rows.iter().filter(|r| !crate::is_persona_row(r)).collect();
        let locked = Signer::Locked { identities: identities.len() as u32 };
        if identities.iter().any(|r| r.get("locked").and_then(Value::as_bool) == Some(true)) {
            return Ok(Some(locked));
        }
        // From v0.15 every row says. v0.13 and v0.14 count a row's apps only once
        // it is open. Rows before that never say, but the signer refuses its app
        // list with a bare NACK for as long as it is locked.
        let Some(silent) = identities.iter().find(|r| r.get("locked").is_none() && r.get("apps").is_none()) else {
            return Ok(Some(Signer::Open));
        };
        let slot = silent.get("slot").and_then(Value::as_u64).unwrap_or(0) as u8;
        self.send(FRAME_TYPE_CONNSLOT_LIST, &[slot])?;
        let until = Instant::now() + self.waits.answer;
        while let Some(f) = self.next_frame(until)? {
            match f.frame_type {
                FRAME_TYPE_NACK if f.payload.is_empty() => return Ok(Some(locked)),
                FRAME_TYPE_NACK | FRAME_TYPE_CONNSLOT_LIST_RESP => return Ok(Some(Signer::Open)),
                _ => {}
            }
        }
        Ok(None)
    }

    /// The next identity list, or `None` at `until`.
    fn rows(&mut self, until: Instant) -> Result<Option<Vec<Value>>, String> {
        while let Some(f) = self.next_frame(until)? {
            if f.frame_type == FRAME_TYPE_PROVISION_LIST_RESPONSE {
                if let Ok(rows) = serde_json::from_slice(&f.payload) {
                    return Ok(Some(rows));
                }
            }
        }
        Ok(None)
    }

    /// The next ACK or NACK, or `None` at `until`.
    pub(crate) fn reply(&mut self, until: Instant) -> Result<Option<Frame>, String> {
        while let Some(f) = self.next_frame(until)? {
            if matches!(f.frame_type, FRAME_TYPE_ACK | FRAME_TYPE_NACK) {
                return Ok(Some(f));
            }
        }
        Ok(None)
    }

    /// The next whole frame, or `None` at `until`.
    pub(crate) fn next_frame(&mut self, until: Instant) -> Result<Option<Frame>, String> {
        let mut heard = Instant::now();
        loop {
            if let Some(f) = self.take_frame(heard.elapsed() < self.waits.quiet) {
                return Ok(Some(f));
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            let mut buf = [0u8; 512];
            match self.port.read(&mut buf) {
                Ok(0) if self.port.is_gone() => return Err("serial read error: the port has gone".into()),
                Ok(0) => {}
                Ok(n) => {
                    self.seen.extend_from_slice(&buf[..n]);
                    heard = Instant::now();
                }
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(e) => return Err(format!("serial read error: {e}")),
            }
        }
    }

    /// Take the first whole frame out of what has been read. The signer's log shares
    /// the port, and its text can begin like a frame: once nothing more is coming,
    /// one that never became a frame is passed over.
    fn take_frame(&mut self, coming: bool) -> Option<Frame> {
        while let Some(at) = self.seen.windows(2).position(|w| w == MAGIC_BYTES) {
            self.seen.drain(..at);
            let length = self.seen.get(3..5).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]) as usize);
            let whole = FRAME_OVERHEAD + length;
            if coming && self.seen.len() < whole && length <= MAX_PAYLOAD_SIZE {
                return None;
            }
            let found = self.seen.get(..whole).and_then(|bytes| frame::parse_frame(bytes).ok());
            self.seen.drain(..if found.is_some() { whole } else { MAGIC_BYTES.len() });
            if found.is_some() {
                return found;
            }
        }
        // The text may end halfway through a frame's opening.
        let half = usize::from(self.seen.last() == Some(&MAGIC_BYTES[0]));
        self.seen.drain(..self.seen.len() - half);
        None
    }
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

/// What became of one PIN. It never holds the PIN: `pin` is an HMAC under one of
/// the daemon's own secrets, which are not kept in the data dir.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Record {
    /// Names the secret that made `pin`, without giving it away.
    key: String,
    pin: String,
    outcome: Outcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    /// Sent this many times, with no answer seen.
    Sent(u8),
    Refused,
}

fn hmac_hex(secret: &[u8; 32], purpose: &str, data: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(purpose.as_bytes());
    mac.update(&[0]);
    mac.update(data.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

fn key_name(secret: &[u8; 32]) -> String {
    hmac_hex(secret, "heartwoodd boot PIN record: key", "")
}

fn pin_tag(secret: &[u8; 32], pin: &str) -> String {
    hmac_hex(secret, "heartwoodd boot PIN record: PIN", pin)
}

impl Record {
    fn new(pin: &str, secret: &[u8; 32], outcome: Outcome) -> Self {
        Self { key: key_name(secret), pin: pin_tag(secret, pin), outcome }
    }
}

/// How many times this PIN has gone out unanswered, or why it must not go again.
fn tries_so_far(
    before: Option<&Record>,
    pin: &str,
    secrets: &[[u8; 32]],
    path: &str,
) -> Result<u8, String> {
    let Some(record) = before else { return Ok(0) };
    let Some(secret) = secrets.iter().find(|s| key_name(s) == record.key) else {
        return Err(format!(
            "{path} was made with another bunker or bridge secret, so this PIN may have been refused before. \
             If you are sure it is right, delete that file and restart heartwoodd."
        ));
    };
    if record.pin != pin_tag(secret, pin) {
        return Ok(0); // It has been changed since.
    }
    match record.outcome {
        Outcome::Sent(n) if n < 2 => Ok(n),
        Outcome::Sent(_) => Err(format!(
            "it has gone out twice without an answer, and each time may have used one of the five tries. \
             If you are sure it is right, delete {path} and restart heartwoodd."
        )),
        Outcome::Refused => Err(format!(
            "it was refused before, and the fifth wrong PIN erases the signer. Correct it and restart \
             heartwoodd. If the signer's PIN has been changed to match, delete {path} first."
        )),
    }
}

struct RecordFile(PathBuf);

impl RecordFile {
    fn read(&self) -> Result<Option<Record>, String> {
        let text = match std::fs::read_to_string(&self.0) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read {}: {e}", self.0.display())),
        };
        serde_json::from_str(&text).map(Some).map_err(|e| format!("cannot read {}: {e}", self.0.display()))
    }

    /// Replace the record whole and flush it, so a power cut leaves the old one or
    /// the new one.
    fn write(&self, record: &Record) -> Result<(), String> {
        let write = || -> std::io::Result<()> {
            let dir = self.0.parent().unwrap_or(Path::new("."));
            std::fs::create_dir_all(dir)?;
            let part = self.0.with_extension("part");
            match std::fs::remove_file(&part) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part)?;
            file.write_all(serde_json::to_string(record)?.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&part, &self.0)?;
            File::open(dir)?.sync_all()
        };
        write().map_err(|e| format!("cannot write {}: {e}", self.0.display()))
    }

    /// Undo a try that turned out not to count, or drop the record of a right PIN.
    fn put_back(&self, before: Option<&Record>) {
        let done = match before {
            Some(record) => self.write(record),
            None => match std::fs::remove_file(&self.0) {
                Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("cannot delete {}: {e}", self.0.display())),
                _ => Ok(()),
            },
        };
        if let Err(e) = done {
            log::error!("{e}");
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "../tests/support/signer.rs"]
mod signer;

/// What cannot be waited for, or arranged, with the real daemon. The rest is in
/// `tests/boot_pin.rs`.
#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::signer::{Board, Signer, EVERY_RELEASE};
    use super::*;

    const RIGHT: &str = "4719";
    const WRONG: &str = "1111";
    const BUNKER: [u8; 32] = [7; 32];
    const BRIDGE: [u8; 32] = [0xef; 32];

    const SHORT: Waits = Waits {
        answer: Duration::from_millis(900),
        ask_again: Duration::from_millis(250),
        stretch: Duration::from_millis(100),
        quiet: Duration::from_millis(150),
    };

    fn send(signer: &Signer, pin: &str, secrets: &[[u8; 32]], dir: &Path) -> Result<Lock, String> {
        let mut port = RawSerial::open(signer.path.to_str().unwrap(), 115_200).unwrap();
        unlock(&mut port, pin, secrets, dir, &SHORT)
    }

    fn stays_locked(result: Result<Lock, String>) -> String {
        match result {
            Ok(Lock::Locked(why)) => why,
            other => panic!("expected it to stay locked: {other:?}"),
        }
    }

    fn sent(signer: &Signer) -> usize {
        signer.board().pins.len()
    }

    #[test]
    fn only_a_locked_signer_is_sent_the_pin() {
        for release in EVERY_RELEASE {
            let dir = tempfile::tempdir().unwrap();
            let signer = Signer::plug_in(Board { release, identities: 3, ..Board::locked_with(RIGHT) });
            for _ in 0..3 {
                assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open), "{release:?}");
                assert_eq!(sent(&signer), 1, "{release:?}");
            }
            assert!(!dir.path().join(RECORD_FILENAME).exists());
        }
    }

    #[test]
    fn a_pin_that_gets_no_answer_goes_out_twice_and_no_more() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board { check: Duration::from_secs(60), ..Board::locked_with(RIGHT) });
        for _ in 0..2 {
            let error = send(&signer, RIGHT, &[BUNKER], dir.path()).unwrap_err();
            assert!(error.contains("did not answer the boot PIN"), "{error}");
            signer.power_cut();
        }
        for _ in 0..3 {
            let why = stays_locked(send(&signer, RIGHT, &[BUNKER], dir.path()));
            assert!(why.contains("gone out twice") && why.contains(RECORD_FILENAME), "{why}");
        }
        assert_eq!((sent(&signer), signer.board().count), (2, 2));
    }

    #[test]
    fn one_check_cut_short_does_not_lock_a_right_pin_out() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board { check: Duration::from_secs(60), ..Board::locked_with(RIGHT) });
        send(&signer, RIGHT, &[BUNKER], dir.path()).unwrap_err();
        signer.power_cut();
        signer.board().check = Duration::ZERO;
        assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open));
        assert_eq!(signer.board().count, 0);
    }

    #[test]
    fn a_missed_answer_counts_until_the_signer_accepts_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board::locked_with(RIGHT));
        let missed = || {
            // It gives up just before the signer finishes, and finds it open the next
            // time. That could as well have been a phone.
            signer.board().check = Duration::from_millis(800);
            send(&signer, RIGHT, &[BUNKER], dir.path()).unwrap_err();
            assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open));
            signer.power_cut();
            signer.board().check = Duration::ZERO;
        };
        for _ in 0..3 {
            missed();
            assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open));
            signer.power_cut();
        }
        missed();
        missed();
        assert!(stays_locked(send(&signer, RIGHT, &[BUNKER], dir.path())).contains("gone out twice"));
        assert_eq!(sent(&signer), 8);
    }

    #[test]
    fn a_signer_too_full_to_count_a_pin_costs_no_try() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board::locked_with(RIGHT));
        stays_locked(send(&signer, WRONG, &[BUNKER], dir.path()));
        signer.board().full = true;
        for _ in 0..3 {
            let why = stays_locked(send(&signer, RIGHT, &[BUNKER], dir.path()));
            assert!(why.starts_with("PIN not tried"), "{why}");
        }
        // What was known before is still known.
        assert!(stays_locked(send(&signer, WRONG, &[BUNKER], dir.path())).contains("refused before"));
        signer.board().full = false;
        assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open));
    }

    #[test]
    fn a_signer_opened_by_something_else_did_not_refuse_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board { opens_on: Some(FRAME_TYPE_PIN_UNLOCK), ..Board::locked_with(RIGHT) });
        assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open));
        signer.board().opens_on = None;
        signer.power_cut();
        assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open));
        assert!(!dir.path().join(RECORD_FILENAME).exists());
    }

    #[test]
    fn unlocking_it_another_way_does_not_forgive_a_refused_pin() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board::locked_with(RIGHT));
        stays_locked(send(&signer, WRONG, &[BUNKER], dir.path()));
        signer.board().locked = false;
        assert_eq!(send(&signer, WRONG, &[BUNKER], dir.path()), Ok(Lock::Open));
        signer.power_cut();
        assert!(stays_locked(send(&signer, WRONG, &[BUNKER], dir.path())).contains("refused before"));
        assert_eq!(sent(&signer), 1);
    }

    #[test]
    fn unlocking_it_another_way_does_not_forgive_an_unanswered_pin() {
        // Each check is cut short, a phone unlocks the signer, and heartwoodd starts
        // again. The signer keeps its count throughout.
        for pin in [WRONG, RIGHT] {
            let dir = tempfile::tempdir().unwrap();
            let signer = Signer::plug_in(Board { check: Duration::from_secs(60), ..Board::locked_with(RIGHT) });
            for _ in 0..6 {
                let _ = send(&signer, pin, &[BUNKER], dir.path());
                signer.power_cut();
                signer.board().locked = false;
                assert_eq!(send(&signer, pin, &[BUNKER], dir.path()), Ok(Lock::Open));
                signer.power_cut();
            }
            let board = signer.board();
            assert_eq!((board.pins.len(), board.count, board.erased), (2, 2, false));
        }
    }

    #[test]
    fn a_silent_signer_is_not_sent_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let deaf_until = Some(Instant::now() + Duration::from_secs(60));
        let signer = Signer::plug_in(Board { deaf_until, ..Board::locked_with(RIGHT) });
        let error = send(&signer, RIGHT, &[BUNKER], dir.path()).unwrap_err();
        assert!(error.contains("so HEARTWOOD_PIN was not sent"), "{error}");
        assert_eq!(sent(&signer), 0);
        assert!(!dir.path().join(RECORD_FILENAME).exists());
    }

    #[test]
    fn no_answer_is_left_over_for_a_later_question() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board { check: Duration::from_millis(1500), ..Board::locked_with(RIGHT) });
        // Busy with a first PIN, it is asked several times over before it answers.
        send(&signer, RIGHT, &[BUNKER], dir.path()).unwrap_err();
        let mut port = RawSerial::open(signer.path.to_str().unwrap(), 115_200).unwrap();
        let patient = Waits { answer: Duration::from_secs(5), ..SHORT };
        assert_eq!(unlock(&mut port, RIGHT, &[BUNKER], dir.path(), &patient), Ok(Lock::Open));
        assert_eq!(port.read(&mut [0u8; 64]).unwrap(), 0);
    }

    #[test]
    fn log_text_does_not_hide_an_answer() {
        // Begins like a frame of 0x7265 bytes, and ends like the start of one.
        let chatter = "I (512) HW reset: brownout\r\nHHW\r\nH";
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board { chatter, ..Board::locked_with(RIGHT) });
        assert_eq!(send(&signer, RIGHT, &[BUNKER], dir.path()), Ok(Lock::Open));
        assert_eq!(sent(&signer), 1);
    }

    #[test]
    fn what_cannot_be_a_pin_is_not_sent() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board::locked_with(RIGHT));
        for pin in ["123", "123456789", "12a4", "12 34", "٤٧١٩"] {
            assert!(stays_locked(send(&signer, pin, &[BUNKER], dir.path())).contains("not 4 to 8 digits"));
        }
        assert_eq!(sent(&signer), 0);
    }

    #[test]
    fn a_record_that_cannot_be_trusted_stops_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RECORD_FILENAME);
        let signer = Signer::plug_in(Board::locked_with(RIGHT));

        RecordFile(path.clone()).write(&Record::new(WRONG, &BUNKER, Outcome::Refused)).unwrap();
        let why = stays_locked(send(&signer, RIGHT, &[BRIDGE], dir.path()));
        assert!(why.contains("another bunker or bridge secret"), "{why}");

        std::fs::write(&path, "{").unwrap();
        assert!(stays_locked(send(&signer, RIGHT, &[BUNKER], dir.path())).contains("cannot read"));

        // Nowhere to write one: a file stands where the folder should be.
        assert!(stays_locked(send(&signer, RIGHT, &[BUNKER], &path)).contains("cannot"));
        assert_eq!(sent(&signer), 0);
    }

    #[test]
    fn the_record_is_private_and_does_not_give_the_pin_away() {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board::locked_with(RIGHT));
        stays_locked(send(&signer, WRONG, &[BUNKER], dir.path()));
        let path = dir.path().join(RECORD_FILENAME);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(WRONG) && !text.contains(&hex_encode(&BUNKER)), "{text}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "nothing else is left behind");
    }
}
