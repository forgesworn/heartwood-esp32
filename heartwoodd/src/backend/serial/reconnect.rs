// heartwoodd/src/backend/serial/reconnect.rs
//
// Getting the signer back without restarting heartwoodd.
//
// Frames carry no request number, so after a request times out its answer can
// still arrive, and pass for the answer to a later one. The signer takes frames
// strictly in order, and answers only SESSION_AUTH with a SESSION_ACK. So once
// that has come back, everything sent before it has been answered, or never
// will be, and requests can go out again.
//
// It has to be the first thing sent in any case: a signer that has restarted has
// forgotten the session, and one that refuses the secret is not the signer this
// bridge is paired with. Without a bridge secret there is no such proof, and a
// lost session stays lost until heartwoodd restarts.
//
// The request that was cut short is never sent again. It may have been done.

use std::io::Read;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use heartwood_common::types::*;

use super::SerialBackend;
use crate::pin::{Link, Waits};
use crate::serial::RawSerial;

/// For a SESSION_ACK, before asking again. A busy signer keeps every question, in
/// a buffer of 4 KB.
const ASK_AGAIN: Duration = Duration::from_secs(5);
/// Between two looks for a port that has gone.
const LOOK_AGAIN: Duration = Duration::from_secs(1);
/// The most that grows to, when opening the port makes it go away again.
const LOOK_AGAIN_MAX: Duration = Duration::from_secs(60);
/// For the signer to restart, when it has just been told to.
const RESTART: Duration = Duration::from_secs(3);
/// Before asking a signer again that refused the secret.
const REFUSED: Duration = Duration::from_secs(60);
/// Between two checks of a session in doubt. Anyone can send a request that the
/// signer turns down, and each one raises the doubt.
const CHECK_AGAIN: Duration = Duration::from_secs(10);
/// How long a check keeps the port from requests, which wait 500 ms for it.
const CHECK: Duration = Duration::from_millis(400);

/// SESSION_ACK: the session is open.
const OPEN: u8 = 0x00;
/// SESSION_ACK: the signer has no secret to compare with, as after a factory reset.
const NO_SECRET: u8 = 0x02;

/// Where the signer is, and the secret it shares with this bridge.
pub struct Access {
    pub path: String,
    pub baud: u32,
    pub secret: Zeroizing<[u8; 32]>,
}

/// How far `tend` has got.
pub(super) struct Progress {
    /// SESSION_ACKs still to come before everything sent before the session was
    /// lost has been answered. None are needed while it is not lost.
    needed: u32,
    /// SESSION_AUTHs that may still be answered. A signer that restarts drops them,
    /// so this can be too high, which costs a few questions more.
    unanswered: u32,
    /// No question before then.
    ask_at: Instant,
    /// The port is not opened before then.
    open_at: Instant,
    /// How long after it has been opened it may be opened again.
    look_again: Duration,
    /// When a session in doubt was last checked.
    checked: Option<Instant>,
}

impl Progress {
    pub(super) fn new() -> Self {
        let now = Instant::now();
        Self { needed: 0, unanswered: 0, ask_at: now, open_at: now, look_again: LOOK_AGAIN, checked: None }
    }

    /// The port opened. A board that goes away each time gets longer and longer.
    fn opened(&mut self, now: Instant) {
        self.open_at = now + self.look_again;
        self.look_again = (self.look_again * 2).min(LOOK_AGAIN_MAX);
        self.ask_at = now;
    }

    fn answered(&mut self) {
        self.unanswered = self.unanswered.saturating_sub(1);
        self.needed = self.needed.saturating_sub(1);
    }
}

impl SerialBackend {
    /// Called ten times a second (`api::log_poller`), and does nothing while a
    /// request has the port. Sees to the session, then returns what the signer has
    /// logged.
    pub fn tend(&self) -> Option<Vec<u8>> {
        let mut port = self.serial.try_lock().ok()?;
        if let Some(access) = &self.access {
            let mut progress = self.progress.lock().unwrap_or_else(|p| p.into_inner());
            if port.is_gone() {
                self.lose_session("The signer's port has gone");
            }
            if self.session_lost.load(Ordering::Acquire) {
                if let Err(why) = self.recover(&mut port, access, &mut progress) {
                    log::debug!("The signer is not back yet: {why}");
                }
                return None;
            }
            if let Err(why) = self.check(&mut port, access, &mut progress) {
                self.lose_session(&why);
                return None;
            }
        }
        let mut buf = [0u8; 256];
        match port.file.read(&mut buf) {
            Ok(n) if n > 0 => Some(buf[..n].to_vec()),
            _ => None,
        }
    }

    /// One try at getting the signer back. `Err` says what it is waiting for.
    fn recover(&self, port: &mut RawSerial, access: &Access, p: &mut Progress) -> Result<(), String> {
        let now = Instant::now();
        if p.needed == 0 {
            p.needed = p.unanswered + 1;
            let restarting = self.restarting.swap(false, Ordering::AcqRel);
            p.ask_at = now + if restarting { RESTART } else { Duration::ZERO };
        }

        if port.is_gone() {
            // Held open, a dead port keeps its name, and Linux gives the signer
            // another when it returns.
            *port = RawSerial::closed().map_err(|e| format!("cannot open a stand-in: {e}"))?;
            // Another signer may be next.
            self.refused.store(false, Ordering::Release);
            if now < p.open_at {
                return Err("its port has gone".into());
            }
            p.open_at = now + LOOK_AGAIN;
            *port = RawSerial::open(&access.path, access.baud)
                .map_err(|e| format!("cannot open {}: {e}", access.path))?;
            p.opened(now);
        }
        if now < p.ask_at {
            return Err("it is not time to ask again".into());
        }

        // A signer with a battery can outlive its cable, so answers from before that
        // was pulled still count.
        let waits = Waits::default();
        let mut link = Link::new(port, &waits);
        let status = loop {
            link.send(FRAME_TYPE_SESSION_AUTH, &access.secret[..])?;
            p.unanswered += 1;
            let Some(status) = next_ack(&mut link, Instant::now() + ASK_AGAIN)? else {
                return Err("it does not answer".into());
            };
            p.answered();
            if p.needed == 0 {
                break status;
            }
        };
        p.look_again = LOOK_AGAIN;
        // Until all of this is done, the next try starts again.
        p.needed = p.unanswered + 1;

        if !matches!(status, OPEN | NO_SECRET) {
            p.ask_at = Instant::now() + REFUSED;
            if !self.refused.swap(true, Ordering::AcqRel) {
                log::error!("The signer on the cable refuses HEARTWOOD_BRIDGE_SECRET (status 0x{status:02x})");
            }
            return Err("it refuses the bridge secret".into());
        }
        self.refused.store(false, Ordering::Release);

        // Before the list, which may raise it again.
        self.in_doubt.store(false, Ordering::Release);
        self.meet(port).map_err(|e| e.to_string())?;
        // The list came after every SESSION_ACK there was.
        (p.needed, p.unanswered) = (0, 0);
        if status == NO_SECRET {
            log::warn!("The signer is back, without a bridge secret: it signs nothing for this bridge");
        } else {
            log::info!("The signer is back");
        }
        // Last: requests go out from here on.
        self.session_lost.store(false, Ordering::Release);
        Ok(())
    }

    /// Open the session again if the signer may have dropped it: it restarted behind
    /// a port that stays up, or was unlocked. Its answers are still in step, so
    /// requests go on, whatever comes of this.
    fn check(&self, port: &mut RawSerial, access: &Access, p: &mut Progress) -> Result<(), String> {
        let due = p.checked.is_none_or(|at| at.elapsed() >= CHECK_AGAIN);
        if !due || !self.in_doubt.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        p.checked = Some(Instant::now());
        let waits = Waits::default();
        let mut link = Link::new(port, &waits);
        link.send(FRAME_TYPE_SESSION_AUTH, &access.secret[..])?;
        p.unanswered += 1;
        match next_ack(&mut link, Instant::now() + CHECK)? {
            Some(status) => {
                p.answered();
                if status == OPEN {
                    log::debug!("Bridge session checked");
                } else {
                    log::warn!("The signer did not open the bridge session again (status 0x{status:02x})");
                }
            }
            // Busy, and it may yet open it.
            None => self.in_doubt.store(true, Ordering::Release),
        }
        Ok(())
    }
}

/// The status in the next SESSION_ACK, or `None` at `until`. Anything before it
/// answers a request that has been given up on.
fn next_ack(link: &mut Link, until: Instant) -> Result<Option<u8>, String> {
    while let Some(f) = link.next_frame(until)? {
        if f.frame_type == FRAME_TYPE_SESSION_ACK {
            return Ok(Some(f.payload.first().copied().unwrap_or(0xff)));
        }
    }
    Ok(None)
}

#[cfg(test)]
#[path = "../../../tests/support/signer.rs"]
mod signer;

/// What the real daemon cannot be made to do on cue. The rest is in
/// `tests/reconnect.rs`.
#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::sync::broadcast;

    use super::signer::{Board, Signer, RUBBISH, SECRET};
    use super::*;
    use crate::backend::{BackendError, SigningBackend};

    fn bridge(signer: &Signer) -> SerialBackend {
        let path = signer.path.to_str().unwrap().to_string();
        let port = RawSerial::open(&path, 115_200).unwrap();
        let access = Access { path, baud: 115_200, secret: Zeroizing::new(SECRET) };
        let backend = SerialBackend::new(Arc::new(Mutex::new(port)), broadcast::channel(16).0, Some(access));
        // As at start-up, where the session is opened first.
        backend.in_doubt.store(true, Ordering::Release);
        backend.tend();
        backend.progress.lock().unwrap().checked = None;
        backend.identify().unwrap();
        backend
    }

    fn lost(backend: &SerialBackend) -> bool {
        backend.session_lost.load(Ordering::Acquire)
    }

    /// Do as the log poller does, until `done`.
    fn tend_until(backend: &SerialBackend, what: &str, done: impl Fn() -> bool) {
        let give_up = Instant::now() + Duration::from_secs(30);
        while !done() {
            assert!(Instant::now() < give_up, "still waiting: {what}");
            backend.tend();
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn sign(backend: &SerialBackend, ciphertext: &str) -> Result<String, BackendError> {
        backend.handle_encrypted_request(&[1; 32], &[2; 32], 0, ciphertext)
    }

    #[test]
    fn late_answers_do_not_pass_for_those_to_later_requests() {
        // Firmware that refuses FIRMWARE_INFO: one more answer to be mistaken for another.
        let signer = Signer::plug_in(Board { info: None, ..Board::open() });
        let backend = bridge(&signer);
        signer.board().read.clear();
        signer.board().busy_until = Some(Instant::now() + Duration::from_secs(8));

        // A check of the session gets no answer. That alone loses nothing.
        backend.in_doubt.store(true, Ordering::Release);
        backend.tend();
        assert!(!lost(&backend));
        // Then a request does not either.
        let list = heartwood_common::frame::build_frame(FRAME_TYPE_PROVISION_LIST, &[]).unwrap();
        let answer = {
            let mut port = backend.acquire().unwrap();
            backend.send_and_receive(&mut port, &list, &[FRAME_TYPE_PROVISION_LIST_RESPONSE], 1)
        };
        assert!(matches!(answer, Err(BackendError::DeviceTimeout)));
        assert!(matches!(backend.revoke_slot(0, 1), Err(BackendError::DeviceReconnecting)));

        // It wakes up, and answers all of them in turn.
        tend_until(&backend, "the signer to be back", || !lost(&backend));
        assert!(signer.board().was_sent(FRAME_TYPE_SESSION_AUTH) >= 3);
        assert_eq!(signer.board().was_sent(FRAME_TYPE_CONNSLOT_REVOKE), 0);
        assert!(backend.revoke_slot(0, 1).is_ok());
        assert_eq!(backend.revoke_slot(0, 1).unwrap_err().to_string(), "internal error: slot not found");
        assert_eq!(sign(&backend, "its own").unwrap(), "its own");
        assert_eq!(backend.signer_info(), None);
    }

    #[test]
    fn a_dropped_session_is_opened_again_but_rubbish_costs_little() {
        let signer = Signer::plug_in(Board::open());
        let backend = bridge(&signer);
        assert_eq!(sign(&backend, "one").unwrap(), "one");

        // It restarts behind a port that stays up.
        signer.power_cut();
        assert!(matches!(sign(&backend, "two"), Err(BackendError::Denied)));
        backend.tend();
        assert_eq!(sign(&backend, "three").unwrap(), "three");

        // It refuses these in the same way, though the session is open.
        signer.board().read.clear();
        for _ in 0..10 {
            assert!(matches!(sign(&backend, RUBBISH), Err(BackendError::Denied)));
            backend.tend();
            assert_eq!(sign(&backend, "in between").unwrap(), "in between");
        }
        assert_eq!(signer.board().was_sent(FRAME_TYPE_SESSION_AUTH), 0);
    }

    #[test]
    fn unlocking_it_opens_the_session_again_before_a_request_is_refused() {
        let signer = Signer::plug_in(Board::locked_with("4719"));
        let backend = bridge(&signer);
        assert!(signer.board().session);
        {
            // From a phone, say. The session ends with it.
            let mut board = signer.board();
            (board.locked, board.session) = (false, false);
        }
        backend.list_masters().unwrap();
        backend.tend();
        assert_eq!(sign(&backend, "at once").unwrap(), "at once");
    }

    #[test]
    fn a_signer_unlocked_while_it_comes_back_gets_a_session_too() {
        let mut signer = Signer::plug_in(Board::locked_with("4719"));
        let backend = bridge(&signer);
        signer.unplug();
        signer.board().opens_on = Some(FRAME_TYPE_PROVISION_LIST);
        signer.plug_back();
        backend.tend();
        tend_until(&backend, "the signer to be back", || !lost(&backend));
        assert!(!signer.board().session);
        backend.tend();
        assert_eq!(sign(&backend, "at once").unwrap(), "at once");
    }

    #[test]
    fn without_a_bridge_secret_it_works_as_it_always_has() {
        let mut signer = Signer::plug_in(Board::open());
        let port = RawSerial::open(signer.path.to_str().unwrap(), 115_200).unwrap();
        let backend = SerialBackend::new(Arc::new(Mutex::new(port)), broadcast::channel(16).0, None);
        assert_eq!(backend.identify().unwrap().len(), 2);
        assert_eq!(signer.board().read, [FRAME_TYPE_PROVISION_LIST]);
        assert_eq!(backend.signer_info(), None);

        signer.unplug();
        assert!(backend.list_masters().is_err());
        signer.plug_back();
        backend.tend();
        assert!(matches!(backend.list_masters(), Err(BackendError::DeviceSessionLost)));
    }

    #[test]
    fn another_signer_is_asked_nothing_else() {
        let mut signer = Signer::plug_in(Board::open());
        let backend = bridge(&signer);
        signer.unplug();
        signer.board().secret = Some([1; 32]);
        signer.board().read.clear();
        signer.plug_back();
        tend_until(&backend, "a refusal", || matches!(backend.list_masters(), Err(BackendError::DeviceRefusesBridge)));
        for _ in 0..20 {
            backend.tend();
        }
        assert_eq!(signer.board().read, [FRAME_TYPE_SESSION_AUTH]);

        // The right one again.
        signer.unplug();
        signer.board().secret = Some(SECRET);
        tend_until(&backend, "it to be missed", || matches!(backend.list_masters(), Err(BackendError::DeviceReconnecting)));
        signer.plug_back();
        tend_until(&backend, "the signer to be back", || !lost(&backend));
        assert_eq!(sign(&backend, "again").unwrap(), "again");
    }

    #[test]
    fn a_signer_without_a_secret_can_still_be_managed() {
        let mut signer = Signer::plug_in(Board::open());
        let backend = bridge(&signer);
        signer.unplug();
        signer.board().secret = None;
        signer.plug_back();
        backend.tend();
        tend_until(&backend, "the signer to be back", || !lost(&backend));
        assert!(!signer.board().session);
        assert_eq!(backend.list_masters().unwrap().len(), 2);
    }

    #[test]
    fn a_signer_that_restarts_for_a_change_is_left_alone_while_it_does() {
        let signer = Signer::plug_in(Board { identities: 2, ..Board::open() });
        let backend = bridge(&signer);
        backend.remove_master(0).unwrap();
        let removed = Instant::now();
        signer.board().read.clear();
        assert!(matches!(backend.list_masters(), Err(BackendError::DeviceReconnecting)));
        tend_until(&backend, "the signer to be back", || !lost(&backend));
        assert!(removed.elapsed() >= RESTART);
        assert_eq!(
            signer.board().read,
            [FRAME_TYPE_SESSION_AUTH, FRAME_TYPE_FIRMWARE_INFO, FRAME_TYPE_PROVISION_LIST]
        );
        // The relays are asked for whatever this names, every five seconds.
        assert_eq!(backend.signing_pubkeys().len(), 2);
    }

    #[test]
    fn a_port_that_goes_each_time_it_is_opened_is_opened_less_and_less() {
        let (mut p, now) = (Progress::new(), Instant::now());
        let gaps: Vec<u64> = (0..8)
            .map(|_| {
                p.opened(now);
                (p.open_at - now).as_secs()
            })
            .collect();
        assert_eq!(gaps, [1, 2, 4, 8, 16, 32, 60, 60]);
    }
}
