// heartwoodd/tests/support/signer.rs
//
// A signer on the far end of a pseudo-terminal, behaving as the firmware does
// over its boot PIN: it counts a PIN before checking it, keeps the count through
// a power cut, and erases itself on the fifth wrong one. It takes frames strictly
// in order, and forgets its bridge session when it restarts or unlocks. Its cable
// can be pulled. Test keys only.
#![allow(dead_code)]

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use heartwood_common::frame::{build_frame, parse_frame, Frame};
use heartwood_common::types::*;
use nix::fcntl::{fcntl, FcntlArg, FdFlag, OFlag};
use nix::sys::termios;
use nostr::prelude::*;
use serde_json::{json, Value};

/// Whose identity rows it sends. They say less, the older they are.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Release {
    /// Neither `locked` nor `apps`.
    V0_8,
    /// `apps`, once unlocked.
    V0_13,
    /// `locked` as well.
    Today,
}

pub const EVERY_RELEASE: [Release; 3] = [Release::V0_8, Release::V0_13, Release::Today];

/// The bridge secret it shares with the bridge under test.
pub const SECRET: [u8; 32] = [0xef; 32];
/// An encrypted request it cannot make sense of.
pub const RUBBISH: &str = "rubbish";

/// Held to start a daemon, or to open a cable. A daemon that inherited the signer's
/// end of one would keep it plugged in.
pub static STARTING: Mutex<()> = Mutex::new(());

pub struct Board {
    pub release: Release,
    pub identities: u8,
    /// The PIN its seeds are sealed with, if it is a PIN.
    pub pin: Option<&'static str>,
    /// The vault key they are sealed with, if it is a key.
    pub vault: Option<[u8; 32]>,
    pub locked: bool,
    /// Wrong PINs, as counted on flash.
    pub count: u8,
    pub erased: bool,
    /// How long it takes to check a PIN. It hears nothing meanwhile.
    pub check: Duration,
    /// It hears nothing until then.
    pub deaf_until: Option<Instant>,
    /// Too little room on flash to count a PIN.
    pub full: bool,
    /// Something else unlocks it just as this frame arrives.
    pub opens_on: Option<u8>,
    /// Say this on the same line before each answer, as the log does.
    pub chatter: &'static str,
    /// Every PIN it has been sent.
    pub pins: Vec<String>,
    pub power_cuts: u32,
    /// The bridge secret it holds, if any.
    pub secret: Option<[u8; 32]>,
    /// Whether the bridge session is open.
    pub session: bool,
    /// Its board and firmware. `None` for firmware that cannot say.
    pub info: Option<(&'static str, &'static str)>,
    /// It leaves what it is sent unread until then, and answers it all afterwards.
    pub busy_until: Option<Instant>,
    /// Its connected apps, by slot.
    pub apps: Vec<u8>,
    /// How long its owner takes to hold the button for a backup.
    pub hold: Duration,
    /// The type of every frame it has read.
    pub read: Vec<u8>,
}

impl Board {
    /// Locked with `pin`, one identity, today's firmware.
    pub fn locked_with(pin: &'static str) -> Self {
        Self {
            release: Release::Today,
            identities: 1,
            pin: Some(pin),
            vault: None,
            locked: true,
            count: 0,
            erased: false,
            check: Duration::ZERO,
            deaf_until: None,
            full: false,
            opens_on: None,
            chatter: "",
            pins: Vec::new(),
            power_cuts: 0,
            secret: Some(SECRET),
            session: false,
            info: Some(("heltec-v4", "0.18.0")),
            busy_until: None,
            apps: vec![1, 2],
            hold: Duration::ZERO,
            read: Vec::new(),
        }
    }

    /// One identity that nothing locks.
    pub fn open() -> Self {
        Self { pin: None, locked: false, ..Self::locked_with("") }
    }

    pub fn was_sent(&self, frame_type: u8) -> usize {
        self.read.iter().filter(|f| **f == frame_type).count()
    }

    pub fn opened_with_one_pin(&self) -> bool {
        !self.locked && self.pins.len() == 1
    }

    fn rows(&self) -> Vec<Value> {
        if self.erased {
            return Vec::new();
        }
        let npub = |n: u8| Keys::parse(&format!("{n:064x}")).unwrap().public_key().to_bech32().unwrap();
        let mut rows: Vec<Value> = (0..self.identities)
            .map(|slot| {
                let mut row = json!({"slot": slot, "label": format!("identity {slot}"), "mode": 1, "npub": npub(slot + 1)});
                if self.release == Release::Today {
                    row["locked"] = self.locked.into();
                }
                if self.release != Release::V0_8 && !self.locked {
                    row["apps"] = 0.into();
                }
                row
            })
            .collect();
        if self.identities > 0 {
            rows.push(json!({"slot": 0, "label": "a persona", "npub": npub(200), "persona": true}));
        }
        rows
    }
}

pub struct Signer {
    board: Arc<Mutex<Board>>,
    /// The port a bridge opens. It is a link, since each new cable has another name.
    pub path: PathBuf,
    cable: Option<Cable>,
    _dir: tempfile::TempDir,
}

struct Cable {
    pulled: Arc<AtomicBool>,
    /// Drops the signer's end as it finishes, which hangs up the bridge's.
    signer: Option<JoinHandle<()>>,
    /// Held open, so that a bridge closing its end does not hang up the line.
    _line: OwnedFd,
}

impl Drop for Cable {
    fn drop(&mut self) {
        self.pulled.store(true, Ordering::Release);
        if let Some(signer) = self.signer.take() {
            let _ = signer.join();
        }
    }
}

impl Drop for Signer {
    fn drop(&mut self) {
        // Cut short whatever it is still checking.
        if let Ok(mut board) = self.board.lock() {
            board.power_cuts += 1;
        }
    }
}

impl Signer {
    pub fn plug_in(board: Board) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ttyACM0");
        let mut signer = Self { board: Arc::new(Mutex::new(board)), path, cable: None, _dir: dir };
        signer.plug_back();
        signer
    }

    /// Pull the cable, which is also its power.
    pub fn unplug(&mut self) {
        self.power_cut();
        std::fs::remove_file(&self.path).unwrap();
        self.cable = None;
    }

    pub fn plug_back(&mut self) {
        let starting = STARTING.lock().unwrap_or_else(|p| p.into_inner());
        let pty = nix::pty::openpty(None, None).expect("open a pseudo-terminal");
        for end in [&pty.master, &pty.slave] {
            fcntl(end.as_raw_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).unwrap();
        }
        drop(starting);
        let mut raw = termios::tcgetattr(&pty.slave).unwrap();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(&pty.slave, termios::SetArg::TCSANOW, &raw).unwrap();
        // So that it can see the cable being pulled while there is nothing to read.
        fcntl(pty.master.as_raw_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).unwrap();
        std::os::unix::fs::symlink(nix::unistd::ttyname(&pty.slave).unwrap(), &self.path).unwrap();
        let pulled = Arc::new(AtomicBool::new(false));
        let (line, board, gone) = (File::from(pty.master), Arc::clone(&self.board), Arc::clone(&pulled));
        let signer = std::thread::spawn(move || run(line, &board, &gone));
        self.cable = Some(Cable { pulled, signer: Some(signer), _line: pty.slave });
    }

    pub fn board(&self) -> MutexGuard<'_, Board> {
        self.board.lock().unwrap()
    }

    /// Off and on again. Whatever it was checking is lost, but not the count.
    pub fn power_cut(&self) {
        let mut b = self.board();
        b.power_cuts += 1;
        b.session = false;
        b.locked = !b.erased && (b.pin.is_some() || b.vault.is_some());
    }
}

fn run(mut line: File, board: &Mutex<Board>, pulled: &AtomicBool) {
    let mut seen: Vec<u8> = Vec::new();
    let mut buf = [0u8; 1024];
    while !pulled.load(Ordering::Acquire) {
        match line.read(&mut buf) {
            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(2)),
            _ => return,
        }
        while seen.len() >= FRAME_OVERHEAD {
            let whole = FRAME_OVERHEAD + u16::from_be_bytes([seen[3], seen[4]]) as usize;
            if seen.len() < whole {
                break;
            }
            let frame = parse_frame(&seen[..whole]).expect("the bridge sent a damaged frame");
            seen.drain(..whole);
            while board.lock().unwrap().busy_until.is_some_and(|t| Instant::now() < t) {
                if pulled.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if board.lock().unwrap().deaf_until.is_some_and(|t| Instant::now() < t) {
                continue;
            }
            if let Some((kind, payload)) = answer(board, &frame) {
                let _ = line.write_all(board.lock().unwrap().chatter.as_bytes());
                let _ = line.write_all(&build_frame(kind, &payload).unwrap());
            }
        }
    }
}

fn answer(board: &Mutex<Board>, frame: &Frame) -> Option<(u8, Vec<u8>)> {
    let ack = Some((FRAME_TYPE_ACK, Vec::new()));
    let nack = |why: &str| Some((FRAME_TYPE_NACK, why.as_bytes().to_vec()));
    let mut b = board.lock().unwrap();
    b.read.push(frame.frame_type);
    if b.locked && b.opens_on == Some(frame.frame_type) {
        (b.locked, b.session) = (false, false);
    }
    match frame.frame_type {
        FRAME_TYPE_PROVISION_LIST => {
            Some((FRAME_TYPE_PROVISION_LIST_RESPONSE, serde_json::to_vec(&b.rows()).unwrap()))
        }
        FRAME_TYPE_FIRMWARE_INFO => match b.info.filter(|_| b.release == Release::Today) {
            Some((name, version)) => {
                let report = json!({"version": version, "board": name, "uptime_s": 1});
                Some((FRAME_TYPE_FIRMWARE_INFO_RESPONSE, report.to_string().into_bytes()))
            }
            None => nack(""),
        },
        // Firmware before v0.15 does not take a session while it is locked.
        FRAME_TYPE_SESSION_AUTH if !b.locked || b.release == Release::Today => {
            let status = match b.secret {
                Some(secret) if secret[..] == frame.payload[..] => 0,
                Some(_) => 1,
                None => 2,
            };
            b.session |= status == 0;
            Some((FRAME_TYPE_SESSION_ACK, vec![status]))
        }
        FRAME_TYPE_CONNSLOT_LIST if !b.locked => Some((FRAME_TYPE_CONNSLOT_LIST_RESP, b"[]".to_vec())),
        FRAME_TYPE_ENCRYPTED_REQUEST if b.session && !b.locked && !frame.payload.ends_with(RUBBISH.as_bytes()) => {
            Some((FRAME_TYPE_SIGN_ENVELOPE_RESPONSE, frame.payload[72..].to_vec()))
        }
        FRAME_TYPE_VAULT_SET | FRAME_TYPE_CONNSLOT_REVOKE | FRAME_TYPE_PROVISION_REMOVE if !b.locked && !b.session => {
            nack("bridge auth required")
        }
        FRAME_TYPE_VAULT_SET if !b.locked => ack,
        FRAME_TYPE_CONNSLOT_REVOKE if !b.locked => {
            let held = b.apps.len();
            b.apps.retain(|app| *app != frame.payload[1]);
            let done: &[u8] = if b.apps.len() < held { b"ok" } else { b"not found" };
            Some((FRAME_TYPE_CONNSLOT_REVOKE_RESP, done.to_vec()))
        }
        FRAME_TYPE_BACKUP_EXPORT_REQUEST if b.session && !b.locked => {
            let hold = b.hold;
            drop(b);
            std::thread::sleep(hold);
            let backup = json!({"created_at": 0, "device_id": "", "masters": [], "bridge_secret": ""});
            Some((FRAME_TYPE_BACKUP_EXPORT_RESPONSE, backup.to_string().into_bytes()))
        }
        // It restarts for this, and hears nothing for a second.
        FRAME_TYPE_PROVISION_REMOVE if !b.locked => {
            b.identities -= 1;
            b.session = false;
            b.deaf_until = Some(Instant::now() + Duration::from_secs(1));
            ack
        }
        FRAME_TYPE_VAULT_UNLOCK if !b.locked => nack("already unlocked"),
        FRAME_TYPE_VAULT_UNLOCK if !b.session => nack("bridge auth required"),
        FRAME_TYPE_VAULT_UNLOCK if b.vault.is_some_and(|key| key[..] == frame.payload[..]) => {
            (b.locked, b.count, b.session) = (false, 0, false);
            ack
        }
        FRAME_TYPE_PIN_UNLOCK => {
            let pin = String::from_utf8_lossy(&frame.payload).into_owned();
            b.pins.push(pin.clone());
            if !b.locked || !(4..=8).contains(&pin.len()) || !pin.bytes().all(|c| c.is_ascii_digit()) {
                return nack("");
            }
            if b.full {
                return nack("storage_full: the PIN was not tried");
            }
            b.count += 1;
            let (cuts, done) = (b.power_cuts, Instant::now() + b.check);
            drop(b);
            while Instant::now() < done && board.lock().unwrap().power_cuts == cuts {
                std::thread::sleep(Duration::from_millis(5));
            }
            let mut b = board.lock().unwrap();
            if b.power_cuts != cuts {
                None
            } else if b.pin == Some(pin.as_str()) {
                (b.locked, b.count, b.session) = (false, 0, false);
                ack
            } else if b.count >= 5 {
                (b.erased, b.locked) = (true, false);
                None
            } else {
                nack("")
            }
        }
        _ => nack(""),
    }
}
