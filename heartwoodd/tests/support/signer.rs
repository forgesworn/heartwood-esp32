// heartwoodd/tests/support/signer.rs
//
// A signer on the far end of a pseudo-terminal, behaving as the firmware does
// over its boot PIN: it counts a PIN before checking it, keeps the count through
// a power cut, and erases itself on the fifth wrong one. Test keys only.
#![allow(dead_code)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use heartwood_common::frame::{build_frame, parse_frame, Frame};
use heartwood_common::types::*;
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
    /// Something else unlocks it just as a PIN arrives.
    pub opened_first: bool,
    /// Say this on the same line before each answer, as the log does.
    pub chatter: &'static str,
    /// Every PIN it has been sent.
    pub pins: Vec<String>,
    pub power_cuts: u32,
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
            opened_first: false,
            chatter: "",
            pins: Vec::new(),
            power_cuts: 0,
        }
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
    /// The port a bridge opens.
    pub path: PathBuf,
    /// Held open, so that a bridge closing its end does not hang up the line.
    _line: OwnedFd,
}

impl Signer {
    pub fn plug_in(board: Board) -> Self {
        let pty = nix::pty::openpty(None, None).expect("open a pseudo-terminal");
        let mut raw = termios::tcgetattr(&pty.slave).unwrap();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(&pty.slave, termios::SetArg::TCSANOW, &raw).unwrap();
        let path = nix::unistd::ttyname(&pty.slave).unwrap();
        let board = Arc::new(Mutex::new(board));
        let (line, on_board) = (File::from(pty.master), Arc::clone(&board));
        std::thread::spawn(move || run(line, &on_board));
        Self { board, path, _line: pty.slave }
    }

    pub fn board(&self) -> MutexGuard<'_, Board> {
        self.board.lock().unwrap()
    }

    /// Off and on again. Whatever it was checking is lost, but not the count.
    pub fn power_cut(&self) {
        let mut b = self.board();
        b.power_cuts += 1;
        b.locked = !b.erased && (b.pin.is_some() || b.vault.is_some());
    }
}

fn run(mut line: File, board: &Mutex<Board>) {
    let mut seen: Vec<u8> = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match line.read(&mut buf) {
            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => return,
        }
        while seen.len() >= FRAME_OVERHEAD {
            let whole = FRAME_OVERHEAD + u16::from_be_bytes([seen[3], seen[4]]) as usize;
            if seen.len() < whole {
                break;
            }
            let frame = parse_frame(&seen[..whole]).expect("the bridge sent a damaged frame");
            seen.drain(..whole);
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
    match frame.frame_type {
        FRAME_TYPE_PROVISION_LIST => {
            Some((FRAME_TYPE_PROVISION_LIST_RESPONSE, serde_json::to_vec(&b.rows()).unwrap()))
        }
        // Firmware before v0.15 does not take a session while it is locked.
        FRAME_TYPE_SESSION_AUTH if !b.locked || b.release == Release::Today => Some((FRAME_TYPE_SESSION_ACK, vec![0])),
        FRAME_TYPE_CONNSLOT_LIST if !b.locked => Some((FRAME_TYPE_CONNSLOT_LIST_RESP, b"[]".to_vec())),
        FRAME_TYPE_VAULT_SET if !b.locked => ack,
        FRAME_TYPE_VAULT_UNLOCK if !b.locked => nack("already unlocked"),
        FRAME_TYPE_VAULT_UNLOCK if b.vault.is_some_and(|key| key[..] == frame.payload[..]) => {
            (b.locked, b.count) = (false, 0);
            ack
        }
        FRAME_TYPE_PIN_UNLOCK => {
            let pin = String::from_utf8_lossy(&frame.payload).into_owned();
            b.pins.push(pin.clone());
            b.locked &= !b.opened_first;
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
                (b.locked, b.count) = (false, 0);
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
