// heartwoodd/tests/boot_pin.rs
//
// The real daemon, started again and again as a supervisor would, against a
// signer that erases itself on the fifth wrong PIN. `--mode hard` throughout: in
// auto, a signer that is silent for 3 s sends the daemon to Soft mode.

#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/signer.rs"]
mod signer;

use std::time::{Duration, Instant};

use bridge::Bridge;
use signer::{Board, Signer, EVERY_RELEASE};

const RIGHT: &str = "4719";
const WRONG: &str = "1111";
const VAULT: [u8; 32] = [0x5a; 32];

#[test]
fn restarting_only_the_bridge_does_not_lock_a_right_pin_out() {
    for release in EVERY_RELEASE {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board { release, ..Board::locked_with(RIGHT) });
        for _ in 0..7 {
            Bridge::start(&signer, dir.path(), RIGHT, &[]).serves();
            assert!(!signer.board().locked, "{release:?}");
        }
        assert_eq!(signer.board().pins, [RIGHT], "{release:?}: an open signer needs no PIN");

        signer.power_cut();
        Bridge::start(&signer, dir.path(), RIGHT, &[]).serves();
        assert!(!signer.board().locked, "{release:?}");
        assert_eq!(signer.board().pins, [RIGHT, RIGHT], "{release:?}");
    }
}

#[test]
fn a_wrong_pin_goes_out_once_whatever_restarts() {
    for release in EVERY_RELEASE {
        let dir = tempfile::tempdir().unwrap();
        let signer = Signer::plug_in(Board { release, ..Board::locked_with(RIGHT) });
        for restart in 0..8 {
            if restart % 2 == 1 {
                signer.power_cut();
            }
            Bridge::start(&signer, dir.path(), WRONG, &[]).serves();
        }
        let board = signer.board();
        assert_eq!((board.pins.len(), board.count, board.erased), (1, 1, false), "{release:?}");
    }
}

#[test]
fn a_wrong_pin_is_reported_and_correcting_it_is_enough() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Signer::plug_in(Board::locked_with(RIGHT));
    for says in ["The signer refused HEARTWOOD_PIN", "HEARTWOOD_PIN was not sent: it was refused before"] {
        let mut bridge = Bridge::start(&signer, dir.path(), WRONG, &[]);
        assert_eq!(bridge.outcome(), Ok(()));
        let log = bridge.log();
        assert!(log.contains(says) && log.contains("pin-refused"), "{log}");
        assert!(!log.contains(WRONG), "the PIN is in the log:\n{log}");
    }
    Bridge::start(&signer, dir.path(), RIGHT, &[]).serves();
    assert!(!signer.board().locked);
}

#[test]
fn one_shot_commands_and_the_daemon_share_one_record() {
    // With and without the bunker secret, which the one-shot does not need.
    for bunker in [true, false] {
        for one_shot_first in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let signer = Signer::plug_in(Board::locked_with(RIGHT));
            for turn in 0..4 {
                if (turn % 2 == 0) == one_shot_first {
                    let mut once = Bridge::start_with(&signer, dir.path(), WRONG, &["--vault-disable"], bunker);
                    assert_eq!(once.outcome(), Err(1), "{}", once.log());
                } else {
                    Bridge::start(&signer, dir.path(), WRONG, &[]).serves();
                }
            }
            assert_eq!(signer.board().pins, [WRONG], "bunker: {bunker}, one-shot first: {one_shot_first}");
        }
    }
}

#[test]
fn a_one_shot_command_still_works_with_the_right_pin() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Signer::plug_in(Board::locked_with(RIGHT));
    let mut once = Bridge::start(&signer, dir.path(), RIGHT, &["--vault-disable"]);
    assert_eq!(once.outcome(), Err(0), "{}", once.log());
    assert!(!signer.board().locked);
}

#[test]
fn a_vault_key_still_opens_a_signer_whose_old_pin_is_set() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("vault.key"), "5a".repeat(32)).unwrap();
    let signer = Signer::plug_in(Board { pin: None, vault: Some(VAULT), ..Board::locked_with(RIGHT) });
    for _ in 0..6 {
        Bridge::start(&signer, dir.path(), RIGHT, &[]).serves();
        let board = signer.board();
        assert_eq!((board.locked, board.pins.len()), (false, 1));
        drop(board);
        signer.power_cut();
    }
}

#[test]
fn a_signer_that_answers_late_is_waited_for() {
    // Silent for its first ten seconds, as while it starts.
    let slow_start = std::thread::spawn(|| {
        let dir = tempfile::tempdir().unwrap();
        let deaf_until = Some(Instant::now() + Duration::from_secs(10));
        let signer = Signer::plug_in(Board { deaf_until, ..Board::locked_with(RIGHT) });
        Bridge::start(&signer, dir.path(), RIGHT, &[]).serves();
        assert!(signer.board().opened_with_one_pin());
    });
    // Twelve seconds over the PIN: more than the ten it used to get.
    let dir = tempfile::tempdir().unwrap();
    let signer = Signer::plug_in(Board { check: Duration::from_secs(12), ..Board::locked_with(RIGHT) });
    Bridge::start(&signer, dir.path(), RIGHT, &[]).serves();
    assert!(signer.board().opened_with_one_pin());
    slow_start.join().unwrap();
}

#[test]
fn a_blank_signer_is_not_sent_a_pin() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Signer::plug_in(Board { identities: 0, locked: false, pin: None, ..Board::locked_with(RIGHT) });
    let mut bridge = Bridge::start(&signer, dir.path(), RIGHT, &[]);
    assert!(bridge.outcome().is_err());
    assert!(bridge.log().contains("no masters provisioned"), "{}", bridge.log());
    assert!(signer.board().pins.is_empty());
}

#[test]
fn a_blank_pin_is_no_pin() {
    let dir = tempfile::tempdir().unwrap();
    let signer = Signer::plug_in(Board::locked_with(RIGHT));
    Bridge::start(&signer, dir.path(), " ", &[]).serves();
    assert!(signer.board().pins.is_empty());
}
