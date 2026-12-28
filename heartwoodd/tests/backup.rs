// heartwoodd/tests/backup.rs
//
// The real daemon asking a signer for a backup. A board puts up a card for its
// owner, and until that goes it takes nothing else, so it is asked only for a
// backup that can be kept.

#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/signer.rs"]
mod signer;

use std::time::{Duration, Instant};

use bridge::Bridge;
use heartwood_common::types::FRAME_TYPE_BACKUP_EXPORT_REQUEST;
use serde_json::{json, Value};
use signer::{Board, Signer};

/// A board with two apps, and a bridge to it. `kept` is its passphrase file, if any.
fn start(kept: Option<&str>) -> (Signer, Bridge, tempfile::TempDir) {
    let (signer, dir) = (Signer::plug_in(Board::open()), tempfile::tempdir().unwrap());
    if let Some(kept) = kept {
        std::fs::write(dir.path().join("backup-passphrase.json"), kept).unwrap();
    }
    let mut bridge = Bridge::start(&signer, dir.path(), "", &[]);
    assert_eq!(bridge.outcome(), Ok(()), "{}", bridge.log());
    wait_for(&bridge, "its API", |b| b.log().contains("listening on http://"));
    (signer, bridge, dir)
}

fn wait_for(bridge: &Bridge, what: &str, done: impl Fn(&Bridge) -> bool) {
    let give_up = Instant::now() + Duration::from_secs(60);
    while !done(bridge) {
        assert!(Instant::now() < give_up, "still waiting for {what}:\n{}", bridge.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn set_passphrase(bridge: &Bridge, old: Option<&str>, new: &str) -> (u16, Value) {
    let body = json!({"old_passphrase": old, "new_passphrase": new});
    bridge.send("PUT", "/api/backup/passphrase", &body.to_string())
}

/// Disconnect an app, and wait until the bridge is done with the backup that follows.
fn disconnect(bridge: &Bridge, app: u8) {
    let done = |b: &Bridge| b.log().matches("Auto-snapshot").count();
    let before = done(bridge);
    assert_eq!(bridge.api("DELETE", &format!("/api/slots/0/{app}")), (200, json!({"ok": true})));
    wait_for(bridge, "the automatic backup", |b| done(b) > before);
}

fn warned(bridge: &Bridge, of: &str) -> bool {
    bridge.log().lines().any(|line| line.contains("WARN") && line.contains(of))
}

/// What the bridge says of the passphrase, and whether it has made a backup.
fn status(bridge: &Bridge) -> (String, bool) {
    let (code, said) = bridge.api("GET", "/api/backup/status");
    assert_eq!(code, 200, "{said}");
    (said["passphrase_state"].as_str().unwrap().to_string(), !said["last_modified"].is_null())
}

fn asked(signer: &Signer) -> usize {
    signer.board().was_sent(FRAME_TYPE_BACKUP_EXPORT_REQUEST)
}

#[test]
fn a_board_is_asked_only_once_there_is_a_passphrase() {
    let (signer, bridge, _dir) = start(None);
    disconnect(&bridge, 1);
    let (code, answer) = bridge.api("POST", "/api/backup/export");
    assert_eq!(code, 500);
    assert!(answer["error"].as_str().unwrap().contains("no backup passphrase set"), "{answer}");
    assert_eq!(asked(&signer), 0, "{}", bridge.log());
    assert!(!warned(&bridge, "Auto-snapshot"), "nothing is wrong:\n{}", bridge.log());
    assert_eq!(status(&bridge), ("none".into(), false));

    assert_eq!(set_passphrase(&bridge, None, "a passphrase"), (200, json!({"ok": true})));
    assert_eq!(status(&bridge), ("set".into(), false));
    disconnect(&bridge, 2);
    assert_eq!(asked(&signer), 1);
    assert_eq!(status(&bridge), ("set".into(), true), "{}", bridge.log());
    assert_eq!(bridge.api("POST", "/api/backup/export").0, 200);
    assert_eq!(asked(&signer), 2);
}

/// `backup-passphrase.json` holding the old default, as the last `heartwoodd` before 749c8b8
/// wrote it with its first backup: run with the API token of these tests, and with none.
const OLD_DEFAULT: [&str; 2] = [
    r#"{"nonce": "y9ET2TgueSjO+jpAcT1qDhBCKx2zzh0a", "ciphertext": "BmIBLQBIZ5yYFQyuG504D1lxrXK17jK1Xg=="}"#,
    r#"{"nonce": "NVJuSwi2ged8I4et4mM45xdqM/t+YqpO", "ciphertext": "OluM1Nrm1RYDFt8YdIlkQCshjdc6el0kJg=="}"#,
];

#[test]
fn a_board_is_not_asked_while_the_passphrase_is_the_old_default() {
    for stored in OLD_DEFAULT {
        let (signer, bridge, _dir) = start(Some(stored));
        disconnect(&bridge, 1);
        assert_eq!(asked(&signer), 0, "{}", bridge.log());
        assert!(warned(&bridge, "the old default, which is public"), "{}", bridge.log());
        // A manager asks for this every few seconds, so it adds nothing to the log.
        let logged = bridge.log();
        assert_eq!(status(&bridge), ("none".into(), false));
        assert_eq!(bridge.log(), logged);

        assert_eq!(set_passphrase(&bridge, None, "a passphrase"), (200, json!({"ok": true})));
        disconnect(&bridge, 2);
        assert_eq!(asked(&signer), 1);
        assert_eq!(status(&bridge), ("set".into(), true), "{}", bridge.log());
    }
}

#[test]
fn a_board_is_not_asked_if_the_passphrase_cannot_be_read() {
    let sealed_with_another_token = json!({"nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA=="});
    let (signer, bridge, _dir) = start(Some(&sealed_with_another_token.to_string()));
    disconnect(&bridge, 1);
    assert_eq!(asked(&signer), 0, "{}", bridge.log());
    assert!(warned(&bridge, "wrong api token or corrupted passphrase file"), "{}", bridge.log());
    assert_eq!(status(&bridge), ("unreadable".into(), false));
}

#[test]
fn a_backup_opens_with_the_passphrase_set_while_the_board_was_asking() {
    let (signer, bridge, _dir) = start(None);
    assert_eq!(set_passphrase(&bridge, None, "the first one").0, 200);
    signer.board().hold = Duration::from_secs(2);
    assert_eq!(bridge.api("DELETE", "/api/slots/0/1").0, 200);
    wait_for(&bridge, "the board to be asked", |_| asked(&signer) == 1);
    assert_eq!(set_passphrase(&bridge, Some("the first one"), "the second one"), (200, json!({"ok": true})));
    assert_eq!(status(&bridge), ("set".into(), false), "the board was still asking");
    wait_for(&bridge, "the backup", |b| b.log().contains("Auto-snapshot: backup saved"));
    // It opens the backup to seal it again.
    assert_eq!(set_passphrase(&bridge, Some("the second one"), "the third one"), (200, json!({"ok": true})));
}
