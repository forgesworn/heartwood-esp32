// heartwoodd/tests/reconnect.rs
//
// The real daemon and its API, left running while the signer goes away. What can be
// arranged only from inside is in `src/backend/serial/reconnect.rs`.

#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/signer.rs"]
mod signer;

use std::time::{Duration, Instant};

use bridge::Bridge;
use serde_json::{json, Value};
use signer::{Board, Signer};

fn start(signer: &Signer) -> (Bridge, tempfile::TempDir) {
    start_with(signer, "")
}

fn start_with(signer: &Signer, pin: &str) -> (Bridge, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut bridge = Bridge::start(signer, dir.path(), pin, &[]);
    assert_eq!(bridge.outcome(), Ok(()), "{}", bridge.log());
    wait_for(&bridge, "its API", |b| b.log().contains("listening on http://"));
    (bridge, dir)
}

fn wait_for(bridge: &Bridge, what: &str, done: impl Fn(&Bridge) -> bool) {
    let give_up = Instant::now() + Duration::from_secs(30);
    while !done(bridge) {
        assert!(Instant::now() < give_up, "still waiting for {what}:\n{}", bridge.log());
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn status(bridge: &Bridge) -> (u16, Value) {
    bridge.api("GET", "/api/status")
}

#[test]
fn a_signer_can_be_unplugged_and_put_back() {
    let mut signer = Signer::plug_in(Board::open());
    let (bridge, _dir) = start(&signer);
    let (code, before) = status(&bridge);
    assert_eq!((code, &before["signer"]), (200, &json!({"board": "heltec-v4", "version": "0.18.0"})));

    signer.unplug();
    wait_for(&bridge, "the signer to be missed", |b| status(b).0 == 503);
    assert_eq!(status(&bridge).1["reconnecting"], true);

    signer.board().info = Some(("heltec-v4", "0.19.0"));
    signer.plug_back();
    wait_for(&bridge, "the signer to be back", |b| status(b).0 == 200);
    let (_, after) = status(&bridge);
    assert_eq!(after["signer"]["version"], "0.19.0");
    assert_eq!(after["masters"], before["masters"]);
    // The signer takes this only in an open session.
    assert_eq!(bridge.api("DELETE", "/api/slots/0/1"), (200, json!({"ok": true})));
    assert_eq!(signer.board().apps, [2]);
}

#[test]
fn a_locked_signer_is_unlocked_when_it_comes_back() {
    let mut signer = Signer::plug_in(Board::locked_with("4719"));
    let (bridge, _dir) = start_with(&signer, "4719");
    signer.unplug();
    wait_for(&bridge, "the signer to be missed", |b| status(b).0 == 503);
    signer.plug_back();
    wait_for(&bridge, "the signer to be back", |b| status(b).0 == 200);
    assert_eq!(status(&bridge).1["masters"][0]["locked"], false);
    assert_eq!(bridge.api("DELETE", "/api/slots/0/1"), (200, json!({"ok": true})));
    assert_eq!(signer.board().pins, ["4719", "4719"]);
}

#[test]
fn a_pin_that_gets_no_answer_goes_out_twice_however_often_the_power_goes() {
    let mut signer = Signer::plug_in(Board { locked: false, ..Board::locked_with("4719") });
    let (bridge, _dir) = start_with(&signer, "4719");
    // Never done checking it before the next power cut.
    signer.board().check = Duration::from_secs(600);
    for sent in [1, 2] {
        signer.unplug();
        signer.plug_back();
        wait_for(&bridge, "the PIN to go out", |_| signer.board().pins.len() == sent);
    }
    for _ in 0..3 {
        signer.unplug();
        wait_for(&bridge, "the signer to be missed", |b| status(b).0 == 503);
        signer.plug_back();
        // Locked, and not kept from being managed.
        wait_for(&bridge, "the signer to be back", |b| status(b).0 == 200);
        assert_eq!(status(&bridge).1["masters"][0]["locked"], true);
    }
    let board = signer.board();
    assert_eq!((board.pins.len(), board.count, board.erased), (2, 2, false), "{}", bridge.log());
}

#[test]
fn the_api_does_not_wait_for_a_signer_that_does_not_answer() {
    let signer = Signer::plug_in(Board::open());
    let (bridge, _dir) = start(&signer);
    signer.board().busy_until = Some(Instant::now() + Duration::from_secs(18));
    // Whoever asks first waits for its answer, and finds out.
    wait_for(&bridge, "the signer to be missed", |b| status(b).0 == 503);
    // heartwoodd now has a question out for five seconds at a time.
    for _ in 0..30 {
        let asked = Instant::now();
        assert_eq!(status(&bridge).0, 503);
        assert!(asked.elapsed() < Duration::from_secs(1), "{}", bridge.log());
        std::thread::sleep(Duration::from_millis(100));
    }
    wait_for(&bridge, "the signer to be back", |b| status(b).0 == 200);
    assert_eq!(bridge.api("DELETE", "/api/slots/0/1"), (200, json!({"ok": true})));
}

#[test]
fn a_signer_that_restarts_behind_a_port_that_stays_up_is_noticed() {
    let signer = Signer::plug_in(Board::open());
    let (bridge, _dir) = start(&signer);
    signer.power_cut();
    assert_eq!(bridge.api("DELETE", "/api/slots/0/1"), (422, json!({"error": "bridge auth required"})));
    wait_for(&bridge, "the session to be opened again", |b| b.api("DELETE", "/api/slots/0/1").0 == 200);
    assert_eq!(status(&bridge).0, 200);
}
