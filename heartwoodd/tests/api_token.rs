// heartwoodd/tests/api_token.rs
//
// Who the real daemon answers when its API token was left blank.

#[path = "support/bridge.rs"]
mod bridge;
#[path = "support/signer.rs"]
mod signer;

use std::io::{Read, Write};
use std::net::TcpStream;

use bridge::Bridge;

/// The status it answers a GET with. The log is a socket that stays open, so
/// nothing after that is read.
fn get(bridge: &Bridge, path: &str, headers: &str) -> u16 {
    let mut line = TcpStream::connect(bridge.address()).unwrap();
    write!(line, "GET {path} HTTP/1.1\r\nHost: bridge\r\n{headers}\r\n").unwrap();
    let mut status = [0; 12];
    line.read_exact(&mut status).unwrap();
    std::str::from_utf8(&status[9..]).unwrap().parse().unwrap()
}

#[test]
fn a_blank_token_counts_as_none() {
    const SOCKET: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    for blank in ["", " "] {
        let dir = tempfile::tempdir().unwrap();
        let bridge = Bridge::software(dir.path(), blank);
        assert_eq!(get(&bridge, "/api/approvals", ""), 401, "{blank:?}: no token");
        assert_eq!(get(&bridge, "/api/approvals", "Authorization: Bearer \r\n"), 401, "{blank:?}: a blank one");
        assert_eq!(get(&bridge, "/api/logs", SOCKET), 401, "{blank:?}: the log, no token");
        assert_eq!(get(&bridge, "/api/logs?token=%20", SOCKET), 401, "{blank:?}: the log, a blank one");
        assert!(bridge.log().contains("is blank, so it counts as none"), "{}", bridge.log());

        let made = std::fs::read_to_string(dir.path().join("api-token")).unwrap();
        assert_eq!(get(&bridge, "/api/approvals", &format!("Authorization: Bearer {made}\r\n")), 200);
        assert_eq!(get(&bridge, &format!("/api/logs?token={made}"), SOCKET), 101);
    }
}
