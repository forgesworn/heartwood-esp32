// heartwoodd/tests/support/bridge.rs
//
// The real daemon, on the end of a simulated signer's cable.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use heartwood_common::hex::hex_encode;
use serde_json::Value;

use crate::signer::{Release, Signer, SECRET, STARTING};

const TOKEN: &str = "a token for tests";

pub struct Bridge {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Bridge {
    pub fn start(signer: &Signer, data_dir: &Path, pin: &str, more: &[&str]) -> Self {
        Self::start_with(signer, data_dir, pin, more, true)
    }

    pub fn start_with(signer: &Signer, data_dir: &Path, pin: &str, more: &[&str], bunker: bool) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_heartwoodd"));
        command
            .args(["--mode", "hard", "--relays", "ws://127.0.0.1:9", "--api-port", "0"])
            .arg("--port")
            .arg(&signer.path)
            .arg("--data-dir")
            .arg(data_dir)
            .args(more)
            .env("HEARTWOOD_BRIDGE_SECRET", hex_encode(&SECRET))
            .env("HEARTWOOD_API_TOKEN", TOKEN)
            .env("HEARTWOOD_PIN", pin)
            .env_remove("HEARTWOOD_BUNKER_SECRET");
        if bunker {
            command.env("HEARTWOOD_BUNKER_SECRET", "07".repeat(32));
        }
        // An old signer refuses a session while it is locked, and the daemon exits
        // over that. It can also run without one, which is what is wanted here.
        if signer.board().release != Release::Today {
            command.env_remove("HEARTWOOD_BRIDGE_SECRET");
        }
        Self::run(command)
    }

    /// With no board, and `token` for its API.
    pub fn software(data_dir: &Path, token: &str) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_heartwoodd"));
        command
            .args(["--mode", "soft", "--relays", "ws://127.0.0.1:9", "--api-port", "0"])
            .arg("--data-dir")
            .arg(data_dir)
            .env("HEARTWOOD_API_TOKEN", token)
            .env_remove("HEARTWOOD_BUNKER_SECRET");
        Self::run(command)
    }

    fn run(mut command: Command) -> Self {
        command.env("RUST_LOG", "heartwoodd=info").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
        let mut child = {
            let _starting = STARTING.lock().unwrap_or_else(|p| p.into_inner());
            command.spawn().expect("start heartwoodd")
        };
        let log = Arc::new(Mutex::new(String::new()));
        let (lines, kept) = (BufReader::new(child.stderr.take().unwrap()).lines(), Arc::clone(&log));
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                kept.lock().unwrap().push_str(&(line + "\n"));
            }
        });
        Self { child, log }
    }

    pub fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// Whether it got as far as serving its API, or its exit code if it gave up.
    pub fn outcome(&mut self) -> Result<(), i32> {
        let give_up = Instant::now() + Duration::from_secs(45);
        loop {
            if self.log().contains("Spawning management API") {
                return Ok(());
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                return Err(status.code().unwrap_or(-1));
            }
            assert!(Instant::now() < give_up, "neither serving nor finished:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Where its API listens, once it does.
    pub fn address(&self) -> String {
        let give_up = Instant::now() + Duration::from_secs(45);
        loop {
            if let Some(at) = self.log().split("listening on http://").nth(1) {
                return at.lines().next().unwrap().trim().to_string();
            }
            assert!(Instant::now() < give_up, "its API is not up:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Ask its API. The status, and the answer.
    pub fn api(&self, method: &str, path: &str) -> (u16, Value) {
        self.send(method, path, "")
    }

    /// As `api`, with a JSON body.
    pub fn send(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        let address = self.address();
        let mut line = TcpStream::connect(&address).unwrap();
        let ask = format!(
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        line.write_all(ask.as_bytes()).unwrap();
        let mut reply = String::new();
        line.read_to_string(&mut reply).unwrap();
        let (head, body) = reply.split_once("\r\n\r\n").expect("no answer from the API");
        (head[9..12].parse().unwrap(), serde_json::from_str(body).unwrap_or(Value::Null))
    }

    pub fn serves(mut self) {
        let outcome = self.outcome();
        assert_eq!(outcome, Ok(()), "it gave up:\n{}", self.log());
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
