// heartwoodd/src/backend/serial.rs
//
// Hard mode: ESP32 serial backend implementing SigningBackend.
//
// Wraps the raw serial port and translates each trait method into the
// appropriate frame exchange defined in heartwood-common/src/types.rs.
// All blocking serial I/O runs synchronously -- callers are expected to
// wrap calls in tokio::task::spawn_blocking if they run from async context.
//
// There is intentional duplication of serial helper code that also lives in
// main.rs / api.rs. That duplication is temporary and will be resolved when
// those files are refactored (Tasks 7-9) to go through this backend.

mod reconnect;

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;
use serde_json::Value;

use heartwood_common::frame;
use heartwood_common::types::*;

use crate::serial::RawSerial;
use super::{BackendError, SignerInfo, SigningBackend, Tier};

pub use reconnect::Access;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const OTA_CHUNK_SIZE: usize = 4096;

/// Number of retries when trying to acquire the serial mutex.
const LOCK_RETRIES: usize = 10;
/// Pause between retries.
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Least time between two identity-list reads made only to catch keys the
/// board may have added while answering NIP-46 (`refresh_signing_pubkeys`).
const KEY_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Timeout for background identity-list refreshes. Matches the signing path
/// so a board dialling a relay or holding a 30 s card never poisons the session.
const REFRESH_TIMEOUT_SECS: u64 = 60;

/// Whether to read the identity list again: something since the last read
/// may have added a key, and the last such read is at least
/// [`KEY_REFRESH_INTERVAL`] old.
fn key_refresh_due(may_have_changed: bool, last: Option<Instant>, now: Instant) -> bool {
    may_have_changed && last.is_none_or(|at| now.saturating_duration_since(at) >= KEY_REFRESH_INTERVAL)
}

// ---------------------------------------------------------------------------
// SerialBackend
// ---------------------------------------------------------------------------

/// Hard-mode signing backend. Owns the shared serial port handle and a
/// broadcast sender for forwarding device log lines to the Sapwood log panel.
pub struct SerialBackend {
    serial: Arc<Mutex<RawSerial>>,
    log_tx: broadcast::Sender<String>,
    /// No request may be sent until the signer is back in step (`reconnect`).
    session_lost: AtomicBool,
    /// How to get it back. `None` without a bridge secret.
    access: Option<Access>,
    progress: Mutex<reconnect::Progress>,
    /// It was lost because the signer restarts for what it was asked to do.
    restarting: AtomicBool,
    /// The signer on the cable refuses the bridge secret.
    refused: AtomicBool,
    /// The signer may have dropped the bridge session, though its answers are
    /// still in step.
    in_doubt: AtomicBool,
    /// Whether an identity was locked at the last read of the list.
    locked: AtomicBool,
    /// It has locked since, which it does only by restarting, and nothing has been
    /// done about it yet.
    locked_again: AtomicBool,
    /// Which board it is, once it has said.
    signer: Mutex<Option<SignerInfo>>,
    /// Every key PROVISION_LIST named at its last read (`list_masters`,
    /// which startup, the identity routes, `create_master` and the import
    /// route call, or the read after a restore): a restore whose personas
    /// are all here added none, and the relay loop subscribes to any it does
    /// not know (`signing_pubkeys`).
    listed: Mutex<Vec<[u8; 32]>>,
    /// Set when the board answered a NIP-46 request, which may have derived
    /// a persona (`heartwood_derive_persona` and kin are encrypted end to
    /// end, so the bridge cannot tell which request did).
    keys_may_have_changed: AtomicBool,
    /// When `refresh_signing_pubkeys` last read the list.
    last_key_refresh: Mutex<Option<Instant>>,
}

impl SerialBackend {
    /// Construct a new SerialBackend.
    pub fn new(
        serial: Arc<Mutex<RawSerial>>,
        log_tx: broadcast::Sender<String>,
        access: Option<Access>,
    ) -> Self {
        Self {
            serial,
            log_tx,
            session_lost: AtomicBool::new(false),
            access,
            progress: Mutex::new(reconnect::Progress::new()),
            restarting: AtomicBool::new(false),
            refused: AtomicBool::new(false),
            in_doubt: AtomicBool::new(false),
            locked: AtomicBool::new(false),
            locked_again: AtomicBool::new(false),
            signer: Mutex::new(None),
            listed: Mutex::new(Vec::new()),
            keys_may_have_changed: AtomicBool::new(false),
            last_key_refresh: Mutex::new(None),
        }
    }

    /// Access the log broadcast sender.
    pub fn log_tx(&self) -> &broadcast::Sender<String> {
        &self.log_tx
    }

    /// Ask the signer which board it is, and for its identities. For start-up,
    /// where everything there is to unlock it with has just been tried.
    pub fn identify(&self) -> Result<Vec<Value>, BackendError> {
        let mut port = self.acquire()?;
        let masters = self.meet(&mut port)?;
        self.locked_again.store(false, Ordering::Release);
        Ok(masters)
    }

    // -- Private helpers -----------------------------------------------------

    fn list_masters_on_port(
        &self,
        port: &mut RawSerial,
        timeout_secs: u64,
    ) -> Result<Vec<Value>, BackendError> {
        let frame_bytes = frame::build_frame(FRAME_TYPE_PROVISION_LIST, &[])
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let resp = self.send_and_receive(
            port,
            &frame_bytes,
            &[FRAME_TYPE_PROVISION_LIST_RESPONSE],
            timeout_secs,
        )?;

        self.take_list(&resp.payload)
    }

    /// The keys read after a restore. If they could not be, the relay loop reads
    /// them once the signer answers (`refresh_signing_pubkeys`).
    fn take_restored_keys(&self, read: Result<Vec<[u8; 32]>, BackendError>) {
        match read {
            Ok(keys) => *self.listed.lock().unwrap_or_else(|p| p.into_inner()) = keys,
            Err(e) => {
                self.keys_may_have_changed.store(true, Ordering::Relaxed);
                log::warn!("identity list not read after the restore: {e}. It will be read again");
            }
        }
    }

    /// The rows of an identity list, noting its keys and whether they are locked.
    fn take_list(&self, payload: &[u8]) -> Result<Vec<Value>, BackendError> {
        let json: Value = serde_json::from_slice(payload)
            .map_err(|e| BackendError::Internal(format!("JSON parse failed: {e:?}")))?;
        let Value::Array(arr) = json else {
            return Err(BackendError::Internal("provision list was not a JSON array".into()));
        };
        *self.listed.lock().unwrap_or_else(|p| p.into_inner()) =
            super::backup_stream::listed_keys(&arr);
        // The same rows as `pin::unlock` goes by.
        let locked = arr
            .iter()
            .any(|r| !crate::is_persona_row(r) && r.get("locked").and_then(Value::as_bool) == Some(true));
        match (self.locked.swap(locked, Ordering::AcqRel), locked) {
            // The firmware starts a new session when it unlocks.
            (true, false) => self.in_doubt.store(true, Ordering::Release),
            (false, true) => self.locked_again.store(true, Ordering::Release),
            _ => {}
        }
        Ok(arr)
    }

    /// Ask which board this is, and for its identities. Firmware that does not know
    /// the first question refuses it with a bare NACK, which would pass for the
    /// answer to a later request. Asked together, the list is the last to come,
    /// unless an earlier one is still due. Only a bridge session, just opened, rules
    /// that out, so without one the first question is left out.
    fn meet(&self, port: &mut RawSerial) -> Result<Vec<Value>, BackendError> {
        if self.access.is_some() {
            self.send(port, FRAME_TYPE_FIRMWARE_INFO, &[])?;
        }
        self.send(port, FRAME_TYPE_PROVISION_LIST, &[])?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut signer = None;
        loop {
            let resp = self.receive(
                port,
                &[FRAME_TYPE_FIRMWARE_INFO_RESPONSE, FRAME_TYPE_NACK, FRAME_TYPE_PROVISION_LIST_RESPONSE],
                deadline,
            )?;
            match resp.frame_type {
                FRAME_TYPE_FIRMWARE_INFO_RESPONSE => {
                    signer = serde_json::from_slice::<SignerInfo>(&resp.payload).ok();
                }
                FRAME_TYPE_PROVISION_LIST_RESPONSE => {
                    let mut known = self.signer.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(s) = signer.as_ref().filter(|s| known.as_ref() != Some(*s)) {
                        log::info!("The signer is a {} on firmware {}", s.board, s.version);
                    }
                    *known = signer;
                    drop(known);
                    return self.take_list(&resp.payload);
                }
                _ => {}
            }
        }
    }

    /// Why a request is turned away while the session is lost.
    fn lost(&self) -> BackendError {
        if self.access.is_none() {
            BackendError::DeviceSessionLost
        } else if self.refused.load(Ordering::Acquire) {
            BackendError::DeviceRefusesBridge
        } else {
            BackendError::DeviceReconnecting
        }
    }

    /// Attempt to acquire the serial mutex, retrying up to LOCK_RETRIES times
    /// with LOCK_RETRY_DELAY between attempts. Returns DeviceBusy if the lock
    /// cannot be obtained after all retries.
    fn acquire(&self) -> Result<MutexGuard<'_, RawSerial>, BackendError> {
        if self.session_lost.load(Ordering::Acquire) {
            return Err(self.lost());
        }
        for _ in 0..LOCK_RETRIES {
            if let Ok(guard) = self.serial.try_lock() {
                // A request that held the mutex may have timed out after our
                // first check. Recheck only once we own the port, before any
                // later request can write to the ambiguous stream.
                if self.session_lost.load(Ordering::Acquire) {
                    drop(guard);
                    return Err(self.lost());
                }
                return Ok(guard);
            }
            std::thread::sleep(LOCK_RETRY_DELAY);
        }
        Err(BackendError::DeviceBusy)
    }

    /// Non-blocking single attempt to acquire the serial mutex for background
    /// housekeeping so normal NIP-46 requests never contend with refreshes.
    fn try_acquire_once(&self) -> Result<MutexGuard<'_, RawSerial>, BackendError> {
        if self.session_lost.load(Ordering::Acquire) {
            return Err(self.lost());
        }
        let guard = self.serial.try_lock().map_err(|_| BackendError::DeviceBusy)?;
        if self.session_lost.load(Ordering::Acquire) {
            drop(guard);
            return Err(self.lost());
        }
        Ok(guard)
    }

    /// A timed-out exchange cannot be correlated with a response that arrives
    /// later because Heartwood frames carry no request ID and many management
    /// operations share ACK/NACK response types. The request that discovered
    /// the timeout reports DeviceTimeout; every later request fails before it
    /// writes until the signer is back in step (`reconnect`).
    fn poison_on_timeout(&self) -> BackendError {
        self.lose_session("The signer did not answer in time");
        BackendError::DeviceTimeout
    }

    /// The port failed under a request, and has to be opened again.
    fn port_failed(&self, what: String) -> BackendError {
        self.lose_session(&what);
        BackendError::Internal(what)
    }

    fn lose_session(&self, why: &str) {
        if self.session_lost.swap(true, Ordering::AcqRel) {
            return;
        }
        if self.access.is_some() {
            log::error!("{why}. Requests are refused until it is back");
        } else {
            log::error!("{why}. Without HEARTWOOD_BRIDGE_SECRET, heartwoodd must be restarted to reconnect");
        }
    }

    /// The signer has done what it was asked to, and restarts for it. Call this
    /// with the port held, so that nothing is sent to it first.
    fn expect_restart(&self) {
        if self.access.is_some() {
            log::info!("The signer is restarting");
            self.restarting.store(true, Ordering::Release);
            self.session_lost.store(true, Ordering::Release);
        }
    }

    fn send(&self, port: &mut RawSerial, frame_type: u8, payload: &[u8]) -> Result<(), BackendError> {
        let frame_bytes = frame::build_frame(frame_type, payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;
        self.write(port, &frame_bytes)
    }

    fn write(&self, port: &mut RawSerial, frame_bytes: &[u8]) -> Result<(), BackendError> {
        port.write_frame_paced(frame_bytes)
            .map_err(|e| self.port_failed(format!("serial write failed: {e}")))
    }

    /// Send a frame and wait for a response whose type is one of `expected_types`.
    ///
    /// Non-frame bytes (device log output interleaved on the USB-CDC port) are
    /// forwarded line-by-line to `self.log_tx` so they reach the Sapwood log panel
    /// even during long frame exchanges.
    ///
    /// Management operations (list_slots, create_slot, etc.) use this helper.
    /// For NIP-46 signing operations use `read_any_response` instead, which
    /// accepts a wider set of response types.
    fn send_and_receive(
        &self,
        port: &mut RawSerial,
        frame_bytes: &[u8],
        expected_types: &[u8],
        timeout_secs: u64,
    ) -> Result<frame::Frame, BackendError> {
        self.write(port, frame_bytes)?;
        self.receive(port, expected_types, Instant::now() + Duration::from_secs(timeout_secs))
    }

    /// The reading half of `send_and_receive`.
    fn receive(
        &self,
        port: &mut RawSerial,
        expected_types: &[u8],
        deadline: Instant,
    ) -> Result<frame::Frame, BackendError> {
        loop {
            if Instant::now() > deadline {
                return Err(self.poison_on_timeout());
            }

            let mut byte = [0u8; 1];
            match port.file.read(&mut byte) {
                Ok(1) => {
                    if byte[0] != 0x48 { continue; }
                    match port.file.read(&mut byte) {
                        Ok(1) if byte[0] == 0x57 => {}
                        _ => continue,
                    }
                    // Got magic -- read header (type + length_u16_be).
                    let mut header = [0u8; 3];
                    self.read_exact_deadline(port, &mut header, deadline)?;
                    let resp_type = header[0];
                    let length = u16::from_be_bytes([header[1], header[2]]) as usize;
                    if length > MAX_PAYLOAD_SIZE {
                        continue;
                    }
                    let mut body = vec![0u8; length + 4]; // payload + CRC32
                    self.read_exact_deadline(port, &mut body, deadline)?;

                    // Reassemble into a complete frame buffer for parse_frame.
                    let mut buf = Vec::with_capacity(5 + length + 4);
                    buf.extend_from_slice(&[0x48, 0x57]);
                    buf.push(resp_type);
                    buf.extend_from_slice(&header[1..3]);
                    buf.extend_from_slice(&body);

                    match frame::parse_frame(&buf) {
                        Ok(f) => {
                            if f.frame_type == FRAME_TYPE_NACK
                                && f.payload == heartwood_common::backup::BACKUP_NACK_AUTH
                            {
                                self.in_doubt.store(true, Ordering::Release);
                            }
                            if expected_types.contains(&f.frame_type) {
                                return Ok(f);
                            }
                            if f.frame_type == FRAME_TYPE_NACK {
                                return Err(nack_error(&f.payload));
                            }
                            // Unexpected frame type -- keep hunting.
                        }
                        Err(_) => continue,
                    }
                }
                Ok(_) if port.is_gone() => return Err(self.port_failed("serial read error: the port has gone".into())),
                Ok(_) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(self.port_failed(format!("serial read error: {e}"))),
            }
        }
    }

    /// Read exactly `buf.len()` bytes from `port`, respecting `deadline`.
    fn read_exact_deadline(
        &self,
        port: &mut RawSerial,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<(), BackendError> {
        let mut pos = 0;
        while pos < buf.len() {
            if Instant::now() > deadline {
                return Err(self.poison_on_timeout());
            }
            match port.read(&mut buf[pos..]) {
                Ok(n) if n > 0 => pos += n,
                Ok(_) if port.is_gone() => return Err(self.port_failed("serial read failed: the port has gone".into())),
                Ok(_) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(self.port_failed(format!("serial read failed: {e}"))),
            }
        }
        Ok(())
    }

    /// Read a response frame from the ESP32, accepting any of the NIP-46 response
    /// types (NIP46_RESPONSE, ENCRYPTED_RESPONSE, PROVISION_LIST_RESPONSE,
    /// SIGN_ENVELOPE_RESPONSE).
    ///
    /// Non-frame bytes (device log output) are forwarded line-by-line to
    /// `self.log_tx`. This is the only way device logs reach Sapwood during a
    /// long-running frame exchange (e.g. waiting for a button press) because the
    /// background log_poller task cannot access the serial mutex while it is held
    /// here.
    ///
    /// A timeout poisons this SerialBackend before it returns. No later request
    /// may reuse the stream: although encrypted responses are bound to their
    /// original client, management operations share generic ACK/NACK frames and
    /// a stale one could otherwise approve the wrong operation.
    ///
    /// Returns the payload as a UTF-8 string (raw JSON or NIP-44 ciphertext).
    fn read_any_response(
        &self,
        port: &mut RawSerial,
    ) -> Result<String, BackendError> {
        let deadline = Instant::now() + Duration::from_secs(60);
        let log_tx = &self.log_tx;
        let mut log_line_buf: Vec<u8> = Vec::with_capacity(256);

        let flush_log_line = |buf: &mut Vec<u8>| {
            if buf.is_empty() { return; }
            if let Ok(s) = std::str::from_utf8(buf) {
                let trimmed = s.trim_end_matches(|c: char| c == '\r' || c == '\n');
                if !trimmed.is_empty() {
                    let _ = log_tx.send(trimmed.to_string());
                }
            }
            buf.clear();
        };

        loop {
            if Instant::now() > deadline {
                flush_log_line(&mut log_line_buf);
                return Err(self.poison_on_timeout());
            }

            let mut byte = [0u8; 1];
            match port.read(&mut byte) {
                Ok(1) => {
                    if byte[0] != 0x48 {
                        // Accumulate for line-based log forwarding.
                        log_line_buf.push(byte[0]);
                        if byte[0] == b'\n' || log_line_buf.len() > 512 {
                            flush_log_line(&mut log_line_buf);
                        }
                        continue;
                    }
                    match port.read(&mut byte) {
                        Ok(1) if byte[0] == 0x57 => {}
                        _ => {
                            // 0x48 not followed by 0x57 -- treat as log noise.
                            log_line_buf.push(0x48);
                            log_line_buf.push(byte[0]);
                            continue;
                        }
                    }
                    // Found a real frame boundary -- flush any partial log line.
                    flush_log_line(&mut log_line_buf);

                    let mut header = [0u8; 3];
                    self.read_exact_deadline(port, &mut header, deadline)?;
                    let resp_type = header[0];
                    let length = u16::from_be_bytes([header[1], header[2]]) as usize;
                    let mut body = vec![0u8; length + 4];
                    self.read_exact_deadline(port, &mut body, deadline)?;

                    let mut buf = Vec::with_capacity(5 + length + 4);
                    buf.extend_from_slice(&MAGIC_BYTES);
                    buf.push(resp_type);
                    buf.extend_from_slice(&header[1..3]);
                    buf.extend_from_slice(&body);

                    match frame::parse_frame(&buf) {
                        Ok(f) => {
                            match f.frame_type {
                                FRAME_TYPE_NIP46_RESPONSE
                                | FRAME_TYPE_PROVISION_LIST_RESPONSE
                                | FRAME_TYPE_SIGN_ENVELOPE_RESPONSE => {
                                    return String::from_utf8(f.payload)
                                        .map_err(|e| BackendError::Internal(
                                            format!("invalid UTF-8 in response: {e}")
                                        ));
                                }
                                FRAME_TYPE_ENCRYPTED_RESPONSE => {
                                    // Payload layout: [client_pubkey_32][ciphertext_b64_ascii...]
                                    // The pubkey prefix is raw bytes -- strip it and return
                                    // only the base64 ciphertext that the relay loop needs.
                                    if f.payload.len() < 32 {
                                        return Err(BackendError::Internal(
                                            "encrypted response too short".into()
                                        ));
                                    }
                                    return String::from_utf8(f.payload[32..].to_vec())
                                        .map_err(|e| BackendError::Internal(
                                            format!("invalid UTF-8 in encrypted response: {e}")
                                        ));
                                }
                                FRAME_TYPE_NACK => {
                                    let reason = String::from_utf8_lossy(&f.payload).trim().to_string();
                                    return if reason.is_empty() {
                                        // Also what a signer says that has dropped
                                        // the bridge session.
                                        self.in_doubt.store(true, Ordering::Release);
                                        Err(BackendError::Denied)
                                    } else {
                                        Err(BackendError::Internal(format!(
                                            "device rejected encrypted request: {reason}"
                                        )))
                                    };
                                }
                                _ => {
                                    // Unknown frame type -- keep hunting.
                                }
                            }
                        }
                        Err(_) => continue,
                    }
                }
                Ok(_) if port.is_gone() => return Err(self.port_failed("serial read error: the port has gone".into())),
                Ok(_) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(self.port_failed(format!("serial read error: {e}"))),
            }
        }
    }

    /// Send a VAULT_SET frame and wait for ACK/NACK.
    ///
    /// `payload` is the 32-byte vault key (enable) or empty (disable). The
    /// device holds a 30-second physical-approval window, hence the generous
    /// timeout. A NACK carrying a text reason ("bridge auth required", ...)
    /// surfaces as Internal so the API can return it verbatim; a bare NACK
    /// means the button was not pressed (or the device refused) and maps to
    /// UserCancelled.
    fn vault_set(&self, payload: &[u8]) -> Result<(), BackendError> {
        let frame_bytes = frame::build_frame(FRAME_TYPE_VAULT_SET, payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        let resp = self.send_and_receive(
            &mut port,
            &frame_bytes,
            &[FRAME_TYPE_ACK, FRAME_TYPE_NACK],
            60,
        )?;

        if resp.frame_type == FRAME_TYPE_NACK {
            let reason = String::from_utf8_lossy(&resp.payload).trim().to_string();
            return if reason.is_empty() {
                Err(BackendError::UserCancelled)
            } else {
                Err(BackendError::Internal(format!("device rejected vault operation: {reason}")))
            };
        }
        Ok(())
    }
}

/// The firmware's NACK when the owner says no to a provision, derive or
/// network-config card (`provision.rs`, `net_config_store.rs`).
const NACK_DENIED: &str = "denied";

/// What an unexpected NACK means to the caller. The owner saying no on the
/// board is kept apart from the board refusing, so a host can tell them
/// apart: `denied` is [`BackendError::Denied`] (403, as a declined slot
/// update always was), a declined backup export
/// ([`heartwood_common::backup::BACKUP_NACK_DECLINED`]) is
/// [`BackendError::UserCancelled`] (409, as a declined import always was).
/// Any other worded NACK is the board refusing (`slot list too large`,
/// `backup too large for one frame`, `bad slot list cursor`, `slots full`,
/// ...), passed on verbatim as [`BackendError::Refused`]; a bare one keeps
/// the old generic error. The reason is the device's own ASCII text;
/// anything else in the payload is replaced, never passed on as bytes.
pub(super) fn nack_error(payload: &[u8]) -> BackendError {
    let reason = String::from_utf8_lossy(payload).trim().to_string();
    if reason.is_empty() {
        BackendError::Internal("ESP32 sent NACK".into())
    } else if reason == NACK_DENIED {
        BackendError::Denied
    } else if reason.as_bytes() == heartwood_common::backup::BACKUP_NACK_DECLINED {
        BackendError::UserCancelled
    } else {
        BackendError::Refused(reason)
    }
}

/// One answer to a paged CONNSLOT_LIST request for the page at `from`:
/// appends its slots and returns the next page's `from`, `None` at the end.
/// A bare array is an older firmware's whole list, the only answer it
/// gives, so it is accepted only for the first request. `next` must move
/// forwards and stay under the cap, so a confused board cannot loop the walk.
fn take_slot_page(payload: &[u8], from: u8, slots: &mut Vec<Value>) -> Result<Option<u8>, BackendError> {
    let bad = |why: &str| BackendError::Internal(format!("slot list page: {why}"));
    let reply: Value = serde_json::from_slice(payload).map_err(|e| bad(&format!("JSON parse failed: {e}")))?;
    match reply {
        Value::Array(whole) if from == 0 && slots.is_empty() => {
            *slots = whole;
            Ok(None)
        }
        Value::Object(mut page) => {
            let Some(Value::Array(clients)) = page.remove("clients") else {
                return Err(bad("no clients"));
            };
            slots.extend(clients);
            match page.get("next") {
                Some(Value::Null) => Ok(None),
                Some(next) => match next.as_u64() {
                    Some(n) if n > u64::from(from) && n < u64::from(heartwood_common::policy::MAX_CONNECT_SLOTS) => {
                        Ok(Some(n as u8))
                    }
                    _ => Err(bad("next does not move forwards")),
                },
                None => Err(bad("no next")),
            }
        }
        _ => Err(bad("unexpected shape")),
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;

    #[test]
    fn the_key_list_is_read_only_after_a_possible_change_and_not_too_often() {
        let now = Instant::now();
        // Nothing answered since the last read: never.
        assert!(!key_refresh_due(false, None, now));
        assert!(!key_refresh_due(false, now.checked_sub(KEY_REFRESH_INTERVAL * 2), now));
        // Something answered: at once the first time, then not before the interval.
        assert!(key_refresh_due(true, None, now));
        assert!(!key_refresh_due(true, now.checked_sub(KEY_REFRESH_INTERVAL / 2), now));
        assert!(key_refresh_due(true, now.checked_sub(KEY_REFRESH_INTERVAL), now));
    }

    #[test]
    fn signing_pubkeys_is_the_last_list_read() {
        let file = std::fs::File::open("/dev/null").expect("open test file");
        let serial = Arc::new(Mutex::new(RawSerial { file }));
        let (log_tx, _) = broadcast::channel(1);
        let backend = SerialBackend::new(serial, log_tx, None);
        assert!(backend.signing_pubkeys().is_empty());
        *backend.listed.lock().unwrap() = vec![[1u8; 32], [2u8; 32]];
        assert_eq!(backend.signing_pubkeys(), vec![[1u8; 32], [2u8; 32]]);
        // Nothing answered yet: no read is attempted.
        backend.refresh_signing_pubkeys();
        assert!(backend.last_key_refresh.lock().unwrap().is_none());
    }

    #[test]
    fn refresh_signing_pubkeys_skips_when_serial_port_is_busy() {
        let file = std::fs::File::open("/dev/null").expect("open test file");
        let serial = Arc::new(Mutex::new(RawSerial { file }));
        let (log_tx, _) = broadcast::channel(1);
        let backend = SerialBackend::new(Arc::clone(&serial), log_tx, None);
        backend.keys_may_have_changed.store(true, Ordering::Relaxed);

        let _held = serial.lock().unwrap();
        backend.refresh_signing_pubkeys();

        assert!(!backend.session_lost.load(Ordering::Acquire));
        assert!(backend.keys_may_have_changed.load(Ordering::Relaxed));
        assert!(backend.last_key_refresh.lock().unwrap().is_none());
    }

    #[test]
    fn timeout_poison_prevents_the_next_request_from_acquiring_the_port() {
        let file = std::fs::File::open("/dev/null").expect("open test file");
        let serial = Arc::new(Mutex::new(RawSerial { file }));
        let (log_tx, _) = broadcast::channel(1);
        let backend = SerialBackend::new(serial, log_tx, None);

        assert!(backend.acquire().is_ok());
        assert!(matches!(backend.poison_on_timeout(), BackendError::DeviceTimeout));
        assert!(matches!(backend.acquire(), Err(BackendError::DeviceSessionLost)));
    }

    #[test]
    fn a_nack_reason_reaches_the_caller_and_a_bare_nack_keeps_its_old_error() {
        for reason in ["slot list too large", "backup too large for one frame", "bad slot list cursor", "slots full"] {
            let err = nack_error(reason.as_bytes());
            assert!(matches!(&err, BackendError::Refused(r) if r == reason), "{err:?}");
            assert_eq!(err.to_string(), reason);
        }
        assert!(matches!(nack_error(b" low memory \n"), BackendError::Refused(r) if r == "low memory"));
        for bare in [&b""[..], b"  "] {
            assert!(matches!(nack_error(bare), BackendError::Internal(m) if m == "ESP32 sent NACK"));
        }
    }

    #[test]
    fn the_owner_saying_no_is_a_decline_not_a_refusal() {
        // Provision, derive and network-config cards NACK `denied`.
        assert!(matches!(nack_error(b"denied"), BackendError::Denied));
        // A declined backup export, as a declined import has always been.
        assert!(matches!(
            nack_error(heartwood_common::backup::BACKUP_NACK_DECLINED),
            BackendError::UserCancelled
        ));
        // Words that only contain a decline word are still the board's.
        assert!(matches!(nack_error(b"parent identity is PIN-locked"), BackendError::Refused(_)));
        assert!(matches!(nack_error(b"denied by policy"), BackendError::Refused(_)));
        // The firmware still sends these exact words.
        let provision = include_str!("../../../firmware/src/provision.rs");
        let net = include_str!("../../../firmware/src/net_config_store.rs");
        assert!(provision.matches("FRAME_TYPE_NACK, b\"denied\")").count() >= 2);
        assert!(net.contains("FRAME_TYPE_NACK, b\"denied\")"));
        let backup = include_str!("../../../firmware/src/backup.rs");
        assert!(backup.contains("FRAME_TYPE_NACK, BACKUP_NACK_DECLINED)"));
    }

    #[test]
    fn the_slot_list_is_walked_page_by_page_or_taken_whole_from_older_firmware() {
        use serde_json::json;
        let slot = |i: u8| json!({ "slot_index": i, "label": format!("app {i}") });
        // Pages, in order, to `next: null`.
        let mut slots = Vec::new();
        let page = |clients: Vec<Value>, next: Value| json!({ "clients": clients, "next": next }).to_string().into_bytes();
        assert_eq!(take_slot_page(&page(vec![slot(0), slot(2)], json!(5)), 0, &mut slots).unwrap(), Some(5));
        assert_eq!(take_slot_page(&page(vec![slot(5)], json!(null)), 5, &mut slots).unwrap(), None);
        let indices: Vec<u64> = slots.iter().map(|s| s["slot_index"].as_u64().unwrap()).collect();
        assert_eq!(indices, [0, 2, 5]);
        // An older firmware's bare array: the whole list, the walk ends.
        let mut slots = Vec::new();
        let whole = Value::Array(vec![slot(3), slot(0)]).to_string().into_bytes();
        assert_eq!(take_slot_page(&whole, 0, &mut slots).unwrap(), None);
        assert_eq!(slots.len(), 2);
        // A cursor that does not move forwards, or past the cap, or a bare
        // array mid-walk, is refused rather than looped on.
        let mut slots = vec![slot(0)];
        for (reply, from) in [
            (page(vec![], json!(4)), 4),
            (page(vec![], json!(3)), 4),
            (page(vec![], json!(32)), 4),
            (page(vec![], json!("5")), 4),
            (whole.clone(), 4),
            (json!({ "clients": [] }).to_string().into_bytes(), 4),
            (b"not json".to_vec(), 4),
        ] {
            assert!(take_slot_page(&reply, from, &mut slots).is_err(), "{}", String::from_utf8_lossy(&reply));
        }
    }
}

/// The backup stream's frame exchange over the port the backend holds.
struct PortExchange<'a, 'p> {
    backend: &'a SerialBackend,
    port: &'a mut MutexGuard<'p, RawSerial>,
}

impl super::backup_stream::Exchange for PortExchange<'_, '_> {
    fn exchange(&mut self, frame_type: u8, payload: &[u8], expected: &[u8], timeout_secs: u64) -> Result<frame::Frame, BackendError> {
        let frame_bytes = frame::build_frame(frame_type, payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;
        self.backend.send_and_receive(&mut **self.port, &frame_bytes, expected, timeout_secs)
    }

    fn pause(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

// ---------------------------------------------------------------------------
// SigningBackend implementation
// ---------------------------------------------------------------------------

impl SigningBackend for SerialBackend {
    // -- Tier / lock ---------------------------------------------------------

    fn tier(&self) -> Tier {
        Tier::Hard
    }

    fn signer_info(&self) -> Option<SignerInfo> {
        self.signer.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn is_locked(&self) -> bool {
        // The ESP32 manages its own lock state (button-required). The Pi-side
        // concept of "locked" does not apply in Hard mode.
        false
    }

    fn unlock(&self, _passphrase: &str) -> Result<(), BackendError> {
        Err(BackendError::NotSupported)
    }

    fn lock(&self) -> Result<(), BackendError> {
        Err(BackendError::NotSupported)
    }

    // -- NIP-46 signing ------------------------------------------------------

    fn handle_encrypted_request(
        &self,
        master_pubkey: &[u8; 32],
        client_pubkey: &[u8; 32],
        created_at: u64,
        ciphertext: &str,
    ) -> Result<String, BackendError> {
        // Pre-flight the size before touching the port.
        //
        // The bridge relays opaque ciphertext, so it cannot see the event
        // content and cannot check it against the signer's max_sign_bytes.
        // What it can check is the frame it is about to build. Letting
        // build_frame fail instead produced "frame build failed:
        // PayloadTooLarge", which reaches the caller as an opaque 500, and the
        // relay path is worse still: the device drops an oversize frame and
        // reconnects, so the client sees only a timeout. Both hide a request
        // the caller could simply have made smaller.
        const ENCRYPTED_REQUEST_HEADER: usize = 72; // 32 master + 32 client + 8 created_at
        if ENCRYPTED_REQUEST_HEADER + ciphertext.len() > MAX_PAYLOAD_SIZE {
            return Err(BackendError::RequestTooLarge {
                bytes: ENCRYPTED_REQUEST_HEADER + ciphertext.len(),
                limit: MAX_PAYLOAD_SIZE,
            });
        }

        // Payload: [master_pub_32][client_pub_32][created_at_u64_be_8][ciphertext...]
        let mut payload = Vec::with_capacity(ENCRYPTED_REQUEST_HEADER + ciphertext.len());
        payload.extend_from_slice(master_pubkey);
        payload.extend_from_slice(client_pubkey);
        payload.extend_from_slice(&created_at.to_be_bytes());
        payload.extend_from_slice(ciphertext.as_bytes());

        let frame_bytes = frame::build_frame(FRAME_TYPE_ENCRYPTED_REQUEST, &payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        self.write(&mut port, &frame_bytes)?;

        // The firmware signs the envelope inline and returns
        // SIGN_ENVELOPE_RESPONSE with the signed event JSON.
        let answered = self.read_any_response(&mut port);
        if answered.is_ok() {
            self.keys_may_have_changed.store(true, Ordering::Relaxed);
        }
        answered
    }

    // -- Master management ---------------------------------------------------

    fn list_masters(&self) -> Result<Vec<Value>, BackendError> {
        let mut port = self.acquire()?;
        self.list_masters_on_port(&mut port, 10)
    }

    /// Create a new master by asking the DEVICE to generate the key itself
    /// (GENERATE_IDENTITY, 0x57). The ESP32 plays its entropy game with the
    /// owner, stacks the button-timing digest with the hardware RNG draw,
    /// derives the tree root, stores it, and ACKs with the npub — all before
    /// walking the owner through the recovery phrase on the OLED, so this call
    /// returns as soon as the key exists; the phrase walkthrough doesn't block
    /// us. The timeout covers the worst case: intro timeout + a full 90 s game
    /// + PBKDF2 + derivation + NVS write.
    fn create_master(&self, label: &str, words: u8) -> Result<Value, BackendError> {
        if label.len() > 255 {
            return Err(BackendError::Internal("label too long (max 255 bytes)".into()));
        }
        if !matches!(words, 12 | 24) {
            return Err(BackendError::Internal("words must be 12 or 24".into()));
        }

        // Payload: [label_len_u8][label...][words_u8]. The words byte is always
        // sent; older firmware (pre-24-word support) ignores trailing bytes and
        // generates 12 words — the owner sees the actual phrase on the OLED.
        let mut payload = Vec::with_capacity(1 + label.len() + 1);
        payload.push(label.len() as u8);
        payload.extend_from_slice(label.as_bytes());
        payload.push(words);

        let frame_bytes = frame::build_frame(FRAME_TYPE_GENERATE_IDENTITY, &payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        let resp = self.send_and_receive(&mut port, &frame_bytes, &[FRAME_TYPE_ACK], 180)?;
        drop(port); // release the serial mutex before the follow-up list call

        let npub = String::from_utf8(resp.payload)
            .map_err(|e| BackendError::Internal(format!("ACK payload not UTF-8: {e}")))?;

        // Return the same row shape Sapwood lists, so the UI can render the
        // new master identically whether it came from Hard or Soft mode.
        let masters = self.list_masters()?;
        masters
            .into_iter()
            .find(|m| m.get("npub").and_then(Value::as_str) == Some(npub.as_str()))
            .ok_or_else(|| {
                BackendError::Internal("device ACKed but new master not in list".into())
            })
    }

    /// Remove a master by slot (PROVISION_REMOVE, 0x04). The device shows the
    /// slot and npub on its OLED and waits for a physical hold before touching
    /// any state, so the timeout must cover a human reading and deciding. On
    /// success the device ACKs then reboots to reload its slot-indexed caches.
    fn remove_master(&self, slot: u8) -> Result<(), BackendError> {
        let frame_bytes = frame::build_frame(FRAME_TYPE_PROVISION_REMOVE, &[slot])
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        self.send_and_receive(&mut port, &frame_bytes, &[FRAME_TYPE_ACK], 120)?;
        self.expect_restart();
        Ok(())
    }

    // -- Connection slot management ------------------------------------------

    fn list_slots(&self, master: u8) -> Result<Value, BackendError> {
        // A page at a time (`[master, from]`): one frame cannot carry a full
        // table of 32 pairings. Firmware before paging reads only the master
        // byte and answers with its whole bare array, which ends the walk.
        let mut port = self.acquire()?;
        let mut slots = Vec::new();
        let mut from = Some(0u8);
        while let Some(f) = from {
            let frame_bytes = frame::build_frame(FRAME_TYPE_CONNSLOT_LIST, &[master, f])
                .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;
            let resp = self.send_and_receive(
                &mut port,
                &frame_bytes,
                &[FRAME_TYPE_CONNSLOT_LIST_RESP],
                10,
            )?;
            from = take_slot_page(&resp.payload, f, &mut slots)?;
        }
        Ok(Value::Array(slots))
    }

    fn create_slot(&self, master: u8, label: &str) -> Result<Value, BackendError> {
        // Payload: master_slot (1 byte) + label (plain UTF-8 string).
        let mut payload = Vec::with_capacity(1 + label.len());
        payload.push(master);
        payload.extend_from_slice(label.as_bytes());

        let frame_bytes = frame::build_frame(FRAME_TYPE_CONNSLOT_CREATE, &payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        let resp = self.send_and_receive(
            &mut port,
            &frame_bytes,
            &[FRAME_TYPE_CONNSLOT_CREATE_RESP],
            10,
        )?;

        serde_json::from_slice(&resp.payload)
            .map_err(|e| BackendError::Internal(format!("JSON parse failed: {e}")))
    }

    fn update_slot(&self, master: u8, index: u8, mut patch: Value) -> Result<Value, BackendError> {
        // Inject slot_index into the patch -- the firmware reads it from the JSON body.
        patch["slot_index"] = Value::Number(index.into());
        let json = serde_json::to_vec(&patch)
            .map_err(|e| BackendError::Internal(format!("JSON serialise failed: {e}")))?;

        // Payload: master_slot (1 byte) + JSON (includes slot_index).
        let mut payload = Vec::with_capacity(1 + json.len());
        payload.push(master);
        payload.extend_from_slice(&json);

        let frame_bytes = frame::build_frame(FRAME_TYPE_CONNSLOT_UPDATE, &payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        // 35-second timeout — firmware now requires button confirmation for policy changes.
        let resp = self.send_and_receive(
            &mut port,
            &frame_bytes,
            &[FRAME_TYPE_CONNSLOT_UPDATE_RESP, FRAME_TYPE_NACK],
            35,
        )?;

        if resp.frame_type == FRAME_TYPE_NACK {
            // A bare NACK is the owner declining the card; one with words is
            // a refusal before it (a label over the cap, a bad flag, a
            // consent withdrawal naming no such pairing) or a save that
            // failed after it, passed on with its words.
            return Err(match nack_error(&resp.payload) {
                refused @ BackendError::Refused(_) => refused,
                _ => BackendError::Denied,
            });
        }

        // Firmware responds with "ok" or "not found" as plain text.
        let text = String::from_utf8_lossy(&resp.payload);
        if text == "not found" {
            return Err(BackendError::Internal("slot not found".into()));
        }
        Ok(serde_json::json!({"ok": true}))
    }

    fn revoke_slot(&self, master: u8, index: u8) -> Result<Value, BackendError> {
        let payload = [master, index];
        let frame_bytes = frame::build_frame(FRAME_TYPE_CONNSLOT_REVOKE, &payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        let resp = self.send_and_receive(
            &mut port,
            &frame_bytes,
            &[FRAME_TYPE_CONNSLOT_REVOKE_RESP],
            10,
        )?;

        // Firmware responds with "ok" or "not found" as plain text.
        let text = String::from_utf8_lossy(&resp.payload);
        if text == "not found" {
            return Err(BackendError::Internal("slot not found".into()));
        }
        Ok(serde_json::json!({"ok": true}))
    }

    fn get_slot_uri(&self, master: u8, index: u8, relays: &[String]) -> Result<String, BackendError> {
        let relay_json = serde_json::to_vec(relays)
            .map_err(|e| BackendError::Internal(format!("relay serialisation failed: {e}")))?;

        // Payload: master_slot (1) + slot_index (1) + relay_urls (JSON).
        let mut payload = Vec::with_capacity(2 + relay_json.len());
        payload.push(master);
        payload.push(index);
        payload.extend_from_slice(&relay_json);

        let frame_bytes = frame::build_frame(FRAME_TYPE_CONNSLOT_URI, &payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        let resp = self.send_and_receive(
            &mut port,
            &frame_bytes,
            &[FRAME_TYPE_CONNSLOT_URI_RESP],
            10,
        )?;

        String::from_utf8(resp.payload)
            .map_err(|e| BackendError::Internal(format!("invalid UTF-8 in URI response: {e}")))
    }

    // -- Device management ---------------------------------------------------

    fn factory_reset(&self) -> Result<(), BackendError> {
        let frame_bytes = frame::build_frame(FRAME_TYPE_FACTORY_RESET, &[])
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;
        // 60-second timeout -- user must press the physical confirmation button.
        let resp = self.send_and_receive(
            &mut port,
            &frame_bytes,
            &[FRAME_TYPE_ACK, FRAME_TYPE_NACK],
            60,
        )?;

        if resp.frame_type == FRAME_TYPE_NACK {
            return Err(BackendError::Denied);
        }
        self.expect_restart();
        Ok(())
    }

    fn vault_enable(&self, key: &[u8; 32]) -> Result<(), BackendError> {
        self.vault_set(key)
    }

    fn vault_disable(&self) -> Result<(), BackendError> {
        self.vault_set(&[])
    }

    // -- Backup/restore -------------------------------------------------------

    fn backup_export(&self) -> Result<heartwood_common::backup::BackupPayload, BackendError> {
        // The port is held for the whole transfer: the card, then every
        // chunk of a streamed export (`backup_stream::export`), so nothing
        // else's frames can land between them.
        let mut port = self.acquire()?;
        let mut exchange = PortExchange { backend: self, port: &mut port };
        let board = super::backup_stream::board_backup(&mut exchange)?;
        super::backup_stream::export(&mut exchange, board)
    }

    fn backup_import(
        &self,
        payload: &heartwood_common::backup::BackupPayload,
    ) -> Result<super::BackupImportReport, BackendError> {
        // Held for the capability check, the whole transfer and the list
        // read after it.
        let mut port = self.acquire()?;
        let mut exchange = PortExchange { backend: self, port: &mut port };
        let board = super::backup_stream::board_backup(&mut exchange)?;
        let result = super::backup_stream::import(&mut exchange, payload, board);
        // Restored personas are new signing keys: read the list again so
        // the relay loop subscribes to them, but only when personas went to
        // the board and one of them is not a key it already listed (not
        // `without_personas`, not an older board, not a restore that added
        // nothing): a timed-out read poisons the session, so it is not
        // spent where nothing can have changed. A code 9 refusal after
        // personas went is read for too: the board may serve them
        // (`reread_identities`). The restore is done whatever this does,
        // so a failure is logged, never answered as one.
        let known = self.listed.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if super::backup_stream::reread_identities(payload, board, &result, &known) {
            let keys = super::backup_stream::signing_pubkeys(&mut exchange);
            self.take_restored_keys(keys);
        }
        let outcome = result?;
        Ok(super::BackupImportReport { personas_left_out: outcome.personas_left_out })
    }

    fn signing_pubkeys(&self) -> Vec<[u8; 32]> {
        self.listed.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn refresh_signing_pubkeys(&self) {
        let now = Instant::now();
        {
            let last = self.last_key_refresh.lock().unwrap_or_else(|p| p.into_inner());
            if !key_refresh_due(self.keys_may_have_changed.load(Ordering::Relaxed), *last, now) {
                return;
            }
        }
        let Ok(mut port) = self.try_acquire_once() else {
            return;
        };
        *self.last_key_refresh.lock().unwrap_or_else(|p| p.into_inner()) = Some(now);
        self.keys_may_have_changed.store(false, Ordering::Relaxed);
        if let Err(e) = self.list_masters_on_port(&mut port, REFRESH_TIMEOUT_SECS) {
            self.keys_may_have_changed.store(true, Ordering::Relaxed);
            log::debug!("identity list not re-read for new keys: {e}");
        }
    }

    fn ota_upload(&self, firmware: &[u8], signature: Option<&[u8; 64]>) -> Result<(), BackendError> {
        if firmware.is_empty() {
            return Err(BackendError::Internal("empty firmware binary".into()));
        }

        // Compute SHA-256 hash of the firmware image.
        let hash: [u8; 32] = {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(firmware);
            let result = hasher.finalize();
            let mut h = [0u8; 32];
            h.copy_from_slice(&result);
            h
        };

        // OTA_BEGIN: [size_u32_be (4)][sha256 (32)][signature (64)] — or the
        // legacy 36-byte unsigned form for pre-signature firmware.
        let size = firmware.len() as u32;
        let mut begin_payload = Vec::with_capacity(100);
        begin_payload.extend_from_slice(&size.to_be_bytes());
        begin_payload.extend_from_slice(&hash);
        if let Some(sig) = signature {
            begin_payload.extend_from_slice(sig);
        }

        let begin_frame = frame::build_frame(FRAME_TYPE_OTA_BEGIN, &begin_payload)
            .map_err(|e| BackendError::Internal(format!("frame build failed: {e:?}")))?;

        let mut port = self.acquire()?;

        // 60-second timeout for button approval.
        let begin_resp = self.send_and_receive(&mut port, &begin_frame, &[FRAME_TYPE_OTA_STATUS], 60)?;
        if begin_resp.payload.first().copied() != Some(OTA_STATUS_READY) {
            let code = begin_resp.payload.first().copied().unwrap_or(0xff);
            if code == OTA_STATUS_ERR_SIG {
                return Err(BackendError::Internal(
                    "device requires a signed firmware image (release signature invalid or missing)".into(),
                ));
            }
            return Err(BackendError::Internal(
                format!("OTA begin rejected (status 0x{code:02x})")
            ));
        }

        // Stream firmware in 4096-byte chunks.
        let mut offset: usize = 0;
        while offset < firmware.len() {
            let end = (offset + OTA_CHUNK_SIZE).min(firmware.len());
            let chunk = &firmware[offset..end];

            let mut chunk_payload = Vec::with_capacity(4 + chunk.len());
            chunk_payload.extend_from_slice(&(offset as u32).to_be_bytes());
            chunk_payload.extend_from_slice(chunk);

            let chunk_frame = frame::build_frame(FRAME_TYPE_OTA_CHUNK, &chunk_payload)
                .map_err(|e| BackendError::Internal(format!("chunk frame build failed: {e:?}")))?;

            // 10-second timeout per chunk.
            let chunk_resp = self.send_and_receive(&mut port, &chunk_frame, &[FRAME_TYPE_OTA_STATUS], 10)?;
            if chunk_resp.payload.first().copied() != Some(OTA_STATUS_CHUNK_OK) {
                let code = chunk_resp.payload.first().copied().unwrap_or(0xff);
                return Err(BackendError::Internal(
                    format!("chunk at offset {offset} rejected (0x{code:02x})")
                ));
            }

            offset = end;
        }

        // OTA_FINISH -- 30-second timeout for hash verification.
        let finish_frame = frame::build_frame(FRAME_TYPE_OTA_FINISH, &[])
            .map_err(|e| BackendError::Internal(format!("finish frame build failed: {e:?}")))?;

        let finish_resp = self.send_and_receive(&mut port, &finish_frame, &[FRAME_TYPE_OTA_STATUS], 30)?;
        if finish_resp.payload.first().copied() != Some(OTA_STATUS_VERIFIED) {
            let code = finish_resp.payload.first().copied().unwrap_or(0xff);
            return Err(BackendError::Internal(
                format!("OTA verification failed (0x{code:02x}) -- automatic rollback")
            ));
        }

        self.expect_restart();
        Ok(())
    }
}
