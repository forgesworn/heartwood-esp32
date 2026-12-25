// firmware/src/relay/ws.rs

use super::*;

/// Serialise and mask an EVENT command onto the socket. The generic `ws_send`
/// path first builds a JSON String and then copies it into a masked frame;
/// for a large NIP-46 response neither copy is needed.
pub(super) fn ws_send_event(tls: &mut Tls, event: &SignedEvent) -> Result<usize, String> {
    ws_send_framed(tls, "EVENT", event)
}

/// A NIP-42 sign-in goes out as `["AUTH", <event>]`. Carried as an ordinary
/// EVENT instead, a relay written strictly from the NIP treats the 22242 as a
/// publish: it OKs it, never authenticates the connection, and closes the REQ
/// `auth-required:` again (strfry tolerates both, which hid this at bench).
pub(super) fn ws_send_auth(tls: &mut Tls, event: &SignedEvent) -> Result<usize, String> {
    ws_send_framed(tls, "AUTH", event)
}

/// Serialise and mask one command frame straight onto the socket.
///
/// The frame goes out a 512-byte piece at a time (`heartwood_common::ws_frame`)
/// instead of as one masked copy. For a sealed reply that copy was a second
/// allocation the size of the ciphertext, beside the one the event already
/// holds, and on a fragmented no-PSRAM heap it aborted the allocator after
/// `response_transportable` had passed the reply: a T-Display panic asking
/// for 14,526 B under "relay envelope kind 24134". A send that fails part-way
/// leaves a partial frame on the socket, as a failed whole-frame write could,
/// so the session is not usable after an `Err`.
fn ws_send_framed(tls: &mut Tls, command: &'static str, event: &SignedEvent) -> Result<usize, String> {
    use heartwood_common::ws_frame::{event_payload_len, write_event_frame, CHUNK_LEN};

    let payload_len = event_payload_len(command, event).map_err(|e| format!("serialise: {e}"))?;
    crate::crash_crumb::set(&format!("relay websocket kind {} {}B", event.kind, payload_len));
    let mut piece = Vec::new();
    piece
        .try_reserve_exact(CHUNK_LEN)
        .map_err(|_| "ws send: no memory for the frame buffer".to_string())?;
    piece.resize(CHUNK_LEN, 0);
    let mask = esp_random().to_le_bytes();
    write_event_frame(command, event, payload_len, mask, &mut piece, |bytes| {
        tls.write_all(bytes)
    })
    .map_err(|e| format!("ws send: {e:?}"))?;
    Ok(payload_len)
}

// --- Minimal RFC 6455 over EspTls ---

pub(super) const OP_TEXT: u8 = 0x1;
pub(super) const OP_CLOSE: u8 = 0x8;
pub(super) const OP_PING: u8 = 0x9;
pub(super) const OP_PONG: u8 = 0xA;

/// A decoded inbound WebSocket message (owned, so handling it can borrow the
/// connection mutably to publish a reply without aliasing the read buffer).
pub(super) enum WsMsg {
    Text(Vec<u8>),
    Ping(Vec<u8>),
    Pong,
    Close,
    Other,
}

pub(super) fn ws_handshake(tls: &mut Tls, host: &str, started: Instant) -> Result<Option<u64>, String> {
    let mut socket_mode = NonblockingSocketGuard::enter(tls)
        .map_err(|e| format!("ws upgrade nonblocking setup: {e}"))?;
    let result = ws_handshake_nonblocking(tls, host, started);
    let restored = socket_mode
        .restore()
        .map_err(|e| format!("ws upgrade socket flags restore: {e}"));
    match (result, restored) {
        (Ok(clock), Ok(())) => Ok(clock),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(restore_error)) => Err(format!("{error}; {restore_error}")),
    }
}

fn ws_handshake_nonblocking(
    tls: &mut Tls,
    host: &str,
    started: Instant,
) -> Result<Option<u64>, String> {
    // A fixed Sec-WebSocket-Key is fine for a client that doesn't verify the
    // Accept header — security is TLS + NIP-44, not the WS nonce. (RFC example.)
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    let mut unwritten = req.as_bytes();
    while !unwritten.is_empty() {
        ensure_upgrade_deadline(started)?;
        let result = tls.write(unwritten);
        match upgrade_io_action(started, &result) {
            DeadlineIoAction::Progress(written) => unwritten = &unwritten[written..],
            DeadlineIoAction::Retry => FreeRtos::delay_ms(5),
            DeadlineIoAction::Closed => return Err("ws req: zero-length write".into()),
            DeadlineIoAction::Failed => {
                let detail = result
                    .err()
                    .map(|error| format!("{error:?}"))
                    .unwrap_or_else(|| "unknown nonblocking write failure".into());
                return Err(format!("ws req: {detail}"));
            }
            DeadlineIoAction::DeadlineExceeded => {
                return Err("ws upgrade deadline exceeded".into());
            }
        }
    }

    // 4 KB, on the heap, because 1 KB was not enough for a real relay.
    //
    // Measured 2026-09-07 by sending this exact request to the four relays this
    // firmware ships pointed at: the upgrade response headers were 255, 623,
    // 748 and 1275 bytes. The 1275-byte one overflowed the old 1 KB stack array
    // before `\r\n\r\n` appeared, so the loop below hit "headers too large" and
    // that relay could NEVER be used -- on every boot, silently, with the
    // rotation quietly falling through to the next one. A relay behind a proxy
    // that adds a few headers is entirely ordinary; 1 KB was simply too tight.
    //
    // Heap rather than a bigger stack array: this runs on the relay task and
    // 4 KB is a meaningful slice of its stack, while the heap has room.
    //
    // Known and deliberately unchanged: bytes arriving after the header
    // terminator in the same read are discarded rather than handed to the
    // session's rx buffer. Harmless today because relays send nothing until we
    // publish a REQ, but it is a latent bug and not one to fix in the same
    // change as a buffer size.
    let mut buf = vec![0u8; 4096];
    let mut n = 0usize;
    loop {
        ensure_upgrade_deadline(started)?;
        let result = tls.read(&mut buf[n..]);
        let r = match upgrade_io_action(started, &result) {
            DeadlineIoAction::Progress(read) => read,
            DeadlineIoAction::Retry => {
                FreeRtos::delay_ms(5);
                continue;
            }
            DeadlineIoAction::Closed => return Err("ws handshake: eof".into()),
            DeadlineIoAction::Failed => {
                let detail = result
                    .err()
                    .map(|error| format!("{error:?}"))
                    .unwrap_or_else(|| "unknown nonblocking read failure".into());
                return Err(format!("ws resp: {detail}"));
            }
            DeadlineIoAction::DeadlineExceeded => {
                return Err("ws upgrade deadline exceeded".into());
            }
        };
        n += r;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if n == buf.len() {
            return Err("ws handshake: headers too large".into());
        }
    }
    let resp = core::str::from_utf8(&buf[..n]).unwrap_or("");
    if !resp.contains(" 101 ") {
        return Err(format!(
            "ws handshake not 101: {}",
            &resp[..resp.len().min(64)]
        ));
    }
    ensure_upgrade_deadline(started)?;
    Ok(server_date(resp))
}

/// The relay's own clock, out of the `Date` header of the upgrade response.
///
/// This is the signer's only trustworthy source of wall time: it has no RTC,
/// and RFC 9110 has every origin server with a clock stamp this on the
/// response. Absent or unparseable is not an error — the caller simply has no
/// clock from this relay and behaves as it did before it asked.
fn server_date(resp: &str) -> Option<u64> {
    resp.lines()
        .find(|line| line.len() > 5 && line[..5].eq_ignore_ascii_case("date:"))
        .and_then(|line| heartwood_common::http_date::parse_http_date(&line[5..]))
}

fn ensure_upgrade_deadline(started: Instant) -> Result<(), String> {
    if heartwood_common::deadline::remaining_timeout_ms(WS_UPGRADE_TIMEOUT, started.elapsed())
        .is_none()
    {
        Err("ws upgrade deadline exceeded".into())
    } else {
        Ok(())
    }
}

fn upgrade_io_action(
    started: Instant,
    result: &Result<usize, esp_idf_svc::sys::EspError>,
) -> DeadlineIoAction {
    let event = match result {
        Ok(transferred) => NonblockingIoEvent::Progress(*transferred),
        Err(error) if retryable_tls_io_error(&error) => NonblockingIoEvent::WouldBlock,
        Err(_) => NonblockingIoEvent::Failed,
    };
    deadline_io_action(WS_UPGRADE_TIMEOUT, started.elapsed(), event)
}

/// EspTls forwards negative raw ESP-IDF/mbedTLS read/write results unchanged.
/// WANT_READ/WANT_WRITE are already negative; errno constants are positive and
/// therefore match only in their negated form. Positive EWOULDBLOCK belongs to
/// EspTls's separate async-connect API and is not a read/write retry here.
fn retryable_tls_io_error(error: &esp_idf_svc::sys::EspError) -> bool {
    retryable_tls_io_code(
        error.code(),
        esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_READ,
        esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_WRITE,
        esp_idf_svc::sys::EAGAIN as i32,
        esp_idf_svc::sys::EWOULDBLOCK as i32,
    )
}

/// Send a masked client frame (RFC 6455 §5.3 mandates client→server masking).
pub(super) fn ws_send(tls: &mut Tls, opcode: u8, payload: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode); // FIN + opcode
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len < 65536 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask = esp_random().to_le_bytes();
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }
    tls.write_all(&frame).map_err(|e| format!("ws send: {e:?}"))
}

/// One timed read into the accumulation buffer. Returns the number of bytes
/// appended; `0` means the recv timeout fired with no data (a normal idle tick),
/// which lets the caller ping / check the silence deadline. A real socket error
/// or EOF propagates and triggers a reconnect.
pub(super) fn pump(tls: &mut Tls, rx: &mut Vec<u8>) -> Result<usize, String> {
    // Rolling activity marker: this is where the loop spends its idle time
    // (blocked in the TLS read). If a panic strikes inside mbedTLS here — the
    // suspect for the healthy-memory crashes since dynamic buffers landed —
    // the next boot reports "relay reading" instead of a blank breadcrumb.
    crate::crash_crumb::set("relay reading");
    let mut tmp = [0u8; 1024];
    match tls.read(&mut tmp) {
        Ok(0) => Err("relay closed (eof)".into()),
        Ok(n) => {
            rx.extend_from_slice(&tmp[..n]);
            Ok(n)
        }
        Err(e) => {
            // SO_RCVTIMEO surfaces as WANT_READ/WANT_WRITE — not an error, just
            // "nothing yet". mbedTLS resumes any partial record on the next read.
            let c = e.code();
            if c == esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_READ
                || c == esp_idf_svc::sys::ESP_TLS_ERR_SSL_WANT_WRITE
            {
                Ok(0)
            } else {
                Err(format!("ws read: {e:?}"))
            }
        }
    }
}

/// Pop one complete WebSocket frame from the front of `rx` if fully buffered.
/// `Ok(None)` means "need more bytes". An oversize frame is SKIPPED, not fatal —
/// see below. Server→client frames are unmasked per RFC 6455, but we honour the
/// mask bit.
///
/// `skip` carries the bytes still owed from an over-cap frame across calls,
/// since one can span several reads.
pub(super) fn try_parse(rx: &mut Vec<u8>, skip: &mut usize) -> Result<Option<WsMsg>, String> {
    // Finish discarding an oversize frame before looking for the next header,
    // otherwise its body would be parsed as one.
    if *skip > 0 {
        let n = (*skip).min(rx.len());
        rx.drain(0..n);
        *skip -= n;
        if *skip > 0 {
            return Ok(None); // more of the doomed frame still to come
        }
    }
    if rx.len() < 2 {
        return Ok(None);
    }
    let opcode = rx[0] & 0x0F;
    let masked = rx[1] & 0x80 != 0;
    let mut len = (rx[1] & 0x7F) as usize;
    let mut off = 2;
    if len == 126 {
        if rx.len() < 4 {
            return Ok(None);
        }
        len = u16::from_be_bytes([rx[2], rx[3]]) as usize;
        off = 4;
    } else if len == 127 {
        if rx.len() < 10 {
            return Ok(None);
        }
        let declared = u64::from_be_bytes([
            rx[2], rx[3], rx[4], rx[5], rx[6], rx[7], rx[8], rx[9],
        ]);
        // `usize` is 32 bits on this chip, so a declared length above u32 would
        // TRUNCATE — 0x1_0000_0000 would read as a 0-byte frame and desync the
        // stream against a body that is still arriving. No relay sends one
        // legitimately, so treat it as a broken peer rather than trying to
        // resync. Anything merely over the cap falls through to the skip below,
        // which is the path a >64KB event addressed to us takes.
        if declared > u32::MAX as u64 {
            return Err(format!("ws frame length {declared} is not credible"));
        }
        len = declared as usize;
        off = 10;
    }
    if len > MAX_WS_FRAME {
        // Drop the frame, KEEP the session.
        //
        // This used to return Err, which `session_step` propagates as "the
        // session is dead". That handed anyone a remote off-switch: the
        // subscription is `{"kinds":[24133],"#p":[<our pubkeys>]}`, and our
        // pubkey is public — it is the host of every bunker URI we issue. So
        // any unauthenticated party could publish an over-cap kind-24133 event
        // p-tagged to us and knock us off the relay, before a single byte was
        // decrypted or the sender was even looked at. The primary session then
        // fails over to a DIFFERENT relay (relay_idx advances) and a pinned one
        // backs off 15s doubling to 600s; either way the client watching the
        // old relay sees silence. Worse, the subscription is `limit:0` with no
        // `since`, so every request published during the gap is lost for good
        // rather than replayed on reconnect.
        //
        // Nothing about the STREAM is broken here, only this one message: the
        // header tells us exactly where the next frame starts. So skip it. The
        // body may not have arrived yet, hence `skip` carries the remainder.
        let total = off + if masked { 4 } else { 0 } + len;
        let n = total.min(rx.len());
        rx.drain(0..n);
        *skip = total - n;
        log::warn!("[relay] skipping oversize frame ({len}B > {MAX_WS_FRAME}B cap); session kept");
        // Counts as activity so the silence watchdog doesn't then trip, and
        // lets session_step reclaim any rx capacity the frame forced.
        return Ok(Some(WsMsg::Other));
    }
    let mask = if masked {
        if rx.len() < off + 4 {
            return Ok(None);
        }
        let m = [rx[off], rx[off + 1], rx[off + 2], rx[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    if rx.len() < off + len {
        return Ok(None); // payload not fully arrived yet
    }
    let mut payload = rx[off..off + len].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    rx.drain(0..off + len);
    Ok(Some(match opcode {
        OP_TEXT => WsMsg::Text(payload),
        OP_PING => WsMsg::Ping(payload),
        OP_PONG => WsMsg::Pong,
        OP_CLOSE => WsMsg::Close,
        _ => WsMsg::Other,
    }))
}

fn tls_socket_fd(tls: &Tls) -> Result<core::ffi::c_int, String> {
    use esp_idf_svc::sys;
    let mut fd: core::ffi::c_int = -1;
    let result = unsafe { sys::esp_tls_get_conn_sockfd(tls.context_handle() as *mut _, &mut fd) };
    if result != sys::ESP_OK || fd < 0 {
        Err(format!("get sockfd failed (err {result}, fd {fd})"))
    } else {
        Ok(fd)
    }
}

/// Scoped nonblocking mode for the HTTP Upgrade only. `lwip_fcntl(F_GETFL)`
/// gives us the socket's exact original flags; every exit explicitly restores
/// them, with Drop as a second best-effort guard if restoration itself fails.
struct NonblockingSocketGuard {
    fd: core::ffi::c_int,
    original_flags: core::ffi::c_int,
    restored: bool,
}

impl NonblockingSocketGuard {
    fn enter(tls: &Tls) -> Result<Self, String> {
        use esp_idf_svc::sys;
        let fd = tls_socket_fd(tls)?;
        let original_flags = unsafe { sys::lwip_fcntl(fd, sys::F_GETFL as i32, 0) };
        if original_flags < 0 {
            return Err(format!("fcntl F_GETFL failed (rc {original_flags})"));
        }
        let nonblocking_flags = original_flags | sys::O_NONBLOCK as i32;
        let result = unsafe { sys::lwip_fcntl(fd, sys::F_SETFL as i32, nonblocking_flags) };
        if result != 0 {
            return Err(format!("fcntl F_SETFL O_NONBLOCK failed (rc {result})"));
        }
        Ok(Self {
            fd,
            original_flags,
            restored: false,
        })
    }

    fn restore(&mut self) -> Result<(), String> {
        if self.restored {
            return Ok(());
        }
        let result = unsafe {
            esp_idf_svc::sys::lwip_fcntl(
                self.fd,
                esp_idf_svc::sys::F_SETFL as i32,
                self.original_flags,
            )
        };
        if result != 0 {
            return Err(format!("fcntl F_SETFL restore failed (rc {result})"));
        }
        self.restored = true;
        Ok(())
    }
}

impl Drop for NonblockingSocketGuard {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            log::error!("[relay] TLS socket flag restore failed: {error}");
        }
    }
}

/// Apply a receive timeout to the live TLS socket so the steady-state relay
/// pump periodically returns to its ping, silence, trial, and USB work.
fn set_socket_timeout(
    tls: &mut Tls,
    option: i32,
    option_name: &str,
    ms: i64,
) -> Result<(), String> {
    use esp_idf_svc::sys;
    let fd = tls_socket_fd(tls)?;
    let tv = sys::timeval {
        tv_sec: (ms / 1000) as _,
        tv_usec: ((ms % 1000) * 1000) as _,
    };
    let rc = unsafe {
        sys::lwip_setsockopt(
            fd,
            sys::SOL_SOCKET as i32,
            option,
            &tv as *const _ as *const core::ffi::c_void,
            core::mem::size_of::<sys::timeval>() as sys::socklen_t,
        )
    };
    if rc != 0 {
        return Err(format!("setsockopt {option_name} failed (rc {rc})"));
    }
    Ok(())
}

pub(super) fn set_recv_timeout(tls: &mut Tls, ms: i64) -> Result<(), String> {
    set_socket_timeout(tls, esp_idf_svc::sys::SO_RCVTIMEO as i32, "SO_RCVTIMEO", ms)
}

pub(super) fn set_send_timeout(tls: &mut Tls, ms: i64) -> Result<(), String> {
    set_socket_timeout(tls, esp_idf_svc::sys::SO_SNDTIMEO as i32, "SO_SNDTIMEO", ms)
}

fn esp_random() -> u32 {
    unsafe { esp_idf_svc::sys::esp_random() }
}
