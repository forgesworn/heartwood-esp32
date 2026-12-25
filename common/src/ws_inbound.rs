//! Inbound WebSocket frames, taken out of a session's read buffer.
//!
//! The buffer used to grow by doubling as a frame arrived (32 KB in one block
//! for a 20 KB frame, with the old 16 KB still held), the finished frame was
//! then copied out of it, and buffer and copy both lived until the request
//! had been answered. That was more than half the memory a large request
//! needed, and a failed allocation at any point in it restarts the board.
//!
//! Here the buffer is grown once, to the size the frame's header gives, and a
//! large frame leaves with the buffer it arrived in. A frame there is no room
//! for is skipped, as an over-cap one is, and the session lives.
//!
//! Needs nothing but `alloc`, so the framing rules are tested on the host.

use alloc::vec::Vec;

/// Most bytes one read appends. The buffer keeps this much room past the end
/// of the frame it is waiting for, because the read that completes a frame
/// can carry the start of the next.
pub const READ_CHUNK: usize = 1_024;

/// Capacity a session's buffer starts with. A frame that fits in it is copied
/// out, which costs little and keeps the buffer; a larger one takes the
/// buffer away.
pub const IDLE_CAPACITY: usize = 8_192;

/// What [`next_frame`] found at the front of the buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum Inbound {
    /// Not a whole frame yet: read some more.
    Incomplete,
    /// One whole frame, unmasked.
    Frame { opcode: u8, payload: Vec<u8> },
    /// A frame of `len` bytes is being discarded, over the cap.
    OverCap { len: usize },
    /// A frame of `len` bytes is being discarded, for want of heap.
    NoRoom { len: usize },
}

/// The peer declared a length no frame can have. The stream cannot be trusted
/// past this point.
#[derive(Debug, PartialEq, Eq)]
pub struct BadLength(pub u64);

/// Pop one complete frame from the front of `rx` if it is fully buffered.
/// Server-to-client frames are unmasked per RFC 6455, but the mask bit is
/// honoured.
///
/// `skip` carries the bytes still owed from a discarded frame across calls,
/// since one can span several reads. `room` is asked before the buffer grows
/// whether the heap can spare a block of that many bytes.
///
/// A frame that is too big is discarded and the session kept. Ending the
/// session instead handed anyone a remote off-switch: the subscription is
/// `{"kinds":[24133],"#p":[<our pubkeys>]}` and our pubkey is public, so any
/// unauthenticated party could publish an over-cap event and knock the signer
/// off its relay, losing every request published until it reconnected. Nothing
/// about the stream is broken, only this one message: the header says exactly
/// where the next frame starts.
pub fn next_frame(
    rx: &mut Vec<u8>,
    skip: &mut usize,
    max_frame: usize,
    room: &mut dyn FnMut(usize) -> bool,
) -> Result<Inbound, BadLength> {
    // Finish discarding a frame before looking for the next header, otherwise
    // its body would be parsed as one.
    if *skip > 0 {
        let n = (*skip).min(rx.len());
        rx.drain(0..n);
        *skip -= n;
        if *skip > 0 {
            return Ok(Inbound::Incomplete); // more of the doomed frame still to come
        }
    }
    if rx.len() < 2 {
        return Ok(Inbound::Incomplete);
    }
    let opcode = rx[0] & 0x0F;
    let masked = rx[1] & 0x80 != 0;
    let mut len = (rx[1] & 0x7F) as usize;
    let mut off = 2usize;
    if len == 126 {
        if rx.len() < 4 {
            return Ok(Inbound::Incomplete);
        }
        len = u16::from_be_bytes([rx[2], rx[3]]) as usize;
        off = 4;
    } else if len == 127 {
        if rx.len() < 10 {
            return Ok(Inbound::Incomplete);
        }
        let declared = u64::from_be_bytes([
            rx[2], rx[3], rx[4], rx[5], rx[6], rx[7], rx[8], rx[9],
        ]);
        // `usize` is 32 bits on this chip, so a declared length above u32
        // would TRUNCATE: 0x1_0000_0000 would read as a 0-byte frame and
        // desync the stream against a body that is still arriving. No relay
        // sends one legitimately, so treat it as a broken peer rather than
        // trying to resync.
        if declared > u64::from(u32::MAX) {
            return Err(BadLength(declared));
        }
        len = declared as usize;
        off = 10;
    }
    let body = off + if masked { 4 } else { 0 };
    let total = body.saturating_add(len);
    if len > max_frame {
        discard(rx, skip, total);
        return Ok(Inbound::OverCap { len });
    }
    if rx.len() < total {
        // Payload not fully arrived yet. Make room for the rest of it now, in
        // one step, rather than letting the reads double the buffer.
        let want = total + READ_CHUNK;
        if rx.capacity() < want && !(room(want) && rx.try_reserve_exact(want - rx.len()).is_ok()) {
            discard(rx, skip, total);
            return Ok(Inbound::NoRoom { len });
        }
        return Ok(Inbound::Incomplete);
    }
    let mask = masked.then(|| [rx[off], rx[off + 1], rx[off + 2], rx[off + 3]]);
    let mut payload = if total > IDLE_CAPACITY {
        // At most one read's worth follows the frame.
        let next = rx.split_off(total);
        let mut taken = core::mem::replace(rx, next);
        taken.drain(..body);
        taken
    } else {
        let copy = rx[body..total].to_vec();
        rx.drain(..total);
        copy
    };
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok(Inbound::Frame { opcode, payload })
}

/// Drop what has arrived of a `total`-byte frame and owe the rest to `skip`.
fn discard(rx: &mut Vec<u8>, skip: &mut usize, total: usize) {
    let n = total.min(rx.len());
    rx.drain(0..n);
    *skip = total - n;
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: usize = 32_768;

    fn frame(opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut out = alloc::vec![0x80 | opcode];
        let bit = if mask.is_some() { 0x80 } else { 0 };
        match payload.len() {
            n if n < 126 => out.push(bit | n as u8),
            n if n < 65_536 => {
                out.push(bit | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(bit | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&mask.unwrap_or_default()[..if mask.is_some() { 4 } else { 0 }]);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask.map_or(0, |m| m[i & 3])));
        out
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    /// Feeds a stream the way the read loop does, and gives back what came
    /// out with the largest capacity the buffer reached.
    fn read(stream: &[u8], room: &mut dyn FnMut(usize) -> bool) -> (Vec<Inbound>, usize) {
        let mut rx = Vec::with_capacity(IDLE_CAPACITY);
        let (mut skip, mut rest, mut out, mut most) = (0, stream, Vec::new(), 0);
        loop {
            match next_frame(&mut rx, &mut skip, CAP, room).unwrap() {
                Inbound::Incomplete if rest.is_empty() => return (out, most),
                Inbound::Incomplete => {
                    let n = rest.len().min(READ_CHUNK);
                    rx.extend_from_slice(&rest[..n]);
                    rest = &rest[n..];
                }
                found => out.push(found),
            }
            most = most.max(rx.capacity());
        }
    }

    #[test]
    fn every_size_comes_out_whole_with_its_neighbours() {
        for mask in [None, Some([0x37, 0xfa, 0x21, 0x3d])] {
            for len in [0, 1, 125, 126, 1_019, 8_188, 8_189, 19_640, 27_824, CAP] {
                let mut stream = frame(0x1, &payload(len), mask);
                stream.extend(frame(0x9, b"ping", None));
                stream.extend(frame(0x1, &payload(300), mask));
                let (got, _) = read(&stream, &mut |_| true);
                assert_eq!(
                    got,
                    [
                        Inbound::Frame { opcode: 0x1, payload: payload(len) },
                        Inbound::Frame { opcode: 0x9, payload: b"ping".to_vec() },
                        Inbound::Frame { opcode: 0x1, payload: payload(300) },
                    ],
                    "{len} bytes"
                );
            }
        }
    }

    #[test]
    fn the_buffer_grows_once_to_the_frame_and_not_by_doubling() {
        // The two frames of the bench report (14,336 and 20,480 bytes of
        // padded request), and the cap, which used to double to 65,536.
        for len in [19_640, 27_824, CAP] {
            let mut asked = Vec::new();
            let (_, most) = read(&frame(0x1, &payload(len), None), &mut |bytes| {
                asked.push(bytes);
                true
            });
            assert_eq!(asked, [4 + len + READ_CHUNK]);
            assert_eq!(most, 4 + len + READ_CHUNK);
        }
    }

    #[test]
    fn a_large_frame_takes_the_buffer_with_it() {
        let mut rx = frame(0x1, &payload(19_640), None);
        rx.extend_from_slice(&[0x81, 0x7e]); // the next frame's first bytes
        let buffer = rx.as_ptr();
        let Ok(Inbound::Frame { payload, .. }) = next_frame(&mut rx, &mut 0, CAP, &mut |_| true)
        else {
            panic!("a whole frame was there");
        };
        assert_eq!(payload.as_ptr(), buffer);
        assert_eq!(rx, [0x81, 0x7e]);
    }

    #[test]
    fn a_frame_without_room_is_skipped_and_the_next_one_read() {
        let mut stream = frame(0x1, &payload(27_824), None);
        stream.extend(frame(0x1, b"after", None));
        let (got, most) = read(&stream, &mut |bytes| bytes < 20_000);
        assert_eq!(
            got,
            [
                Inbound::NoRoom { len: 27_824 },
                Inbound::Frame { opcode: 0x1, payload: b"after".to_vec() },
            ]
        );
        assert_eq!(most, IDLE_CAPACITY, "nothing was grown for it");
    }

    #[test]
    fn an_over_cap_frame_is_skipped_and_the_next_one_read() {
        for len in [CAP + 1, 70_000] {
            let mut stream = frame(0x1, &payload(len), None);
            stream.extend(frame(0x1, b"after", None));
            let (got, _) = read(&stream, &mut |_| true);
            assert_eq!(
                got,
                [
                    Inbound::OverCap { len },
                    Inbound::Frame { opcode: 0x1, payload: b"after".to_vec() },
                ]
            );
        }
    }

    #[test]
    fn a_length_past_32_bits_is_a_broken_peer() {
        let mut rx = alloc::vec![0x81, 127];
        rx.extend_from_slice(&0x1_0000_0000u64.to_be_bytes());
        assert_eq!(next_frame(&mut rx, &mut 0, CAP, &mut |_| true), Err(BadLength(0x1_0000_0000)));
    }
}
