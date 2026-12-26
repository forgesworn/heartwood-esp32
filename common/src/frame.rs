// common/src/frame.rs
//
// Serial frame protocol shared between firmware and host tools.
//
// Frame format:
//   [0x48 0x57] [type_u8] [length_u16_be] [payload...] [crc32_4]
//
// CRC32 covers: type byte + length bytes + payload (NOT the magic bytes).
#[allow(unused_imports)]
use alloc::{format, string::{String, ToString}, vec, vec::Vec};

use zeroize::Zeroize;

use crate::types::{FRAME_OVERHEAD, FRAME_HEADER_SIZE, MAGIC_BYTES, MAX_PAYLOAD_SIZE};

/// A parsed frame received over the serial link.
#[derive(Debug, PartialEq)]
pub struct Frame {
    pub frame_type: u8,
    pub payload: Vec<u8>,
}

impl Frame {
    /// Zero the payload in place. Secret-bearing frames (PIN digits, vault
    /// key, bridge secret, provisioned seeds, backup slot secrets) must be
    /// scrubbed once every handler is done with them, so the bytes do not
    /// linger in freed heap (FW-L3). Callers scrub at the dispatch site,
    /// after ALL consumers of the payload have run.
    pub fn scrub_payload(&mut self) {
        self.payload.zeroize();
    }
}

/// Errors that can occur when building or parsing a frame.
#[derive(Debug, PartialEq)]
pub enum FrameError {
    /// Input is shorter than the minimum frame size.
    TooShort,
    /// Magic bytes do not match `[0x48, 0x57]`.
    BadMagic,
    /// Payload length exceeds `MAX_PAYLOAD_SIZE`.
    PayloadTooLarge,
    /// CRC32 checksum does not match.
    BadCrc,
}

/// Build a complete frame from a type byte and payload slice.
///
/// Returns an error if the payload exceeds `MAX_PAYLOAD_SIZE`.
pub fn build_frame(frame_type: u8, payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(FrameError::PayloadTooLarge);
    }

    let length = payload.len() as u16;
    let length_bytes = length.to_be_bytes();

    // CRC covers type + length bytes + payload.
    let mut hasher = crate::crc32::Hasher::new();
    hasher.update(&[frame_type]);
    hasher.update(&length_bytes);
    hasher.update(payload);
    let crc = hasher.finalize();

    let mut frame = Vec::with_capacity(FRAME_OVERHEAD + payload.len());
    frame.extend_from_slice(&MAGIC_BYTES);
    frame.push(frame_type);
    frame.extend_from_slice(&length_bytes);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&crc.to_be_bytes());

    Ok(frame)
}

/// Send a frame through `buf` a piece at a time, instead of building it whole
/// beside whatever its payload is written from. The bytes are
/// [`build_frame`]'s. Returns the payload's length.
///
/// `emit` runs twice, and must write the same bytes both times: the length
/// goes out before the payload. An error after that leaves part of a frame on
/// the wire, which the reader's checksum rejects.
#[cfg(any(test, feature = "std"))]
pub fn stream_frame(
    frame_type: u8,
    emit: impl Fn(&mut dyn std::io::Write) -> std::io::Result<()>,
    buf: &mut [u8],
    send: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<usize> {
    use std::io::{Error, ErrorKind, Write};

    let len = crate::ws_frame::payload_len(&emit)?;
    if len > MAX_PAYLOAD_SIZE || buf.is_empty() {
        return Err(Error::new(ErrorKind::InvalidInput, format!("payload too large: {len} bytes")));
    }
    let mut out = Pieces { buf, filled: 0, taken: 0, crc: crate::crc32::Hasher::new(), send };
    out.write_all(&MAGIC_BYTES)?;
    // The checksum covers the type, the length and the payload.
    out.crc = crate::crc32::Hasher::new();
    out.write_all(&[frame_type])?;
    out.write_all(&(len as u16).to_be_bytes())?;
    out.taken = 0;
    emit(&mut out)?;
    if out.taken != len {
        return Err(Error::new(ErrorKind::InvalidData, "payload is not the length counted"));
    }
    let crc = core::mem::replace(&mut out.crc, crate::crc32::Hasher::new()).finalize();
    out.write_all(&crc.to_be_bytes())?;
    out.flush()?;
    Ok(len)
}

#[cfg(any(test, feature = "std"))]
struct Pieces<'a, F> {
    buf: &'a mut [u8],
    filled: usize,
    taken: usize,
    crc: crate::crc32::Hasher,
    send: F,
}

#[cfg(any(test, feature = "std"))]
impl<F: FnMut(&[u8]) -> std::io::Result<()>> std::io::Write for Pieces<'_, F> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.filled == self.buf.len() {
            self.flush()?;
        }
        let n = data.len().min(self.buf.len() - self.filled);
        self.buf[self.filled..self.filled + n].copy_from_slice(&data[..n]);
        self.crc.update(&data[..n]);
        self.filled += n;
        self.taken += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.filled > 0 {
            (self.send)(&self.buf[..self.filled])?;
            self.filled = 0;
        }
        Ok(())
    }
}

/// Parse and validate a frame from raw bytes.
///
/// Returns the decoded `Frame` on success, or a `FrameError` if the data is
/// malformed, too short, or the checksum fails.
pub fn parse_frame(data: &[u8]) -> Result<Frame, FrameError> {
    if data.len() < FRAME_OVERHEAD {
        return Err(FrameError::TooShort);
    }

    if data[0] != MAGIC_BYTES[0] || data[1] != MAGIC_BYTES[1] {
        return Err(FrameError::BadMagic);
    }

    let frame_type = data[2];
    let length = u16::from_be_bytes([data[3], data[4]]) as usize;

    if length > MAX_PAYLOAD_SIZE {
        return Err(FrameError::PayloadTooLarge);
    }

    // Ensure there is enough data for the declared payload plus the CRC.
    if data.len() < FRAME_HEADER_SIZE + length + 4 {
        return Err(FrameError::TooShort);
    }

    let payload = &data[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + length];
    let crc_bytes = &data[FRAME_HEADER_SIZE + length..FRAME_HEADER_SIZE + length + 4];
    let received_crc = u32::from_be_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);

    // Recompute CRC over type + length bytes + payload.
    let length_bytes = (length as u16).to_be_bytes();
    let mut hasher = crate::crc32::Hasher::new();
    hasher.update(&[frame_type]);
    hasher.update(&length_bytes);
    hasher.update(payload);
    let expected_crc = hasher.finalize();

    if received_crc != expected_crc {
        return Err(FrameError::BadCrc);
    }

    Ok(Frame {
        frame_type,
        payload: payload.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        FRAME_TYPE_PROVISION, FRAME_TYPE_NIP46_REQUEST, FRAME_TYPE_NIP46_RESPONSE,
        FRAME_TYPE_ACK, FRAME_TYPE_POLICY_LIST_REQUEST, FRAME_TYPE_POLICY_LIST_RESPONSE,
        FRAME_TYPE_POLICY_REVOKE, FRAME_TYPE_POLICY_UPDATE, MAX_PAYLOAD_SIZE,
        FRAME_TYPE_SET_NET_CONFIG,
        FRAME_TYPE_GET_NET_CONFIG, FRAME_TYPE_GET_NET_CONFIG_RESPONSE,
        FRAME_TYPE_PATCH_NET_CONFIG, FRAME_TYPE_SET_OPERATOR,
    };

    #[test]
    fn a_streamed_frame_is_the_built_one() {
        for (len, room) in [(0, 512), (1, 1), (500, 512), (506, 512), (507, 512), (14_600, 512), (MAX_PAYLOAD_SIZE, 512)] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let (mut out, mut buf) = (Vec::new(), vec![0; room]);
            let sent = stream_frame(
                0x35,
                |w| payload.chunks(97).try_for_each(|piece| w.write_all(piece)),
                &mut buf,
                |piece| {
                    assert!(!piece.is_empty() && piece.len() <= room);
                    out.extend_from_slice(piece);
                    Ok(())
                },
            );
            assert_eq!(sent.unwrap(), len);
            assert_eq!(out, build_frame(0x35, &payload).unwrap(), "{len} B through {room}");
        }
    }

    #[test]
    fn a_frame_that_cannot_be_sent_whole_is_an_error() {
        let mut sent = 0;
        let mut stream = |len: usize, room: usize, accept: usize| {
            sent = 0;
            let result = stream_frame(1, |w| w.write_all(&vec![7; len]), &mut vec![0; room], |piece| {
                sent += piece.len();
                if sent > accept { Err(std::io::Error::other("stalled")) } else { Ok(()) }
            });
            (result.is_err(), sent)
        };
        assert_eq!(stream(MAX_PAYLOAD_SIZE + 1, 512, usize::MAX), (true, 0));
        assert_eq!(stream(10, 0, usize::MAX), (true, 0));
        assert_eq!(stream(5_000, 512, 600), (true, 1_024), "nothing after the refused piece");

        let calls = core::cell::Cell::new(0);
        let changing = |w: &mut dyn std::io::Write| {
            calls.set(calls.get() + 1);
            w.write_all(&vec![7; 10 * calls.get()])
        };
        assert!(stream_frame(1, changing, &mut [0; 64], |_| Ok(())).is_err());
    }

    #[test]
    fn roundtrip_provision_frame() {
        let payload = vec![0xAB; 32];
        let bytes = build_frame(FRAME_TYPE_PROVISION, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_PROVISION);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn roundtrip_nip46_frame() {
        let payload = br#"{"id":"abc","method":"sign_event","params":["{}"]}"#.to_vec();
        let bytes = build_frame(FRAME_TYPE_NIP46_REQUEST, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_NIP46_REQUEST);
        assert_eq!(frame.payload, payload);

        // Response direction as well.
        let response_payload = br#"{"id":"abc","result":"sig"}"#.to_vec();
        let bytes = build_frame(FRAME_TYPE_NIP46_RESPONSE, &response_payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_NIP46_RESPONSE);
        assert_eq!(frame.payload, response_payload);
    }

    #[test]
    fn empty_ack_frame() {
        let bytes = build_frame(FRAME_TYPE_ACK, &[]).unwrap();
        // An empty ACK should be exactly FRAME_OVERHEAD bytes.
        assert_eq!(bytes.len(), FRAME_OVERHEAD);
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_ACK);
        assert!(frame.payload.is_empty());
    }

    #[test]
    fn bad_magic_is_rejected() {
        let mut bytes = build_frame(FRAME_TYPE_ACK, &[]).unwrap();
        bytes[0] = 0xFF; // corrupt first magic byte
        assert_eq!(parse_frame(&bytes), Err(FrameError::BadMagic));
    }

    #[test]
    fn bad_crc_is_rejected() {
        let mut bytes = build_frame(FRAME_TYPE_PROVISION, &[0x01; 16]).unwrap();
        // Flip the last byte of the CRC.
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        assert_eq!(parse_frame(&bytes), Err(FrameError::BadCrc));
    }

    #[test]
    fn too_short_is_rejected() {
        // Fewer bytes than the minimum frame overhead.
        let short = [0x48, 0x57, 0x01, 0x00];
        assert_eq!(parse_frame(&short), Err(FrameError::TooShort));

        // Empty slice.
        assert_eq!(parse_frame(&[]), Err(FrameError::TooShort));
    }

    #[test]
    fn payload_too_large_build() {
        let oversized = vec![0u8; MAX_PAYLOAD_SIZE + 1];
        assert_eq!(
            build_frame(FRAME_TYPE_PROVISION, &oversized),
            Err(FrameError::PayloadTooLarge)
        );
    }

    #[test]
    fn max_payload_roundtrip() {
        let payload = vec![0x5Au8; MAX_PAYLOAD_SIZE];
        let bytes = build_frame(FRAME_TYPE_PROVISION, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_PROVISION);
        assert_eq!(frame.payload.len(), MAX_PAYLOAD_SIZE);
        assert_eq!(frame.payload, payload);
    }

    // --- Policy management frame roundtrips ---

    #[test]
    fn roundtrip_policy_list_request() {
        let payload = vec![0x02]; // master_slot = 2
        let bytes = build_frame(FRAME_TYPE_POLICY_LIST_REQUEST, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_POLICY_LIST_REQUEST);
        assert_eq!(frame.payload, vec![0x02]);
    }

    #[test]
    fn roundtrip_policy_list_response() {
        // Simulated JSON payload.
        let payload = br#"[{"client_pubkey":"aa","label":"test","auto_approve":true}]"#.to_vec();
        let bytes = build_frame(FRAME_TYPE_POLICY_LIST_RESPONSE, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_POLICY_LIST_RESPONSE);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn roundtrip_policy_revoke() {
        // 1 byte slot + 64 bytes ASCII hex pubkey.
        let mut payload = vec![0x00]; // slot 0
        payload.extend_from_slice(&[b'a'; 64]);
        let bytes = build_frame(FRAME_TYPE_POLICY_REVOKE, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_POLICY_REVOKE);
        assert_eq!(frame.payload.len(), 65);
        assert_eq!(frame.payload[0], 0);
    }

    #[test]
    fn roundtrip_policy_update() {
        // 1 byte slot + JSON payload.
        let mut payload = vec![0x01]; // slot 1
        payload.extend_from_slice(br#"{"client_pubkey":"bb","auto_approve":false}"#);
        let bytes = build_frame(FRAME_TYPE_POLICY_UPDATE, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_POLICY_UPDATE);
        assert_eq!(frame.payload[0], 1);
    }

    #[test]
    fn roundtrip_set_net_config_frame() {
        let payload = br#"{"ssid":"h","password":"p","relays":["wss://r"],"mode":"wifi"}"#.to_vec();
        let bytes = build_frame(FRAME_TYPE_SET_NET_CONFIG, &payload).unwrap();
        let frame = parse_frame(&bytes).unwrap();
        assert_eq!(frame.frame_type, FRAME_TYPE_SET_NET_CONFIG);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn usb_network_and_operator_frame_numbers_are_fixed_and_roundtrip() {
        assert_eq!(FRAME_TYPE_GET_NET_CONFIG, 0x5c);
        assert_eq!(FRAME_TYPE_GET_NET_CONFIG_RESPONSE, 0x5d);
        assert_eq!(FRAME_TYPE_PATCH_NET_CONFIG, 0x5e);
        assert_eq!(FRAME_TYPE_SET_OPERATOR, 0x5f);

        let get = parse_frame(&build_frame(FRAME_TYPE_GET_NET_CONFIG, &[]).unwrap()).unwrap();
        assert!(get.payload.is_empty());
        let operator_payload = [0xabu8; 36];
        let set = parse_frame(
            &build_frame(FRAME_TYPE_SET_OPERATOR, &operator_payload).unwrap(),
        )
        .unwrap();
        assert_eq!(set.payload, operator_payload);
    }
}
