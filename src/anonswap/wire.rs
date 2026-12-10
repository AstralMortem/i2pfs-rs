//! AnonSwap HELLO preamble and frames inside decrypted Noise messages.

use crate::aci::Aci;
use crate::consts::{
    ACI_BYTES, ANONSWAP_FRAME_HEADER_BYTES, ANONSWAP_HELLO_BYTES, ANONSWAP_MAX_WANT_PER_FRAME,
    MAX_BLOCK_SIZE, OBJECT_VERSION, Status,
};

const HELLO_MAGIC: &[u8; 4] = b"I2AS";

/// Cleartext preamble naming the content by its epoch DHT key.
#[must_use]
pub fn hello(dht_key: &[u8; 32]) -> [u8; ANONSWAP_HELLO_BYTES] {
    let mut h = [0u8; ANONSWAP_HELLO_BYTES];
    h[..4].copy_from_slice(HELLO_MAGIC);
    h[4] = OBJECT_VERSION;
    h[8..].copy_from_slice(dht_key);
    h
}

/// Returns the DHT key of a well-formed HELLO.
#[must_use]
pub fn parse_hello(h: &[u8; ANONSWAP_HELLO_BYTES]) -> Option<[u8; 32]> {
    (&h[..4] == HELLO_MAGIC && h[4] == OBJECT_VERSION && h[5..8] == [0, 0, 0])
        .then(|| h[8..].try_into().expect("32 bytes"))
}

/// One frame. `Block` borrows from the decrypted message.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// Request 1–16 blocks.
    Want(Vec<Aci>),
    /// A requested block.
    Block {
        /// Its ACI.
        aci: Aci,
        /// Its bytes (unverified until checked against `aci`).
        data: &'a [u8],
    },
    /// The provider will not send this block.
    DontHave {
        /// Requested ACI.
        aci: Aci,
        /// Reason.
        status: Status,
    },
    /// Withdraw a request.
    Cancel(Aci),
    /// Ignored filler of this many bytes.
    Padding(usize),
    /// End of session.
    Close(Status),
}

impl Frame<'_> {
    /// Appends the serialized frame to `out`.
    ///
    /// # Panics
    /// If a `Want` has 0 or more than 16 ACIs, or a `Block` exceeds the block size limit.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let (ty, len) = match self {
            Self::Want(acis) => {
                assert!(
                    (1..=ANONSWAP_MAX_WANT_PER_FRAME).contains(&acis.len()),
                    "WANT carries 1–16 ACIs"
                );
                (0x01, acis.len() * ACI_BYTES)
            }
            Self::Block { data, .. } => {
                assert!(
                    !data.is_empty() && data.len() <= MAX_BLOCK_SIZE,
                    "block size within limits"
                );
                (0x02, ACI_BYTES + data.len())
            }
            Self::DontHave { .. } => (0x03, ACI_BYTES + 1),
            Self::Cancel(_) => (0x04, ACI_BYTES),
            Self::Padding(n) => (0x05, *n),
            Self::Close(_) => (0x0F, 1),
        };
        out.push(ty);
        out.extend_from_slice(
            &u16::try_from(len)
                .expect("frames fit a u16 length")
                .to_le_bytes(),
        );
        match self {
            Self::Want(acis) => acis
                .iter()
                .for_each(|a| out.extend_from_slice(a.as_bytes())),
            Self::Block { aci, data } => {
                out.extend_from_slice(aci.as_bytes());
                out.extend_from_slice(data);
            }
            Self::DontHave { aci, status } => {
                out.extend_from_slice(aci.as_bytes());
                out.push(*status as u8);
            }
            Self::Cancel(aci) => out.extend_from_slice(aci.as_bytes()),
            Self::Padding(n) => out.resize(out.len() + n, 0),
            Self::Close(status) => out.push(*status as u8),
        }
    }
}

/// Parses every frame of one decrypted message. Any violation is a protocol error.
///
/// # Errors
/// [`Status::ProtocolError`].
pub fn decode_frames(mut buf: &[u8]) -> Result<Vec<Frame<'_>>, Status> {
    const ERR: Status = Status::ProtocolError;
    let mut frames = Vec::new();
    while !buf.is_empty() {
        if buf.len() < ANONSWAP_FRAME_HEADER_BYTES {
            return Err(ERR);
        }
        let ty = buf[0];
        let len = usize::from(u16::from_le_bytes([buf[1], buf[2]]));
        let p = buf
            .get(ANONSWAP_FRAME_HEADER_BYTES..ANONSWAP_FRAME_HEADER_BYTES + len)
            .ok_or(ERR)?;
        let aci = || Aci::from_bytes(&p[..ACI_BYTES]).map_err(|_| ERR);
        let status = |b: u8| Status::try_from(b).map_err(|_| ERR);
        frames.push(match (ty, len) {
            (0x01, n)
                if n > 0
                    && n.is_multiple_of(ACI_BYTES)
                    && n / ACI_BYTES <= ANONSWAP_MAX_WANT_PER_FRAME =>
            {
                Frame::Want(
                    p.as_chunks::<ACI_BYTES>()
                        .0
                        .iter()
                        .map(|c| Aci::from_bytes(c).map_err(|_| ERR))
                        .collect::<Result<_, _>>()?,
                )
            }
            (0x02, n) if n > ACI_BYTES && n <= ACI_BYTES + MAX_BLOCK_SIZE => Frame::Block {
                aci: aci()?,
                data: &p[ACI_BYTES..],
            },
            (0x03, n) if n == ACI_BYTES + 1 => Frame::DontHave {
                aci: aci()?,
                status: status(p[ACI_BYTES])?,
            },
            (0x04, n) if n == ACI_BYTES => Frame::Cancel(aci()?),
            (0x05, n) => Frame::Padding(n),
            (0x0F, 1) => Frame::Close(status(p[0])?),
            _ => return Err(ERR),
        });
        buf = &buf[ANONSWAP_FRAME_HEADER_BYTES + len..];
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::aci::Codec;

    fn a(n: u8) -> Aci {
        Aci::for_block(Codec::Raw, &[n])
    }

    #[test]
    fn hello_layout_and_validation() {
        let h = hello(&[7; 32]);
        assert_eq!(&h[..8], b"I2AS\x01\0\0\0");
        assert_eq!(parse_hello(&h), Some([7; 32]));
        for (i, v) in [(0, b'X'), (4, 2), (5, 1), (7, 1)] {
            let mut bad = h;
            bad[i] = v;
            assert_eq!(parse_hello(&bad), None, "byte {i}");
        }
    }

    #[test]
    fn frames_round_trip_in_one_message() {
        let block = vec![0xAB; 32_784];
        let frames = vec![
            Frame::Want((0..16).map(a).collect()),
            Frame::Block {
                aci: a(1),
                data: &block,
            },
            Frame::DontHave {
                aci: a(2),
                status: Status::Busy,
            },
            Frame::Cancel(a(3)),
            Frame::Padding(5),
            Frame::Close(Status::Ok),
        ];
        let mut buf = Vec::new();
        frames.iter().for_each(|f| f.encode_into(&mut buf));
        assert_eq!(decode_frames(&buf), Ok(frames));
        let mut want1 = Vec::new();
        Frame::Want(vec![a(1)]).encode_into(&mut want1);
        assert_eq!(want1.len(), 39, "spec wire size of WANT(1)");
    }

    #[test]
    fn malformed_frames_are_protocol_errors() {
        let enc = |f: Frame<'_>| {
            let mut b = Vec::new();
            f.encode_into(&mut b);
            b
        };
        let cases: Vec<Vec<u8>> = vec![
            vec![0x06, 0, 0],                              // reserved type
            vec![0x10, 0, 0],                              // reserved type
            vec![0x01, 0, 0],                              // empty WANT
            vec![0x01, 35, 0],                             // WANT not a multiple of 36 (and short)
            [&[0x01, 0x44, 0x02][..], &[0; 612]].concat(), // 17 ACIs
            vec![0x0F, 2, 0, 0, 0],                        // CLOSE wrong length
            vec![0x0F, 1, 0, 0xFF],                        // CLOSE unknown status
            vec![0x02, 36, 0],                             // BLOCK without data (and short)
            vec![0x03],                                    // truncated header
            enc(Frame::Cancel(a(1)))[..20].to_vec(),       // truncated payload
        ];
        for (i, c) in cases.iter().enumerate() {
            assert_eq!(decode_frames(c), Err(Status::ProtocolError), "case {i}");
        }
        let mut bad_aci = enc(Frame::Cancel(a(1)));
        bad_aci[3] = 9; // ACI version
        assert_eq!(decode_frames(&bad_aci), Err(Status::ProtocolError));
        let too_big = [
            &[0x02][..],
            &u16::try_from(36 + MAX_BLOCK_SIZE + 1)
                .expect("fits")
                .to_le_bytes(),
            &vec![0; 36 + MAX_BLOCK_SIZE + 1],
        ]
        .concat();
        assert_eq!(decode_frames(&too_big), Err(Status::ProtocolError));
    }

    proptest! {
        #[test]
        fn decode_never_panics(b in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = decode_frames(&b);
        }
    }
}
