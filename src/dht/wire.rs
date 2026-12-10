//! DHT RPC messages: 12-byte header, optional 108-byte certificate, type-specific body.

use crate::aci::Aci;
use crate::consts::{ACI_BYTES, DHT_MAX_MESSAGE_BYTES, OBJECT_VERSION, Status};
use crate::identity::{DHT_CERT_BYTES, DhtCert};
use crate::records::{MP_RECORD_BYTES, PROVIDER_RECORD_BYTES};
use crate::transport::Destination;

const HEADER_BYTES: usize = 12;
const FLAG_HAS_CERT: u16 = 0x0001;
/// Max node entries in a `NODES` reply.
pub const MAX_NODES: usize = 20;
/// Max node entries in `PROVIDERS` / `MP` replies.
pub const MAX_CLOSER: usize = 16;
/// Max records in a `PROVIDERS` reply.
pub const MAX_PROVIDERS_PER_REPLY: usize = 8;

/// Why a datagram is not a valid DHT message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    /// Bad version, reserved bits, unknown type, wrong body length or too large.
    #[error("malformed DHT message")]
    Malformed,
}

/// A node as listed in `NodeList`s: its DHT ID and full Destination.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Contact {
    /// `DHT_ID`.
    pub id: [u8; 32],
    /// DHT session Destination.
    pub dest: Destination,
}

/// Message bodies, one per registry entry.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Body {
    /// Liveness / certificate exchange.
    Ping,
    /// Reply to `Ping`.
    Pong,
    /// Closest nodes to `target`.
    FindNode {
        /// Key or ID to look up.
        target: [u8; 32],
    },
    /// Reply to `FindNode`.
    Nodes(Vec<Contact>),
    /// PROVIDER records under a key (Client sessions only).
    GetProviders {
        /// Content DHT key.
        key: [u8; 32],
    },
    /// Reply to `GetProviders`.
    Providers {
        /// Raw records (≤ 8), verified by the consumer.
        records: Vec<[u8; PROVIDER_RECORD_BYTES]>,
        /// Closer nodes (≤ 16).
        closer: Vec<Contact>,
    },
    /// Store one PROVIDER record (Client sessions only).
    AddProvider(Box<[u8; PROVIDER_RECORD_BYTES]>),
    /// Newest MP_VALUE under a key (Client sessions only).
    GetMp {
        /// MP DHT key.
        key: [u8; 32],
    },
    /// Reply to `GetMp`.
    Mp {
        /// The stored record, if any.
        record: Option<Box<[u8; MP_RECORD_BYTES]>>,
        /// Closer nodes (≤ 16).
        closer: Vec<Contact>,
    },
    /// Store one MP_VALUE record (Client sessions only).
    PutMp(Box<[u8; MP_RECORD_BYTES]>),
    /// Ask a node to become a replica (Client sessions only).
    ReplicateOffer {
        /// Root ACI of the DAG.
        root: Aci,
        /// Plaintext size, for quota decisions.
        total_size: u64,
        /// Seed contact `signing_pub ‖ noise_static`.
        contact: [u8; 64],
    },
    /// Status reply to stores and offers.
    Result(Status),
}

impl Body {
    const fn type_byte(&self) -> u8 {
        match self {
            Self::Ping => 0x01,
            Self::Pong => 0x02,
            Self::FindNode { .. } => 0x03,
            Self::Nodes(_) => 0x04,
            Self::GetProviders { .. } => 0x05,
            Self::Providers { .. } => 0x06,
            Self::AddProvider(_) => 0x07,
            Self::GetMp { .. } => 0x08,
            Self::Mp { .. } => 0x09,
            Self::PutMp(_) => 0x0A,
            Self::ReplicateOffer { .. } => 0x0B,
            Self::Result(_) => 0x0C,
        }
    }

    /// Requests that reveal content interest; routers refuse them when certified.
    #[must_use]
    pub const fn is_content_request(&self) -> bool {
        matches!(
            self,
            Self::GetProviders { .. }
                | Self::AddProvider(_)
                | Self::GetMp { .. }
                | Self::PutMp(_)
                | Self::ReplicateOffer { .. }
        )
    }

    /// True for requests (as opposed to responses).
    #[must_use]
    pub const fn is_request(&self) -> bool {
        matches!(self, Self::Ping | Self::FindNode { .. }) || self.is_content_request()
    }
}

/// One DHT RPC message.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    /// Request ID, echoed in the response.
    pub txid: u64,
    /// Sender's identity certificate, if attached.
    pub cert: Option<DhtCert>,
    /// Payload.
    pub body: Body,
}

fn put_nodes(out: &mut Vec<u8>, nodes: &[Contact]) {
    out.push(u8::try_from(nodes.len()).expect("node lists are capped at 20"));
    for n in nodes {
        out.extend_from_slice(&n.id);
        let dest = n.dest.as_bytes();
        out.extend_from_slice(
            &u16::try_from(dest.len())
                .expect("destinations are < 64 KiB")
                .to_le_bytes(),
        );
        out.extend_from_slice(dest);
    }
}

impl Message {
    /// Serializes the message.
    ///
    /// # Errors
    /// [`WireError::Malformed`] if it exceeds 10,240 bytes or a list exceeds its cap.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut b = Vec::with_capacity(512);
        b.push(OBJECT_VERSION);
        b.push(self.body.type_byte());
        b.extend_from_slice(
            &(if self.cert.is_some() {
                FLAG_HAS_CERT
            } else {
                0
            })
            .to_le_bytes(),
        );
        b.extend_from_slice(&self.txid.to_le_bytes());
        if let Some(c) = &self.cert {
            b.extend_from_slice(&c.to_bytes());
        }
        match &self.body {
            Body::Ping | Body::Pong => {}
            Body::FindNode { target: k }
            | Body::GetProviders { key: k }
            | Body::GetMp { key: k } => b.extend_from_slice(k),
            Body::Nodes(nodes) => {
                if nodes.len() > MAX_NODES {
                    return Err(WireError::Malformed);
                }
                put_nodes(&mut b, nodes);
            }
            Body::Providers { records, closer } => {
                if records.len() > MAX_PROVIDERS_PER_REPLY || closer.len() > MAX_CLOSER {
                    return Err(WireError::Malformed);
                }
                b.push(u8::try_from(records.len()).expect("≤ 8"));
                records.iter().for_each(|r| b.extend_from_slice(r));
                put_nodes(&mut b, closer);
            }
            Body::AddProvider(r) => b.extend_from_slice(&r[..]),
            Body::Mp { record, closer } => {
                if closer.len() > MAX_CLOSER {
                    return Err(WireError::Malformed);
                }
                b.push(u8::from(record.is_some()));
                if let Some(r) = record {
                    b.extend_from_slice(&r[..]);
                }
                put_nodes(&mut b, closer);
            }
            Body::PutMp(r) => b.extend_from_slice(&r[..]),
            Body::ReplicateOffer {
                root,
                total_size,
                contact,
            } => {
                b.extend_from_slice(root.as_bytes());
                b.extend_from_slice(&total_size.to_le_bytes());
                b.extend_from_slice(contact);
            }
            Body::Result(s) => b.push(*s as u8),
        }
        if b.len() > DHT_MAX_MESSAGE_BYTES {
            return Err(WireError::Malformed);
        }
        Ok(b)
    }

    /// Parses a datagram strictly: reserved bits zero, exact body length, list caps.
    ///
    /// # Errors
    /// [`WireError::Malformed`].
    pub fn decode(b: &[u8]) -> Result<Self, WireError> {
        if b.len() < HEADER_BYTES || b.len() > DHT_MAX_MESSAGE_BYTES || b[0] != OBJECT_VERSION {
            return Err(WireError::Malformed);
        }
        let msg_type = b[1];
        let flags = u16::from_le_bytes([b[2], b[3]]);
        if flags & !FLAG_HAS_CERT != 0 {
            return Err(WireError::Malformed);
        }
        let txid = u64::from_le_bytes(b[4..12].try_into().expect("8 bytes"));
        let mut r = Reader(&b[HEADER_BYTES..]);
        let cert = if flags & FLAG_HAS_CERT != 0 {
            Some(DhtCert::parse(r.take(DHT_CERT_BYTES)?).map_err(|_| WireError::Malformed)?)
        } else {
            None
        };
        let body = match msg_type {
            0x01 => Body::Ping,
            0x02 => Body::Pong,
            0x03 => Body::FindNode { target: r.array()? },
            0x04 => Body::Nodes(r.nodes(MAX_NODES)?),
            0x05 => Body::GetProviders { key: r.array()? },
            0x06 => {
                let n = usize::from(r.u8()?);
                if n > MAX_PROVIDERS_PER_REPLY {
                    return Err(WireError::Malformed);
                }
                let records = (0..n).map(|_| r.array()).collect::<Result<_, _>>()?;
                Body::Providers {
                    records,
                    closer: r.nodes(MAX_CLOSER)?,
                }
            }
            0x07 => Body::AddProvider(Box::new(r.array()?)),
            0x08 => Body::GetMp { key: r.array()? },
            0x09 => {
                let record = match r.u8()? {
                    0 => None,
                    1 => Some(Box::new(r.array()?)),
                    _ => return Err(WireError::Malformed),
                };
                Body::Mp {
                    record,
                    closer: r.nodes(MAX_CLOSER)?,
                }
            }
            0x0A => Body::PutMp(Box::new(r.array()?)),
            0x0B => Body::ReplicateOffer {
                root: Aci::from_bytes(r.take(ACI_BYTES)?).map_err(|_| WireError::Malformed)?,
                total_size: u64::from_le_bytes(r.array()?),
                contact: r.array()?,
            },
            0x0C => Body::Result(Status::try_from(r.u8()?).map_err(|_| WireError::Malformed)?),
            _ => return Err(WireError::Malformed),
        };
        if !r.0.is_empty() {
            return Err(WireError::Malformed);
        }
        Ok(Self { txid, cert, body })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.0.len() < n {
            return Err(WireError::Malformed);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        Ok(self.take(N)?.try_into().expect("take returned N bytes"))
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn nodes(&mut self, cap: usize) -> Result<Vec<Contact>, WireError> {
        let n = usize::from(self.u8()?);
        if n > cap {
            return Err(WireError::Malformed);
        }
        (0..n)
            .map(|_| {
                let id = self.array()?;
                let len = usize::from(u16::from_le_bytes(self.array()?));
                let dest =
                    Destination::from_bytes(self.take(len)?).map_err(|_| WireError::Malformed)?;
                Ok(Contact { id, dest })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::aci::Codec;
    use crate::identity::{dht_signing_key, mine_dht_id};

    fn contact(i: u8) -> Contact {
        Contact {
            id: [i; 32],
            dest: Destination::synthetic([i; 32], i),
        }
    }

    fn cert() -> DhtCert {
        let k = dht_signing_key(&[1; 32], 3);
        let (_, nonce) = mine_dht_id(k.verifying_key().as_bytes(), 3, 4);
        DhtCert::build(&k, 3, nonce, b"dest")
    }

    fn all_bodies() -> Vec<Body> {
        vec![
            Body::Ping,
            Body::Pong,
            Body::FindNode { target: [1; 32] },
            Body::Nodes((0..20).map(contact).collect()),
            Body::GetProviders { key: [2; 32] },
            Body::Providers {
                records: vec![[3; 238]; 8],
                closer: (0..16).map(contact).collect(),
            },
            Body::AddProvider(Box::new([4; 238])),
            Body::GetMp { key: [5; 32] },
            Body::Mp {
                record: Some(Box::new([6; 218])),
                closer: vec![contact(1)],
            },
            Body::Mp {
                record: None,
                closer: vec![],
            },
            Body::PutMp(Box::new([7; 218])),
            Body::ReplicateOffer {
                root: Aci::for_block(Codec::Root, b"r"),
                total_size: 99,
                contact: [8; 64],
            },
            Body::Result(Status::Stale),
        ]
    }

    #[test]
    fn every_body_round_trips_with_and_without_cert() {
        for body in all_bodies() {
            for cert in [None, Some(cert())] {
                let m = Message {
                    txid: 0xDEAD_BEEF,
                    cert,
                    body: body.clone(),
                };
                let raw = m.encode().expect("fits");
                assert!(raw.len() <= DHT_MAX_MESSAGE_BYTES);
                assert_eq!(Message::decode(&raw), Ok(m));
            }
        }
    }

    #[test]
    fn max_size_replies_fit_in_one_datagram() {
        let full = Message {
            txid: 1,
            cert: Some(cert()),
            body: Body::Providers {
                records: vec![[0; 238]; 8],
                closer: (0..16).map(contact).collect(),
            },
        };
        assert!(full.encode().expect("fits").len() <= DHT_MAX_MESSAGE_BYTES);
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let ok = Message {
            txid: 1,
            cert: None,
            body: Body::FindNode { target: [0; 32] },
        }
        .encode()
        .expect("ok");
        let mutate = |i: usize, v: u8| {
            let mut b = ok.clone();
            b[i] = v;
            Message::decode(&b)
        };
        assert_eq!(mutate(0, 2), Err(WireError::Malformed), "version");
        assert_eq!(mutate(1, 0x0D), Err(WireError::Malformed), "type");
        assert_eq!(mutate(2, 2), Err(WireError::Malformed), "reserved flag");
        assert_eq!(
            mutate(3, 1),
            Err(WireError::Malformed),
            "reserved flag high"
        );
        assert_eq!(
            mutate(2, 1),
            Err(WireError::Malformed),
            "HAS_CERT without cert"
        );
        assert_eq!(
            Message::decode(&[&ok[..], &[0]].concat()),
            Err(WireError::Malformed),
            "trailing"
        );
        assert_eq!(
            Message::decode(&ok[..ok.len() - 1]),
            Err(WireError::Malformed),
            "short"
        );
        let bad_status = [1, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0C];
        assert_eq!(Message::decode(&bad_status), Err(WireError::Malformed));
        let too_many = Message {
            txid: 1,
            cert: None,
            body: Body::Nodes((0..21u8).map(contact).collect()),
        };
        assert_eq!(too_many.encode(), Err(WireError::Malformed));
    }

    #[test]
    fn request_classification() {
        let content: Vec<_> = all_bodies()
            .into_iter()
            .filter(Body::is_content_request)
            .map(|b| b.type_byte())
            .collect();
        assert_eq!(content, [0x05, 0x07, 0x08, 0x0A, 0x0B]);
        assert!(Body::Ping.is_request() && Body::FindNode { target: [0; 32] }.is_request());
        assert!(!Body::Pong.is_request() && !Body::Result(Status::Ok).is_request());
    }

    proptest! {
        #[test]
        fn decode_never_panics(b in proptest::collection::vec(any::<u8>(), 0..1200)) {
            let _ = Message::decode(&b);
        }

        #[test]
        fn decode_never_panics_on_valid_headers(t in 1u8..=12, flags in 0u8..2, body in proptest::collection::vec(any::<u8>(), 0..800)) {
            let mut b = vec![1, t, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            b.extend(body);
            let _ = Message::decode(&b);
        }
    }
}

redacted_debug!(Message);

redacted_debug!(Body);
