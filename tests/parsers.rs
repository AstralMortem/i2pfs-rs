//! Every parser exposed to untrusted bytes must reject garbage without panicking, and
//! sensitive types must never print their contents.

use i2pfs::aci::{Aci, Codec, ReadCap, decode_link};
use i2pfs::anonswap::wire::{decode_frames, parse_hello};
use i2pfs::crypto::decode_recipient_key;
use i2pfs::dag::{parse_index, parse_root};
use i2pfs::dht::wire::Message;
use i2pfs::identity::DhtCert;
use i2pfs::records::{
    MpRecord, ProviderContact, ProviderRecord, build_provider_record, decode_channel,
};
use i2pfs::store::open_node_secret;
use i2pfs::transport::{Destination, PrivateDestination};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn binary_parsers_never_panic(b in proptest::collection::vec(any::<u8>(), 0..1200)) {
        let _ = Aci::from_bytes(&b);
        let _ = ReadCap::from_bytes(&b);
        let _ = parse_root(&b);
        let _ = parse_index(&b);
        let _ = decode_frames(&b);
        let _ = Message::decode(&b);
        let _ = DhtCert::parse(&b);
        let _ = ProviderRecord::parse(&b);
        let _ = MpRecord::parse(&b);
        let _ = Destination::from_bytes(&b);
        let _ = Destination::split_prefix(&b);
        // Argon2id is deliberately slow: only exercise the cheap format checks here.
        if b.len() != 68 {
            let _ = open_node_secret(&b, b"pw");
        }
    }

    #[test]
    fn hello_parser_never_panics(h in any::<[u8; 32]>(), head in any::<[u8; 8]>()) {
        let mut full = [0u8; 40];
        full[..8].copy_from_slice(&head);
        full[8..].copy_from_slice(&h);
        let _ = parse_hello(&full);
    }

    #[test]
    fn text_parsers_never_panic(s in "\\PC{0,200}") {
        let _ = decode_link(&s);
        let _ = decode_recipient_key(&s);
        let _ = decode_channel(&s);
        let _ = Destination::from_base64(&s);
        let _ = PrivateDestination::from_base64(&s);
    }
}

#[test]
fn node_key_with_valid_layout_but_wrong_secret_is_rejected() {
    let mut fake = b"I2NK".to_vec();
    fake.resize(68, 0x5A);
    assert!(open_node_secret(&fake, b"pw").is_err());
}

#[test]
fn sensitive_types_print_nothing() {
    let aci = Aci::for_block(Codec::Root, b"secret content");
    let contact = ProviderContact {
        signing_pub: [0xAB; 32],
        noise_static: [0xCD; 32],
    };
    let rec = ProviderRecord::parse(&build_provider_record(&[1; 32], &aci, 1, &contact, 0, 60))
        .expect("valid");
    for s in [
        format!("{aci:?}"),
        format!("{:?}", ReadCap::from_key([7; 32])),
        format!("{contact:?}"),
        format!("{rec:?}"),
    ] {
        assert!(s.ends_with("(<redacted>)"), "{s}");
    }
}
