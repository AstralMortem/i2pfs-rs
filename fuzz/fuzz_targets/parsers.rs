//! `cargo +nightly fuzz run parsers` — the first byte picks the parser, the rest is its input.
#![no_main]

use i2pfs::aci::{Aci, ReadCap, decode_link};
use i2pfs::anonswap::wire::{decode_frames, parse_hello};
use i2pfs::dag::{parse_index, parse_root};
use i2pfs::dht::wire::Message;
use i2pfs::identity::DhtCert;
use i2pfs::records::{MpRecord, ProviderRecord};
use i2pfs::store::open_node_secret;
use i2pfs::transport::Destination;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&which, input)) = data.split_first() else { return };
    match which % 11 {
        0 => drop(parse_root(input)),
        1 => drop(parse_index(input)),
        2 => drop(decode_frames(input)),
        3 => drop(Message::decode(input)),
        4 => drop(ProviderRecord::parse(input)),
        5 => drop(MpRecord::parse(input)),
        6 => drop(DhtCert::parse(input)),
        7 => {
            if let Ok(h) = <[u8; 40]>::try_from(input) {
                let _ = parse_hello(&h);
            }
        }
        8 => {
            if let Ok(s) = std::str::from_utf8(input) {
                drop(decode_link(s));
            }
        }
        9 => {
            let _ = Aci::from_bytes(input);
            drop(ReadCap::from_bytes(input));
            drop(Destination::from_bytes(input));
        }
        _ => {
            // Only malformed key files: a well-formed one costs a full Argon2id run.
            if input.len() != 68 {
                drop(open_node_secret(input, b"fuzz"));
            }
        }
    }
});
