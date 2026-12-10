# Compliance status (spec v1.1 implementation checklist)

Status of each item from the spec's *Implementation Guide → Compliance Checklist*.
✅ done and tested · 🟡 partial · ❌ not done.

## Formats & crypto

| Item | Status | Where / notes |
|---|---|---|
| All test vectors in `I2PFS-testvectors-v1.1.json` pass | ❌ | The file is only published on the I2P eepSite and is not in this repo. Every vector category has a deterministic entry point ready (`wrap_with_ephemeral`, `seal_locator_with_nonce`, `build_provider_record_with_nonce`, `build_mp_record_with_nonce`, `dht_id_attempt`, `build_dag` with a fixed `ReadCap`). Only the spec's example access link is checked byte for byte. |
| Parsers reject reserved bits, trailing bytes, oversize objects; all parsers fuzzed | 🟡 | Strict codecs with malformation tests; property tests over every parser (`tests/parsers.rs`, per-module `proptest!`). A cargo-fuzz target covers all parsers (`fuzz/`) but has not been run here (needs nightly). |
| ACI verified before any block is stored, forwarded or decrypted | ✅ | `BlockStore::put`, `dag::verify_block` in `read_dag` and `fetch_dag`; forged-data provider test. |
| Ed25519 verification strict; X25519 rejects non-contributory secrets | ✅ | `verify_strict` for PROVIDER, MP_VALUE and DHT certificates; `was_contributory` in wrap/unwrap with small-order tests. |
| Secrets zeroized; none in logs, file names or DB keys | 🟡 | `Zeroizing`/`ZeroizeOnDrop` for node secret, ReadCaps, chunk/wrap/locator/PSK keys, period keys, recipient and channel keys. DB keys are keyed hashes, values encrypted. Sensitive types have redacted `Debug`; SAM errors display only the result code. Noise handshake/transport state zeroization is left to `snow`. |

## Identity separation

| Item | Status | Where / notes |
|---|---|---|
| Separate DHT, Provider, Client and Seed Destinations | ✅ | `transport::{DhtSession, ProviderSession, ClientSession, SeedSession}` are distinct types. |
| Content-specific DHT RPCs only from Client sessions, without certificates; routers reject certified ones | ✅ | `ClientDht` is built from a `ClientSession` and never attaches a cert; `Dht::handle` answers certified content requests with `PROTOCOL_ERROR` (tested). |
| New Client session per operation from a pre-built pool; Client LeaseSets unpublished | ✅ | `ClientPool` (2 spares); `i2cp.dontPublishLeaseSet=true`. |
| Provider and Seed use encrypted LeaseSets; `b33` resolution verified at startup | ✅ | `i2cp.leaseSetType=5`; `Node::start` refuses to run if its own `b33` does not resolve. Peers are dialled by `b33`. |
| Per-(period, dht_key) PROVIDER signer keys | ✅ | `identity::provider_signer` (unlinkability test). |

## Behaviour

| Item | Status | Where / notes |
|---|---|---|
| Only root ACIs announced; next-epoch pre-announcement in the last 30 min | ✅ | `Node::announce`, `replicate::spawn_announcer`. |
| Only PINNED and REPLICA content announced, never CACHED | ✅ | `Retention::is_announced`, `replicate::announceable`. |
| Pull-on-offer replication with random announcement delay; Seed lifecycle | ✅ | `replicate::{seed_publication, become_replica}`; seed closes after R complete downloads or 24 h; publisher's Provider stays quiet for one epoch after the seed closes. |
| Timeout escalation, multi-provider fetch, resumable checkpoints | ✅ | `anonswap::fetch` (stage-timeout racing, up to 3 providers, stall deadline). The local block store is the checkpoint instead of a plaintext bitmap. |
| Noise Rekey every 1,024 messages; sessions ≤ 600 s | ✅ | `anonswap::session::Channel`, provider/consumer session caps. |
| Token buckets, priority classes, congestion responses | 🟡 | `sched::Qos`: per-class buckets, strict priority with the P4 floor, DHT-timeout and connect-failure signals with 120 s hysteresis, α = 1 and P4 pause. Not done: write coalescing timer, round-robin within a class, AIMD window, RTT-inflation and repeated-BUSY signals. |

## Known gaps beyond the checklist

- CLI commands open the stores directly, so `put`/`get`/`pin`/`mp` cannot run while `i2pfs run` holds them.
- Provider identity rotates on restart only (not while running across a 24 h period boundary).
- DHT identity rotation at the 48 h boundary with the 60 min overlap is not implemented while running.
- Repair does not re-hash the whole local DAG before offering.
