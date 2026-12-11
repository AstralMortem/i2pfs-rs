# i2pfs-rs

Rust implementation of **I2PFS** v1.1, an anonymous, content-addressed distributed file
system for the I2P network. The normative specification lives at
[AstralMortem/i2pfs-spec](https://github.com/AstralMortem/i2pfs-spec); see
[`docs/compliance.md`](docs/compliance.md) for what is implemented.

## Requirements

- An I2P router with SAM v3.3 enabled and `b33` (encrypted LeaseSet) support.
  i2pd works out of the box (`i2pd --daemon`; SAM listens on `127.0.0.1:7656`).
- `clang`/`libclang` to build RocksDB.

## Usage

```sh
export I2PFS_PASSPHRASE='…'          # or type it when prompted
i2pfs init                            # create node.key
i2pfs run                             # node daemon; prints its DHT Destination for bootstrap lists
```

Other nodes list that Destination (one Base64 line per node) in
`~/.local/share/i2pfs/bootstrap.txt` or pass `--bootstrap <file>`.

With the daemon stopped:

```sh
i2pfs put photo.jpg                   # prints i2pfs:<aci>#i2pfsrc:<readcap> (keep it secret)
i2pfs put doc.pdf --to i2pfsrk:…      # recipients can open it with the ACI alone
i2pfs get 'i2pfs:…#i2pfsrc:…' -o out  # fetches over I2P, verifies, decrypts
i2pfs recipient new                   # create your own i2pfsrk: key
i2pfs mp new                          # create a mutable pointer channel (i2pfsmp:…)
i2pfs mp publish i2pfsmp:… i2pfs:…    # point it at a new version
i2pfs mp resolve i2pfsmp:…
i2pfs pin i2pfs:… / i2pfs unpin i2pfs:… / i2pfs gc
```

### Joining the network

A node joins through saved peers, `bootstrap.txt`, and, if it still has fewer than 3 peers,
signed lists fetched over I2P from eepSites (`--bootstrap-url http://<name>.i2p/bootstrap.txt
--bootstrap-key i2pfsbk:…`, or the built-in `http://i2pfs-bootstrap.i2p/bootstrap.txt`). A node keeps the same DHT Destination
across restarts for its 48 h epoch.

Seed operators publish a list like this (refresh it at least every 48 h):

```sh
i2pfs bootstrap keygen seed.key          # prints the i2pfsbk: key users trust
i2pfs dht-address > dests.txt            # this node's current address (works while `run` is active)
i2pfs bootstrap sign --key seed.key dests.txt > bootstrap.txt
# serve bootstrap.txt from your eepSite
```

DHT addresses rotate every 48 h, picked up when the node restarts. A daily cron job on the
seed keeps the list current:

```sh
systemctl --user restart i2pfs              # or however you run `i2pfs run`
sleep 600                                    # let it start
i2pfs dht-address > dests.txt && i2pfs bootstrap sign --key seed.key dests.txt > ~/i2pfs-seed/bootstrap.txt
```

`put` only stores and pins locally; the next `i2pfs run` seeds the publication to its
first replicas through a single-use Seed session.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                                          # unit + simulated-network tests
cargo test --test i2pd -- --ignored --test-threads=2 # live tests against a local i2pd
cargo +nightly fuzz run parsers                      # needs cargo-fuzz
```
