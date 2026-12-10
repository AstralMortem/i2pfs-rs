# i2pfs-rs

Rust implementation of **I2PFS** v1.1, an anonymous, content-addressed distributed file
system for the I2P network. The normative specification lives at
[AstralMortem/i2pfs-spec](https://github.com/AstralMortem/i2pfs-spec).

## Build and test

RocksDB needs `clang`/`libclang` at build time.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
