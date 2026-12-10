//! `i2pfs` command-line node.

fn main() {
    #[expect(clippy::print_stdout, reason = "placeholder until the CLI lands")]
    {
        println!("i2pfs {}", env!("CARGO_PKG_VERSION"));
    }
}
