//! `btrfs-scrub-verdict` binary: all logic lives in the library (`cli::run`).
#![forbid(unsafe_code)]

use std::ffi::OsString;

use btrfs_scrub_verdict::cli::{Host, run};
use btrfs_scrub_verdict::collect::HostPaths;

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let code = run(
        &args,
        &Host::new(HostPaths::host()),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    std::process::exit(code);
}
