//! The shipped systemd units must agree with the code they run: the CLI grammar and the ledger directory.
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;

use btrfs_scrub_verdict::cli::{Command, parse_args};
use btrfs_scrub_verdict::collect::HostPaths;

fn unit(name: &str) -> String {
    fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("systemd")
            .join(name),
    )
    .unwrap()
}

#[test]
fn service_runs_a_command_the_cli_accepts() {
    let svc = unit("btrfs-scrub-verdict-observe.service");
    let exec = svc
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart="))
        .expect("ExecStart");
    let mut parts = exec.split_whitespace();
    assert_eq!(parts.next(), Some("/usr/local/bin/btrfs-scrub-verdict"));
    let args: Vec<OsString> = parts.map(OsString::from).collect();
    assert_eq!(parse_args(&args), Ok(Command::ObserveAll));
}

#[test]
fn service_state_directory_is_the_ledger_directory() {
    let svc = unit("btrfs-scrub-verdict-observe.service");
    let state = svc
        .lines()
        .find_map(|l| l.strip_prefix("StateDirectory="))
        .expect("StateDirectory");
    assert_eq!(
        PathBuf::from("/var/lib").join(state),
        HostPaths::host().ledger_dir
    );
    assert!(
        svc.contains("StateDirectoryMode=0700"),
        "the ledger directory is private"
    );
}

#[test]
fn timer_fires_at_boot_and_hourly() {
    let t = unit("btrfs-scrub-verdict-observe.timer");
    assert!(t.contains("OnBootSec="));
    assert!(t.contains("OnUnitActiveSec=1h"));
    assert!(t.contains("WantedBy=timers.target"));
}
