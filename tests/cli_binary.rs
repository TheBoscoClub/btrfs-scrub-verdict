//! The built binary, as a judge's shell script would call it. These paths need no root and no btrfs: usage errors
//! (exit 2) and "no verdict could be formed" (exit 3), with nothing on stdout in either case.
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_btrfs-scrub-verdict"))
}

#[test]
fn no_arguments_is_exit_2_with_usage_on_stderr() {
    let o = bin().output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("usage:"));
}

#[test]
fn unknown_flag_is_exit_2() {
    let o = bin().arg("--frobnicate").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
}

#[test]
fn a_path_that_is_not_a_btrfs_mount_is_exit_3_with_empty_stdout() {
    for path in ["/nonexistent-mount-point", "/proc"] {
        let o = bin().arg(path).output().unwrap();
        assert_eq!(o.status.code(), Some(3), "{path}");
        assert!(
            o.stdout.is_empty(),
            "{path}: nothing on stdout when no verdict can be formed"
        );
        assert!(!o.stderr.is_empty(), "{path}: the reason goes to stderr");
    }
}

#[test]
fn observe_on_a_non_btrfs_path_is_exit_3_and_silent_on_stdout() {
    let o = bin().args(["--observe", "/proc"]).output().unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(o.stdout.is_empty());
}

#[test]
fn version_and_help_exit_0() {
    let o = bin().arg("--version").output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&o.stdout),
        format!("btrfs-scrub-verdict {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(bin().arg("--help").output().unwrap().status.code(), Some(0));
}
