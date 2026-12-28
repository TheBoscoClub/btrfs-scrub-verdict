//! The command line: `btrfs-scrub-verdict <mountpoint>` and `btrfs-scrub-verdict --observe <mountpoint>`.
//!
//! Exit 0: the JSON was printed (even when outcomes inside it are `Unknown`; judges read the fields). Exit 2: usage
//! error. Exit 3: no verdict could be formed at all (not root, not a btrfs mount, ...); nothing on stdout.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::collect::{
    HostPaths, MountOutcome, ReadError, observe_all, observe_mount, read_verdict_with,
    set_aside_warning,
};
use crate::ledger::ObserveReport;
use crate::model::FsVerdict;

pub const EXIT_OK: i32 = 0;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_NO_VERDICT: i32 = 3;

pub const USAGE: &str = "\
usage: btrfs-scrub-verdict <mountpoint>            print the scrub verdict of a btrfs mount as JSON (root)
       btrfs-scrub-verdict --observe <mountpoint>  record the members' hardware identities, print nothing (root)
       btrfs-scrub-verdict --observe-all           --observe every mounted multi-device btrfs filesystem (root)
       btrfs-scrub-verdict --help | --version
config: /etc/btrfs-scrub-verdict.conf (optional) names where rebuild records are kept; without it rebuild_pending is null
exit:  0 = JSON printed (read the fields: outcomes may be Unknown), 2 = usage error, 3 = no verdict could be formed
";

/// What the command line asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command {
    Verdict(PathBuf),
    Observe(PathBuf),
    ObserveAll,
    Help,
    Version,
}

/// Parse `argv[1..]`. A mount point may not start with `-`.
///
/// # Errors
/// A message describing the misuse.
pub fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let is_mount = |a: &OsString| !a.is_empty() && !a.to_string_lossy().starts_with('-');
    match args {
        [] => Err("missing mount point".to_owned()),
        [a] if a == "-h" || a == "--help" => Ok(Command::Help),
        [a] if a == "-V" || a == "--version" => Ok(Command::Version),
        [a] if a == "--observe-all" => Ok(Command::ObserveAll),
        [a] if is_mount(a) => Ok(Command::Verdict(PathBuf::from(a))),
        [flag, m] if flag == "--observe" && is_mount(m) => Ok(Command::Observe(PathBuf::from(m))),
        [flag, ..] if flag == "--observe" && args.len() <= 2 => {
            Err("--observe needs a mount point".to_owned())
        }
        _ => Err("unrecognised arguments".to_owned()),
    }
}

/// What the CLI needs from the live system; a fake in tests, [`Host`] in production.
pub trait Backend {
    /// # Errors
    /// [`ReadError`] when no verdict can be formed.
    fn verdict(&self, mount: &Path) -> Result<(FsVerdict, Vec<String>), ReadError>;
    /// # Errors
    /// [`ReadError`] when the observation cannot be made.
    fn observe(&self, mount: &Path) -> Result<ObserveReport, ReadError>;
    /// Observe every mounted multi-device btrfs filesystem.
    fn observe_all(&self) -> Vec<MountOutcome>;
}

/// The real system.
#[derive(Debug, Clone)]
pub struct Host {
    pub paths: HostPaths,
    /// Where the mount table is read for `--observe-all` (`/proc/self/mountinfo`).
    pub mountinfo: PathBuf,
}

impl Host {
    #[must_use]
    pub fn new(paths: HostPaths) -> Self {
        Self {
            paths,
            mountinfo: PathBuf::from("/proc/self/mountinfo"),
        }
    }
}

impl Backend for Host {
    fn verdict(&self, mount: &Path) -> Result<(FsVerdict, Vec<String>), ReadError> {
        read_verdict_with(mount, &self.paths)
    }

    fn observe(&self, mount: &Path) -> Result<ObserveReport, ReadError> {
        observe_mount(mount, &self.paths)
    }

    fn observe_all(&self) -> Vec<MountOutcome> {
        match std::fs::read_to_string(&self.mountinfo) {
            Ok(text) => observe_all(&self.paths, &text),
            Err(e) => vec![(self.mountinfo.clone(), Err(ReadError::OpenMount(e)))],
        }
    }
}

/// Run the CLI; returns the process exit code.
pub fn run(
    args: &[OsString],
    backend: &dyn Backend,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let command = match parse_args(args) {
        Ok(c) => c,
        Err(msg) => {
            let _ = write!(err, "btrfs-scrub-verdict: {msg}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match command {
        Command::Help => {
            let _ = write!(out, "{USAGE}");
            EXIT_OK
        }
        Command::Version => {
            let _ = writeln!(out, "btrfs-scrub-verdict {}", env!("CARGO_PKG_VERSION"));
            EXIT_OK
        }
        Command::ObserveAll => {
            let mut failed = false;
            let mut observed = 0_usize;
            for (mount, result) in backend.observe_all() {
                match result {
                    Ok(report) => {
                        observed += 1;
                        if let Some(w) = set_aside_warning(&report) {
                            let _ = writeln!(
                                err,
                                "btrfs-scrub-verdict: warning: {}: {w}",
                                mount.display()
                            );
                        }
                    }
                    Err(e) => {
                        failed = true;
                        let _ = writeln!(err, "btrfs-scrub-verdict: {}: {e}", mount.display());
                    }
                }
            }
            // Always say how many were observed: a sandbox that hides the mounts (ProtectHome=true) otherwise
            // looks exactly like "nothing to do" (seen in a live test: the unit "succeeded" having seen no mount).
            let _ = writeln!(
                err,
                "btrfs-scrub-verdict: observed {observed} multi-device btrfs filesystem(s)"
            );
            if failed { EXIT_NO_VERDICT } else { EXIT_OK }
        }
        Command::Observe(mount) => match backend.observe(&mount) {
            Ok(report) => {
                if let Some(w) = set_aside_warning(&report) {
                    let _ = writeln!(err, "btrfs-scrub-verdict: warning: {w}");
                }
                EXIT_OK
            }
            Err(e) => {
                let _ = writeln!(err, "btrfs-scrub-verdict: {e}");
                EXIT_NO_VERDICT
            }
        },
        Command::Verdict(mount) => match backend.verdict(&mount) {
            Ok((verdict, warnings)) => {
                for w in warnings {
                    let _ = writeln!(err, "btrfs-scrub-verdict: warning: {w}");
                }
                // Serialise to a buffer first and hand it over in one write_all: a serialisation failure prints nothing.
                // Limit: write_all may still be partial. A consumer that closes the pipe early (EPIPE) after taking
                // some bytes leaves a truncated document on its end; we then exit 3 and say so on stderr, and a judge
                // must treat non-zero exit as "no verdict" whatever it already read.
                match serde_json::to_string_pretty(&verdict) {
                    Ok(mut json) => {
                        json.push('\n');
                        if out.write_all(json.as_bytes()).is_ok() {
                            EXIT_OK
                        } else {
                            let _ = writeln!(err, "btrfs-scrub-verdict: cannot write to stdout");
                            EXIT_NO_VERDICT
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(
                            err,
                            "btrfs-scrub-verdict: cannot serialise the verdict: {e}"
                        );
                        EXIT_NO_VERDICT
                    }
                }
            }
            Err(e) => {
                let _ = writeln!(err, "btrfs-scrub-verdict: {e}");
                EXIT_NO_VERDICT
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::LedgerView;
    use crate::collect::{Inputs, Member, StateInput, build_verdict};
    use crate::model::{HwIdentity, Liveness};
    use crate::replace::ReplaceStatus;
    use crate::state::tests::FSID;
    use std::io;

    fn args(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    type VerdictResult = Result<(FsVerdict, Vec<String>), ReadError>;

    struct Fake {
        verdict: fn() -> VerdictResult,
        observe: fn() -> Result<ObserveReport, ReadError>,
        all: fn() -> Vec<MountOutcome>,
    }

    impl Backend for Fake {
        fn verdict(&self, _: &Path) -> Result<(FsVerdict, Vec<String>), ReadError> {
            (self.verdict)()
        }
        fn observe(&self, _: &Path) -> Result<ObserveReport, ReadError> {
            (self.observe)()
        }
        fn observe_all(&self) -> Vec<MountOutcome> {
            (self.all)()
        }
    }

    fn sample() -> FsVerdict {
        build_verdict(&Inputs {
            mount: "/mnt/x".into(),
            fsid: FSID.into(),
            state_path: "/p".into(),
            state: StateInput::Missing,
            members: vec![Member {
                devid: 1,
                path: "/dev/x".into(),
                dev_uuid: "u".into(),
                identity: HwIdentity::Unknown,
                liveness: Liveness::NotRunning,
            }],
            ledger: LedgerView::Readable(vec![]),
            replace: ReplaceStatus::Known(None),
            rebuild_pending: Some(false),
            now: 1_790_000_000,
        })
    }

    fn drive(a: &[&str], fake: &Fake) -> (i32, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&args(a), fake, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    fn ok_fake() -> Fake {
        Fake {
            verdict: || Ok((sample(), vec!["w1".into()])),
            observe: || Ok(unchanged()),
            all: || {
                vec![
                    ("/a".into(), Ok(unchanged())),
                    ("/b".into(), Ok(unchanged())),
                ]
            },
        }
    }

    fn failing_fake() -> Fake {
        Fake {
            verdict: || Err(ReadError::NotRoot),
            observe: || Err(ReadError::NotBtrfs(io::Error::other("nope"))),
            all: || {
                vec![
                    ("/a".into(), Ok(unchanged())),
                    (
                        "/bad".into(),
                        Err(ReadError::NotBtrfs(io::Error::other("nope"))),
                    ),
                ]
            },
        }
    }

    #[test]
    fn argument_grammar() {
        assert_eq!(
            parse_args(&args(&["/mnt"])).unwrap(),
            Command::Verdict("/mnt".into())
        );
        assert_eq!(
            parse_args(&args(&["--observe", "/mnt"])).unwrap(),
            Command::Observe("/mnt".into())
        );
        assert_eq!(parse_args(&args(&["-h"])).unwrap(), Command::Help);
        assert_eq!(parse_args(&args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(&args(&["-V"])).unwrap(), Command::Version);
        assert_eq!(parse_args(&args(&["--version"])).unwrap(), Command::Version);
        for bad in [
            &[][..],
            &["--observe"],
            &["--observe", "-x"],
            &["--observe", ""],
            &[""],
            &["-x"],
            &["/a", "/b"],
            &["--observe", "/a", "/b"],
            &["--help", "x"],
            &["/a", "--observe"],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_args(&args(&["--observe"])).unwrap_err(),
            "--observe needs a mount point"
        );
        assert_eq!(parse_args(&args(&[])).unwrap_err(), "missing mount point");
        // The message distinguishes a missing/ill-formed mount point from stray arguments.
        assert_eq!(
            parse_args(&args(&["--observe", "-x"])).unwrap_err(),
            "--observe needs a mount point"
        );
        assert_eq!(
            parse_args(&args(&["--observe", ""])).unwrap_err(),
            "--observe needs a mount point"
        );
        assert_eq!(
            parse_args(&args(&["--observe", "/a", "/b"])).unwrap_err(),
            "unrecognised arguments"
        );
        assert_eq!(
            parse_args(&args(&["-x", "/a"])).unwrap_err(),
            "unrecognised arguments"
        );
        assert_eq!(
            parse_args(&args(&["/a", "/b"])).unwrap_err(),
            "unrecognised arguments"
        );
    }

    #[test]
    fn usage_error_exits_2_prints_nothing_on_stdout() {
        let (code, out, err) = drive(&[], &ok_fake());
        assert_eq!(code, 2);
        assert_eq!(out, "");
        assert!(err.contains("missing mount point") && err.contains("usage:"));
        assert_eq!(drive(&["--bogus"], &ok_fake()).0, 2);
    }

    #[test]
    fn verdict_prints_one_json_object_and_exits_0_even_with_unknowns() {
        let (code, out, err) = drive(&["/mnt/x"], &ok_fake());
        assert_eq!(code, 0);
        let j: serde_json::Value =
            serde_json::from_str(&out).expect("stdout is exactly one JSON document");
        assert_eq!(j["schema_version"], 1);
        assert_eq!(
            j["devices"][0]["outcome"], "Unknown",
            "Unknown does not change the exit code"
        );
        assert_eq!(j["devices"][0]["reason"], "no_state_file");
        assert!(out.ends_with("}\n"));
        assert!(err.contains("warning: w1"), "warnings go to stderr: {err}");
    }

    #[test]
    fn no_verdict_exits_3_with_empty_stdout() {
        let (code, out, err) = drive(&["/mnt/x"], &failing_fake());
        assert_eq!(code, 3);
        assert_eq!(out, "");
        assert!(err.contains("root"));
    }

    #[test]
    fn observe_is_silent_on_success_and_exit_3_on_failure() {
        assert_eq!(
            drive(&["--observe", "/mnt/x"], &ok_fake()),
            (0, String::new(), String::new())
        );
        let (code, out, err) = drive(&["--observe", "/mnt/x"], &failing_fake());
        assert_eq!((code, out.as_str()), (3, ""));
        assert!(err.contains("nope"));
    }

    fn unchanged() -> ObserveReport {
        ObserveReport {
            written: 0,
            pruned: false,
            set_aside: None,
        }
    }

    fn aside() -> ObserveReport {
        ObserveReport {
            written: 1,
            pruned: false,
            set_aside: Some(PathBuf::from("/v/x.ledger.corrupt-1")),
        }
    }

    #[test]
    fn a_corrupt_ledger_set_aside_warns_but_never_fails_observe() {
        let fake = Fake {
            verdict: || Err(ReadError::NotRoot),
            observe: || Ok(aside()),
            all: || vec![("/a".into(), Ok(aside()))],
        };
        let (code, out, err) = drive(&["--observe", "/mnt/x"], &fake);
        assert_eq!(
            (code, out.as_str()),
            (0, ""),
            "exit 3 is for real failures only"
        );
        assert!(
            err.contains("set aside") && err.contains("/v/x.ledger.corrupt-1"),
            "{err}"
        );
    }

    #[test]
    fn observe_all_grammar_and_exit_codes() {
        assert_eq!(
            parse_args(&args(&["--observe-all"])).unwrap(),
            Command::ObserveAll
        );
        assert!(parse_args(&args(&["--observe-all", "/mnt"])).is_err());
        let (code, out, err) = drive(&["--observe-all"], &ok_fake());
        assert_eq!((code, out.as_str()), (0, ""));
        assert_eq!(
            err,
            "btrfs-scrub-verdict: observed 2 multi-device btrfs filesystem(s)\n"
        );
        let (code, out, err) = drive(&["--observe-all"], &failing_fake());
        assert_eq!((code, out.as_str()), (3, ""));
        assert!(err.contains("/bad") && err.contains("nope"), "{err}");
        assert!(!err.contains("/a:"), "a healthy filesystem is not reported");
        assert!(err.contains("observed 1 multi-device"), "{err}");
        // No filesystem at all is a success, but it is said out loud.
        let none = Fake {
            verdict: || Err(ReadError::NotRoot),
            observe: || Ok(unchanged()),
            all: Vec::new,
        };
        assert_eq!(
            drive(&["--observe-all"], &none),
            (
                0,
                String::new(),
                "btrfs-scrub-verdict: observed 0 multi-device btrfs filesystem(s)\n".to_owned()
            )
        );
    }

    #[test]
    fn host_observe_all_reads_the_mount_table_it_is_given() {
        let t = crate::testutil::TempDir::new("cli-host");
        let table = t.path().join("mountinfo");
        std::fs::write(
            &table,
            "1 1 0:1 / /nonexistent-btrfs-mount rw - btrfs /dev/x rw\n",
        )
        .unwrap();
        let mut host = Host::new(HostPaths::host());
        host.mountinfo = table;
        let got = host.observe_all();
        assert_eq!(got.len(), 1, "one btrfs mount, one outcome");
        assert_eq!(got[0].0, PathBuf::from("/nonexistent-btrfs-mount"));
        assert!(got[0].1.is_err());
        // An unreadable mount table is itself reported, not turned into "nothing to do".
        host.mountinfo = t.path().join("missing");
        let got = host.observe_all();
        assert_eq!(got.len(), 1);
        assert!(matches!(got[0].1, Err(ReadError::OpenMount(_))));
    }

    #[test]
    fn host_default_mount_table_is_proc_self_mountinfo() {
        assert_eq!(
            Host::new(HostPaths::host()).mountinfo,
            PathBuf::from("/proc/self/mountinfo")
        );
    }

    #[test]
    fn observe_all_set_aside_warns_names_the_mount_and_succeeds() {
        let fake = Fake {
            verdict: || Err(ReadError::NotRoot),
            observe: || Ok(unchanged()),
            all: || vec![("/a".into(), Ok(aside()))],
        };
        let (code, out, err) = drive(&["--observe-all"], &fake);
        assert_eq!((code, out.as_str()), (0, ""));
        assert!(err.contains("/a") && err.contains("set aside"), "{err}");
    }

    #[test]
    fn help_and_version_go_to_stdout() {
        let (code, out, _) = drive(&["--help"], &ok_fake());
        assert_eq!(code, 0);
        assert!(out.starts_with("usage:"));
        let (code, out, _) = drive(&["--version"], &ok_fake());
        assert_eq!(code, 0);
        assert_eq!(
            out,
            format!("btrfs-scrub-verdict {}\n", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn a_closed_stdout_is_not_reported_as_success() {
        struct Closed;
        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut err = Vec::new();
        let code = run(&args(&["/mnt/x"]), &ok_fake(), &mut Closed, &mut err);
        assert_eq!(code, 3);
        assert!(String::from_utf8(err).unwrap().contains("stdout"));
    }

    #[test]
    fn exit_codes_are_the_documented_values() {
        assert_eq!((EXIT_OK, EXIT_USAGE, EXIT_NO_VERDICT), (0, 2, 3));
    }
}
