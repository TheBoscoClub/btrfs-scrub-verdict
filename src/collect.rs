//! Assemble a [`FsVerdict`]. [`build_verdict`] is pure over [`Inputs`]; [`read_verdict`] gathers those inputs from the
//! live system (ioctls, state file, ledger, udev) and is the part that cannot be exercised without a btrfs mount.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::attribution::{LedgerView, StartSeen};
use crate::clock::Timestamp;
use crate::identity::{Roots, SuperIds, identity_of_path_with, read_super};
use crate::ioctl;
use crate::judge::{DeviceContext, judge_outcome, unknown_verdict};
use crate::ledger::{self, ObserveReport, Sighting, ledger_path, read_ledger};
use crate::model::{DeviceVerdict, FsVerdict, HwIdentity, Liveness, StateFileInfo, UnknownReason};
use crate::replace::ReplaceStatus;
use crate::state::parse_state_file;

/// The JSON contract version. Changes only for an incompatible change.
pub const SCHEMA_VERSION: u32 = 1;

/// Largest `max_id` the device walk will accept (devids are small integers; this bounds a hostile answer).
const MAX_DEVID_WALK: u64 = 4_096;

/// One member of the filesystem, with everything the kernel and udev said about it.
#[derive(Debug, Clone)]
pub struct Member {
    pub devid: u64,
    pub path: String,
    pub dev_uuid: String,
    pub identity: HwIdentity,
    pub liveness: Liveness,
}

/// The state file as found.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum StateInput {
    Present { text: String, mtime: u64 },
    Missing,
    Unreadable,
}

/// Everything `build_verdict` needs; no I/O happens past this point.
#[derive(Debug, Clone)]
pub struct Inputs {
    pub mount: String,
    pub fsid: String,
    pub state_path: String,
    pub state: StateInput,
    pub members: Vec<Member>,
    pub ledger: LedgerView,
    pub replace: ReplaceStatus,
    /// `None` when this machine keeps no rebuild records.
    pub rebuild_pending: Option<bool>,
    pub now: u64,
}

/// Turn gathered inputs into the schema-v1 verdict.
#[must_use]
pub fn build_verdict(inp: &Inputs) -> FsVerdict {
    let (records, mtime, file_reason) = match &inp.state {
        StateInput::Missing => (Vec::new(), None, Some(UnknownReason::NoStateFile)),
        StateInput::Unreadable => (Vec::new(), None, Some(UnknownReason::StateFileUnreadable)),
        StateInput::Present { text, mtime } => match parse_state_file(text, &inp.fsid) {
            Ok(recs) => (recs, Some(*mtime), None),
            Err(e) => (Vec::new(), Some(*mtime), Some(e.reason())),
        },
    };

    let mut members: Vec<&Member> = inp.members.iter().collect();
    members.sort_by_key(|m| m.devid);
    let devices = members
        .iter()
        .map(|m| {
            let ctx = DeviceContext {
                devid: m.devid,
                path: m.path.clone(),
                hw_identity: m.identity.clone(),
                dev_uuid: m.dev_uuid.clone(),
                ledger: &inp.ledger,
                replace: &inp.replace,
            };
            let rec = records.iter().find(|r| r.devid == m.devid);
            let verdict = match (file_reason, mtime) {
                (None, Some(mtime)) => judge_outcome(&ctx, rec, m.liveness, mtime, inp.now),
                (Some(reason), _) => unknown_verdict(&ctx, reason),
                // A parsed file always has an mtime; treat the impossible case as unreadable rather than guess.
                (None, None) => unknown_verdict(&ctx, UnknownReason::StateFileUnreadable),
            };
            // The file's own t_start, echoed for identity records whatever the verdict; `records` is empty
            // when the file could not be read or parsed, so the echo is then null.
            DeviceVerdict {
                raw_t_start: rec.map(|r| r.t_start),
                ..verdict
            }
        })
        .collect();

    let mut orphan_devids: Vec<u64> = records
        .iter()
        .map(|r| r.devid)
        .filter(|d| !inp.members.iter().any(|m| m.devid == *d))
        .collect();
    orphan_devids.sort_unstable();

    FsVerdict {
        schema_version: SCHEMA_VERSION,
        reader_version: env!("CARGO_PKG_VERSION").to_owned(),
        fsuuid: inp.fsid.clone(),
        mount: inp.mount.clone(),
        state_file: StateFileInfo {
            path: inp.state_path.clone(),
            mtime: mtime.map(Timestamp::new),
            unknown_reason: file_reason,
        },
        any_running: inp.members.iter().any(|m| m.liveness == Liveness::Running),
        rebuild_pending: inp.rebuild_pending,
        devices,
        orphan_devids,
    }
}

/// Why no verdict could be formed at all (CLI exit 3).
#[derive(Debug)]
#[non_exhaustive]
pub enum ReadError {
    NotRoot,
    OpenMount(io::Error),
    /// `BTRFS_IOC_FS_INFO` failed: not a btrfs mount.
    NotBtrfs(io::Error),
    /// A device-list ioctl failed.
    Ioctl(io::Error),
    /// The filesystem UUID is not UUID-shaped, or reports an absurd device count.
    BadFilesystem(&'static str),
    Ledger(ledger::LedgerError),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRoot => write!(
                f,
                "must run as root (scrub progress and tree search need CAP_SYS_ADMIN)"
            ),
            Self::OpenMount(e) => write!(f, "cannot open the mount point: {e}"),
            Self::NotBtrfs(e) => write!(f, "not a btrfs mount (BTRFS_IOC_FS_INFO failed: {e})"),
            Self::Ioctl(e) => write!(f, "device list ioctl failed: {e}"),
            Self::BadFilesystem(why) => write!(f, "unusable filesystem: {why}"),
            Self::Ledger(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Where rebuild records are configured. Optional: without the file this machine keeps no rebuild records.
pub const CONFIG_PATH: &str = "/etc/btrfs-scrub-verdict.conf";

/// The rebuild records of a machine that keeps them (see `docs/ARCHITECTURE.md`, "Rebuild records").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildRecords {
    /// Plain record directory (`legacy_dir`): holds `<fsid>.rebuild-pending`.
    pub degraded_dir: PathBuf,
    /// Parent of the per-filesystem `@btrfs-degraded` mounts (`record_root`): `<fsid>/` holds the filesystem's own
    /// record, `<fsid>/witness-<peer-fsid>.rebuild-pending` the copy it keeps for its peer.
    pub record_root: PathBuf,
    /// The record helper (`helper`): the one parser of the pair file, asked whether a filesystem is one of the pair
    /// and which filesystem is its peer.
    pub helper: PathBuf,
}

/// Whether this machine keeps rebuild records, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RebuildSource {
    /// No configuration: the question is not asked, and `rebuild_pending` is `None`.
    NotConfigured,
    Configured(RebuildRecords),
    /// A configuration exists but cannot be used; the text says why. Fails closed: `rebuild_pending` is true.
    Unusable(String),
}

impl RebuildSource {
    /// Read the configuration at `path`. Only a path that is positively absent means "not configured": a dangling
    /// link, an unreadable file or a bad line is [`Self::Unusable`].
    #[must_use]
    pub fn load(path: &Path) -> Self {
        if let Err(e) = fs::symlink_metadata(path)
            && e.kind() == io::ErrorKind::NotFound
        {
            return Self::NotConfigured;
        }
        let parsed = fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|text| parse_config(&text));
        match parsed {
            Ok(records) => Self::Configured(records),
            Err(why) => Self::Unusable(format!("{}: {why}", path.display())),
        }
    }
}

/// Parse the configuration: `key = value` lines, `#` comments and blank lines ignored. `legacy_dir`, `record_root` and
/// `helper` are each required exactly once and must be absolute paths; any other key is an error.
fn parse_config(text: &str) -> Result<RebuildRecords, String> {
    let mut values: BTreeMap<&str, PathBuf> = BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let n = i + 1;
        let (key, value) = line
            .split_once('=')
            .map(|(k, v)| (k.trim(), PathBuf::from(v.trim())))
            .ok_or_else(|| format!("line {n}: not key = value"))?;
        if !matches!(key, "legacy_dir" | "record_root" | "helper") {
            return Err(format!("line {n}: unknown key {key:?}"));
        }
        if !value.is_absolute() {
            return Err(format!("line {n}: {key} is not an absolute path"));
        }
        if values.insert(key, value).is_some() {
            return Err(format!("line {n}: {key} is set twice"));
        }
    }
    let mut take = |key: &str| {
        values
            .remove(key)
            .ok_or_else(|| format!("{key} is not set"))
    };
    Ok(RebuildRecords {
        degraded_dir: take("legacy_dir")?,
        record_root: take("record_root")?,
        helper: take("helper")?,
    })
}

/// The `rebuild_pending` answer for `source`, with its warnings; `check` looks the records up when there are any.
fn rebuild_answer(
    source: &RebuildSource,
    check: &dyn Fn(&RebuildRecords) -> (bool, Vec<String>),
) -> (Option<bool>, Vec<String>) {
    match source {
        RebuildSource::NotConfigured => (None, Vec::new()),
        RebuildSource::Configured(records) => {
            let (pending, warnings) = check(records);
            (Some(pending), warnings)
        }
        RebuildSource::Unusable(why) => (
            Some(true),
            vec![format!(
                "rebuild records are configured but unusable ({why}); rebuild_pending reported true"
            )],
        ),
    }
}

/// Where the live reader looks. `HostPaths::host()` is the production layout.
#[derive(Debug, Clone)]
pub struct HostPaths {
    pub state_dir: PathBuf,
    pub ledger_dir: PathBuf,
    pub rebuild: RebuildSource,
    pub roots: Roots,
}

impl HostPaths {
    /// The production layout, with the rebuild records [`CONFIG_PATH`] names (read now).
    #[must_use]
    pub fn host() -> Self {
        Self {
            state_dir: PathBuf::from("/var/lib/btrfs"),
            ledger_dir: PathBuf::from("/var/lib/btrfs-scrub-verdict"),
            rebuild: RebuildSource::load(Path::new(CONFIG_PATH)),
            roots: Roots::host(),
        }
    }
}

/// Unix seconds of `t`. A clock before the epoch reads as 0, which makes every recorded time "in the future" and so
/// `ImpossibleTime`: the safe direction.
fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

fn read_boot_id(path: &Path) -> String {
    fs::read_to_string(path).map_or_else(
        |_| "unknown-boot".to_owned(),
        |s| ledger::sanitize_token(s.trim()),
    )
}

fn read_state(path: &Path) -> StateInput {
    let open = File::open(path);
    let mut file = match open {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return StateInput::Missing,
        Err(_) => return StateInput::Unreadable,
    };
    let Ok(meta) = file.metadata() else {
        return StateInput::Unreadable;
    };
    let Ok(mtime) = u64::try_from(meta.mtime()) else {
        return StateInput::Unreadable;
    };
    let mut bytes = Vec::new();
    if io::Read::read_to_end(&mut file, &mut bytes).is_err() {
        return StateInput::Unreadable;
    }
    StateInput::Present {
        text: String::from_utf8_lossy(&bytes).into_owned(),
        mtime,
    }
}

/// Scrub progress and tree search need `CAP_SYS_ADMIN`; this reader insists on uid 0 outright.
fn require_root(euid: u32) -> Result<(), ReadError> {
    if euid == 0 {
        Ok(())
    } else {
        Err(ReadError::NotRoot)
    }
}

/// The two filesystem queries the device walk needs; the real one is the ioctls, tests use a fake.
trait FsProbe {
    fn fs_info(&self) -> io::Result<ioctl::FsInfo>;
    fn dev_info(&self, devid: u64) -> io::Result<ioctl::DevInfo>;
}

struct IoctlProbe<'a>(&'a File);

impl FsProbe for IoctlProbe<'_> {
    fn fs_info(&self) -> io::Result<ioctl::FsInfo> {
        ioctl::fs_info(self.0)
    }

    fn dev_info(&self, devid: u64) -> io::Result<ioctl::DevInfo> {
        ioctl::dev_info(self.0, devid)
    }
}

/// Filesystem facts plus every member, ordered by devid. Devids are sparse after removals (`ENODEV` = hole); any
/// other error is real.
fn enumerate(probe: &dyn FsProbe) -> Result<(ioctl::FsInfo, Vec<ioctl::DevInfo>), ReadError> {
    let info = probe.fs_info().map_err(ReadError::NotBtrfs)?;
    if !ledger::is_uuid_shaped(&info.fsid) {
        return Err(ReadError::BadFilesystem(
            "filesystem UUID is not UUID-shaped",
        ));
    }
    if info.max_id > MAX_DEVID_WALK {
        return Err(ReadError::BadFilesystem("max devid is implausibly large"));
    }
    let mut devices = Vec::new();
    for devid in 1..=info.max_id {
        match probe.dev_info(devid) {
            Ok(d) => devices.push(d),
            Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {}
            Err(e) => return Err(ReadError::Ioctl(e)),
        }
    }
    Ok((info, devices))
}

struct Opened {
    fsid: String,
    num_devices: u64,
    dir: File,
    devices: Vec<ioctl::DevInfo>,
}

fn open_filesystem(mount: &Path) -> Result<Opened, ReadError> {
    require_root(ioctl::effective_uid())?;
    let dir = File::open(mount).map_err(ReadError::OpenMount)?;
    let (info, devices) = enumerate(&IoctlProbe(&dir))?;
    Ok(Opened {
        fsid: info.fsid,
        num_devices: info.num_devices,
        dir,
        devices,
    })
}

/// What the state file shows, as the ledger records it: per devid `t_start` or "no record" when the file is readable
/// for this filesystem; "unreadable" for every devid when it is missing, unreadable or malformed.
fn start_view(state: &StateInput, fsid: &str) -> Option<BTreeMap<u64, u64>> {
    match state {
        StateInput::Present { text, .. } => parse_state_file(text, fsid)
            .ok()
            .map(|recs| recs.iter().map(|r| (r.devid, r.t_start)).collect()),
        StateInput::Missing | StateInput::Unreadable => None,
    }
}

fn start_seen(view: Option<&BTreeMap<u64, u64>>, devid: u64) -> StartSeen {
    match view {
        None => StartSeen::Unreadable,
        Some(m) => m.get(&devid).copied().into(),
    }
}

/// Two members resolving to one hardware identity cannot both be right (a stale path, a bridge that reports one
/// serial for every bay): both become unknown.
fn distrust_duplicate_identities(sightings: &mut [Sighting]) {
    let dup: Vec<HwIdentity> = sightings
        .iter()
        .filter(|a| {
            matches!(a.hw_identity, HwIdentity::Known(_))
                && sightings
                    .iter()
                    .filter(|b| b.hw_identity == a.hw_identity)
                    .count()
                    > 1
        })
        .map(|a| a.hw_identity.clone())
        .collect();
    for s in sightings
        .iter_mut()
        .filter(|s| dup.contains(&s.hw_identity))
    {
        s.hw_identity = HwIdentity::Unknown;
    }
}

fn sightings(
    devices: &[ioctl::DevInfo],
    roots: &Roots,
    fsid: &str,
    starts: Option<&BTreeMap<u64, u64>>,
) -> Vec<Sighting> {
    sightings_with(devices, roots, fsid, starts, &read_super)
}

fn sightings_with(
    devices: &[ioctl::DevInfo],
    roots: &Roots,
    fsid: &str,
    starts: Option<&BTreeMap<u64, u64>>,
    read: &dyn Fn(&str) -> Option<SuperIds>,
) -> Vec<Sighting> {
    let mut seen: Vec<Sighting> = devices
        .iter()
        .map(|d| Sighting {
            devid: d.devid,
            hw_identity: identity_of_path_with(roots, &d.path, fsid, &d.uuid, read),
            dev_uuid: d.uuid.clone(),
            t_start: start_seen(starts, d.devid),
        })
        .collect();
    distrust_duplicate_identities(&mut seen);
    seen
}

/// Record the members' current identities and `t_start`s in the ledger.
fn observe_opened(
    opened: &Opened,
    paths: &HostPaths,
    state: &StateInput,
) -> Result<ObserveReport, ReadError> {
    let starts = start_view(state, &opened.fsid);
    ledger::observe(
        &paths.ledger_dir,
        &opened.fsid,
        &sightings(&opened.devices, &paths.roots, &opened.fsid, starts.as_ref()),
        unix_secs(SystemTime::now()),
        &read_boot_id(Path::new(BOOT_ID_PATH)),
    )
    .map_err(ReadError::Ledger)
}

fn state_path(paths: &HostPaths, fsid: &str) -> PathBuf {
    paths.state_dir.join(format!("scrub.status.{fsid}"))
}

/// Record the members' current hardware identities in the ledger (`--observe`).
///
/// # Errors
/// Not root, not a btrfs mount, or the ledger cannot be written. A corrupt ledger is set aside, not an error.
pub fn observe_mount(mount: &Path, paths: &HostPaths) -> Result<ObserveReport, ReadError> {
    let opened = open_filesystem(mount)?;
    let state = read_state(&state_path(paths, &opened.fsid));
    observe_opened(&opened, paths, &state)
}

/// One `btrfs` line of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mountpoint: PathBuf,
    /// `maj:min` of the mount as the table prints it: the superblock/subvolume instance. Two entries with the same
    /// value are the same mount (a bind mount); the source device NAME is not used because a stale `/dev/sdX` can
    /// name another filesystem.
    pub devno: String,
}

/// Every `btrfs` entry of a mountinfo text, SHORTEST mount point first (then path order), so the one chosen for a
/// filesystem is the least likely to sit under a path a sandbox hides.
#[must_use]
pub fn btrfs_mounts(mountinfo: &str) -> Vec<MountEntry> {
    let mut mounts: Vec<MountEntry> = mountinfo
        .lines()
        .filter_map(|l| {
            let (before, after) = l.split_once(" - ")?;
            let fstype = after.split_whitespace().next()?;
            // id parent maj:min root mountpoint ...
            let mut head = before.split_whitespace();
            let (devno, mountpoint) = (head.nth(2)?, head.nth(1)?);
            (fstype == "btrfs").then(|| MountEntry {
                mountpoint: PathBuf::from(unescape_mountinfo(mountpoint)),
                devno: devno.to_owned(),
            })
        })
        .collect();
    mounts.sort_by(|a, b| {
        let key = |m: &MountEntry| (m.mountpoint.as_os_str().len(), m.mountpoint.clone());
        key(a).cmp(&key(b))
    });
    mounts
}

/// mountinfo writes space, tab, newline and backslash as `\NNN` octal.
fn unescape_mountinfo(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let octal = (first == b'\\' && tail.len() >= 3)
            .then(|| std::str::from_utf8(&tail[..3]).ok())
            .flatten()
            .filter(|d| d.bytes().all(|c| (b'0'..=b'7').contains(&c)))
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        if let Some(byte) = octal {
            out.push(byte);
            rest = &tail[3..];
        } else {
            out.push(first);
            rest = tail;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What `--observe-all` did for one mount point.
pub type MountOutcome = (PathBuf, Result<ObserveReport, ReadError>);

/// Observe every distinct multi-device btrfs filesystem among `mounts` (already shortest-first). A mount with the
/// same `maj:min` as an earlier, successfully opened one is the same mount and is skipped without opening; every
/// other mount is opened and deduplicated by filesystem UUID. A single-device filesystem has no devid to confuse and is skipped.
fn observe_each(
    mounts: &[MountEntry],
    open: &dyn Fn(&Path) -> Result<Opened, ReadError>,
    observe: &dyn Fn(&Opened) -> Result<ObserveReport, ReadError>,
) -> Vec<MountOutcome> {
    let mut seen_fs = std::collections::HashSet::new();
    let mut seen_devno = std::collections::HashSet::new();
    let mut results = Vec::new();
    for m in mounts {
        if seen_devno.contains(&m.devno) {
            continue;
        }
        match open(&m.mountpoint) {
            Err(e) => results.push((m.mountpoint.clone(), Err(e))),
            Ok(opened) => {
                seen_devno.insert(m.devno.clone());
                if opened.num_devices > 1 && seen_fs.insert(opened.fsid.clone()) {
                    results.push((m.mountpoint.clone(), observe(&opened)));
                }
            }
        }
    }
    results
}

/// `--observe-all`: observe every mounted multi-device btrfs filesystem listed in `mountinfo`.
#[must_use]
pub fn observe_all(paths: &HostPaths, mountinfo: &str) -> Vec<MountOutcome> {
    observe_each(&btrfs_mounts(mountinfo), &open_filesystem, &|opened| {
        let state = read_state(&state_path(paths, &opened.fsid));
        observe_opened(opened, paths, &state)
    })
}

/// Read the live verdict for `mount`, also recording an observation first (implicit on any run by root).
/// Warnings (a failed implicit observation, a corrupt ledger set aside) are returned beside the verdict, never
/// printed here.
///
/// # Errors
/// [`ReadError`] when no verdict can be formed at all.
pub fn read_verdict_with(
    mount: &Path,
    paths: &HostPaths,
) -> Result<(FsVerdict, Vec<String>), ReadError> {
    let opened = open_filesystem(mount)?;
    let state_path = state_path(paths, &opened.fsid);
    let state = read_state(&state_path);
    let starts = start_view(&state, &opened.fsid);
    let seen = sightings(&opened.devices, &paths.roots, &opened.fsid, starts.as_ref());
    let mut warnings = Vec::new();
    match ledger::observe(
        &paths.ledger_dir,
        &opened.fsid,
        &seen,
        unix_secs(SystemTime::now()),
        &read_boot_id(Path::new(BOOT_ID_PATH)),
    ) {
        Ok(report) => warnings.extend(set_aside_warning(&report)),
        Err(e) => warnings.push(format!("observation failed: {e}")),
    }

    let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let (rebuild_pending, pending_warnings) = rebuild_answer(&paths.rebuild, &|records| {
        rebuild_pending_state(
            records,
            &opened.fsid,
            &|fs| classify_with_helper(&records.helper, fs, HELPER_TIMEOUT),
            &record_opener(&mountinfo),
        )
    });
    warnings.extend(pending_warnings);

    let members = opened
        .devices
        .iter()
        .zip(&seen)
        .map(|(d, s)| Member {
            devid: d.devid,
            path: d.path.clone(),
            dev_uuid: d.uuid.clone(),
            identity: s.hw_identity.clone(),
            liveness: ioctl::scrub_liveness(&opened.dir, d.devid),
        })
        .collect();
    let inputs = Inputs {
        mount: mount.display().to_string(),
        fsid: opened.fsid.clone(),
        state_path: state_path.display().to_string(),
        state,
        members,
        ledger: read_ledger(&ledger_path(&paths.ledger_dir, &opened.fsid)),
        replace: ioctl::dev_replace_status(&opened.dir),
        rebuild_pending,
        now: unix_secs(SystemTime::now()),
    };
    Ok((build_verdict(&inputs), warnings))
}

/// Name of the per-filesystem record subvolume, as `FSROOT` shows in mountinfo.
const RECORD_SUBVOL_ROOT: &str = "/@btrfs-degraded";

/// What the kernel says about an open directory: its filesystem's UUID and the mount it was reached through.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HandleIds {
    fsid: String,
    mnt_id: u64,
}

/// The production [`HandleIds`]: `BTRFS_IOC_FS_INFO` and `statx(STATX_MNT_ID)` on the descriptor. `None` when either
/// fails (not btrfs, an old kernel).
fn handle_ids(dir: &File) -> Option<HandleIds> {
    Some(HandleIds {
        fsid: ioctl::fs_info(dir).ok()?.fsid,
        mnt_id: ioctl::mount_id(dir).ok()?,
    })
}

/// One mountinfo line, as far as the record check needs it.
#[derive(Debug, PartialEq, Eq)]
struct MountLine {
    id: u64,
    root: String,
    fstype: String,
}

/// The mount a path lookup of `dir` lands on: the LAST mountinfo line whose mount point is exactly `dir` (a later
/// mount at the same point stacks on top and hides the earlier ones). `None` when nothing is mounted there or the
/// line cannot be parsed.
fn topmost_mount(mountinfo: &str, dir: &Path) -> Option<MountLine> {
    mountinfo
        .lines()
        .filter_map(|l| {
            let (before, after) = l.split_once(" - ")?;
            // id parent maj:min root mountpoint ...
            let mut head = before.split_whitespace();
            let id = head.next()?;
            let (root, mountpoint) = (head.nth(2)?, head.next()?);
            (PathBuf::from(unescape_mountinfo(mountpoint)) == dir).then(|| {
                Some(MountLine {
                    id: id.parse().ok()?,
                    root: unescape_mountinfo(root),
                    fstype: after.split_whitespace().next()?.to_owned(),
                })
            })
        })
        .next_back()
        .flatten()
}

/// Whether `dir` is mounted as the filesystem `fsid`'s record subvolume: the topmost mount at exactly `dir` is btrfs,
/// its root is `/@btrfs-degraded`, and the open directory (`ids`) was reached through that very mount and belongs to
/// the filesystem `fsid`. Anything else (not mounted, the wrong subvolume, something stacked on top, another
/// filesystem under the name, ids that cannot be read) is "no".
fn own_record_mounted(mountinfo: &str, dir: &Path, fsid: &str, ids: Option<&HandleIds>) -> bool {
    topmost_mount(mountinfo, dir).is_some_and(|top| {
        top.fstype == "btrfs"
            && top.root == RECORD_SUBVOL_ROOT
            && ids.is_some_and(|i| i.mnt_id == top.id && i.fsid == fsid)
    })
}

/// A record directory as the reader found it.
#[derive(Debug)]
enum RecordDir {
    /// Open, and verified (through this very descriptor) as the filesystem's mounted record subvolume. Everything
    /// read from it is read relative to the descriptor, so an unmount after the check cannot expose the bare
    /// mount point instead.
    Verified(File),
    /// Absent, or not the record subvolume of that filesystem.
    NotMounted,
    /// Could not be opened; the text says why.
    Unreadable(String),
}

// The two open flags are distinct bits, so `|` and `^` build the same value: cargo-mutants' `| -> ^` mutant of
// open_record_dir_with is equivalent and is excluded in `.cargo/mutants.toml`. This keeps that premise true.
const _: () = assert!(libc::O_DIRECTORY & libc::O_NOFOLLOW == 0);

/// Open `dir` once (`O_DIRECTORY | O_NOFOLLOW`) and verify that handle with `ids_of` against `mountinfo`.
fn open_record_dir_with(
    mountinfo: &str,
    dir: &Path,
    fsid: &str,
    ids_of: &dyn Fn(&File) -> Option<HandleIds>,
) -> RecordDir {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return RecordDir::NotMounted,
        Err(e) => return RecordDir::Unreadable(format!("{}: {e}", dir.display())),
    };
    if own_record_mounted(mountinfo, dir, fsid, ids_of(&file).as_ref()) {
        RecordDir::Verified(file)
    } else {
        RecordDir::NotMounted
    }
}

/// The record-directory opener `rebuild_pending_state` is given: `(dir, fsid)` → that directory, verified as `fsid`'s
/// record subvolume. `ids_of` is injectable for tests; production passes [`handle_ids`].
fn record_opener_with<'a>(
    mountinfo: &'a str,
    ids_of: &'a dyn Fn(&File) -> Option<HandleIds>,
) -> impl Fn(&Path, &str) -> RecordDir + 'a {
    move |dir, want| open_record_dir_with(mountinfo, dir, want, ids_of)
}

/// [`record_opener_with`] with the kernel's answers.
fn record_opener(mountinfo: &str) -> impl Fn(&Path, &str) -> RecordDir + '_ {
    record_opener_with(mountinfo, &handle_ids)
}

/// Look for `name` in the verified directory `dir` (shown as `shown`), relative to its descriptor.
fn probe_at(dir: &File, shown: &Path, name: &str, found: &mut bool, unreadable: &mut Vec<String>) {
    match ioctl::exists_at(dir, name) {
        Ok(true) => *found = true,
        Ok(false) => {}
        Err(e) => unreadable.push(format!("{}: {e}", shown.join(name).display())),
    }
}

/// Record the outcome of looking for `path`: found, or unreadable (an error other than "absent").
fn probe(path: &Path, found: &mut bool, unreadable: &mut Vec<String>) {
    match path.try_exists() {
        Ok(true) => *found = true,
        Ok(false) => {}
        Err(e) => unreadable.push(format!("{}: {e}", path.display())),
    }
}

/// Longest the reader waits for one helper call; past it the answer is "cannot tell".
const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

/// Most bytes kept from each of the helper's output streams.
const HELPER_OUTPUT_CAP: u64 = 4096;

/// What the record helper says about a filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairRole {
    /// One of the pair; `peer` is the filesystem that holds its witness.
    Member { peer: String },
    /// Positively outside the pair: it keeps no record subvolume and has no peer.
    NotMember,
    /// The helper gave no usable answer; the text says which call and why.
    CannotTell(String),
}

/// One finished helper call: exit code (`None` when killed by a signal), stdout, first line of stderr.
struct HelperRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Read a child's output stream on its own thread, so a chatty helper cannot block on a full pipe.
fn drain<R: Read + Send + 'static>(stream: Option<R>) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stream {
            let _ = r.take(HELPER_OUTPUT_CAP).read_to_end(&mut buf);
        }
        let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
    });
    rx
}

/// Stop a helper that overran its time: kill its whole process group (it runs as the leader of its own), so a child it
/// started cannot outlive it holding the pipes, then reap it.
fn abandon(child: &mut Child) {
    let _ = ioctl::kill_process_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

/// Run `helper args` with an empty environment (`PATH=/usr/bin:/bin`, `LC_ALL=C`), stdin null, waiting at most
/// `timeout` for it to exit and close its output. `Err` names why there is no answer.
///
/// The helper leads its own process group so a timeout can kill everything it started. The cost: it is outside the
/// terminal's foreground group, so Ctrl-C ends this reader but not the helper, which runs to its own end unwatched.
/// Harmless for today's short helpers; reconsider for a long-running one. The helper is reaped only after any group
/// kill ([`ioctl::exited_unreaped`]), so its group id cannot be recycled under the kill.
fn run_helper(helper: &Path, args: &[&str], timeout: Duration) -> Result<HelperRun, String> {
    let mut child = Command::new(helper)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("could not be run: {e}"))?;
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let deadline = Instant::now() + timeout;
    loop {
        match ioctl::exited_unreaped(child.id()) {
            Ok(true) => break,
            Ok(false) if deadline.saturating_duration_since(Instant::now()).is_zero() => {
                abandon(&mut child);
                return Err(format!("gave no answer within {timeout:?}"));
            }
            Ok(false) => thread::sleep(Duration::from_millis(5)),
            Err(e) => {
                abandon(&mut child);
                return Err(format!("could not be waited for: {e}"));
            }
        }
    }
    let left = deadline.saturating_duration_since(Instant::now());
    let (Ok(stdout), Ok(stderr)) = (out.recv_timeout(left), err.recv_timeout(left)) else {
        // The helper exited but something it started still holds its output: that is part of its group. The helper is
        // still unreaped, so the group id is still reserved for this group when the kill is sent.
        let _ = ioctl::kill_process_group(child.id());
        let _ = child.wait();
        return Err(format!("did not close its output within {timeout:?}"));
    };
    let status = child
        .wait()
        .map_err(|e| format!("could not be waited for: {e}"))?;
    Ok(HelperRun {
        code: status.code(),
        stdout,
        stderr: stderr.lines().next().unwrap_or("").trim().to_owned(),
    })
}

/// A canonical filesystem UUID: 36 characters, lowercase hex in 8-4-4-4-12 groups.
fn is_canonical_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                matches!(c, '0'..='9' | 'a'..='f')
            }
        })
}

/// Why a helper call that exited gave no answer: its exit status and the first line it wrote to stderr.
fn exit_reason(helper: &Path, sub: &str, run: &HelperRun) -> String {
    let status = run.code.map_or_else(
        || "was killed by a signal".to_owned(),
        |c| format!("exited {c}"),
    );
    let mut why = format!("{} {sub} {status}", helper.display());
    if !run.stderr.is_empty() {
        why.push_str(": ");
        why.push_str(&run.stderr);
    }
    why
}

/// Ask the helper whether `fsid` is one of the pair (`member`: exit 0 with exactly `member <fsid>` on stdout yes,
/// exit 1 with exactly `not-member <fsid>` positively not, anything else cannot tell) and, for a member,
/// which filesystem is its peer (`peer`: exit 0 and one canonical UUID other than `fsid`).
fn classify_with_helper(helper: &Path, fsid: &str, timeout: Duration) -> PairRole {
    let who = helper.display();
    let member = match run_helper(helper, &["member", fsid], timeout) {
        Ok(run) => run,
        Err(why) => return PairRole::CannotTell(format!("{who} member {why}")),
    };
    // An exit code counts only with its exact stdout token for this very filesystem, alone on stdout. Bash
    // itself exits 1 on a fatal error, so a bare 1 must not read as "not a member".
    let (token, code, not_member) = match member.code {
        Some(0) => ("member", 0, false),
        Some(1) => ("not-member", 1, true),
        _ => return PairRole::CannotTell(exit_reason(helper, "member", &member)),
    };
    let want = format!("{token} {fsid}\n");
    if member.stdout != want {
        let shown: String = member.stdout.chars().take(120).collect();
        let mut why = format!("{who} member exited {code} with stdout {shown:?}, not {want:?}");
        if !member.stderr.is_empty() {
            why.push_str(": ");
            why.push_str(&member.stderr);
        }
        return PairRole::CannotTell(why);
    }
    if not_member {
        return PairRole::NotMember;
    }
    let peer = match run_helper(helper, &["peer", fsid], timeout) {
        Ok(run) => run,
        Err(why) => return PairRole::CannotTell(format!("{who} peer {why}")),
    };
    if peer.code != Some(0) {
        return PairRole::CannotTell(exit_reason(helper, "peer", &peer));
    }
    let answer = peer.stdout.strip_suffix('\n').unwrap_or(&peer.stdout);
    if is_canonical_uuid(answer) && answer != fsid {
        PairRole::Member {
            peer: answer.to_owned(),
        }
    } else {
        let shown: String = answer.chars().take(80).collect();
        PairRole::CannotTell(format!(
            "{who} peer printed {shown:?}, not one UUID other than {fsid}"
        ))
    }
}

/// Look for `name` in `dir`, which must also list (a directory that cannot be listed proves nothing).
fn probe_in(dir: &Path, name: &str, found: &mut bool, unreadable: &mut Vec<String>) {
    match fs::read_dir(dir) {
        Ok(_) => probe(&dir.join(name), found, unreadable),
        Err(err) => unreadable.push(format!("{}: {err}", dir.display())),
    }
}

/// `rebuild_pending` and the warnings explaining a `true` that rests on nothing found.
///
/// `classify` says whether `fsid` is one of the pair (the record helper); `record_dir(dir, fsid)` opens `dir` and says
/// whether it is mounted as that filesystem's record subvolume (records in it are then read through that handle). True when any of: this filesystem's own record
/// (`record_root/<fsid>/<fsid>.rebuild-pending`), its witness in any other record directory
/// (`record_root/*/witness-<fsid>.rebuild-pending`), or the legacy record. Fails closed:
///
/// - a pair member whose own record directory, or whose peer's record directory (where its witness lives), is not
///   mounted as the record subvolume of that filesystem: unknown, reported true;
/// - a filesystem the helper cannot classify: unknown, reported true;
/// - anything searched that could not be read: unknown, reported true.
///
/// A filesystem positively outside the pair has no record subvolume, so nothing needs to be mounted for it; only
/// the legacy record and witnesses in readable directories count. Absence counts only when every listing succeeded.
fn rebuild_pending_state(
    paths: &RebuildRecords,
    fsid: &str,
    classify: &dyn Fn(&str) -> PairRole,
    record_dir: &dyn Fn(&Path, &str) -> RecordDir,
) -> (bool, Vec<String>) {
    let record = format!("{fsid}.rebuild-pending");
    let witness = format!("witness-{fsid}.rebuild-pending");
    let mut found = false;
    let mut unreadable: Vec<String> = Vec::new();
    // Reasons the answer is unknown whatever the listings say.
    let mut unknown: Vec<String> = Vec::new();
    let role = classify(fsid);
    let peer = match &role {
        PairRole::Member { peer } => Some(peer.as_str()),
        PairRole::NotMember | PairRole::CannotTell(_) => None,
    };
    match &role {
        PairRole::Member { peer } => {
            let own_dir = paths.record_root.join(fsid);
            match record_dir(&own_dir, fsid) {
                RecordDir::Verified(d) => {
                    probe_at(&d, &own_dir, &record, &mut found, &mut unreadable);
                }
                RecordDir::NotMounted => unknown.push(format!(
                    "record location {} is not mounted; rebuild_pending reported true",
                    own_dir.display()
                )),
                RecordDir::Unreadable(why) => unreadable.push(why),
            }
            let peer_dir = paths.record_root.join(peer);
            match record_dir(&peer_dir, peer) {
                RecordDir::Verified(d) => {
                    probe_at(&d, &peer_dir, &witness, &mut found, &mut unreadable);
                }
                RecordDir::NotMounted => unknown.push(format!(
                    "peer record location {} is not mounted; rebuild_pending reported true",
                    peer_dir.display()
                )),
                RecordDir::Unreadable(why) => unreadable.push(why),
            }
        }
        PairRole::NotMember => {}
        PairRole::CannotTell(why) => unknown.push(format!(
            "cannot tell whether {fsid} is one of the pair ({why}); rebuild_pending reported true"
        )),
    }
    probe_in(&paths.degraded_dir, &record, &mut found, &mut unreadable);
    match fs::read_dir(&paths.record_root) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    // Our own directory holds no witness of us; the peer's was judged above, mounted or not.
                    Ok(e) if e.file_name() == fsid || peer.is_some_and(|p| e.file_name() == p) => {}
                    Ok(e) => probe_in(&e.path(), &witness, &mut found, &mut unreadable),
                    Err(err) => unreadable.push(format!("{}: {err}", paths.record_root.display())),
                }
            }
        }
        Err(e) => unreadable.push(format!("{}: {e}", paths.record_root.display())),
    }

    let pending = found || !unknown.is_empty() || !unreadable.is_empty();
    let mut warnings = Vec::new();
    if !found {
        warnings.append(&mut unknown);
        if !unreadable.is_empty() {
            warnings.push(format!(
                "could not read {}; rebuild_pending reported true",
                unreadable.join(", ")
            ));
        }
    }
    (pending, warnings)
}

/// The warning for a corrupt ledger that was set aside, if this report has one.
#[must_use]
pub fn set_aside_warning(report: &ObserveReport) -> Option<String> {
    report.set_aside.as_ref().map(|p| {
        format!(
            "ledger was corrupt and was set aside as {}; records read Unattributed until observed again",
            p.display()
        )
    })
}

/// The spec's live entry point: `read_verdict(mount) -> Result<FsVerdict, ReadError>`.
///
/// # Errors
/// [`ReadError`] when no verdict can be formed at all.
pub fn read_verdict(mount: &Path) -> Result<FsVerdict, ReadError> {
    read_verdict_with(mount, &HostPaths::host()).map(|(v, _)| v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::Observation;
    use crate::model::{Attribution, Outcome};
    use crate::state::tests::{FSID, line};
    use crate::testutil::TempDir;

    const T0: u64 = 1_790_000_000;
    const NOW: u64 = T0 + 1_000_000;

    fn member(devid: u64, liveness: Liveness) -> Member {
        Member {
            devid,
            path: format!("/dev/fake{devid}"),
            dev_uuid: format!("u{devid}"),
            identity: HwIdentity::Known(format!("wwn:{devid}")),
            liveness,
        }
    }

    /// Each disk seen before the scrub (no record) and again carrying the record that starts at `T0`.
    fn ledger_for(devids: &[u64]) -> LedgerView {
        let line = |d: u64, t_start| Observation {
            devid: d,
            hw_identity: HwIdentity::Known(format!("wwn:{d}")),
            dev_uuid: format!("u{d}"),
            t_start,
            time: 1,
            boot_id: "b".into(),
        };
        LedgerView::Readable(
            devids
                .iter()
                .flat_map(|&d| [line(d, StartSeen::NoRecord), line(d, StartSeen::At(T0))])
                .collect(),
        )
    }

    fn inputs(state: StateInput, members: Vec<Member>) -> Inputs {
        let ids: Vec<u64> = members.iter().map(|m| m.devid).collect();
        Inputs {
            mount: "/mnt/x".into(),
            fsid: FSID.into(),
            state_path: format!("/var/lib/btrfs/scrub.status.{FSID}"),
            state,
            members,
            ledger: ledger_for(&ids),
            replace: ReplaceStatus::Known(None),
            rebuild_pending: Some(false),
            now: NOW,
        }
    }

    fn present(lines: &[String], mtime: u64) -> StateInput {
        StateInput::Present {
            text: format!("scrub status:1\n{}", lines.concat()),
            mtime,
        }
    }

    #[test]
    fn two_finished_devices_with_a_matching_ledger() {
        let st = present(
            &[line(1, T0, 0, 100, 0, 1), line(2, T0, 0, 90, 0, 1)],
            T0 + 120,
        );
        let v = build_verdict(&inputs(
            st,
            vec![
                member(1, Liveness::NotRunning),
                member(2, Liveness::NotRunning),
            ],
        ));
        assert_eq!(v.schema_version, 1);
        assert_eq!(v.reader_version, env!("CARGO_PKG_VERSION"));
        assert_eq!((v.fsuuid.as_str(), v.mount.as_str()), (FSID, "/mnt/x"));
        assert!(!v.any_running && v.rebuild_pending == Some(false) && v.orphan_devids.is_empty());
        assert_eq!(v.state_file.mtime, Some(Timestamp::new(T0 + 120)));
        assert_eq!(v.state_file.unknown_reason, None);
        assert_eq!(v.devices.len(), 2);
        assert!(
            v.devices
                .iter()
                .all(|d| d.outcome == Outcome::Finished && d.complete_pass)
        );
        assert_eq!(v.devices[0].path, "/dev/fake1");
        assert_eq!(v.devices[1].dev_uuid, "u2");
    }

    #[test]
    fn mixed_devices_one_finished_one_interrupted() {
        let st = present(
            &[line(1, T0, 0, 100, 0, 1), line(2, T0, 0, 90, 0, 0)],
            T0 + 120,
        );
        let v = build_verdict(&inputs(
            st,
            vec![
                member(1, Liveness::NotRunning),
                member(2, Liveness::NotRunning),
            ],
        ));
        assert_eq!(v.devices[0].outcome, Outcome::Finished);
        assert_eq!(v.devices[1].outcome, Outcome::Interrupted);
        assert!(v.devices[0].complete_pass && !v.devices[1].complete_pass);
    }

    #[test]
    fn device_skipped_by_a_resume_keeps_its_old_record() {
        // Dev 1 was finished in an earlier run (old t_start); the resume re-scrubbed dev 2 and skipped dev 1
        // (scrub.c:1550-1555 copies the old stats and forces finished=1). Dev 1 is judged on its own record.
        let old = T0 - 5_000_000;
        let st = present(
            &[line(1, old, 0, 500, 0, 1), line(2, T0, T0 + 600, 300, 0, 1)],
            T0 + 900,
        );
        let mut i = inputs(
            st,
            vec![
                member(1, Liveness::NotRunning),
                member(2, Liveness::NotRunning),
            ],
        );
        // Dev 1's ledger saw its old record (t_start = old), after seeing the disk without it.
        let LedgerView::Readable(lines) = &mut i.ledger else {
            unreachable!()
        };
        let mut seen = lines[0].clone();
        seen.t_start = StartSeen::At(old);
        lines.push(seen);
        let v = build_verdict(&i);
        let d1 = v.devices[0].record.as_ref().unwrap();
        assert_eq!(d1.true_start, Timestamp::new(old));
        assert!(!d1.resumed);
        assert!(v.devices[0].complete_pass);
        assert!(v.devices[1].record.as_ref().unwrap().resumed);
    }

    #[test]
    fn member_without_a_line_is_never_run_and_orphan_lines_are_listed() {
        let st = present(
            &[
                line(1, T0, 0, 100, 0, 1),
                line(7, T0, 0, 100, 0, 1),
                line(5, T0, 0, 100, 0, 1),
            ],
            T0 + 120,
        );
        let v = build_verdict(&inputs(
            st,
            vec![
                member(2, Liveness::NotRunning),
                member(1, Liveness::NotRunning),
            ],
        ));
        assert_eq!(
            v.devices.iter().map(|d| d.devid).collect::<Vec<_>>(),
            [1, 2],
            "sorted by devid"
        );
        assert_eq!(v.devices[1].outcome, Outcome::NeverRun);
        assert_eq!(v.orphan_devids, [5, 7]);
    }

    #[test]
    fn missing_state_file_makes_every_device_unknown() {
        let v = build_verdict(&inputs(
            StateInput::Missing,
            vec![
                member(1, Liveness::NotRunning),
                member(2, Liveness::NotRunning),
            ],
        ));
        assert_eq!(
            v.state_file.unknown_reason,
            Some(UnknownReason::NoStateFile)
        );
        assert_eq!(v.state_file.mtime, None);
        for d in &v.devices {
            assert_eq!(d.outcome, Outcome::Unknown(UnknownReason::NoStateFile));
            assert!(d.record.is_none() && !d.complete_pass);
            assert_eq!(d.attribution, Attribution::NotApplicable);
        }
    }

    /// With the state file missing, `before_available` comes from the ledger per devid (a lost file after
    /// scrub history: one scrub counts; never observed readable: it does not), and the JSON always carries it.
    #[test]
    fn missing_state_file_reports_before_available_per_devid_from_the_ledger() {
        let mut i = inputs(
            StateInput::Missing,
            vec![
                member(1, Liveness::NotRunning),
                member(2, Liveness::NotRunning),
            ],
        );
        // devid 1 has history (ledger_for's two readable lines); devid 2 only ever read an unreadable file
        let LedgerView::Readable(lines) = &mut i.ledger else {
            unreachable!()
        };
        for l in lines.iter_mut().filter(|l| l.devid == 2) {
            l.t_start = StartSeen::Unreadable;
        }
        let v = build_verdict(&i);
        assert!(v.devices[0].before_available);
        assert!(!v.devices[1].before_available);
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["devices"][0]["before_available"], true);
        assert_eq!(j["devices"][1]["before_available"], false);
        i.ledger = LedgerView::Unreadable;
        assert!(
            build_verdict(&i)
                .devices
                .iter()
                .all(|d| !d.before_available)
        );
    }

    #[test]
    fn unreadable_state_file_is_distinct_from_missing() {
        let v = build_verdict(&inputs(
            StateInput::Unreadable,
            vec![member(1, Liveness::NotRunning)],
        ));
        assert_eq!(
            v.devices[0].outcome,
            Outcome::Unknown(UnknownReason::StateFileUnreadable)
        );
    }

    #[test]
    fn each_parse_failure_maps_to_its_reason_for_all_devices() {
        let good = line(1, T0, 0, 100, 0, 1);
        let cases: Vec<(String, UnknownReason)> = vec![
            (format!("scrub status:2\n{good}"), UnknownReason::BadVersion),
            (
                format!(
                    "scrub status:1\n{}",
                    good.replace("read_errors:1", "read_errors:x")
                ),
                UnknownReason::MalformedStateFile,
            ),
            (
                format!("scrub status:1\n{}", &good[..good.len() - 1]),
                UnknownReason::MalformedStateFile,
            ),
            (
                format!("scrub status:1\n{good}{good}"),
                UnknownReason::DuplicateDevid,
            ),
            (
                format!(
                    "scrub status:1\n{}",
                    good.replace(FSID, "11111111-2222-3333-4444-555555555555")
                ),
                UnknownReason::UuidMismatch,
            ),
        ];
        for (text, reason) in cases {
            let v = build_verdict(&inputs(
                StateInput::Present {
                    text,
                    mtime: T0 + 5,
                },
                vec![
                    member(1, Liveness::NotRunning),
                    member(2, Liveness::NotRunning),
                ],
            ));
            assert_eq!(v.state_file.unknown_reason, Some(reason));
            assert_eq!(
                v.state_file.mtime,
                Some(Timestamp::new(T0 + 5)),
                "the file existed"
            );
            assert!(
                v.devices
                    .iter()
                    .all(|d| d.outcome == Outcome::Unknown(reason)),
                "{reason:?}"
            );
        }
    }

    #[test]
    fn running_flag_comes_from_the_kernel_not_the_file() {
        let st = present(&[line(1, T0, 0, 100, 0, 0)], T0 + 5);
        let v = build_verdict(&inputs(
            st,
            vec![
                member(1, Liveness::Running),
                member(2, Liveness::NotRunning),
            ],
        ));
        assert!(v.any_running);
        assert_eq!(v.devices[0].outcome, Outcome::Running);
        assert_eq!(v.devices[1].outcome, Outcome::NeverRun);
    }

    #[test]
    fn raw_t_start_echoes_the_file_even_when_the_verdict_is_unknown() {
        // A clock behind the scrub start makes the record impossible_time (Unknown, facts withheld), but the
        // identity record still needs the file's t_start. A devid without a line echoes null.
        let future = NOW + 10_000;
        let st = present(
            &[line(1, future, 0, 100, 0, 1), line(2, T0, 0, 90, 0, 1)],
            T0 + 120,
        );
        let v = build_verdict(&inputs(
            st,
            vec![
                member(1, Liveness::NotRunning),
                member(2, Liveness::NotRunning),
                member(3, Liveness::NotRunning),
            ],
        ));
        assert_eq!(
            v.devices[0].outcome,
            Outcome::Unknown(UnknownReason::ImpossibleTime)
        );
        assert!(v.devices[0].record.is_none() && !v.devices[0].complete_pass);
        assert_eq!(v.devices[0].raw_t_start, Some(future));
        assert_eq!(v.devices[1].raw_t_start, Some(T0));
        assert_eq!(v.devices[1].outcome, Outcome::Finished);
        assert_eq!(v.devices[2].outcome, Outcome::NeverRun);
        assert_eq!(v.devices[2].raw_t_start, None);
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["devices"][0]["raw_t_start"], future);
        assert!(j["devices"][2]["raw_t_start"].is_null());
        assert!(
            j["devices"][2].get("raw_t_start").is_some(),
            "null, never absent"
        );
    }

    #[test]
    fn raw_t_start_echoes_a_running_device_and_a_failed_progress_ioctl() {
        let st = present(
            &[line(1, T0, 0, 0, 0, 0), line(2, T0 + 7, 0, 90, 0, 1)],
            T0 + 120,
        );
        let v = build_verdict(&inputs(
            st,
            vec![member(1, Liveness::Running), member(2, Liveness::Failed)],
        ));
        assert_eq!(v.devices[0].outcome, Outcome::Running);
        assert_eq!(v.devices[0].raw_t_start, Some(T0));
        assert_eq!(
            v.devices[1].outcome,
            Outcome::Unknown(UnknownReason::KernelProgressFailed)
        );
        assert_eq!(v.devices[1].raw_t_start, Some(T0 + 7));
    }

    #[test]
    fn raw_t_start_is_null_when_the_file_is_missing_or_malformed() {
        for st in [
            StateInput::Missing,
            StateInput::Unreadable,
            StateInput::Present {
                text: format!("scrub status:2\n{}", line(1, T0, 0, 100, 0, 1)),
                mtime: T0,
            },
        ] {
            let v = build_verdict(&inputs(st, vec![member(1, Liveness::NotRunning)]));
            assert_eq!(v.devices[0].raw_t_start, None);
        }
    }

    #[test]
    fn rebuild_pending_is_passed_through() {
        let mut i = inputs(present(&[], T0), vec![member(1, Liveness::NotRunning)]);
        for answer in [Some(true), Some(false), None] {
            i.rebuild_pending = answer;
            let v = build_verdict(&i);
            assert_eq!(v.rebuild_pending, answer);
            let j = serde_json::to_value(&v).unwrap();
            assert_eq!(j["rebuild_pending"], serde_json::json!(answer));
        }
    }

    #[test]
    fn json_top_level_fields() {
        let st = present(&[line(1, T0, 0, 100, 0, 1)], T0 + 120);
        let j = serde_json::to_value(build_verdict(&inputs(
            st,
            vec![member(1, Liveness::NotRunning)],
        )))
        .unwrap();
        for k in [
            "schema_version",
            "reader_version",
            "fsuuid",
            "mount",
            "state_file",
            "any_running",
            "rebuild_pending",
            "devices",
            "orphan_devids",
        ] {
            assert!(j.get(k).is_some(), "missing {k}");
        }
        assert_eq!(j["schema_version"], 1);
        assert_eq!(
            j["state_file"]["path"],
            format!("/var/lib/btrfs/scrub.status.{FSID}")
        );
        assert!(j["state_file"]["unknown_reason"].is_null());
    }

    #[test]
    fn read_state_distinguishes_missing_present_and_unreadable() {
        let t = TempDir::new("c-state");
        assert!(matches!(
            read_state(&t.path().join("nope")),
            StateInput::Missing
        ));
        let p = t.path().join("scrub.status.x");
        fs::write(&p, "scrub status:1\n").unwrap();
        match read_state(&p) {
            StateInput::Present { text, mtime } => {
                assert_eq!(text, "scrub status:1\n");
                assert!(mtime > 1_700_000_000);
            }
            other => panic!("expected Present, got {other:?}"),
        }
        // A directory cannot be read as a file.
        let d = t.path().join("dir");
        fs::create_dir(&d).unwrap();
        assert!(matches!(read_state(&d), StateInput::Unreadable));
    }

    #[test]
    fn read_state_uses_the_files_own_mtime() {
        let t = TempDir::new("c-mtime");
        let p = t.path().join("f");
        fs::write(&p, "x").unwrap();
        let file = File::options().write(true).open(&p).unwrap();
        file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1_760_000_000))
            .unwrap();
        match read_state(&p) {
            StateInput::Present { mtime, .. } => assert_eq!(mtime, 1_760_000_000),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unix_secs_is_the_epoch_offset() {
        assert_eq!(
            unix_secs(UNIX_EPOCH + std::time::Duration::from_secs(1_790_000_123)),
            1_790_000_123
        );
        assert_eq!(unix_secs(UNIX_EPOCH), 0);
        assert_eq!(
            unix_secs(UNIX_EPOCH - std::time::Duration::from_secs(5)),
            0,
            "before the epoch reads as 0"
        );
        assert!(
            unix_secs(SystemTime::now()) > 1_790_000_000,
            "this box's clock is past 2026-09"
        );
    }

    #[test]
    fn boot_id_is_read_sanitized_or_falls_back() {
        let t = TempDir::new("c-boot");
        let p = t.path().join("boot_id");
        fs::write(&p, "ab12-cd34\n").unwrap();
        assert_eq!(read_boot_id(&p), "ab12-cd34");
        fs::write(&p, "a b\n").unwrap();
        assert_eq!(read_boot_id(&p), "a_b");
        assert_eq!(read_boot_id(&t.path().join("missing")), "unknown-boot");
        assert_ne!(
            read_boot_id(Path::new(BOOT_ID_PATH)),
            "unknown-boot",
            "the real boot id exists on Linux"
        );
    }

    #[test]
    fn read_state_error_that_is_not_missing_is_unreadable() {
        // ENOTDIR: a path below a regular file. Not NotFound, and it does not depend on privileges.
        let t = TempDir::new("c-notdir");
        let f = t.path().join("file");
        fs::write(&f, "x").unwrap();
        assert!(matches!(
            read_state(&f.join("child")),
            StateInput::Unreadable
        ));
    }

    #[test]
    fn root_is_required_exactly() {
        assert!(require_root(0).is_ok());
        assert!(matches!(require_root(1), Err(ReadError::NotRoot)));
        assert!(matches!(require_root(1000), Err(ReadError::NotRoot)));
    }

    struct FakeProbe {
        info: fn() -> io::Result<ioctl::FsInfo>,
        dev: fn(u64) -> io::Result<ioctl::DevInfo>,
    }

    impl FsProbe for FakeProbe {
        fn fs_info(&self) -> io::Result<ioctl::FsInfo> {
            (self.info)()
        }
        fn dev_info(&self, devid: u64) -> io::Result<ioctl::DevInfo> {
            (self.dev)(devid)
        }
    }

    fn info(max_id: u64, fsid: &str) -> io::Result<ioctl::FsInfo> {
        Ok(ioctl::FsInfo {
            max_id,
            num_devices: 2,
            fsid: fsid.to_owned(),
        })
    }

    fn dev(devid: u64) -> io::Result<ioctl::DevInfo> {
        Ok(ioctl::DevInfo {
            devid,
            uuid: format!("u{devid}"),
            path: format!("/dev/d{devid}"),
        })
    }

    const MOUNTINFO: &str = "\
26 30 0:23 / /proc rw,nosuid shared:5 - proc proc rw
30 1 0:30 /@ / rw,noatime shared:1 - btrfs /dev/nvme0n1p2 rw,ssd,subvolid=256
98 30 0:50 / /data rw,noatime shared:50 - btrfs /dev/sdh rw,subvolid=5,subvol=/
99 30 0:51 /all-projects /data/all-projects rw shared:51 - btrfs /dev/sdh rw,subvol=/all-projects
123 30 0:60 / /mnt/with\\040space rw - btrfs /dev/sde rw
124 30 0:61 / /mnt/tab\\011x rw - btrfs /dev/sdf rw
130 30 0:99 / /tmp rw shared:80 - tmpfs tmpfs rw
131 30 0:98 / /mnt/ext rw - ext4 /dev/sdz rw
garbage line without the separator
";

    fn entry(mp: &str, src: &str) -> MountEntry {
        MountEntry {
            mountpoint: PathBuf::from(mp),
            devno: src.to_owned(),
        }
    }

    #[test]
    fn mountinfo_lists_btrfs_entries_shortest_mount_point_first() {
        let got = btrfs_mounts(MOUNTINFO);
        assert_eq!(
            got,
            [
                entry("/", "0:30"),
                entry("/data", "0:50"),
                entry("/mnt/tab\tx", "0:61"),
                entry("/mnt/with space", "0:60"),
                entry("/data/all-projects", "0:51"),
            ]
        );
        assert_eq!(btrfs_mounts(""), Vec::<MountEntry>::new());
    }

    #[test]
    fn shortest_mount_point_wins_regardless_of_table_order() {
        let info = "1 1 0:1 / /very/long/mount/point rw - btrfs /dev/a rw\n2 1 0:2 / /s rw - btrfs /dev/a rw\n";
        assert_eq!(btrfs_mounts(info)[0].mountpoint, PathBuf::from("/s"));
        // Equal length: path order, deterministically.
        let info = "1 1 0:1 / /bb rw - btrfs /dev/a rw\n2 1 0:2 / /aa rw - btrfs /dev/a rw\n";
        assert_eq!(btrfs_mounts(info)[0].mountpoint, PathBuf::from("/aa"));
    }

    #[test]
    fn mountinfo_unescaping() {
        assert_eq!(unescape_mountinfo("/a\\040b"), "/a b");
        assert_eq!(unescape_mountinfo("/a\\134b"), "/a\\b");
        assert_eq!(unescape_mountinfo("/plain"), "/plain");
        assert_eq!(
            unescape_mountinfo("/x\\04"),
            "/x\\04",
            "a short escape is left alone"
        );
        assert_eq!(
            unescape_mountinfo("/x\\089"),
            "/x\\089",
            "non-octal digits are left alone"
        );
        assert_eq!(unescape_mountinfo("\\040"), " ");
        assert_eq!(unescape_mountinfo("\\"), "\\");
    }

    fn opened(fsid: &str, num_devices: u64) -> Opened {
        Opened {
            fsid: fsid.to_owned(),
            num_devices,
            dir: File::open("/dev/null").unwrap(),
            devices: vec![],
        }
    }

    fn rep_ok() -> ObserveReport {
        ObserveReport {
            written: 0,
            pruned: false,
            set_aside: None,
        }
    }

    #[test]
    fn observe_each_dedupes_by_filesystem_skips_single_device_and_reports_failures() {
        let mounts = [
            entry("/a", "0:1"),
            entry("/a/sub", "0:2"), // another subvolume of the same filesystem: opened, then deduped by fsid
            entry("/single", "0:3"),
            entry("/b", "0:4"),
            entry("/broken", "0:5"),
        ];
        let open = |m: &Path| match m.to_str().unwrap() {
            "/a" | "/a/sub" => Ok(opened("fs-a", 2)),
            "/single" => Ok(opened("fs-s", 1)),
            "/b" => Ok(opened("fs-b", 4)),
            _ => Err(ReadError::NotBtrfs(io::Error::other("x"))),
        };
        let observe = |o: &Opened| {
            if o.fsid == "fs-b" {
                Err(ReadError::BadFilesystem("b failed"))
            } else {
                Ok(rep_ok())
            }
        };
        let got = observe_each(&mounts, &open, &observe);
        let summary: Vec<(String, bool)> = got
            .iter()
            .map(|(m, r)| (m.display().to_string(), r.is_ok()))
            .collect();
        assert_eq!(
            summary,
            [
                ("/a".to_owned(), true),
                ("/b".to_owned(), false),
                ("/broken".to_owned(), false)
            ],
            "/a/sub is the same filesystem as /a, /single has one device"
        );
    }

    #[test]
    fn a_mount_with_the_same_devno_is_not_opened_again() {
        use std::cell::RefCell;
        let opened_paths = RefCell::new(Vec::new());
        let mounts = [
            entry("/a", "0:9"),
            entry("/a/bind", "0:9"),
            entry("/z", "0:10"),
        ];
        let open = |m: &Path| {
            opened_paths.borrow_mut().push(m.display().to_string());
            Ok(opened(&format!("fs-{}", m.display()), 2))
        };
        let got = observe_each(&mounts, &open, &|_| Ok(rep_ok()));
        assert_eq!(got.len(), 2);
        assert_eq!(*opened_paths.borrow(), ["/a", "/z"]);
    }

    #[test]
    fn a_different_filesystem_behind_a_reused_device_name_is_still_observed() {
        // Both table rows could print the same (stale) /dev/sdX source; the maj:min differs, so both are opened.
        let info =
            "1 1 0:40 / /one rw - btrfs /dev/sdX rw\n2 1 0:41 / /two rw - btrfs /dev/sdX rw\n";
        let mounts = btrfs_mounts(info);
        assert_eq!(
            mounts.iter().map(|m| m.devno.as_str()).collect::<Vec<_>>(),
            ["0:40", "0:41"]
        );
        let open = |m: &Path| Ok(opened(&format!("fs-{}", m.display()), 2));
        let got = observe_each(&mounts, &open, &|_| Ok(rep_ok()));
        assert_eq!(got.len(), 2, "two different filesystems");
    }

    #[test]
    fn a_failed_open_does_not_hide_a_later_mount_with_the_same_devno() {
        let mounts = [entry("/hidden", "0:7"), entry("/visible", "0:7")];
        let open = |m: &Path| {
            if m == Path::new("/hidden") {
                Err(ReadError::NotBtrfs(io::Error::other("masked")))
            } else {
                Ok(opened("fs-a", 2))
            }
        };
        let got = observe_each(&mounts, &open, &|_| Ok(rep_ok()));
        assert_eq!(got.len(), 2);
        assert!(got[0].1.is_err() && got[1].1.is_ok());
    }

    #[test]
    fn observe_all_reports_a_mount_it_cannot_open_instead_of_dropping_it() {
        let info = "1 1 0:1 / /nonexistent-btrfs-mount rw - btrfs /dev/x rw\n";
        let got = observe_all(&HostPaths::host(), info);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, PathBuf::from("/nonexistent-btrfs-mount"));
        assert!(got[0].1.is_err());
        assert!(observe_all(&HostPaths::host(), "1 1 0:1 / /x rw - ext4 /dev/x rw\n").is_empty());
    }

    #[test]
    fn observe_each_with_nothing_to_do_is_empty() {
        let open = |_: &Path| -> Result<Opened, ReadError> { panic!("not called") };
        let observe = |_: &Opened| -> Result<ObserveReport, ReadError> { panic!("not called") };
        assert!(observe_each(&[], &open, &observe).is_empty());
    }

    // ---- identities of the members -----------------------------------------------------------------------------

    fn sighting(devid: u64, hw: HwIdentity) -> Sighting {
        Sighting {
            devid,
            hw_identity: hw,
            dev_uuid: format!("u{devid}"),
            t_start: StartSeen::NoRecord,
        }
    }

    fn known(s: &str) -> HwIdentity {
        HwIdentity::Known(s.to_owned())
    }

    #[test]
    fn the_production_sightings_read_real_superblocks_and_distrust_what_has_none() {
        // /dev/null is a device node with no btrfs superblock: unknown, but still one sighting per member.
        let t = TempDir::new("c-real-sb");
        let roots = Roots {
            udev_data: t.path().join("u"),
            sys: t.path().join("s"),
        };
        let devs = [ioctl::DevInfo {
            devid: 4,
            uuid: "du4".into(),
            path: "/dev/null".into(),
        }];
        let got = sightings(&devs, &roots, FSID, None);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].devid, got[0].dev_uuid.as_str()), (4, "du4"));
        assert_eq!(got[0].hw_identity, HwIdentity::Unknown);
        assert_eq!(got[0].t_start, StartSeen::Unreadable);
    }

    #[test]
    fn two_members_with_one_identity_are_both_distrusted() {
        let mut v = vec![
            sighting(1, known("X")),
            sighting(2, known("X")),
            sighting(3, known("Y")),
        ];
        distrust_duplicate_identities(&mut v);
        assert_eq!(
            v.iter().map(|s| s.hw_identity.clone()).collect::<Vec<_>>(),
            [HwIdentity::Unknown, HwIdentity::Unknown, known("Y")]
        );
    }

    #[test]
    fn distinct_and_already_unknown_identities_are_left_alone() {
        let mut v = vec![
            sighting(1, known("X")),
            sighting(2, known("Y")),
            sighting(3, HwIdentity::Unknown),
            sighting(4, HwIdentity::Unknown),
        ];
        let before = v.clone();
        distrust_duplicate_identities(&mut v);
        assert_eq!(v, before);
        let mut single = vec![sighting(1, known("X"))];
        distrust_duplicate_identities(&mut single);
        assert_eq!(single[0].hw_identity, known("X"));
    }

    #[test]
    fn three_way_duplicates_and_a_separate_pair_are_each_handled() {
        let mut v = vec![
            sighting(1, known("X")),
            sighting(2, known("X")),
            sighting(3, known("X")),
            sighting(4, known("Y")),
            sighting(5, known("Y")),
            sighting(6, known("Z")),
        ];
        distrust_duplicate_identities(&mut v);
        assert!(v[..5].iter().all(|s| s.hw_identity == HwIdentity::Unknown));
        assert_eq!(v[5].hw_identity, known("Z"));
    }

    #[test]
    fn start_view_is_none_unless_the_file_reads_and_parses_for_this_filesystem() {
        let st = present(
            &[line(1, T0, 0, 5, 0, 1), line(2, T0 + 7, 0, 5, 0, 1)],
            T0 + 100,
        );
        let m = start_view(&st, FSID).expect("readable");
        assert_eq!(m.get(&1), Some(&T0));
        assert_eq!(m.get(&2), Some(&(T0 + 7)));
        assert_eq!(m.len(), 2);
        assert!(
            start_view(&st, "11111111-2222-3333-4444-555555555555").is_none(),
            "wrong filesystem"
        );
        assert!(start_view(&StateInput::Missing, FSID).is_none());
        assert!(start_view(&StateInput::Unreadable, FSID).is_none());
        let bad = StateInput::Present {
            text: "scrub status:9\n".into(),
            mtime: 1,
        };
        assert!(start_view(&bad, FSID).is_none());
        // A readable file with no lines is readable: every devid is "no record", not "unreadable".
        let empty = present(&[], T0);
        assert_eq!(start_view(&empty, FSID), Some(BTreeMap::new()));
    }

    #[test]
    fn start_seen_separates_no_record_from_unreadable() {
        let view = BTreeMap::from([(1, 55)]);
        assert_eq!(start_seen(Some(&view), 1), StartSeen::At(55));
        assert_eq!(
            start_seen(Some(&view), 2),
            StartSeen::NoRecord,
            "readable file, no line for the devid"
        );
        assert_eq!(
            start_seen(None, 1),
            StartSeen::Unreadable,
            "unreadable file: every devid"
        );
    }

    #[test]
    fn state_file_path_is_scrub_status_dot_fsid_in_the_state_dir() {
        let mut paths = HostPaths::host();
        paths.state_dir = PathBuf::from("/some/dir");
        assert_eq!(
            state_path(&paths, FSID),
            PathBuf::from(format!("/some/dir/scrub.status.{FSID}"))
        );
        assert_eq!(
            state_path(&HostPaths::host(), FSID),
            PathBuf::from(format!("/var/lib/btrfs/scrub.status.{FSID}"))
        );
    }

    #[test]
    fn set_aside_warning_names_the_copy() {
        assert_eq!(set_aside_warning(&rep_ok()), None);
        let r = ObserveReport {
            written: 1,
            pruned: false,
            set_aside: Some(PathBuf::from("/x/y.corrupt-1")),
        };
        assert!(set_aside_warning(&r).unwrap().contains("/x/y.corrupt-1"));
    }

    #[test]
    fn enumerate_walks_every_devid_and_skips_holes() {
        let p = FakeProbe {
            info: || info(4, FSID),
            dev: |d| {
                if d == 2 || d == 3 {
                    Err(io::Error::from_raw_os_error(libc::ENODEV))
                } else {
                    dev(d)
                }
            },
        };
        let (info, devs) = enumerate(&p).unwrap();
        assert_eq!((info.fsid.as_str(), info.num_devices), (FSID, 2));
        assert_eq!(devs.iter().map(|d| d.devid).collect::<Vec<_>>(), [1, 4]);
    }

    #[test]
    fn enumerate_fails_on_a_real_device_error_not_only_enodev() {
        let p = FakeProbe {
            info: || info(2, FSID),
            dev: |d| {
                if d == 2 {
                    Err(io::Error::from_raw_os_error(libc::EIO))
                } else {
                    dev(d)
                }
            },
        };
        assert!(matches!(enumerate(&p), Err(ReadError::Ioctl(_))));
        let p = FakeProbe {
            info: || info(1, FSID),
            dev: |_| Err(io::Error::from_raw_os_error(libc::EPERM)),
        };
        assert!(matches!(enumerate(&p), Err(ReadError::Ioctl(_))));
    }

    #[test]
    fn enumerate_refuses_a_non_btrfs_fd_a_bad_uuid_and_an_absurd_max_id() {
        let p = FakeProbe {
            info: || Err(io::Error::from_raw_os_error(libc::ENOTTY)),
            dev,
        };
        assert!(matches!(enumerate(&p), Err(ReadError::NotBtrfs(_))));
        let p = FakeProbe {
            info: || info(1, "../../etc"),
            dev,
        };
        assert!(matches!(enumerate(&p), Err(ReadError::BadFilesystem(_))));
        let p = FakeProbe {
            info: || info(MAX_DEVID_WALK + 1, FSID),
            dev,
        };
        assert!(matches!(enumerate(&p), Err(ReadError::BadFilesystem(_))));
        // The cap itself is allowed.
        let p = FakeProbe {
            info: || info(MAX_DEVID_WALK, FSID),
            dev: |d| {
                if d == 1 {
                    dev(d)
                } else {
                    Err(io::Error::from_raw_os_error(libc::ENODEV))
                }
            },
        };
        assert_eq!(enumerate(&p).unwrap().1.len(), 1);
    }

    #[test]
    fn sightings_carry_devid_uuid_identity_and_t_start() {
        let t = TempDir::new("c-sight");
        let roots = Roots {
            udev_data: t.path().join("udev"),
            sys: t.path().join("sys"),
        };
        fs::create_dir_all(&roots.udev_data).unwrap();
        fs::create_dir_all(roots.sys.join("dev/block/1:3")).unwrap();
        // /dev/null is 1:3; give it a udev record that carries this member, and a sysfs node.
        fs::write(roots.udev_data.join("b1:3"), "E:ID_SERIAL=NULLSERIAL\n").unwrap();
        let devs = [
            ioctl::DevInfo {
                devid: 7,
                uuid: "du7".into(),
                path: "/dev/null".into(),
            },
            ioctl::DevInfo {
                devid: 9,
                uuid: "du9".into(),
                path: String::new(),
            },
            // Same node, but its superblock names another device UUID: a stale path.
            ioctl::DevInfo {
                devid: 11,
                uuid: "other".into(),
                path: "/dev/null".into(),
            },
        ];
        let starts = BTreeMap::from([(7, 1234)]);
        let read = |_: &str| {
            Some(SuperIds {
                fsid: FSID.into(),
                dev_uuid: "du7".into(),
            })
        };
        let got = sightings_with(&devs, &roots, FSID, Some(&starts), &read);
        assert_eq!(got.len(), 3);
        assert_eq!(
            (got[0].devid, got[0].dev_uuid.as_str(), got[0].t_start),
            (7, "du7", StartSeen::At(1234))
        );
        assert_eq!(
            got[0].hw_identity,
            HwIdentity::Known("serial:NULLSERIAL".into())
        );
        assert_eq!(
            (got[1].devid, got[1].hw_identity.clone(), got[1].t_start),
            (9, HwIdentity::Unknown, StartSeen::NoRecord)
        );
        let unreadable = sightings_with(&devs, &roots, FSID, None, &read);
        assert!(
            unreadable
                .iter()
                .all(|s| s.t_start == StartSeen::Unreadable)
        );
        assert_eq!(
            got[2].hw_identity,
            HwIdentity::Unknown,
            "a path that names another device is not trusted"
        );
    }

    #[test]
    fn non_root_or_non_btrfs_yields_no_verdict() {
        // The test runner is not root on the dev box; under root /tmp is tmpfs (not btrfs). Either way: Err.
        assert!(read_verdict(Path::new("/tmp")).is_err());
        let e = read_verdict(Path::new("/nonexistent-mount-point")).unwrap_err();
        assert_ne!(e.to_string(), "");
    }

    #[test]
    fn read_error_messages_name_the_cause() {
        assert!(ReadError::NotRoot.to_string().contains("root"));
        assert!(ReadError::BadFilesystem("x").to_string().contains('x'));
        assert!(
            ReadError::NotBtrfs(io::Error::other("boom"))
                .to_string()
                .contains("boom")
        );
    }

    // ---- rebuild_pending: own record, witness, legacy, fail closed ----

    const PEER: &str = "11111111-2222-3333-4444-555555555555";

    struct RecHost {
        root: TempDir,
        paths: RebuildRecords,
    }

    /// A record root with `<FSID>/` and `<PEER>/` directories and an empty legacy directory.
    fn rec_host() -> RecHost {
        let root = TempDir::new("rec");
        let paths = RebuildRecords {
            record_root: root.path().join("rec"),
            degraded_dir: root.path().join("legacy"),
            helper: PathBuf::from("/nonexistent/helper"),
        };
        for d in [FSID, PEER] {
            fs::create_dir_all(paths.record_root.join(d)).unwrap();
        }
        fs::create_dir_all(&paths.degraded_dir).unwrap();
        RecHost { root, paths }
    }

    fn touch(p: PathBuf) {
        fs::write(p, "").unwrap();
    }

    const MEMBER: &dyn Fn(&str) -> PairRole = &|_| PairRole::Member {
        peer: PEER.to_owned(),
    };
    const NOT_MEMBER: &dyn Fn(&str) -> PairRole = &|_| PairRole::NotMember;
    /// Open `d` as a plain directory and call it verified (the mount check is stood in for).
    fn open_plain(d: &Path) -> RecordDir {
        match File::open(d) {
            Ok(f) => RecordDir::Verified(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => RecordDir::NotMounted,
            Err(e) => RecordDir::Unreadable(format!("{}: {e}", d.display())),
        }
    }

    const MOUNTED: &dyn Fn(&Path, &str) -> RecordDir = &|d, _| open_plain(d);
    const UNMOUNTED: &dyn Fn(&Path, &str) -> RecordDir = &|_, _| RecordDir::NotMounted;
    /// Only the peer's record directory is mounted as its record subvolume.
    const OWN_UNMOUNTED: &dyn Fn(&Path, &str) -> RecordDir = &|d, want| {
        if want == PEER {
            open_plain(d)
        } else {
            RecordDir::NotMounted
        }
    };
    /// Only our own record directory is mounted as its record subvolume.
    const PEER_UNMOUNTED: &dyn Fn(&Path, &str) -> RecordDir = &|d, want| {
        if want == FSID {
            open_plain(d)
        } else {
            RecordDir::NotMounted
        }
    };

    const CONFIG: &str =
        "# where the records live\n\nlegacy_dir = /l\nrecord_root=/r\n  helper = /h x \n";

    fn config_records() -> RebuildRecords {
        RebuildRecords {
            degraded_dir: PathBuf::from("/l"),
            record_root: PathBuf::from("/r"),
            helper: PathBuf::from("/h x"),
        }
    }

    #[test]
    fn a_machine_without_rebuild_records_reports_no_answer() {
        let d = TempDir::new("conf-absent");
        let source = RebuildSource::load(&d.path().join("absent.conf"));
        assert_eq!(source, RebuildSource::NotConfigured);
        let got = rebuild_answer(&source, &|_| panic!("nothing to look up"));
        assert_eq!(got, (None, vec![]));
    }

    #[test]
    fn configured_records_are_looked_up_and_the_answer_kept() {
        let d = TempDir::new("conf-good");
        let p = d.path().join("c.conf");
        fs::write(&p, CONFIG).unwrap();
        let source = RebuildSource::load(&p);
        assert_eq!(source, RebuildSource::Configured(config_records()));
        for pending in [true, false] {
            let got = rebuild_answer(&source, &|r| {
                assert_eq!(*r, config_records());
                (pending, vec!["w".to_owned()])
            });
            assert_eq!(got, (Some(pending), vec!["w".to_owned()]));
        }
    }

    #[test]
    fn a_config_that_exists_but_cannot_be_used_fails_closed() {
        let d = TempDir::new("conf-bad");
        let dangling = d.path().join("dangling.conf");
        std::os::unix::fs::symlink(d.path().join("gone"), &dangling).unwrap();
        let malformed = d.path().join("malformed.conf");
        fs::write(&malformed, "helper\n").unwrap();
        // a dangling link, a directory in the file's place, a bad line, a path through a file
        for p in [&dangling, d.path(), &malformed, &malformed.join("x")] {
            let source = RebuildSource::load(p);
            assert!(matches!(source, RebuildSource::Unusable(_)), "{source:?}");
            let (pending, warnings) = rebuild_answer(&source, &|_| panic!("nothing to look up"));
            assert_eq!(pending, Some(true), "{}", p.display());
            assert_eq!(warnings.len(), 1);
            assert!(
                warnings[0].contains(&p.display().to_string())
                    && warnings[0].ends_with("rebuild_pending reported true"),
                "{warnings:?}"
            );
        }
    }

    #[test]
    fn config_errors_name_the_line_or_the_key() {
        for (text, want) in [
            ("", "legacy_dir is not set"),
            ("legacy_dir=/l\nhelper=/h\n", "record_root is not set"),
            ("legacy_dir=/l\nrecord_root=/r\n", "helper is not set"),
            ("# c\nhelper /h\n", "line 2: not key = value"),
            ("helpr=/h\n", "line 1: unknown key \"helpr\""),
            ("helper=h\n", "line 1: helper is not an absolute path"),
            ("helper=\n", "line 1: helper is not an absolute path"),
            ("helper=/h\nhelper=/h\n", "line 2: helper is set twice"),
        ] {
            assert_eq!(parse_config(text), Err(want.to_owned()), "{text:?}");
        }
    }

    #[test]
    fn a_plain_record_directory_that_is_not_there_fails_closed() {
        let mut h = rec_host();
        h.paths.degraded_dir = h.root.path().join("legacy # a comment, or a typo");
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(pending, "a record kept there would be missed");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("a comment, or a typo"), "{warnings:?}");
    }

    #[test]
    fn not_pending_when_clean() {
        let h = rec_host();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(!pending);
        assert!(warnings.is_empty(), "{warnings:?}");
        let _ = &h.root;
    }

    #[test]
    fn rebuild_pending_from_own_record() {
        let h = rec_host();
        touch(
            h.paths
                .record_root
                .join(FSID)
                .join(format!("{FSID}.rebuild-pending")),
        );
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(pending);
        assert!(
            warnings.is_empty(),
            "a found record needs no warning: {warnings:?}"
        );
    }

    #[test]
    fn own_record_is_ignored_when_the_location_is_not_the_record_mount() {
        // A file in a plain directory is not evidence; the unmounted rule fires instead.
        let h = rec_host();
        touch(
            h.paths
                .record_root
                .join(FSID)
                .join(format!("{FSID}.rebuild-pending")),
        );
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, OWN_UNMOUNTED);
        assert!(pending);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    #[test]
    fn rebuild_pending_from_witness() {
        let h = rec_host();
        touch(
            h.paths
                .record_root
                .join(PEER)
                .join(format!("witness-{FSID}.rebuild-pending")),
        );
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(pending);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn a_witness_for_another_filesystem_is_not_ours() {
        let h = rec_host();
        touch(
            h.paths
                .record_root
                .join(PEER)
                .join(format!("witness-{PEER}.rebuild-pending")),
        );
        touch(h.paths.record_root.join(PEER).join(format!("{FSID}.boots")));
        let (pending, _) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(!pending);
    }

    #[test]
    fn a_witness_in_our_own_directory_is_not_a_witness() {
        let h = rec_host();
        touch(
            h.paths
                .record_root
                .join(FSID)
                .join(format!("witness-{FSID}.rebuild-pending")),
        );
        let (pending, _) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(
            !pending,
            "witnesses live on the peer, never in the own directory"
        );
    }

    #[test]
    fn rebuild_pending_from_legacy() {
        let h = rec_host();
        touch(h.paths.degraded_dir.join(format!("{FSID}.rebuild-pending")));
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(pending);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn rebuild_pending_unknown_when_unmounted() {
        let h = rec_host();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, OWN_UNMOUNTED);
        assert!(pending, "unknown fails closed");
        assert_eq!(
            warnings,
            vec![format!(
                "record location {}/{FSID} is not mounted; rebuild_pending reported true",
                h.paths.record_root.display()
            )]
        );
    }

    #[test]
    fn unmounted_gets_no_warning_when_a_record_explains_the_true() {
        let h = rec_host();
        touch(h.paths.degraded_dir.join(format!("{FSID}.rebuild-pending")));
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, UNMOUNTED);
        assert!(pending);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn missing_record_root_is_unknown_not_absent() {
        let h = rec_host();
        fs::remove_dir_all(&h.paths.record_root).unwrap();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(pending, "a root that cannot be listed proves nothing");
        // Neither record directory exists, so neither is mounted; and the root itself cannot be listed.
        let root = h.paths.record_root.display();
        assert_eq!(
            warnings,
            vec![
                format!(
                    "record location {root}/{FSID} is not mounted; rebuild_pending reported true"
                ),
                format!(
                    "peer record location {root}/{PEER} is not mounted; rebuild_pending reported true"
                ),
                format!(
                    "could not read {root}: No such file or directory (os error 2); rebuild_pending reported true"
                ),
            ]
        );
    }

    #[test]
    fn unreadable_peer_directory_is_unknown_not_absent() {
        use std::os::unix::fs::PermissionsExt;
        let h = rec_host();
        let peer = h.paths.record_root.join(PEER);
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o000)).unwrap();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pending, "a directory we cannot list proves nothing");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains(PEER) && warnings[0].contains("rebuild_pending reported true")
        );
    }

    #[test]
    fn unreadable_own_directory_is_unknown_not_absent() {
        use std::os::unix::fs::PermissionsExt;
        let h = rec_host();
        let own = h.paths.record_root.join(FSID);
        fs::set_permissions(&own, fs::Permissions::from_mode(0o000)).unwrap();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pending);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    #[test]
    fn unreadable_legacy_directory_is_unknown_not_absent() {
        use std::os::unix::fs::PermissionsExt;
        let h = rec_host();
        fs::set_permissions(&h.paths.degraded_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let (pending, _) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        fs::set_permissions(&h.paths.degraded_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pending);
    }

    // ---- the pair role decides what must be mounted ----

    fn peer_warning(h: &RecHost) -> String {
        format!(
            "peer record location {}/{PEER} is not mounted; rebuild_pending reported true",
            h.paths.record_root.display()
        )
    }

    fn witness_in(h: &RecHost, dir: &str) {
        let d = h.paths.record_root.join(dir);
        fs::create_dir_all(&d).unwrap();
        touch(d.join(format!("witness-{FSID}.rebuild-pending")));
    }

    #[test]
    fn non_member_with_no_record_is_not_pending() {
        // In an earlier version every filesystem outside the pair (no @btrfs-degraded, so never "mounted") read true.
        let h = rec_host();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, NOT_MEMBER, UNMOUNTED);
        assert!(!pending, "non-member zombie: {warnings:?}");
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn non_member_ignores_a_file_in_an_own_directory_that_is_no_record() {
        let h = rec_host();
        touch(
            h.paths
                .record_root
                .join(FSID)
                .join(format!("{FSID}.rebuild-pending")),
        );
        let (pending, _) = rebuild_pending_state(&h.paths, FSID, NOT_MEMBER, MOUNTED);
        assert!(!pending, "a non-member has no record subvolume to hold one");
    }

    #[test]
    fn non_member_with_a_legacy_record_is_pending() {
        let h = rec_host();
        touch(h.paths.degraded_dir.join(format!("{FSID}.rebuild-pending")));
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, NOT_MEMBER, UNMOUNTED);
        assert!(pending);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn non_member_with_a_witness_in_a_readable_directory_is_pending() {
        let h = rec_host();
        witness_in(&h, PEER);
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, NOT_MEMBER, UNMOUNTED);
        assert!(pending);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn non_member_with_an_unreadable_directory_is_unknown() {
        use std::os::unix::fs::PermissionsExt;
        let h = rec_host();
        let peer = h.paths.record_root.join(PEER);
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o000)).unwrap();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, NOT_MEMBER, UNMOUNTED);
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pending, "read errors still fail closed");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }

    #[test]
    fn member_with_an_unmounted_peer_directory_is_unknown_even_if_it_lists_empty() {
        // The unmounted peer directory used to read empty, so a scrub owed only by the witness was missed.
        let h = rec_host();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, PEER_UNMOUNTED);
        assert!(pending, "fail open: {warnings:?}");
        assert_eq!(warnings, vec![peer_warning(&h)]);
    }

    #[test]
    fn a_witness_file_on_an_unmounted_peer_path_is_not_evidence() {
        // A file on the bare mountpoint directory is not the peer's record; the unmounted rule speaks instead.
        let h = rec_host();
        witness_in(&h, PEER);
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, PEER_UNMOUNTED);
        assert!(pending);
        assert_eq!(warnings, vec![peer_warning(&h)]);
    }

    #[test]
    fn member_with_both_locations_unmounted_names_both() {
        let h = rec_host();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, UNMOUNTED);
        assert!(pending);
        assert_eq!(
            warnings,
            vec![
                format!(
                    "record location {}/{FSID} is not mounted; rebuild_pending reported true",
                    h.paths.record_root.display()
                ),
                peer_warning(&h)
            ]
        );
    }

    #[test]
    fn a_witness_in_a_third_directory_still_counts_for_a_member() {
        let h = rec_host();
        witness_in(&h, "third");
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        assert!(pending);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn a_witness_in_a_third_directory_counts_even_with_the_peer_unmounted() {
        let h = rec_host();
        witness_in(&h, "third");
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, PEER_UNMOUNTED);
        assert!(pending);
        assert!(
            warnings.is_empty(),
            "a found witness explains the true: {warnings:?}"
        );
    }

    #[test]
    fn an_unreadable_third_directory_is_unknown_for_a_member() {
        use std::os::unix::fs::PermissionsExt;
        let h = rec_host();
        let third = h.paths.record_root.join("third");
        fs::create_dir_all(&third).unwrap();
        fs::set_permissions(&third, fs::Permissions::from_mode(0o000)).unwrap();
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, MOUNTED);
        fs::set_permissions(&third, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pending);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("third"), "{warnings:?}");
    }

    /// The real opener over a mountinfo naming our own directory correctly (mount 77) and the peer's as given (mount
    /// 78, plus `extra` lines after it); a descriptor reports the fsid given for its directory and the mount id given.
    fn pending_with_mounts(
        h: &RecHost,
        peer_root: &str,
        peer_uuid: &str,
        extra: &str,
        peer_handle_mnt: u64,
    ) -> (bool, Vec<String>) {
        let own = h.paths.record_root.join(FSID);
        let peer = h.paths.record_root.join(PEER);
        let info = format!(
            "{}{}{extra}",
            mi_id(77, "/@btrfs-degraded", own.to_str().unwrap(), "btrfs"),
            mi_id(78, peer_root, peer.to_str().unwrap(), "btrfs")
        );
        let (own_ino, peer_ino) = (
            fs::metadata(&own).unwrap().ino(),
            fs::metadata(&peer).unwrap().ino(),
        );
        let peer_uuid = peer_uuid.to_owned();
        let ids_of = move |f: &File| {
            let ino = f.metadata().ok()?.ino();
            if ino == own_ino {
                Some(HandleIds {
                    fsid: FSID.to_owned(),
                    mnt_id: 77,
                })
            } else if ino == peer_ino {
                Some(HandleIds {
                    fsid: peer_uuid.clone(),
                    mnt_id: peer_handle_mnt,
                })
            } else {
                None
            }
        };
        rebuild_pending_state(&h.paths, FSID, MEMBER, &record_opener_with(&info, &ids_of))
    }

    fn with_peer_mount(h: &RecHost, peer_root: &str, peer_uuid: &str) -> (bool, Vec<String>) {
        pending_with_mounts(h, peer_root, peer_uuid, "", 78)
    }

    #[test]
    fn a_mount_stacked_on_the_peer_record_hides_it() {
        // M4: another subvolume of the same filesystem mounted over the record mount is what a lookup sees.
        let h = rec_host();
        witness_in(&h, PEER);
        let peer = h.paths.record_root.join(PEER);
        let over = mi_id(79, "/@", peer.to_str().unwrap(), "btrfs");
        let (pending, warnings) = pending_with_mounts(&h, "/@btrfs-degraded", PEER, &over, 79);
        assert!(pending);
        assert_eq!(warnings, vec![peer_warning(&h)]);
        // The handle reached through the hidden mount (78) does not match the topmost line either.
        let (pending, warnings) = pending_with_mounts(&h, "/@btrfs-degraded", PEER, &over, 78);
        assert!(pending);
        assert_eq!(warnings, vec![peer_warning(&h)]);
        // A record mount stacked on top of something else is the one seen: it counts.
        let rec_on_top = mi_id(80, "/@btrfs-degraded", peer.to_str().unwrap(), "btrfs");
        assert_eq!(
            pending_with_mounts(&h, "/@", PEER, &rec_on_top, 80),
            (true, vec![]),
            "the witness under the topmost record mount counts"
        );
    }

    #[test]
    fn a_handle_from_another_mount_is_not_the_record() {
        let h = rec_host();
        let (pending, warnings) = pending_with_mounts(&h, "/@btrfs-degraded", PEER, "", 99);
        assert!(pending);
        assert_eq!(warnings, vec![peer_warning(&h)]);
    }

    /// An opener that verifies `dir`, then (as an unmount racing the reader would) leaves an empty directory at the
    /// path, and hands back the descriptor it verified.
    fn swap_after_open(h: &RecHost) -> impl Fn(&Path, &str) -> RecordDir + '_ {
        move |dir, _| {
            let held = open_plain(dir);
            let away = h.root.path().join(format!(
                "gone-{}",
                dir.file_name().unwrap().to_string_lossy()
            ));
            fs::rename(dir, &away).unwrap();
            fs::create_dir(dir).unwrap();
            held
        }
    }

    #[test]
    fn records_are_read_through_the_verified_handle_not_the_path() {
        // M3: after the check, the path names a bare directory; the verified descriptor still sees the records.
        let h = rec_host();
        witness_in(&h, PEER);
        let (pending, warnings) =
            rebuild_pending_state(&h.paths, FSID, MEMBER, &swap_after_open(&h));
        assert!(pending, "the witness was read from the bare mount point");
        assert!(warnings.is_empty(), "{warnings:?}");

        let h = rec_host();
        touch(
            h.paths
                .record_root
                .join(FSID)
                .join(format!("{FSID}.rebuild-pending")),
        );
        let (pending, warnings) =
            rebuild_pending_state(&h.paths, FSID, MEMBER, &swap_after_open(&h));
        assert!(pending, "the own record was read from the bare mount point");
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn an_unreadable_record_entry_is_unknown() {
        use std::os::unix::fs::PermissionsExt;
        let h = rec_host();
        let peer = h.paths.record_root.join(PEER);
        let held = File::open(&peer).unwrap();
        // searchable no more: fstatat inside it fails with EACCES, which proves nothing
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o400)).unwrap();
        let held = std::cell::RefCell::new(Some(held));
        let (pending, warnings) = rebuild_pending_state(&h.paths, FSID, MEMBER, &|d, want| {
            if want == PEER {
                RecordDir::Verified(held.borrow_mut().take().unwrap())
            } else {
                open_plain(d)
            }
        });
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(pending);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("could not read ")
                && warnings[0].contains(&format!("{PEER}/witness-{FSID}.rebuild-pending")),
            "{warnings:?}"
        );
    }

    #[test]
    fn the_production_opener_checks_the_fsid_it_is_asked_about() {
        // M6: the opener read_verdict_with passes is asked about the peer with the peer's fsid.
        use std::os::unix::fs::PermissionsExt;
        let h = rec_host();
        let peer = h.paths.record_root.join(PEER);
        let info = mi_id(78, "/@btrfs-degraded", peer.to_str().unwrap(), "btrfs");
        let ids_of = |_: &File| {
            Some(HandleIds {
                fsid: PEER.to_owned(),
                mnt_id: 78,
            })
        };
        let opener = record_opener_with(&info, &ids_of);
        assert!(matches!(opener(&peer, PEER), RecordDir::Verified(_)));
        assert!(
            matches!(opener(&peer, FSID), RecordDir::NotMounted),
            "wrong fsid"
        );
        assert!(
            matches!(
                opener(&h.paths.record_root.join("absent"), PEER),
                RecordDir::NotMounted
            ),
            "absent"
        );
        // not mounted per mountinfo, even with the right ids
        assert!(matches!(
            opener(&h.paths.record_root.join(FSID), PEER),
            RecordDir::NotMounted
        ));
        let no_ids = |_: &File| None;
        assert!(matches!(
            record_opener_with(&info, &no_ids)(&peer, PEER),
            RecordDir::NotMounted
        ));
        // a symlink is not followed, a file is not a directory, a closed directory cannot be opened: all unreadable
        let link = h.root.path().join("link");
        std::os::unix::fs::symlink(&peer, &link).unwrap();
        let file = h.root.path().join("file");
        touch(file.clone());
        let info2 = format!(
            "{info}{}{}",
            mi_id(81, "/@btrfs-degraded", link.to_str().unwrap(), "btrfs"),
            mi_id(82, "/@btrfs-degraded", file.to_str().unwrap(), "btrfs")
        );
        let opener = record_opener_with(&info2, &ids_of);
        for (p, what) in [(&link, "symlink"), (&file, "file")] {
            match opener(p, PEER) {
                RecordDir::Unreadable(why) => {
                    assert!(
                        why.starts_with(&format!("{}: ", p.display())),
                        "{what}: {why}"
                    );
                }
                other => panic!("{what}: {other:?}"),
            }
        }
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o000)).unwrap();
        let closed = opener(&peer, PEER);
        fs::set_permissions(&peer, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(closed, RecordDir::Unreadable(_)), "{closed:?}");
    }

    /// A btrfs directory to test against: `BSV_LIVE_MOUNT` (CI provides a loopback one), else any btrfs mount point in
    /// this process's mountinfo whose topmost mount is btrfs. `None` only off CI: under `CI` a missing mount panics,
    /// so the test below cannot pass there by testing nothing.
    fn some_btrfs_dir(mountinfo: &str) -> Option<PathBuf> {
        if let Some(m) = std::env::var_os("BSV_LIVE_MOUNT") {
            return Some(PathBuf::from(m));
        }
        let found = mountinfo
            .lines()
            .filter_map(|l| {
                let (before, after) = l.split_once(" - ")?;
                let mountpoint = before.split_whitespace().nth(4)?;
                (after.split_whitespace().next() == Some("btrfs"))
                    .then(|| PathBuf::from(unescape_mountinfo(mountpoint)))
            })
            .find(|p| {
                topmost_mount(mountinfo, p).is_some_and(|m| m.fstype == "btrfs")
                    && File::open(p).is_ok()
            });
        assert!(
            found.is_some() || std::env::var_os("CI").is_none(),
            "CI must provide a btrfs mount in BSV_LIVE_MOUNT"
        );
        found
    }

    #[test]
    fn the_production_ids_are_the_kernels_on_btrfs() {
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap();
        let Some(dir) = some_btrfs_dir(&mountinfo) else {
            eprintln!("no btrfs mount here: handle_ids' positive case not exercised");
            return;
        };
        let ids = handle_ids(&File::open(&dir).unwrap()).expect("btrfs answers FS_INFO and statx");
        // Each id checked against a second, independent source: sysfs for the fsid, mountinfo for the mount.
        assert!(
            Path::new("/sys/fs/btrfs").join(&ids.fsid).is_dir(),
            "{ids:?}"
        );
        let top = topmost_mount(&mountinfo, &dir).expect("mounted");
        assert_eq!(ids.mnt_id, top.id, "{}", dir.display());
    }

    #[test]
    fn the_production_ids_are_none_off_btrfs() {
        // tmpfs answers statx but not BTRFS_IOC_FS_INFO: no ids, so never "mounted".
        let d = TempDir::new("ids");
        assert_eq!(handle_ids(&File::open(d.path()).unwrap()), None);
    }

    #[test]
    fn peer_directory_must_be_the_peers_record_subvolume() {
        let h = rec_host();
        assert_eq!(
            with_peer_mount(&h, "/@btrfs-degraded", PEER),
            (false, vec![])
        );
        let (pending, warnings) = with_peer_mount(&h, "/@", PEER);
        assert!(pending, "wrong FSROOT");
        assert_eq!(warnings, vec![peer_warning(&h)]);
        let (pending, warnings) = with_peer_mount(&h, "/@btrfs-degraded", FSID);
        assert!(pending, "our own filesystem mounted on the peer's name");
        assert_eq!(warnings, vec![peer_warning(&h)]);
        witness_in(&h, PEER);
        assert_eq!(
            with_peer_mount(&h, "/@btrfs-degraded", PEER),
            (true, vec![]),
            "the witness in the mounted peer record counts"
        );
    }

    #[test]
    fn cannot_tell_is_pending_with_the_helpers_reason() {
        let h = rec_host();
        let (pending, warnings) = rebuild_pending_state(
            &h.paths,
            FSID,
            &|_| PairRole::CannotTell("/x/helper member exited 3".to_owned()),
            MOUNTED,
        );
        assert!(pending, "cannot tell fails closed");
        assert_eq!(
            warnings,
            vec![format!(
                "cannot tell whether {FSID} is one of the pair (/x/helper member exited 3); \
                 rebuild_pending reported true"
            )]
        );
    }

    #[test]
    fn cannot_tell_with_a_found_witness_needs_no_warning() {
        let h = rec_host();
        witness_in(&h, PEER);
        let (pending, warnings) = rebuild_pending_state(
            &h.paths,
            FSID,
            &|_| PairRole::CannotTell("x".into()),
            MOUNTED,
        );
        assert!(pending);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn the_classifier_is_asked_about_this_filesystem() {
        let h = rec_host();
        let (pending, _) = rebuild_pending_state(
            &h.paths,
            FSID,
            &|fs| {
                if fs == FSID {
                    PairRole::NotMember
                } else {
                    PairRole::CannotTell("asked about the wrong filesystem".into())
                }
            },
            UNMOUNTED,
        );
        assert!(!pending);
    }

    // ---- the record helper, spawned for real ----

    /// Run only by `classify_with_helper_maps_every_answer`, in a child process whose stdin is a pipe holding data.
    #[test]
    #[ignore = "spawned with a piped stdin by classify_with_helper_maps_every_answer"]
    fn stdin_probe_child() {
        if std::env::var_os("BSV_STDIN_PROBE").is_none() {
            return;
        }
        let fd0 = fs::read_link("/proc/self/fd/0").unwrap();
        assert!(
            fd0.to_string_lossy().starts_with("pipe:"),
            "the probe's own stdin must be the pipe: {fd0:?}"
        );
        let d = TempDir::new("stdin");
        let h = fake_helper(
            d.path(),
            "stdin",
            "[[ $(readlink /proc/self/fd/0) == /dev/null ]] || exit 3; echo \"member $2\"",
            &format!("echo {PEER}"),
        );
        assert_eq!(
            classify_with_helper(&h, FSID, Duration::from_secs(5)),
            PairRole::Member {
                peer: PEER.to_owned()
            }
        );
    }

    #[test]
    fn canonical_uuid_shape() {
        assert!(is_canonical_uuid(PEER));
        assert!(is_canonical_uuid(FSID));
        assert!(!is_canonical_uuid(""));
        for (bad, why) in [
            ("11111111-2222-3333-4444-AAAAAAAAAAAA", "uppercase"),
            ("11111111-2222-3333-4444-55555555555", "short"),
            ("11111111-2222-3333-4444-5555555555555", "long"),
            ("111111112-222-3333-4444-555555555555", "hyphen moved"),
            ("11111111-2222-3333-4444-55555555555g", "not hex"),
            ("11111111-2222-3333-4444-5555555555-5", "extra hyphen"),
            ("11111111x2222-3333-4444-555555555555", "missing hyphen"),
            ("11111111-2222-3333-4444-55555555555/", "below '0'"),
            ("11111111-2222-3333-4444-55555555555:", "above '9'"),
            ("11111111-2222-3333-4444-55555555555`", "below 'a'"),
            ("é1111111-2222-3333-4444-55555555555", "multibyte"),
        ] {
            assert!(!is_canonical_uuid(bad), "{why}: {bad}");
        }
        assert!(
            is_canonical_uuid("00000000-9999-aaaa-ffff-0123456789af"),
            "range ends"
        );
    }

    #[test]
    fn helper_timeout() {
        assert_eq!(HELPER_TIMEOUT, Duration::from_secs(5));
    }

    /// A fake helper's `member` answer for a pair member: the token and exit 0.
    const MEMBER_OK: &str = "echo \"member $2\"; exit 0";

    /// A fake helper: `member` runs `member_body`, `peer` runs `peer_body` (bash; the UUID asked about is `$2`).
    fn fake_helper(dir: &Path, name: &str, member_body: &str, peer_body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        fs::write(
            &p,
            format!(
                "#!/bin/bash\ncase \"$1\" in\nmember) {member_body} ;;\npeer) {peer_body} ;;\n*) exit 99 ;;\nesac\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn cannot(role: PairRole) -> String {
        match role {
            PairRole::CannotTell(why) => why,
            other => panic!("expected CannotTell, got {other:?}"),
        }
    }

    /// A real record helper, named by `BSV_RECORD_HELPER`, with a pair file of its own: its tokens are what the reader
    /// requires, and the same helper with an unbound variable injected into `cmd_member`, which dies with bash's own
    /// exit 1, reads as cannot tell, not as "not a member". Called only from `classify_with_helper_maps_every_answer`
    /// (one test writes scripts, so no other test thread forks meanwhile).
    ///
    /// The helper belongs to whoever installs one, so without the variable this contract check is skipped and says so;
    /// the fake helpers cover every branch of the mapping. A variable naming a missing file fails the test.
    fn real_helper_answers(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let classify = |p: &Path| classify_with_helper(p, FSID, Duration::from_secs(5));
        let Some(real) = std::env::var_os("BSV_RECORD_HELPER").map(PathBuf::from) else {
            eprintln!("skipped: BSV_RECORD_HELPER names no record helper to check");
            return;
        };
        assert!(
            real.is_file(),
            "the record helper is missing: {}",
            real.display()
        );
        let pair = dir.join("pair");
        fs::write(&pair, format!("{FSID}\n{PEER}\n")).unwrap();
        let wrap = |name: &str, script: &Path| {
            let w = dir.join(name);
            fs::write(
                &w,
                format!(
                    "#!/bin/bash\nexec /bin/bash '{}' --pair '{}' \"$@\"\n",
                    script.display(),
                    pair.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&w, fs::Permissions::from_mode(0o755)).unwrap();
            w
        };
        let real_w = wrap("real", &real);
        assert_eq!(
            classify(&real_w),
            PairRole::Member {
                peer: PEER.to_owned()
            }
        );
        let third = "99999999-8888-4777-8666-555555555555";
        assert_eq!(
            classify_with_helper(&real_w, third, Duration::from_secs(5)),
            PairRole::NotMember
        );
        let text = fs::read_to_string(&real).unwrap();
        let entry = "\ncmd_member() {\n";
        assert_eq!(
            text.matches(entry).count(),
            1,
            "cmd_member not found once in {}",
            real.display()
        );
        let crashing = dir.join("crashing-helper");
        fs::write(
            &crashing,
            text.replace(entry, &format!("{entry}    : \"$m1_unbound_injected\"\n")),
        )
        .unwrap();
        let crash_w = wrap("crash", &crashing);
        let rc = Command::new(&crash_w)
            .args(["member", FSID])
            .output()
            .unwrap()
            .status
            .code();
        assert_eq!(
            rc,
            Some(1),
            "the injected helper must exit with bash's own 1"
        );
        let why = cannot(classify(&crash_w));
        assert!(
            why.starts_with(&format!(
                "{} member exited 1 with stdout \"\"",
                crash_w.display()
            )) && why.contains("m1_unbound_injected: unbound variable"),
            "{why}"
        );
        for u in [FSID, third] {
            assert!(
                matches!(
                    classify_with_helper(&crash_w, u, Duration::from_secs(5)),
                    PairRole::CannotTell(_)
                ),
                "{u}"
            );
        }
    }

    // One test, so no other test thread forks while a script is open for writing (ETXTBSY).
    #[test]
    fn classify_with_helper_maps_every_answer() {
        use std::os::unix::fs::PermissionsExt;
        let d = TempDir::new("helper");
        let classify = |p: &Path| classify_with_helper(p, FSID, Duration::from_secs(5));

        // a member with a good peer; arguments, environment and stdin are checked by the script itself
        let env_check = format!(
            "[[ $2 == {FSID} && $# == 2 && $PATH == /usr/bin:/bin && $LC_ALL == C && -z ${{HOME+x}} \
             && $(readlink /proc/self/fd/0) == /dev/null ]] || exit 3"
        );
        let good = fake_helper(
            d.path(),
            "good",
            &format!("{env_check}; echo \"member $2\""),
            &format!("{env_check}; echo {PEER}"),
        );
        assert_eq!(
            classify(&good),
            PairRole::Member {
                peer: PEER.to_owned()
            }
        );
        let bare = fake_helper(d.path(), "bare", MEMBER_OK, &format!("printf %s {PEER}"));
        assert_eq!(
            classify(&bare),
            PairRole::Member {
                peer: PEER.to_owned()
            },
            "no trailing newline is still one UUID"
        );

        let not = fake_helper(d.path(), "not", "echo \"not-member $2\"; exit 1", "exit 0");
        assert_eq!(classify(&not), PairRole::NotMember);

        // The exit code counts only with the exact stdout token for this very filesystem. Bash exits 1 on
        // its own fatal errors, so a bare exit 1 (or anything else) is "cannot tell", never "not a member".
        let other = "11111111-2222-3333-4444-aaaaaaaaaaaa";
        for (name, body, code) in [
            ("bare1", "exit 1".to_owned(), 1),
            (
                "not_other",
                format!("echo \"not-member {other}\"; exit 1"),
                1,
            ),
            (
                "not_upper",
                "echo \"not-member ${2^^}\"; exit 1".to_owned(),
                1,
            ),
            ("not_space", "echo \"not-member $2 \"; exit 1".to_owned(), 1),
            (
                "not_nonl",
                "printf 'not-member %s' \"$2\"; exit 1".to_owned(),
                1,
            ),
            (
                "not_blank",
                "printf 'not-member %s\\n\\n' \"$2\"; exit 1".to_owned(),
                1,
            ),
            (
                "not_extra",
                "echo \"not-member $2\"; echo extra; exit 1".to_owned(),
                1,
            ),
            (
                "not_first",
                "echo extra; echo \"not-member $2\"; exit 1".to_owned(),
                1,
            ),
            ("member_1", "echo \"member $2\"; exit 1".to_owned(), 1),
            ("not_0", "echo \"not-member $2\"; exit 0".to_owned(), 0),
            ("bare0", "exit 0".to_owned(), 0),
            (
                "member_other",
                format!("echo \"member {other}\"; exit 0"),
                0,
            ),
            (
                "member_twice",
                "echo \"member $2\"; echo \"member $2\"; exit 0".to_owned(),
                0,
            ),
            (
                "member_nonl",
                "printf 'member %s' \"$2\"; exit 0".to_owned(),
                0,
            ),
        ] {
            let h = fake_helper(d.path(), name, &body, &format!("echo {PEER}"));
            let why = cannot(classify(&h));
            assert!(
                why.starts_with(&format!("{} member exited {code}", h.display())),
                "{name}: {why}"
            );
            assert!(
                why.contains("stdout "),
                "{name}: the reason does not show stdout: {why}"
            );
        }

        // the reason, exactly: what was printed, what was wanted, and the helper's first stderr line when there is one
        let bare1 = d.path().join("bare1");
        assert_eq!(
            cannot(classify(&bare1)),
            format!(
                "{} member exited 1 with stdout \"\", not \"not-member {FSID}\\n\"",
                bare1.display()
            )
        );
        let oops = fake_helper(
            d.path(),
            "oops",
            "echo \"member $2\"; echo '  oops  ' >&2; echo more >&2; exit 1",
            "exit 0",
        );
        assert_eq!(
            cannot(classify(&oops)),
            format!(
                "{} member exited 1 with stdout \"member {FSID}\\n\", not \"not-member {FSID}\\n\": oops",
                oops.display()
            )
        );

        let three = fake_helper(
            d.path(),
            "three",
            "printf '  <3>pair file unreadable  \\nsecond line\\n' >&2; exit 3",
            "exit 0",
        );
        assert_eq!(
            cannot(classify(&three)),
            format!(
                "{} member exited 3: <3>pair file unreadable",
                three.display()
            )
        );

        // the real helper, with a fault injected (see real_helper_answers)
        real_helper_answers(d.path());

        let two = fake_helper(d.path(), "two", "exit 2", "exit 0");
        assert_eq!(
            cannot(classify(&two)),
            format!("{} member exited 2", two.display())
        );

        let signal = fake_helper(d.path(), "signal", "kill -9 $$", "exit 0");
        assert_eq!(
            cannot(classify(&signal)),
            format!("{} member was killed by a signal", signal.display())
        );

        let missing = d.path().join("missing");
        let why = cannot(classify(&missing));
        assert!(
            why.starts_with(&format!("{} member could not be run: ", missing.display())),
            "{why}"
        );

        let noexec = fake_helper(d.path(), "noexec", MEMBER_OK, "exit 0");
        fs::set_permissions(&noexec, fs::Permissions::from_mode(0o644)).unwrap();
        let why = cannot(classify(&noexec));
        assert!(
            why.starts_with(&format!("{} member could not be run: ", noexec.display())),
            "{why}"
        );

        let peer_fails = fake_helper(d.path(), "peerfail", MEMBER_OK, "echo nope >&2; exit 2");
        assert_eq!(
            cannot(classify(&peer_fails)),
            format!("{} peer exited 2: nope", peer_fails.display())
        );

        for (name, body, shown) in [
            (
                "upper",
                "echo 11111111-2222-3333-4444-AAAAAAAAAAAA".to_owned(),
                "\"11111111-2222-3333-4444-AAAAAAAAAAAA\"".to_owned(),
            ),
            ("self", format!("echo {FSID}"), format!("\"{FSID}\"")),
            (
                "two_lines",
                format!("echo {PEER}; echo {PEER}"),
                format!("\"{PEER}\\n{PEER}\""),
            ),
            ("empty", "true".to_owned(), "\"\"".to_owned()),
            (
                "trailing_space",
                format!("echo '{PEER} '"),
                format!("\"{PEER} \""),
            ),
        ] {
            let h = fake_helper(d.path(), name, MEMBER_OK, &body);
            assert_eq!(
                cannot(classify(&h)),
                format!(
                    "{} peer printed {shown}, not one UUID other than {FSID}",
                    h.display()
                ),
                "{name}"
            );
        }
        let long = fake_helper(d.path(), "long", MEMBER_OK, "printf 'x%.0s' {1..200}");
        assert_eq!(
            cannot(classify(&long)),
            format!(
                "{} peer printed \"{}\", not one UUID other than {FSID}",
                long.display(),
                "x".repeat(80)
            )
        );

        // timeout: the helper is killed and reaped, and the call returns promptly
        let pidfile = d.path().join("pid");
        let slow = fake_helper(
            d.path(),
            "slow",
            &format!("echo $$ > {}; exec sleep 5", pidfile.display()),
            "exit 0",
        );
        let started = Instant::now();
        let why = cannot(classify_with_helper(
            &slow,
            FSID,
            Duration::from_millis(300),
        ));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            why,
            format!("{} member gave no answer within 300ms", slow.display())
        );
        let pid = fs::read_to_string(&pidfile).unwrap();
        assert!(
            !Path::new(&format!("/proc/{}", pid.trim())).exists(),
            "the timed-out helper was left running"
        );

        // M2: a hung helper's own child dies with it (the helper leads its own process group)
        let gpid = d.path().join("gpid");
        let family = fake_helper(
            d.path(),
            "family",
            &format!("sleep 5 & echo $! > {}; exec sleep 5", gpid.display()),
            "exit 0",
        );
        assert_eq!(
            cannot(classify_with_helper(
                &family,
                FSID,
                Duration::from_millis(300)
            )),
            format!("{} member gave no answer within 300ms", family.display())
        );
        let grandchild = fs::read_to_string(&gpid).unwrap();
        assert!(
            crate::testutil::gone(grandchild.trim()),
            "the timed-out helper's child was left running"
        );

        // exited, but a child kept its output open past the deadline: that child is killed too
        let hpid = d.path().join("hpid");
        let held = fake_helper(
            d.path(),
            "held",
            &format!("sleep 3 & echo $! > {}; exit 0", hpid.display()),
            "exit 0",
        );
        assert_eq!(
            cannot(classify_with_helper(
                &held,
                FSID,
                Duration::from_millis(300)
            )),
            format!(
                "{} member did not close its output within 300ms",
                held.display()
            )
        );
        let holder = fs::read_to_string(&hpid).unwrap();
        assert!(
            crate::testutil::gone(holder.trim()),
            "the child holding the output was left running"
        );

        // M5: stdin is /dev/null even when the reader's own stdin is a pipe with data in it, whatever the runner's
        // stdin is: the same check, run in a copy of this test binary whose stdin is such a pipe.
        let mut probe = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "collect::tests::stdin_probe_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("BSV_STDIN_PROBE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = std::io::Write::write_all(&mut probe.stdin.take().unwrap(), b"data\n");
        let out = probe.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("1 passed"),
            "stdin probe failed: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // the peer call times out too
        let slow_peer = fake_helper(d.path(), "slowpeer", MEMBER_OK, "exec sleep 5");
        assert_eq!(
            cannot(classify_with_helper(
                &slow_peer,
                FSID,
                Duration::from_millis(300)
            )),
            format!("{} peer gave no answer within 300ms", slow_peer.display())
        );
    }

    const REC_DIR: &str = "/run/btrfs-degraded/rec/0a1b2c03-4e5f-4a6b-8c7d-9e8f0a1b2c03";
    const REC_FSID: &str = "0a1b2c03-4e5f-4a6b-8c7d-9e8f0a1b2c03";

    fn mi_id(id: u64, root: &str, mountpoint: &str, fstype: &str) -> String {
        format!("{id} 30 0:55 {root} {mountpoint} rw,noatime - {fstype} /dev/nvme0n1p2 rw,ssd\n")
    }

    fn mi(root: &str, mountpoint: &str, fstype: &str) -> String {
        mi_id(77, root, mountpoint, fstype)
    }

    fn ids(uuid: &str, mnt_id: u64) -> HandleIds {
        HandleIds {
            fsid: uuid.to_owned(),
            mnt_id,
        }
    }

    fn mounted_with(info: &str, uuid: Option<&str>) -> bool {
        let ids = uuid.map(|u| ids(u, 77));
        own_record_mounted(info, Path::new(REC_DIR), REC_FSID, ids.as_ref())
    }

    #[test]
    fn the_topmost_mount_at_a_point_is_the_one_judged() {
        let rec = mi_id(77, "/@btrfs-degraded", REC_DIR, "btrfs");
        let over = mi_id(78, "/@", REC_DIR, "btrfs");
        let dir = Path::new(REC_DIR);
        let check =
            |info: &str, id| own_record_mounted(info, dir, REC_FSID, Some(&ids(REC_FSID, id)));
        assert!(check(&rec, 77));
        assert!(
            !check(&format!("{rec}{over}"), 77),
            "hidden by a later mount"
        );
        assert!(
            !check(&format!("{rec}{over}"), 78),
            "the top is the wrong subvolume"
        );
        assert!(check(
            &format!("{over}{}", mi_id(78, "/@btrfs-degraded", REC_DIR, "btrfs")),
            78
        ));
        assert!(
            check(&format!("{rec}{}", mi("/@", "/elsewhere", "btrfs")), 77),
            "a later mount elsewhere changes nothing"
        );
        assert!(!check(&rec, 76), "a handle from another mount");
        assert_eq!(
            topmost_mount(&format!("{rec}{over}"), dir),
            Some(MountLine {
                id: 78,
                root: "/@".to_owned(),
                fstype: "btrfs".to_owned()
            })
        );
        assert_eq!(
            topmost_mount(
                &format!("{rec}x 30 0:55 /@ {REC_DIR} rw - btrfs /dev/x rw\n"),
                dir
            ),
            None,
            "an unparseable topmost line is not skipped in favour of the one below"
        );
        assert_eq!(topmost_mount(&format!("{REC_DIR} -\n"), dir), None);
    }

    #[test]
    fn own_record_mounted_needs_mountpoint_root_fstype_and_uuid_together() {
        let good = mi("/@btrfs-degraded", REC_DIR, "btrfs");
        assert!(mounted_with(&good, Some(REC_FSID)));
        // each condition alone broken
        assert!(
            !mounted_with(&mi("/@", REC_DIR, "btrfs"), Some(REC_FSID)),
            "wrong FSROOT"
        );
        assert!(
            !mounted_with(&mi("/", REC_DIR, "btrfs"), Some(REC_FSID)),
            "top level is not the record subvolume"
        );
        assert!(
            !mounted_with(
                &mi("/@btrfs-degraded", "/elsewhere", "btrfs"),
                Some(REC_FSID)
            ),
            "wrong mountpoint"
        );
        assert!(
            !mounted_with(&mi("/@btrfs-degraded", REC_DIR, "ext4"), Some(REC_FSID)),
            "not btrfs"
        );
        assert!(
            !mounted_with(&good, Some("some-other-uuid")),
            "another filesystem under our name"
        );
        assert!(!mounted_with(&good, None), "uuid unreadable");
        assert!(!mounted_with("", Some(REC_FSID)), "empty mountinfo");
        assert!(!mounted_with("garbage without separator\n", Some(REC_FSID)));
    }

    #[test]
    fn own_record_mounted_finds_the_entry_among_others_and_unescapes() {
        let info = format!(
            "{}{}{}",
            mi("/@", "/", "btrfs"),
            mi("/@btrfs-degraded", REC_DIR, "btrfs"),
            mi("/@home", "/home", "btrfs")
        );
        assert!(mounted_with(&info, Some(REC_FSID)));
        let spaced = mi("/@btrfs-degraded", "/run/with\\040space/x", "btrfs");
        assert!(own_record_mounted(
            &spaced,
            Path::new("/run/with space/x"),
            REC_FSID,
            Some(&ids(REC_FSID, 77))
        ));
    }

    #[test]
    fn a_short_or_prefix_mountinfo_line_is_not_a_match() {
        // mountpoint is a prefix of, or a parent of, the directory: not the directory itself.
        let parent = mi("/@btrfs-degraded", "/run/btrfs-degraded/rec", "btrfs");
        assert!(!mounted_with(&parent, Some(REC_FSID)));
        assert!(!mounted_with("1 2 0:3 / - btrfs x rw\n", Some(REC_FSID)));
    }
}
