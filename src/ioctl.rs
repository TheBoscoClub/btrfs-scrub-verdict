//! The only module with `unsafe`: thin FFI over `libc` for the btrfs ioctls, `geteuid`, `flock`, `statx`, `fstatat`
//! and `kill` of a process group.
//!
//! Struct layouts mirror `kernel-shared/uapi/btrfs.h` (btrfs-progs v7.1) and are asserted against the sizes and
//! offsets that header's `_static_assert`s state (see the tests). Each request number is computed with the kernel's
//! `_IOC` formula (x86-64/aarch64 field layout: dir 2 bits at 30, size 14 bits at 16, type 8 bits at 8, nr 8 bits at 0).
//!
//! **Unproven here:** the live calls need the btrfs driver (and root for scrub progress and tree search). Their
//! structs and numbers are checked offline; the behaviour is proven only by the test-VM run.
#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};

use crate::model::Liveness;
use crate::replace::{ReplaceStatus, status_from_search};

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const BTRFS_IOCTL_MAGIC: u32 = 0x94;

/// The kernel's `_IOC(dir, type, nr, size)`.
#[must_use]
pub const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) + (size << 16) + (ty << 8) + nr
}

/// `_IOR(0x94, 31, struct btrfs_ioctl_fs_info_args)`
pub const BTRFS_IOC_FS_INFO: u32 = ioc(IOC_READ, BTRFS_IOCTL_MAGIC, 31, 1024);
/// `_IOWR(0x94, 30, struct btrfs_ioctl_dev_info_args)`
pub const BTRFS_IOC_DEV_INFO: u32 = ioc(IOC_READ + IOC_WRITE, BTRFS_IOCTL_MAGIC, 30, 4096);
/// `_IOWR(0x94, 29, struct btrfs_ioctl_scrub_args)`
pub const BTRFS_IOC_SCRUB_PROGRESS: u32 = ioc(IOC_READ + IOC_WRITE, BTRFS_IOCTL_MAGIC, 29, 1024);
/// `_IOWR(0x94, 17, struct btrfs_ioctl_search_args_v2)`; `sizeof` excludes the flexible `buf[]`, so 112.
pub const BTRFS_IOC_TREE_SEARCH_V2: u32 = ioc(IOC_READ + IOC_WRITE, BTRFS_IOCTL_MAGIC, 17, 112);

/// `BTRFS_DEV_TREE_OBJECTID`
const DEV_TREE_ID: u64 = 4;
/// `BTRFS_DEV_REPLACE_KEY`
const DEV_REPLACE_KEY: u32 = 250;
/// Result buffer for the tree search; one 72-byte item plus a 32-byte header needs 104.
const SEARCH_BUF_LEN: usize = 16_384;

#[repr(C)]
struct FsInfoArgs {
    max_id: u64,
    num_devices: u64,
    fsid: [u8; 16],
    nodesize: u32,
    sectorsize: u32,
    clone_alignment: u32,
    csum_type: u16,
    csum_size: u16,
    flags: u64,
    generation: u64,
    metadata_uuid: [u8; 16],
    reserved: [u8; 944],
}

#[repr(C)]
struct DevInfoArgs {
    devid: u64,
    uuid: [u8; 16],
    bytes_used: u64,
    total_bytes: u64,
    fsid: [u8; 16],
    unused: [u64; 377],
    path: [u8; 1024],
}

#[repr(C)]
struct ScrubProgress {
    data_extents_scrubbed: u64,
    tree_extents_scrubbed: u64,
    data_bytes_scrubbed: u64,
    tree_bytes_scrubbed: u64,
    read_errors: u64,
    csum_errors: u64,
    verify_errors: u64,
    no_csum: u64,
    csum_discards: u64,
    super_errors: u64,
    malloc_errors: u64,
    uncorrectable_errors: u64,
    corrected_errors: u64,
    last_physical: u64,
    unverified_errors: u64,
}

#[repr(C)]
struct ScrubArgs {
    devid: u64,
    start: u64,
    end: u64,
    flags: u64,
    progress: ScrubProgress,
    unused: [u64; 109],
}

#[repr(C)]
struct SearchKey {
    tree_id: u64,
    min_objectid: u64,
    max_objectid: u64,
    min_offset: u64,
    max_offset: u64,
    min_transid: u64,
    max_transid: u64,
    min_type: u32,
    max_type: u32,
    nr_items: u32,
    unused: u32,
    unused1: u64,
    unused2: u64,
    unused3: u64,
    unused4: u64,
}

#[repr(C)]
struct SearchArgsV2 {
    key: SearchKey,
    buf_size: u64,
    buf: [u8; SEARCH_BUF_LEN],
}

/// A C return code as a Rust result: negative = failure (errno is read immediately), otherwise success.
fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn call<T>(fd: RawFd, request: u32, arg: &mut T) -> io::Result<()> {
    // SAFETY: `arg` is an exclusive reference to a live `repr(C)` struct whose layout and size are the ones
    // `request` encodes (asserted in the tests); `fd` is an open descriptor owned by the caller for the call.
    check(unsafe { libc::ioctl(fd, request as libc::Ioctl, std::ptr::from_mut(arg)) })
}

/// Format 16 raw bytes as a lowercase hyphenated UUID.
#[must_use]
pub fn format_uuid(b: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let h: String = b
        .iter()
        .flat_map(|&x| [HEX[usize::from(x >> 4)], HEX[usize::from(x & 0xf)]])
        .map(char::from)
        .collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Filesystem-level facts from `BTRFS_IOC_FS_INFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsInfo {
    pub max_id: u64,
    pub num_devices: u64,
    pub fsid: String,
}

/// # Errors
/// `ENOTTY` (or similar) when `fd` is not on a btrfs filesystem.
pub fn fs_info(fd: &impl AsRawFd) -> io::Result<FsInfo> {
    let mut a = FsInfoArgs {
        max_id: 0,
        num_devices: 0,
        fsid: [0; 16],
        nodesize: 0,
        sectorsize: 0,
        clone_alignment: 0,
        csum_type: 0,
        csum_size: 0,
        flags: 0,
        generation: 0,
        metadata_uuid: [0; 16],
        reserved: [0; 944],
    };
    call(fd.as_raw_fd(), BTRFS_IOC_FS_INFO, &mut a)?;
    Ok(FsInfo {
        max_id: a.max_id,
        num_devices: a.num_devices,
        fsid: format_uuid(&a.fsid),
    })
}

/// One member from `BTRFS_IOC_DEV_INFO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevInfo {
    pub devid: u64,
    pub uuid: String,
    /// Empty for a missing (absent) member.
    pub path: String,
}

/// Bytes up to the first NUL, lossily decoded.
#[must_use]
pub fn c_path(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// # Errors
/// `ENODEV` when no device has this devid (devids are sparse after removals); other errors are real failures.
pub fn dev_info(fd: &impl AsRawFd, devid: u64) -> io::Result<DevInfo> {
    let mut a = Box::new(DevInfoArgs {
        devid,
        uuid: [0; 16],
        bytes_used: 0,
        total_bytes: 0,
        fsid: [0; 16],
        unused: [0; 377],
        path: [0; 1024],
    });
    call(fd.as_raw_fd(), BTRFS_IOC_DEV_INFO, &mut *a)?;
    Ok(DevInfo {
        devid: a.devid,
        uuid: format_uuid(&a.uuid),
        path: c_path(&a.path),
    })
}

/// Map the progress ioctl's result to a [`Liveness`]: success = running, `ENOTCONN` = no scrub, anything else = unknown.
#[must_use]
pub fn liveness_from(result: &io::Result<()>) -> Liveness {
    match result {
        Ok(()) => Liveness::Running,
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => Liveness::NotRunning,
        Err(_) => Liveness::Failed,
    }
}

/// Is a scrub live on `devid` right now? Same check as btrfs-progs' `is_scrub_running_in_kernel` (scrub.c:1190).
#[must_use]
pub fn scrub_liveness(fd: &impl AsRawFd, devid: u64) -> Liveness {
    let mut a = Box::new(ScrubArgs {
        devid,
        start: 0,
        end: 0,
        flags: 0,
        progress: ScrubProgress {
            data_extents_scrubbed: 0,
            tree_extents_scrubbed: 0,
            data_bytes_scrubbed: 0,
            tree_bytes_scrubbed: 0,
            read_errors: 0,
            csum_errors: 0,
            verify_errors: 0,
            no_csum: 0,
            csum_discards: 0,
            super_errors: 0,
            malloc_errors: 0,
            uncorrectable_errors: 0,
            corrected_errors: 0,
            last_physical: 0,
            unverified_errors: 0,
        },
        unused: [0; 109],
    });
    liveness_from(&call(fd.as_raw_fd(), BTRFS_IOC_SCRUB_PROGRESS, &mut *a))
}

/// Search the dev tree (tree 4) for the single key `(0, 250, 0)`: the `DEV_REPLACE` item.
#[must_use]
pub fn dev_replace_status(fd: &impl AsRawFd) -> ReplaceStatus {
    let mut a = Box::new(SearchArgsV2 {
        key: SearchKey {
            tree_id: DEV_TREE_ID,
            min_objectid: 0,
            max_objectid: 0,
            min_offset: 0,
            max_offset: 0,
            min_transid: 0,
            max_transid: u64::MAX,
            min_type: DEV_REPLACE_KEY,
            max_type: DEV_REPLACE_KEY,
            nr_items: 1,
            unused: 0,
            unused1: 0,
            unused2: 0,
            unused3: 0,
            unused4: 0,
        },
        buf_size: SEARCH_BUF_LEN as u64,
        buf: [0; SEARCH_BUF_LEN],
    });
    match call(fd.as_raw_fd(), BTRFS_IOC_TREE_SEARCH_V2, &mut *a) {
        Ok(()) => status_from_search(&a.buf, a.key.nr_items),
        Err(_) => ReplaceStatus::Unreadable,
    }
}

/// The effective user id of this process.
#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
    unsafe { libc::geteuid() }
}

/// Take an exclusive advisory lock on `file`; released when the descriptor closes.
///
/// # Errors
/// Whatever `flock(2)` reports.
pub fn lock_exclusive(file: &File) -> io::Result<()> {
    // SAFETY: the descriptor is open for the duration of the call; flock does not touch memory.
    check(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) })
}

/// The id of the mount `fd` was reached through: `statx(STATX_MNT_ID)`, the number mountinfo prints first.
///
/// # Errors
/// Whatever `statx(2)` reports, or `Unsupported` when the kernel did not fill in the mount id.
pub fn mount_id(fd: &impl AsRawFd) -> io::Result<u64> {
    // SAFETY: an all-zero `statx` is a valid value of this plain-data struct.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: the path is a NUL-terminated empty string with AT_EMPTY_PATH (so the call is about `fd` itself), `fd`
    // is open for the call and `st` is an exclusive reference to a live struct the kernel fills.
    check(unsafe {
        libc::statx(
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            std::ptr::from_mut(&mut st),
        )
    })?;
    mount_id_from(st.stx_mask, st.stx_mnt_id)
}

/// The mount id a filled `statx` reports, or `Unsupported` when its mask says the kernel did not fill it in. Pure, so
/// the refusal is testable: every kernel this runs on fills it, so the live call never takes that branch.
fn mount_id_from(mask: u32, mnt_id: u64) -> io::Result<u64> {
    if mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    Ok(mnt_id)
}

/// Whether `name` exists in the directory open as `dir`, looked up relative to that descriptor (`fstatat`, not
/// following a final symlink), so the answer is about this directory even if its path now names another.
///
/// # Errors
/// `InvalidInput` for a name that is not one path component; otherwise whatever `fstatat(2)` reports except
/// `ENOENT`, which is `Ok(false)`.
pub fn exists_at(dir: &impl AsRawFd, name: &str) -> io::Result<bool> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let c = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: an all-zero `stat` is a valid value of this plain-data struct.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a NUL-terminated string alive for the call, the descriptor is open, `st` is exclusively borrowed.
    match check(unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            c.as_ptr(),
            std::ptr::from_mut(&mut st),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    }) {
        Ok(()) => Ok(true),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Err(e) => Err(e),
    }
}

// The waitid flags in exited_unreaped are distinct bits, so cargo-mutants' `| -> ^` mutants there build the same value
// and are excluded in `.cargo/mutants.toml`. This keeps that premise true.
const _: () = assert!(
    libc::WEXITED & libc::WNOHANG == 0
        && libc::WEXITED & libc::WNOWAIT == 0
        && libc::WNOHANG & libc::WNOWAIT == 0
);

/// Whether child `pid` has exited, WITHOUT reaping it: an exited child stays a zombie, which keeps its pid (and so its
/// process group id) reserved until the caller reaps it. A group kill sent before that reap cannot reach a recycled
/// group.
///
/// # Errors
/// Whatever `waitid(2)` reports (`ECHILD`: not a child of this process, or already reaped).
pub fn exited_unreaped(pid: u32) -> io::Result<bool> {
    // Report an exit, do not block, leave the child unreaped.
    let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    // SAFETY: an all-zero `siginfo_t` is a valid value of this plain-data struct.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is an exclusive reference to a live struct the kernel fills; the other arguments are integers.
    check(unsafe { libc::waitid(libc::P_PID, pid, &raw mut info, flags) })?;
    // SAFETY: waitid filled `info`; with WNOHANG, si_pid stays 0 when the child has not changed state.
    Ok(unsafe { info.si_pid() } != 0)
}

/// The `kill(2)` argument that names exactly process group `pgid`, or `None` for a group id `kill` would widen: 0 and
/// 1 (`kill(0)` is "my own group", `kill(-1)` is "every process I may signal") and anything that does not fit a pid.
///
/// Pure, so mutation testing can exercise the guard without a signal ever being sent.
#[must_use]
pub fn group_target(pgid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pgid)
        .ok()
        .filter(|p| *p > 1)
        .map(|p| -p)
}

/// Send `SIGKILL` to every process in process group `pgid`.
///
/// Excluded from mutation (`.cargo/mutants.toml`): a mutant of this body is a mutant of a live `kill`. In one run
/// mutants of its guard turned the refusal test into `kill(-1, SIGKILL)` and killed every process of the user running
/// the tests, desktop session included. The guard is [`group_target`], mutated and tested
/// there; the check below is a second, unmutated one, so no mutant of [`group_target`] can widen the kill either.
///
/// # Errors
/// `InvalidInput` for a group id [`group_target`] refuses; otherwise whatever `kill(2)` reports (`ESRCH`: the group is
/// already empty).
pub fn kill_process_group(pgid: u32) -> io::Result<()> {
    let target = group_target(pgid)
        .filter(|t| *t < -1)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: kill takes two integers and touches no memory; `target` < -1 names exactly one group, never 0 or -1.
    check(unsafe { libc::kill(target, libc::SIGKILL) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn mount_id_matches_mountinfo_for_the_root() {
        let id = mount_id(&File::open("/").unwrap()).unwrap();
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let root_ids: Vec<u64> = info
            .lines()
            .filter(|l| l.split_whitespace().nth(4) == Some("/"))
            .map(|l| l.split_whitespace().next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(root_ids.last(), Some(&id), "{root_ids:?}");
        let proc_id = mount_id(&File::open("/proc").unwrap()).unwrap();
        assert_ne!(proc_id, id, "different mounts, different ids");
    }

    #[test]
    fn mount_id_from_needs_the_mask_bit() {
        let other = libc::STATX_BASIC_STATS;
        assert_eq!(mount_id_from(libc::STATX_MNT_ID, 7).unwrap(), 7);
        assert_eq!(mount_id_from(other | libc::STATX_MNT_ID, 7).unwrap(), 7);
        for mask in [0, other] {
            assert_eq!(
                mount_id_from(mask, 7).unwrap_err().kind(),
                io::ErrorKind::Unsupported,
                "{mask:#x}"
            );
        }
    }

    #[test]
    fn exists_at_answers_about_the_open_directory() {
        let d = crate::testutil::TempDir::new("exists-at");
        std::fs::write(d.path().join("here"), "").unwrap();
        let held = File::open(d.path()).unwrap();
        assert!(exists_at(&held, "here").unwrap());
        assert!(!exists_at(&held, "absent").unwrap());
        // The path now names a different, empty directory; the descriptor still sees the old one.
        let moved = d.path().with_extension("moved");
        std::fs::rename(d.path(), &moved).unwrap();
        std::fs::create_dir(d.path()).unwrap();
        assert!(exists_at(&held, "here").unwrap());
        assert!(!d.path().join("here").exists());
        std::fs::remove_dir_all(&moved).unwrap();
        for bad in ["", ".", "..", "a/b", "a\0b"] {
            assert_eq!(
                exists_at(&held, bad).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{bad:?}"
            );
        }
        let not_dir = File::open("/proc/self/status").unwrap();
        assert!(
            exists_at(&not_dir, "x").is_err(),
            "ENOTDIR is an error, not absence"
        );
    }

    // The refusals are asserted on the pure guard only. Never pass a refused id to `kill_process_group` in a test: a
    // weakened guard turns that call into a live kill(0) or kill(-1).
    #[test]
    fn group_target_refuses_ids_kill_would_widen() {
        for pgid in [0, 1, i32::MAX as u32 + 1, u32::MAX] {
            assert_eq!(group_target(pgid), None, "{pgid}");
        }
    }

    #[test]
    fn exited_unreaped_leaves_the_pid_reserved_until_the_reap() {
        let mut child = std::process::Command::new("/bin/true").spawn().unwrap();
        let pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !exited_unreaped(pid).unwrap() {
            assert!(
                std::time::Instant::now() < deadline,
                "/bin/true never exited"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        // Asked twice: still unreaped, so still a zombie holding its pid.
        assert!(exited_unreaped(pid).unwrap());
        let stat =
            std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("zombie still listed");
        let state = stat.rsplit_once(") ").unwrap().1.chars().next();
        assert_eq!(state, Some('Z'), "{stat}");
        assert!(
            child.wait().unwrap().success(),
            "the real reap still gets the status"
        );
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn exited_unreaped_says_no_for_a_running_child() {
        // Short enough that a mutant which makes the call block is caught when it returns, not timed out.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        assert!(!exited_unreaped(child.id()).unwrap());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn group_target_names_exactly_that_group() {
        assert_eq!(group_target(2), Some(-2));
        assert_eq!(group_target(4321), Some(-4321));
        assert_eq!(group_target(i32::MAX as u32), Some(-i32::MAX));
    }

    #[test]
    fn kill_process_group_kills_the_whole_group() {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/bash")
            .args(["-c", "sleep 30 & echo $!; exec sleep 30"])
            .process_group(0)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        let grandchild = line.trim().to_owned();
        kill_process_group(child.id()).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(libc::SIGKILL)
        );
        assert!(
            crate::testutil::gone(&grandchild),
            "grandchild {grandchild} survived"
        );
    }

    // Sizes: the `_static_assert`s in btrfs.h (lines 219, 285, 314, 632) and sizeof(btrfs_scrub_progress) = 15 u64.
    #[test]
    fn struct_sizes_match_the_uapi_header() {
        assert_eq!(size_of::<FsInfoArgs>(), 1024);
        assert_eq!(size_of::<DevInfoArgs>(), 4096);
        assert_eq!(size_of::<ScrubProgress>(), 15 * 8);
        assert_eq!(size_of::<ScrubArgs>(), 1024);
        assert_eq!(size_of::<SearchKey>(), 104);
        assert_eq!(
            size_of::<SearchArgsV2>() - SEARCH_BUF_LEN,
            112,
            "header part == _static_assert(search_args_v2) == 112"
        );
    }

    #[test]
    fn field_offsets_match_the_uapi_header() {
        assert_eq!(offset_of!(FsInfoArgs, fsid), 16);
        assert_eq!(offset_of!(FsInfoArgs, flags), 48);
        assert_eq!(offset_of!(FsInfoArgs, generation), 56);
        assert_eq!(offset_of!(FsInfoArgs, metadata_uuid), 64);
        assert_eq!(offset_of!(FsInfoArgs, reserved), 80);
        assert_eq!(offset_of!(DevInfoArgs, uuid), 8);
        assert_eq!(offset_of!(DevInfoArgs, fsid), 40);
        assert_eq!(offset_of!(DevInfoArgs, unused), 56);
        assert_eq!(offset_of!(DevInfoArgs, path), 4096 - 1024);
        assert_eq!(offset_of!(ScrubArgs, progress), 32);
        assert_eq!(offset_of!(ScrubArgs, unused), 32 + 15 * 8);
        assert_eq!(offset_of!(SearchKey, min_type), 56);
        assert_eq!(offset_of!(SearchKey, nr_items), 64);
        assert_eq!(offset_of!(SearchArgsV2, buf_size), 104);
        assert_eq!(offset_of!(SearchArgsV2, buf), 112);
    }

    /// Literal values of the four request numbers on x86-64 (the well-known btrfs ioctl numbers), written down
    /// independently of the `ioc` helper that computes them.
    #[test]
    fn request_numbers_are_the_known_literals() {
        assert_eq!(BTRFS_IOC_FS_INFO, 0x8400_941f);
        assert_eq!(BTRFS_IOC_DEV_INFO, 0xd000_941e);
        assert_eq!(BTRFS_IOC_SCRUB_PROGRESS, 0xc400_941d);
        assert_eq!(BTRFS_IOC_TREE_SEARCH_V2, 0xc070_9411);
    }

    #[test]
    fn ioc_packs_each_field_into_its_own_bits() {
        assert_eq!(ioc(1, 0, 0, 0), 1 << 30);
        assert_eq!(ioc(0, 0, 0, 1), 1 << 16);
        assert_eq!(ioc(0, 1, 0, 0), 1 << 8);
        assert_eq!(ioc(0, 0, 1, 0), 1);
        assert_eq!(ioc(3, 0x94, 31, 1024), 0xc400_941f);
    }

    #[test]
    fn check_maps_return_codes() {
        assert!(check(0).is_ok());
        assert!(check(7).is_ok(), "a positive return is still success");
        // SAFETY: close(-1) touches no memory; it fails with EBADF and sets errno for check() to read.
        let rc = unsafe { libc::close(-1) };
        assert_eq!(rc, -1);
        let e = check(rc).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn call_succeeds_and_fills_the_argument_when_the_kernel_says_zero() {
        // FIONREAD on a regular file succeeds with rc 0 and writes the readable byte count.
        let dir = crate::testutil::TempDir::new("call-ok");
        let p = dir.path().join("f");
        std::fs::write(&p, b"12345").unwrap();
        let f = File::open(&p).unwrap();
        let mut n: libc::c_int = -1;
        call(
            f.as_raw_fd(),
            u32::try_from(libc::FIONREAD).unwrap(),
            &mut n,
        )
        .unwrap();
        assert_eq!(n, 5);
    }

    #[test]
    fn uuid_formatting() {
        let b = [
            0x0a, 0x1b, 0x2c, 0x01, 0x4e, 0x5f, 0x4a, 0x6b, 0x8c, 0x7d, 0x9e, 0x8f, 0x0a, 0x1b,
            0x2c, 0x01,
        ];
        assert_eq!(format_uuid(&b), "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01");
        assert_eq!(
            format_uuid(&[0; 16]),
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(
            format_uuid(&[0xff; 16]),
            "ffffffff-ffff-ffff-ffff-ffffffffffff"
        );
    }

    #[test]
    fn c_path_stops_at_nul() {
        assert_eq!(c_path(b"/dev/sda\0garbage"), "/dev/sda");
        assert_eq!(c_path(b"\0abc"), "");
        assert_eq!(c_path(b"abc"), "abc");
    }

    #[test]
    fn liveness_mapping() {
        assert_eq!(liveness_from(&Ok(())), Liveness::Running);
        assert_eq!(
            liveness_from(&Err(io::Error::from_raw_os_error(libc::ENOTCONN))),
            Liveness::NotRunning
        );
        for errno in [
            libc::EPERM,
            libc::ENODEV,
            libc::EINVAL,
            libc::EIO,
            libc::ENOTTY,
        ] {
            assert_eq!(
                liveness_from(&Err(io::Error::from_raw_os_error(errno))),
                Liveness::Failed,
                "errno {errno}"
            );
        }
        assert_eq!(
            liveness_from(&Err(io::Error::other("no errno"))),
            Liveness::Failed
        );
    }

    #[test]
    fn ioctls_on_a_non_btrfs_fd_fail_closed() {
        let f = File::open("/proc/self/status").expect("open /proc/self/status");
        assert!(fs_info(&f).is_err());
        assert!(dev_info(&f, 1).is_err());
        assert_eq!(scrub_liveness(&f, 1), Liveness::Failed);
        assert_eq!(dev_replace_status(&f), ReplaceStatus::Unreadable);
    }

    #[test]
    fn effective_uid_matches_proc() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let euid: u32 = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|r| r.split_whitespace().nth(1))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(effective_uid(), euid);
    }

    #[test]
    fn flock_excludes_a_second_holder() {
        let dir = crate::testutil::TempDir::new("flock");
        let p = dir.path().join("lock");
        let a = File::create(&p).unwrap();
        lock_exclusive(&a).unwrap();
        let b = File::open(&p).unwrap();
        // SAFETY: test-only probe, non-blocking attempt on an open descriptor.
        let rc = unsafe { libc::flock(b.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            rc, -1,
            "second exclusive lock must be refused while the first is held"
        );
        drop(a);
        // Another test thread may be between fork and exec, holding a copy of the descriptor for a moment.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let released = loop {
            let rc = unsafe { libc::flock(b.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 || std::time::Instant::now() > deadline {
                break rc == 0;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert!(
            released,
            "lock is released when the first descriptor closes"
        );
    }

    /// Opt-in smoke test against a real btrfs mount (`BSV_LIVE_MOUNT=/mnt/btrfs cargo test -- --ignored`). `FS_INFO` and
    /// `DEV_INFO` need no privilege; scrub progress and tree search do and are not exercised here.
    #[test]
    #[ignore = "needs a btrfs mount in BSV_LIVE_MOUNT"]
    fn live_fs_info_and_dev_info() {
        let mount = std::env::var("BSV_LIVE_MOUNT").expect("set BSV_LIVE_MOUNT");
        let dir = File::open(&mount).unwrap();
        let info = fs_info(&dir).unwrap();
        eprintln!(
            "fsid={} devices={} max_id={}",
            info.fsid, info.num_devices, info.max_id
        );
        assert!(crate::ledger::is_uuid_shaped(&info.fsid));
        let mut seen = 0;
        for devid in 1..=info.max_id {
            if let Ok(d) = dev_info(&dir, devid) {
                eprintln!("devid={} uuid={} path={}", d.devid, d.uuid, d.path);
                seen += 1;
            }
        }
        assert_eq!(seen, info.num_devices);
    }
}
