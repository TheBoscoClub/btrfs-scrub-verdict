//! Hardware identity of a btrfs member, derived from the udev database and sysfs.
//!
//! Both roots are parameters, so tests build a fake `/run/udev/data` + `/sys` tree in a temp dir. Each layer
//! contributes a token; the identity is the sorted, de-duplicated tokens joined by `,`:
//!
//! * physical disk: `wwn:<ID_WWN>` and/or `serial:<ID_SERIAL>` (both when both exist: some USB bridges report one
//!   serial for every bay, a WWN does not repeat);
//! * partition: `part:<ID_PART_ENTRY_UUID>`, then the parent disk;
//! * device-mapper / md layer (a device with `slaves/`): `dm:<DM_UUID>` (or `md:<MD_UUID>`), then every slave;
//! * loop device: `loop:<backing_file>:<inode>` (VM tests).
//!
//! Anything that cannot be resolved makes the WHOLE identity [`HwIdentity::Unknown`], which is never attributed.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::ledger::sanitize_token;
use crate::model::HwIdentity;

/// Deepest layer stack followed (partition -> dm -> dm -> disk is 4).
const MAX_DEPTH: usize = 8;

/// Where the udev database and sysfs live. `host()` is the real thing.
#[derive(Debug, Clone)]
pub struct Roots {
    pub udev_data: PathBuf,
    pub sys: PathBuf,
}

impl Roots {
    #[must_use]
    pub fn host() -> Self {
        Self {
            udev_data: PathBuf::from("/run/udev/data"),
            sys: PathBuf::from("/sys"),
        }
    }
}

/// `dev_t` -> (major, minor), glibc encoding.
#[must_use]
pub fn split_dev(dev: u64) -> (u32, u32) {
    // The two terms of each sum occupy disjoint bits; `+` states that (and `|` would leave `^` as an equivalent mutant).
    let major = ((dev >> 8) & 0xfff) + ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) + ((dev >> 12) & 0xffff_ff00);
    // Both values are masked to 32 bits above, so the casts cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    (major as u32, minor as u32)
}

/// Parse the `E:KEY=VALUE` lines of a udev database file.
fn udev_props(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.strip_prefix("E:"))
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn read_props(roots: &Roots, major: u32, minor: u32) -> Option<BTreeMap<String, String>> {
    let text = fs::read_to_string(roots.udev_data.join(format!("b{major}:{minor}"))).ok()?;
    Some(udev_props(&text))
}

/// Parse a sysfs `dev` file (`"8:16\n"`).
fn parse_majmin(text: &str) -> Option<(u32, u32)> {
    let (a, b) = text.trim().split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

fn read_majmin(path: &Path) -> Option<(u32, u32)> {
    parse_majmin(&fs::read_to_string(path).ok()?)
}

fn nonempty(props: &BTreeMap<String, String>, key: &str) -> Option<String> {
    props.get(key).filter(|v| !v.is_empty()).cloned()
}

/// Collect tokens for one block device and everything beneath it. `None` = something could not be resolved.
fn collect(
    roots: &Roots,
    (major, minor): (u32, u32),
    depth: usize,
    path: &mut Vec<(u32, u32)>,
    tokens: &mut BTreeSet<String>,
) -> Option<()> {
    if depth > MAX_DEPTH || path.contains(&(major, minor)) {
        return None;
    }
    path.push((major, minor));
    let props = read_props(roots, major, minor)?;
    let node = roots.sys.join("dev/block").join(format!("{major}:{minor}"));

    if node.join("partition").exists() {
        tokens.insert(format!("part:{}", nonempty(&props, "ID_PART_ENTRY_UUID")?));
        let parent = fs::canonicalize(&node).ok()?.parent()?.join("dev");
        collect(roots, read_majmin(&parent)?, depth + 1, path, tokens)?;
    } else if node.join("slaves").is_dir()
        && fs::read_dir(node.join("slaves")).ok()?.next().is_some()
    {
        let layer = nonempty(&props, "DM_UUID")
            .map(|u| format!("dm:{u}"))
            .or_else(|| nonempty(&props, "MD_UUID").map(|u| format!("md:{u}")))?;
        tokens.insert(layer);
        let mut slaves: Vec<PathBuf> = fs::read_dir(node.join("slaves"))
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        slaves.sort();
        for s in slaves {
            collect(roots, read_majmin(&s.join("dev"))?, depth + 1, path, tokens)?;
        }
    } else if node.join("loop/backing_file").exists() {
        let backing = fs::read_to_string(node.join("loop/backing_file")).ok()?;
        let backing = backing.trim_end_matches('\n');
        let inode = fs::metadata(backing).ok()?.ino();
        tokens.insert(format!("loop:{backing}:{inode}"));
    } else {
        let wwn = nonempty(&props, "ID_WWN");
        let serial = nonempty(&props, "ID_SERIAL");
        if wwn.is_none() && serial.is_none() {
            return None;
        }
        tokens.extend(wwn.map(|w| format!("wwn:{w}")));
        tokens.extend(serial.map(|s| format!("serial:{s}")));
    }
    path.pop();
    Some(())
}

/// Derive the hardware identity of the block device `major:minor`.
#[must_use]
pub fn derive_identity(roots: &Roots, major: u32, minor: u32) -> HwIdentity {
    let mut tokens = BTreeSet::new();
    if collect(roots, (major, minor), 0, &mut Vec::new(), &mut tokens).is_none() {
        return HwIdentity::Unknown;
    }
    // Every successful branch of `collect` inserts at least one token.
    HwIdentity::Known(sanitize_token(
        &tokens.into_iter().collect::<Vec<_>>().join(","),
    ))
}

/// Byte offset of the primary btrfs superblock and the part of it read here.
const SUPER_OFFSET: u64 = 65_536;
const SUPER_READ_LEN: usize = 300;
/// `struct btrfs_super_block` (packed, little-endian): `fsid` @32, `magic` @64, `dev_item.uuid` @267 (measured on a
/// real superblock, `blkid`'s `UUID_SUB`), `dev_item.fsid` @283.
const SUPER_FSID: usize = 32;
const SUPER_MAGIC: usize = 64;
const SUPER_DEV_UUID: usize = 267;
const BTRFS_MAGIC: &[u8; 8] = b"_BHRfS_M";

/// The two UUIDs a btrfs superblock names: the filesystem and this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperIds {
    pub fsid: String,
    pub dev_uuid: String,
}

/// Parse the head of a primary superblock. `None` unless the magic is `_BHRfS_M` and the buffer is long enough.
#[must_use]
pub fn parse_super(buf: &[u8]) -> Option<SuperIds> {
    if buf.len() < SUPER_READ_LEN || &buf[SUPER_MAGIC..SUPER_MAGIC + 8] != BTRFS_MAGIC {
        return None;
    }
    let id = |at: usize| -> [u8; 16] {
        let mut b = [0_u8; 16];
        b.copy_from_slice(&buf[at..at + 16]);
        b
    };
    Some(SuperIds {
        fsid: crate::ioctl::format_uuid(&id(SUPER_FSID)),
        dev_uuid: crate::ioctl::format_uuid(&id(SUPER_DEV_UUID)),
    })
}

/// Read the primary superblock of the block device at `path`.
#[must_use]
pub fn read_super(path: &str) -> Option<SuperIds> {
    use std::os::unix::fs::FileExt;
    let f = fs::File::open(path).ok()?;
    let mut buf = [0_u8; SUPER_READ_LEN];
    f.read_exact_at(&mut buf, SUPER_OFFSET).ok()?;
    parse_super(&buf)
}

/// Is the node at `path` really this btrfs member? The path btrfs reports can go stale after a USB re-enumeration
/// (`/dev/sdX` now names another disk), so the node's own superblock must name this filesystem and this device UUID.
/// The superblock, not udev's `ID_FS_*`, is the evidence: udev is not re-probed when btrfs rewrites a disk's
/// superblock itself (a `btrfs replace` target keeps its blank-disk record), which left every replaced member unknown.
fn carries_member(
    read: &dyn Fn(&str) -> Option<SuperIds>,
    path: &str,
    fsid: &str,
    dev_uuid: &str,
) -> bool {
    read(path).is_some_and(|ids| {
        ids.fsid.eq_ignore_ascii_case(fsid) && ids.dev_uuid.eq_ignore_ascii_case(dev_uuid)
    })
}

/// [`identity_of_path`] with the superblock reader injected (tests use a fake).
#[must_use]
pub fn identity_of_path_with(
    roots: &Roots,
    path: &str,
    fsid: &str,
    dev_uuid: &str,
    read: &dyn Fn(&str) -> Option<SuperIds>,
) -> HwIdentity {
    if path.is_empty() {
        return HwIdentity::Unknown;
    }
    match fs::metadata(path) {
        Ok(m) if carries_member(read, path, fsid, dev_uuid) => {
            let (major, minor) = split_dev(m.rdev());
            derive_identity(roots, major, minor)
        }
        _ => HwIdentity::Unknown,
    }
}

/// Identity of the member at device node `path` (e.g. `/dev/sdb1`). An empty or unstat-able path (a missing member),
/// or a node whose superblock does not name this filesystem and device UUID, is `Unknown`.
#[must_use]
pub fn identity_of_path(roots: &Roots, path: &str, fsid: &str, dev_uuid: &str) -> HwIdentity {
    identity_of_path_with(roots, path, fsid, dev_uuid, &read_super)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::os::unix::fs::symlink;

    /// A fake host: `udev/b<M>:<m>` files and `sys/` with device directories under `sys/devices`.
    struct Fake {
        dir: TempDir,
    }

    impl Fake {
        fn new(tag: &str) -> Self {
            let dir = TempDir::new(tag);
            fs::create_dir_all(dir.path().join("udev")).unwrap();
            fs::create_dir_all(dir.path().join("sys/dev/block")).unwrap();
            Self { dir }
        }

        fn roots(&self) -> Roots {
            Roots {
                udev_data: self.dir.path().join("udev"),
                sys: self.dir.path().join("sys"),
            }
        }

        fn udev(&self, major: u32, minor: u32, props: &[(&str, &str)]) {
            let body: String = std::iter::once("S:disk/by-id/x\n".to_owned())
                .chain(props.iter().map(|(k, v)| format!("E:{k}={v}\n")))
                .collect();
            fs::write(self.dir.path().join(format!("udev/b{major}:{minor}")), body).unwrap();
        }

        /// A device dir under sys/devices with its `dev` file, linked from sys/dev/block/M:m.
        fn node(&self, rel: &str, major: u32, minor: u32) -> PathBuf {
            let d = self.dir.path().join("sys/devices").join(rel);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("dev"), format!("{major}:{minor}\n")).unwrap();
            symlink(
                &d,
                self.dir
                    .path()
                    .join(format!("sys/dev/block/{major}:{minor}")),
            )
            .unwrap();
            d
        }

        fn disk(&self, name: &str, major: u32, minor: u32, props: &[(&str, &str)]) -> PathBuf {
            self.udev(major, minor, props);
            self.node(&format!("pci/{name}"), major, minor)
        }

        fn partition(
            &self,
            disk_dir: &Path,
            name: &str,
            major: u32,
            minor: u32,
            props: &[(&str, &str)],
        ) {
            self.udev(major, minor, props);
            let d = disk_dir.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("dev"), format!("{major}:{minor}\n")).unwrap();
            fs::write(d.join("partition"), "1\n").unwrap();
            symlink(
                &d,
                self.dir
                    .path()
                    .join(format!("sys/dev/block/{major}:{minor}")),
            )
            .unwrap();
        }

        fn identity(&self, major: u32, minor: u32) -> HwIdentity {
            derive_identity(&self.roots(), major, minor)
        }
    }

    fn known(s: &str) -> HwIdentity {
        HwIdentity::Known(s.to_owned())
    }

    #[test]
    fn whole_disk_uses_wwn_and_serial() {
        let f = Fake::new("id-disk");
        f.disk(
            "sda",
            8,
            0,
            &[("ID_WWN", "0x5000c500"), ("ID_SERIAL", "MODEL_SERIAL01")],
        );
        assert_eq!(
            f.identity(8, 0),
            known("serial:MODEL_SERIAL01,wwn:0x5000c500")
        );
    }

    #[test]
    fn serial_alone_is_enough_and_wwn_alone_too() {
        let f = Fake::new("id-one");
        f.disk("sda", 8, 0, &[("ID_SERIAL", "S1")]);
        f.disk("sdb", 8, 16, &[("ID_WWN", "0x7")]);
        assert_eq!(f.identity(8, 0), known("serial:S1"));
        assert_eq!(f.identity(8, 16), known("wwn:0x7"));
    }

    #[test]
    fn disk_without_any_hardware_id_is_unknown() {
        let f = Fake::new("id-none");
        f.disk("sda", 8, 0, &[("ID_MODEL", "x"), ("ID_WWN", "")]);
        assert_eq!(f.identity(8, 0), HwIdentity::Unknown);
    }

    #[test]
    fn missing_udev_record_is_unknown() {
        let f = Fake::new("id-nodb");
        f.node("pci/sda", 8, 0);
        assert_eq!(f.identity(8, 0), HwIdentity::Unknown);
    }

    #[test]
    fn partition_adds_its_uuid_and_walks_to_the_parent_disk() {
        let f = Fake::new("id-part");
        let d = f.disk("sdb", 8, 16, &[("ID_WWN", "0xAAA")]);
        f.partition(&d, "sdb1", 8, 17, &[("ID_PART_ENTRY_UUID", "pe-uuid-1")]);
        assert_eq!(f.identity(8, 17), known("part:pe-uuid-1,wwn:0xAAA"));
    }

    #[test]
    fn partition_without_entry_uuid_is_unknown() {
        let f = Fake::new("id-part2");
        let d = f.disk("sdb", 8, 16, &[("ID_WWN", "0xAAA")]);
        f.partition(&d, "sdb1", 8, 17, &[]);
        assert_eq!(f.identity(8, 17), HwIdentity::Unknown);
    }

    #[test]
    fn same_slot_new_disk_changes_the_identity() {
        // The whole point: replacing the disk behind /dev/sdb changes the WWN, so the identity moves.
        let a = Fake::new("id-swap-a");
        let da = a.disk("sdb", 8, 16, &[("ID_WWN", "0xOLD")]);
        a.partition(
            &da,
            "sdb1",
            8,
            17,
            &[("ID_PART_ENTRY_UUID", "same-gpt-guid")],
        );
        let b = Fake::new("id-swap-b");
        let db = b.disk("sdb", 8, 16, &[("ID_WWN", "0xNEW")]);
        b.partition(
            &db,
            "sdb1",
            8,
            17,
            &[("ID_PART_ENTRY_UUID", "same-gpt-guid")],
        );
        assert_ne!(a.identity(8, 17), b.identity(8, 17));
    }

    #[test]
    fn device_mapper_layer_contributes_its_uuid_and_every_slave() {
        let f = Fake::new("id-dm");
        let d1 = f.disk("sda", 8, 0, &[("ID_WWN", "0x1")]);
        let d2 = f.disk("sdb", 8, 16, &[("ID_WWN", "0x2")]);
        f.partition(&d1, "sda1", 8, 1, &[("ID_PART_ENTRY_UUID", "p1")]);
        f.partition(&d2, "sdb1", 8, 17, &[("ID_PART_ENTRY_UUID", "p2")]);
        // dm-0 sits on both partitions.
        f.udev(254, 0, &[("DM_UUID", "CRYPT-LUKS2-abc-x")]);
        let dm = f.node("virtual/dm-0", 254, 0);
        for (slave, mm) in [("sda1", "8:1"), ("sdb1", "8:17")] {
            let s = dm.join("slaves").join(slave);
            fs::create_dir_all(&s).unwrap();
            fs::write(s.join("dev"), format!("{mm}\n")).unwrap();
        }
        assert_eq!(
            f.identity(254, 0),
            known("dm:CRYPT-LUKS2-abc-x,part:p1,part:p2,wwn:0x1,wwn:0x2")
        );
    }

    #[test]
    fn device_mapper_without_uuid_is_unknown() {
        let f = Fake::new("id-dm2");
        let d1 = f.disk("sda", 8, 0, &[("ID_WWN", "0x1")]);
        f.partition(&d1, "sda1", 8, 1, &[("ID_PART_ENTRY_UUID", "p1")]);
        f.udev(254, 0, &[]);
        let dm = f.node("virtual/dm-0", 254, 0);
        let s = dm.join("slaves/sda1");
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join("dev"), "8:1\n").unwrap();
        assert_eq!(f.identity(254, 0), HwIdentity::Unknown);
    }

    #[test]
    fn md_layer_uses_its_uuid() {
        let f = Fake::new("id-md");
        let d1 = f.disk("sda", 8, 0, &[("ID_WWN", "0x1")]);
        f.partition(&d1, "sda1", 8, 1, &[("ID_PART_ENTRY_UUID", "p1")]);
        f.udev(9, 0, &[("MD_UUID", "mduuid")]);
        let md = f.node("virtual/md0", 9, 0);
        let s = md.join("slaves/sda1");
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join("dev"), "8:1\n").unwrap();
        assert_eq!(f.identity(9, 0), known("md:mduuid,part:p1,wwn:0x1"));
    }

    #[test]
    fn empty_slaves_dir_is_treated_as_a_plain_disk() {
        let f = Fake::new("id-emptyslaves");
        let d = f.disk("sda", 8, 0, &[("ID_WWN", "0x1")]);
        fs::create_dir_all(d.join("slaves")).unwrap();
        assert_eq!(f.identity(8, 0), known("wwn:0x1"));
    }

    #[test]
    fn unresolvable_slave_poisons_the_whole_identity() {
        let f = Fake::new("id-dm3");
        f.udev(254, 0, &[("DM_UUID", "u")]);
        let dm = f.node("virtual/dm-0", 254, 0);
        let s = dm.join("slaves/ghost");
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join("dev"), "8:99\n").unwrap(); // no udev record
        assert_eq!(f.identity(254, 0), HwIdentity::Unknown);
    }

    #[test]
    fn loop_device_identity_is_backing_path_and_inode() {
        let f = Fake::new("id-loop");
        let backing = f.dir.path().join("disk.img");
        fs::write(&backing, b"x").unwrap();
        let ino = fs::metadata(&backing).unwrap().ino();
        f.udev(7, 0, &[]);
        let l = f.node("virtual/loop0", 7, 0);
        fs::create_dir_all(l.join("loop")).unwrap();
        fs::write(
            l.join("loop/backing_file"),
            format!("{}\n", backing.display()),
        )
        .unwrap();
        assert_eq!(
            f.identity(7, 0),
            known(&sanitize_token(&format!(
                "loop:{}:{ino}",
                backing.display()
            )))
        );
        // Replace the backing file with another one at the same path: the inode moves, so the identity does.
        fs::remove_file(&backing).unwrap();
        let other = f.dir.path().join("other.img");
        fs::write(&other, b"y").unwrap();
        fs::rename(&other, &backing).unwrap();
        let ino2 = fs::metadata(&backing).unwrap().ino();
        if ino2 != ino {
            assert_eq!(
                f.identity(7, 0),
                known(&sanitize_token(&format!(
                    "loop:{}:{ino2}",
                    backing.display()
                )))
            );
        }
    }

    #[test]
    fn loop_device_with_missing_backing_file_is_unknown() {
        let f = Fake::new("id-loop2");
        f.udev(7, 0, &[]);
        let l = f.node("virtual/loop0", 7, 0);
        fs::create_dir_all(l.join("loop")).unwrap();
        fs::write(l.join("loop/backing_file"), "/nonexistent/disk.img\n").unwrap();
        assert_eq!(f.identity(7, 0), HwIdentity::Unknown);
    }

    /// A stack of `n` device-mapper layers (dm-1 on the disk, dm-2 on dm-1, ...); returns the top's identity.
    fn dm_chain(tag: &str, n: u32) -> HwIdentity {
        let f = Fake::new(tag);
        f.disk("sda", 8, 0, &[("ID_WWN", "0x1")]);
        let mut below = "8:0".to_owned();
        for k in 1..=n {
            f.udev(254, k, &[("DM_UUID", &format!("L{k}"))]);
            let dm = f.node(&format!("virtual/dm-{k}"), 254, k);
            let s = dm.join("slaves/below");
            fs::create_dir_all(&s).unwrap();
            fs::write(s.join("dev"), format!("{below}\n")).unwrap();
            below = format!("254:{k}");
        }
        f.identity(254, n)
    }

    #[test]
    fn layer_depth_limit_is_exactly_eight_below_the_top() {
        // The disk sits at depth n; MAX_DEPTH = 8 is allowed, 9 is not.
        let ok = dm_chain("id-depth8", 8);
        assert!(
            matches!(&ok, HwIdentity::Known(s) if s.contains("wwn:0x1") && s.contains("dm:L8") && s.contains("dm:L1")),
            "{ok:?}"
        );
        assert_eq!(dm_chain("id-depth9", 9), HwIdentity::Unknown);
        assert_eq!(dm_chain("id-depth12", 12), HwIdentity::Unknown);
        assert!(matches!(dm_chain("id-depth1", 1), HwIdentity::Known(_)));
    }

    #[test]
    fn the_partition_to_disk_hop_counts_toward_the_depth_limit() {
        // disk <- partition <- dm-1 <- ... <- dm-n. The partition is one layer, the disk another.
        let build = |tag: &str, n: u32| {
            let f = Fake::new(tag);
            let d = f.disk("sda", 8, 0, &[("ID_WWN", "0x1")]);
            f.partition(&d, "sda1", 8, 1, &[("ID_PART_ENTRY_UUID", "p1")]);
            let mut below = "8:1".to_owned();
            for k in 1..=n {
                f.udev(254, k, &[("DM_UUID", &format!("L{k}"))]);
                let dm = f.node(&format!("virtual/dm-{k}"), 254, k);
                let s = dm.join("slaves/below");
                fs::create_dir_all(&s).unwrap();
                fs::write(s.join("dev"), format!("{below}\n")).unwrap();
                below = format!("254:{k}");
            }
            f.identity(254, n)
        };
        assert!(
            matches!(build("id-pd7", 7), HwIdentity::Known(_)),
            "disk at depth 8: allowed"
        );
        assert_eq!(
            build("id-pd8", 8),
            HwIdentity::Unknown,
            "disk at depth 9: refused"
        );
    }

    #[test]
    fn a_layer_cycle_is_unknown_not_a_hang() {
        let f = Fake::new("id-cycle");
        f.udev(254, 0, &[("DM_UUID", "a")]);
        let dm = f.node("virtual/dm-0", 254, 0);
        let s = dm.join("slaves/self");
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join("dev"), "254:0\n").unwrap();
        assert_eq!(f.identity(254, 0), HwIdentity::Unknown);
    }

    #[test]
    fn identity_is_sanitized_for_the_ledger() {
        let f = Fake::new("id-san");
        f.disk("sda", 8, 0, &[("ID_SERIAL", "has space|bar")]);
        assert_eq!(f.identity(8, 0), known("serial:has_space_bar"));
    }

    /// glibc `makedev`, the encoder `split_dev` must invert.
    fn makedev(major: u64, minor: u64) -> u64 {
        ((major & 0xfff) << 8)
            | ((major & 0xffff_f000) << 32)
            | (minor & 0xff)
            | ((minor & 0xffff_ff00) << 12)
    }

    #[test]
    fn dev_t_split_inverts_glibc_makedev() {
        assert_eq!(split_dev(0), (0, 0));
        assert_eq!(split_dev(0x0103), (1, 3));
        for (maj, min) in [
            (8, 17),
            (259, 300),
            (254, 0),
            (4095, 255),
            (4096, 256),
            (0x12abc, 0x56734),
            (0xfffff, 0xffff_ffff),
        ] {
            assert_eq!(
                split_dev(makedev(maj, min)),
                (u32::try_from(maj).unwrap(), u32::try_from(min).unwrap()),
                "{maj}:{min}"
            );
        }
    }

    const FSID: &str = "0a1b2c01-4e5f-4a6b-8c7d-9e8f0a1b2c01";
    const DEVU: &str = "0a1b2c0d-4e5f-4a6b-8c7d-9e8f0a1b2c0d";

    #[test]
    fn missing_member_path_is_unknown() {
        let f = Fake::new("id-path");
        let ok = sb_ok();
        assert_eq!(
            identity_of_path_with(&f.roots(), "", FSID, DEVU, &ok),
            HwIdentity::Unknown
        );
        assert_eq!(
            identity_of_path_with(&f.roots(), "/nonexistent/dev/sdz", FSID, DEVU, &ok),
            HwIdentity::Unknown
        );
    }

    fn sb_ok() -> impl Fn(&str) -> Option<SuperIds> {
        |_| {
            Some(SuperIds {
                fsid: FSID.into(),
                dev_uuid: DEVU.into(),
            })
        }
    }

    #[test]
    fn real_node_without_a_fake_udev_record_is_unknown() {
        // /dev/null exists, has rdev 1:3, and the fake udev tree has no b1:3.
        let f = Fake::new("id-null");
        assert_eq!(
            identity_of_path_with(&f.roots(), "/dev/null", FSID, DEVU, &sb_ok()),
            HwIdentity::Unknown
        );
    }

    #[test]
    fn real_node_resolves_when_its_superblock_names_this_member() {
        let f = Fake::new("id-null2");
        f.disk("nulldisk", 1, 3, &[("ID_SERIAL", "NULLSERIAL")]);
        assert_eq!(
            identity_of_path_with(&f.roots(), "/dev/null", FSID, DEVU, &sb_ok()),
            known("serial:NULLSERIAL")
        );
        // UUID comparison ignores case.
        assert_eq!(
            identity_of_path_with(
                &f.roots(),
                "/dev/null",
                &FSID.to_uppercase(),
                &DEVU.to_uppercase(),
                &sb_ok()
            ),
            known("serial:NULLSERIAL")
        );
        // udev's own ID_FS_* records are irrelevant now (they go stale after a replace): none are present above.
    }

    #[test]
    fn a_stale_path_naming_another_disk_is_unknown() {
        let f = Fake::new("id-stale");
        f.disk("nulldisk", 1, 3, &[("ID_SERIAL", "S")]);
        let other_fs = |_: &str| {
            Some(SuperIds {
                fsid: "11111111-2222-3333-4444-555555555555".into(),
                dev_uuid: DEVU.into(),
            })
        };
        let other_dev = |_: &str| {
            Some(SuperIds {
                fsid: FSID.into(),
                dev_uuid: "99999999-2222-3333-4444-555555555555".into(),
            })
        };
        let none = |_: &str| None;
        for (name, read) in [
            ("other fs", &other_fs as &dyn Fn(&str) -> Option<SuperIds>),
            ("other dev", &other_dev),
            ("no superblock", &none),
        ] {
            assert_eq!(
                identity_of_path_with(&f.roots(), "/dev/null", FSID, DEVU, read),
                HwIdentity::Unknown,
                "{name}"
            );
        }
    }

    #[test]
    fn real_node_that_is_not_a_btrfs_device_is_unknown() {
        // The real reader on /dev/null: no superblock at 64 KiB.
        let f = Fake::new("id-null3");
        f.disk("nulldisk", 1, 3, &[("ID_SERIAL", "S")]);
        assert_eq!(
            identity_of_path(&f.roots(), "/dev/null", FSID, DEVU),
            HwIdentity::Unknown
        );
    }

    /// A 4 KiB superblock image with the magic and the two UUIDs at their offsets.
    fn sb_image(fsid: [u8; 16], dev: [u8; 16], magic: &[u8; 8]) -> Vec<u8> {
        let mut b = vec![0_u8; 4096];
        b[32..48].copy_from_slice(&fsid);
        b[64..72].copy_from_slice(magic);
        b[267..283].copy_from_slice(&dev);
        b
    }

    #[test]
    fn superblock_parse_reads_the_uuids_from_their_offsets() {
        let fs_b: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap() + 1);
        let dev_b: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap() + 0x41);
        let ids = parse_super(&sb_image(fs_b, dev_b, b"_BHRfS_M")).unwrap();
        assert_eq!(ids.fsid, "01020304-0506-0708-090a-0b0c0d0e0f10");
        assert_eq!(ids.dev_uuid, "41424344-4546-4748-494a-4b4c4d4e4f50");
        assert_eq!(
            parse_super(&sb_image(fs_b, dev_b, b"_BHRfS_X")),
            None,
            "wrong magic"
        );
        assert_eq!(
            parse_super(&sb_image(fs_b, dev_b, b"_BHRfS_M")[..299]),
            None,
            "too short"
        );
        assert!(
            parse_super(&sb_image(fs_b, dev_b, b"_BHRfS_M")[..300]).is_some(),
            "exactly long enough"
        );
    }

    #[test]
    fn read_super_reads_at_64_kib_from_a_real_file() {
        let t = crate::testutil::TempDir::new("id-super");
        let p = t.path().join("dev.img");
        let mut img = vec![0_u8; 65_536];
        img.extend(sb_image([7; 16], [9; 16], b"_BHRfS_M"));
        fs::write(&p, &img).unwrap();
        let ids = read_super(p.to_str().unwrap()).unwrap();
        assert_eq!(ids.fsid, "07070707-0707-0707-0707-070707070707");
        assert_eq!(ids.dev_uuid, "09090909-0909-0909-0909-090909090909");
        // The same bytes at offset 0 (not 64 KiB) are not a superblock.
        fs::write(&p, sb_image([7; 16], [9; 16], b"_BHRfS_M")).unwrap();
        assert_eq!(read_super(p.to_str().unwrap()), None);
        assert_eq!(read_super("/nonexistent/dev/x"), None);
    }

    /// Opt-in: derive identities on the real host (`BSV_LIVE_DEVS="/dev/sdh /dev/nvme0n1p2" cargo test -- --ignored`).
    #[test]
    #[ignore = "needs real devices in BSV_LIVE_DEVS"]
    fn live_identities() {
        for dev in std::env::var("BSV_LIVE_DEVS")
            .expect("set BSV_LIVE_DEVS")
            .split_whitespace()
        {
            // BSV_LIVE_FSID / BSV_LIVE_DEVU: the filesystem and device UUIDs the node must carry.
            let fsid = std::env::var("BSV_LIVE_FSID").unwrap_or_default();
            let devu = std::env::var("BSV_LIVE_DEVU").unwrap_or_default();
            eprintln!(
                "{dev} -> {}",
                identity_of_path(&Roots::host(), dev, &fsid, &devu).as_str()
            );
        }
    }
}
