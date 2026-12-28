//! Shared helpers for the integration tests.
#![allow(dead_code)]

use btrfs_scrub_verdict::attribution::{LedgerView, Observation, StartSeen};
use btrfs_scrub_verdict::collect::{Inputs, Member, StateInput, build_verdict};
use btrfs_scrub_verdict::model::{FsVerdict, HwIdentity, Liveness};
use btrfs_scrub_verdict::parse_state_file;
use btrfs_scrub_verdict::replace::ReplaceStatus;

/// A member whose identity is `wwn:<devid>` and whose ledger holds one observation at t=1.
pub fn member(devid: u64, liveness: Liveness) -> Member {
    Member {
        devid,
        path: format!("/dev/fake{devid}"),
        dev_uuid: format!("dev-uuid-{devid}"),
        identity: HwIdentity::Known(format!("wwn:{devid}")),
        liveness,
    }
}

/// Each member seen before the scrub (no record) and again carrying the record the state file holds for it.
pub fn ledger_for(members: &[Member], text: &str, fsid: &str) -> LedgerView {
    let starts: Vec<(u64, u64)> = parse_state_file(text, fsid)
        .unwrap_or_default()
        .iter()
        .map(|r| (r.devid, r.t_start))
        .collect();
    let line = |m: &Member, t_start: StartSeen| Observation {
        devid: m.devid,
        hw_identity: m.identity.clone(),
        dev_uuid: m.dev_uuid.clone(),
        t_start,
        time: 1,
        boot_id: "b".into(),
    };
    LedgerView::Readable(
        members
            .iter()
            .flat_map(|m| {
                let seen = starts.iter().find(|(d, _)| *d == m.devid).map(|(_, t)| *t);
                [
                    Some(line(m, StartSeen::NoRecord)),
                    seen.map(|t| line(m, StartSeen::At(t))),
                ]
            })
            .flatten()
            .collect(),
    )
}

pub fn verdict(fsid: &str, text: &str, mtime: u64, members: Vec<Member>, now: u64) -> FsVerdict {
    let ledger = ledger_for(&members, text, fsid);
    build_verdict(&Inputs {
        mount: "/mnt/test".into(),
        fsid: fsid.into(),
        state_path: format!("/var/lib/btrfs/scrub.status.{fsid}"),
        state: StateInput::Present {
            text: text.to_owned(),
            mtime,
        },
        members,
        ledger,
        replace: ReplaceStatus::Known(None),
        rebuild_pending: Some(false),
        now,
    })
}
