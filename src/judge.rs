//! `judge_outcome`: the vocabulary mapping, the finish-time rule and the 72-hour rule.
//! Pure: every input, including the clock, is a parameter.
#![forbid(unsafe_code)]

use crate::attribution::{LedgerView, attribute, before_available};
use crate::clock::Timestamp;
use crate::model::{
    Attribution, DeviceVerdict, HwIdentity, Liveness, Outcome, RecordFacts, UnknownReason,
};
use crate::replace::ReplaceStatus;
use crate::state::DeviceRecord;

/// The 72-hour resume rule: a resumed scrub is one complete pass only when it finished
/// within this many seconds of its ORIGINAL start.
pub const RESUME_WINDOW_S: u64 = 72 * 3_600;

/// How far in the future a recorded time may be before it is called impossible (clock slack).
pub const CLOCK_SLACK_S: u64 = 300;

/// Everything about a device that does not come from its scrub record.
#[derive(Debug, Clone)]
pub struct DeviceContext<'a> {
    pub devid: u64,
    pub path: String,
    pub hw_identity: HwIdentity,
    pub dev_uuid: String,
    pub ledger: &'a LedgerView,
    pub replace: &'a ReplaceStatus,
}

/// A device verdict that carries no facts: `NeverRun`, a bare `Running`, or an `Unknown`.
fn bare(ctx: &DeviceContext<'_>, outcome: Outcome) -> DeviceVerdict {
    DeviceVerdict {
        devid: ctx.devid,
        path: ctx.path.clone(),
        outcome,
        record: None,
        hw_identity: ctx.hw_identity.clone(),
        dev_uuid: ctx.dev_uuid.clone(),
        attribution: Attribution::NotApplicable,
        complete_pass: false,
        raw_t_start: None,
        before_available: before_available(ctx.devid, &ctx.hw_identity, &ctx.dev_uuid, ctx.ledger),
    }
}

/// A device whose verdict could not be formed, with the reason. Never carries judged facts (`build_verdict` adds only
/// the `raw_t_start` echo of the file, for identity records).
#[must_use]
pub fn unknown_verdict(ctx: &DeviceContext<'_>, reason: UnknownReason) -> DeviceVerdict {
    bare(ctx, Outcome::Unknown(reason))
}

/// The finish of a record that ended: exact for a never-resumed scrub, the state-file mtime (an upper bound) otherwise.
fn finish_of(rec: &DeviceRecord, state_mtime: u64) -> Option<(u64, bool)> {
    if rec.t_resumed == 0 {
        // progs: duration = end - t_start for the (single) segment (scrub.c:968).
        rec.t_start.checked_add(rec.duration).map(|t| (t, true))
    } else {
        Some((state_mtime, false))
    }
}

/// True when any recorded time cannot be real. `finish` is `None` when the scrub has no finish to check.
fn times_impossible(rec: &DeviceRecord, finish: Option<(u64, bool)>, now: u64) -> bool {
    let horizon = now.saturating_add(CLOCK_SLACK_S);
    if rec.t_resumed != 0 && rec.t_resumed < rec.t_start {
        return true;
    }
    if rec.t_start > horizon || rec.t_resumed > horizon {
        return true;
    }
    // A finish (for a resumed scrub: the file's mtime upper bound) earlier than the latest resume cannot be real either.
    finish.is_some_and(|(t, _)| {
        t < rec.t_start || t > horizon || (rec.t_resumed != 0 && t < rec.t_resumed)
    })
}

/// Map one device's inputs to its verdict.
///
/// * `record`: its line in the state file, or `None` when the file has no line for the devid.
/// * `liveness`: the kernel's answer for this devid.
/// * `state_mtime`: modification time of the state file (Unix seconds), the finish upper bound for resumed scrubs.
/// * `now`: the clock (Unix seconds).
#[must_use]
pub fn judge_outcome(
    ctx: &DeviceContext<'_>,
    record: Option<&DeviceRecord>,
    liveness: Liveness,
    state_mtime: u64,
    now: u64,
) -> DeviceVerdict {
    let running = match liveness {
        Liveness::Running => true,
        Liveness::NotRunning => false,
        Liveness::Failed => return unknown_verdict(ctx, UnknownReason::KernelProgressFailed),
    };
    let Some(rec) = record else {
        let outcome = if running {
            Outcome::Running
        } else {
            Outcome::NeverRun
        };
        return bare(ctx, outcome);
    };
    // A live scrub over a record that already ended is a NEW scrub that has not rewritten its file yet: the record is
    // the previous scrub's and is withheld rather than shown as this one's facts.
    if running && (rec.canceled || rec.finished) {
        return bare(ctx, Outcome::Running);
    }

    // canceled:1 also sets finished:1 (scrub.c:969-974), so canceled is tested first.
    let outcome = if running {
        Outcome::Running
    } else if rec.canceled {
        Outcome::Canceled
    } else if rec.finished {
        Outcome::Finished
    } else {
        Outcome::Interrupted
    };
    let ended = matches!(outcome, Outcome::Canceled | Outcome::Finished);
    let finish = if ended {
        // None here means t_start + duration overflowed u64: impossible, not "no finish".
        match finish_of(rec, state_mtime) {
            Some(f) => Some(f),
            None => return unknown_verdict(ctx, UnknownReason::ImpossibleTime),
        }
    } else {
        None
    };
    if times_impossible(rec, finish, now) {
        return unknown_verdict(ctx, UnknownReason::ImpossibleTime);
    }
    // t_start <= now + slack and 72 h cannot overflow u64 for any such value.
    let counts_until = rec.t_start.saturating_add(RESUME_WINDOW_S);

    let attribution = attribute(
        ctx.devid,
        &ctx.hw_identity,
        &ctx.dev_uuid,
        rec.t_start,
        ctx.ledger,
        ctx.replace,
    );
    let within_window =
        rec.t_resumed == 0 || finish.is_some_and(|(t, _)| t - rec.t_start <= RESUME_WINDOW_S);
    let complete_pass = outcome == Outcome::Finished
        && within_window
        && matches!(attribution, Attribution::Attributed);

    let facts = RecordFacts {
        true_start: Timestamp::new(rec.t_start),
        last_resume: (rec.t_resumed != 0).then(|| Timestamp::new(rec.t_resumed)),
        resumed: rec.t_resumed != 0,
        duration_s: rec.duration,
        finish_time: finish.map(|(t, _)| Timestamp::new(t)),
        finish_exact: finish.map(|(_, exact)| exact),
        counters: rec.counters.clone(),
        errors_uncorrected: rec.counters.errors_uncorrected(),
        errors_including_corrected: rec.counters.errors_including_corrected(),
        resume_counts_until: Timestamp::new(counts_until),
        unknown_keys: rec.unknown_keys.clone(),
    };
    DeviceVerdict {
        record: Some(facts),
        attribution,
        complete_pass,
        ..bare(ctx, outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attribution::{Observation, StartSeen};
    use crate::model::UnattributedReason;
    use crate::replace::ReplaceInfo;
    use crate::state::parse_state_file;
    use crate::state::tests::{FSID, line};

    const T0: u64 = 1_790_000_000;
    const NOW: u64 = T0 + 10_000_000;
    const H72: u64 = 72 * 3_600;

    fn rec(
        devid: u64,
        t_start: u64,
        t_resumed: u64,
        duration: u64,
        canceled: u8,
        finished: u8,
    ) -> DeviceRecord {
        let text = format!(
            "scrub status:1\n{}",
            line(devid, t_start, t_resumed, duration, canceled, finished)
        );
        parse_state_file(&text, FSID).unwrap().remove(0)
    }

    /// Disk A seen before the scrub (no record) and again with the record (`t_start == T0`).
    fn good_ledger(devid: u64) -> LedgerView {
        let line = |t_start| Observation {
            devid,
            hw_identity: HwIdentity::Known("A".into()),
            dev_uuid: "u".into(),
            t_start,
            time: 1,
            boot_id: "b".into(),
        };
        LedgerView::Readable(vec![line(StartSeen::NoRecord), line(StartSeen::At(T0))])
    }

    fn judge_with(
        r: Option<&DeviceRecord>,
        liveness: Liveness,
        mtime: u64,
        ledger: &LedgerView,
        replace: &ReplaceStatus,
    ) -> DeviceVerdict {
        let ctx = DeviceContext {
            devid: 1,
            path: "/dev/x".into(),
            hw_identity: HwIdentity::Known("A".into()),
            dev_uuid: "u".into(),
            ledger,
            replace,
        };
        judge_outcome(&ctx, r, liveness, mtime, NOW)
    }

    fn judge(r: Option<&DeviceRecord>, liveness: Liveness, mtime: u64) -> DeviceVerdict {
        judge_with(
            r,
            liveness,
            mtime,
            &good_ledger(1),
            &ReplaceStatus::Known(None),
        )
    }

    fn outcome_of(r: &DeviceRecord, liveness: Liveness) -> Outcome {
        judge(Some(r), liveness, T0 + 99_999).outcome
    }

    // ---- outcome table -------------------------------------------------------------------------------------

    #[test]
    fn table_canceled_not_running_is_canceled() {
        assert_eq!(
            outcome_of(&rec(1, T0, 0, 5, 1, 0), Liveness::NotRunning),
            Outcome::Canceled
        );
    }

    #[test]
    fn table_canceled_also_sets_finished_and_canceled_wins() {
        // progs sets canceled=!!ret AND finished=1 together (scrub.c:969-974): the real shape of a cancel.
        assert_eq!(
            outcome_of(&rec(1, T0, 0, 5, 1, 1), Liveness::NotRunning),
            Outcome::Canceled
        );
    }

    #[test]
    fn table_finished_not_canceled_is_finished() {
        assert_eq!(
            outcome_of(&rec(1, T0, 0, 5, 0, 1), Liveness::NotRunning),
            Outcome::Finished
        );
    }

    #[test]
    fn table_both_zero_and_running_is_running() {
        assert_eq!(
            outcome_of(&rec(1, T0, 0, 5, 0, 0), Liveness::Running),
            Outcome::Running
        );
    }

    #[test]
    fn table_both_zero_and_not_running_is_interrupted() {
        assert_eq!(
            outcome_of(&rec(1, T0, 0, 5, 0, 0), Liveness::NotRunning),
            Outcome::Interrupted
        );
    }

    #[test]
    fn table_any_flag_with_running_is_running_and_withholds_stale_facts() {
        for (c, f) in [(0, 1), (1, 0), (1, 1)] {
            let v = judge(Some(&rec(1, T0, 0, 5, c, f)), Liveness::Running, T0 + 9);
            assert_eq!(v.outcome, Outcome::Running, "{c}{f}");
            assert!(
                v.record.is_none(),
                "stale record of the previous scrub must not be shown"
            );
            assert!(!v.complete_pass);
            assert_eq!(v.attribution, Attribution::NotApplicable);
        }
    }

    #[test]
    fn table_no_line_not_running_is_never_run() {
        let v = judge(None, Liveness::NotRunning, T0);
        assert_eq!(v.outcome, Outcome::NeverRun);
        assert!(v.record.is_none());
        assert!(!v.complete_pass);
    }

    #[test]
    fn no_line_but_kernel_running_is_running() {
        assert_eq!(judge(None, Liveness::Running, T0).outcome, Outcome::Running);
    }

    #[test]
    fn kernel_failure_is_unknown_even_with_a_clean_record() {
        for r in [None, Some(rec(1, T0, 0, 5, 0, 1))] {
            let v = judge(r.as_ref(), Liveness::Failed, T0 + 5);
            assert_eq!(
                v.outcome,
                Outcome::Unknown(UnknownReason::KernelProgressFailed)
            );
            assert!(v.record.is_none());
            assert!(!v.complete_pass);
        }
    }

    // ---- finish time -----------------------------------------------------------------------------------------

    #[test]
    fn never_resumed_finish_is_exact_start_plus_duration() {
        let v = judge(
            Some(&rec(1, T0, 0, 9_402, 0, 1)),
            Liveness::NotRunning,
            T0 + 77_777,
        );
        let f = v.record.unwrap();
        assert_eq!(f.finish_time, Some(Timestamp::new(T0 + 9_402)));
        assert_eq!(f.finish_exact, Some(true));
        assert!(!f.resumed);
        assert_eq!(f.last_resume, None);
    }

    #[test]
    fn resumed_finish_is_the_mtime_upper_bound() {
        let v = judge(
            Some(&rec(1, T0, T0 + 5_000, 700, 0, 1)),
            Liveness::NotRunning,
            T0 + 6_000,
        );
        let f = v.record.unwrap();
        assert_eq!(f.finish_time, Some(Timestamp::new(T0 + 6_000)));
        assert_eq!(f.finish_exact, Some(false));
        assert!(f.resumed);
        assert_eq!(f.last_resume, Some(Timestamp::new(T0 + 5_000)));
        assert_eq!(f.true_start, Timestamp::new(T0));
    }

    #[test]
    fn canceled_also_reports_a_finish() {
        let f = judge(Some(&rec(1, T0, 0, 40, 1, 1)), Liveness::NotRunning, T0 + 9)
            .record
            .unwrap();
        assert_eq!(f.finish_time, Some(Timestamp::new(T0 + 40)));
    }

    #[test]
    fn running_and_interrupted_have_no_finish() {
        for live in [Liveness::Running, Liveness::NotRunning] {
            let f = judge(Some(&rec(1, T0, 0, 40, 0, 0)), live, T0 + 9)
                .record
                .unwrap();
            assert_eq!((f.finish_time, f.finish_exact), (None, None));
        }
    }

    // ---- 72-hour rule ----------------------------------------------------------------------------------------

    #[test]
    fn resumed_finished_within_72h_is_complete() {
        let v = judge(
            Some(&rec(1, T0, T0 + 50_000, 1_000, 0, 1)),
            Liveness::NotRunning,
            T0 + 100_000,
        );
        assert!(v.complete_pass);
        assert_eq!(v.attribution, Attribution::Attributed);
    }

    #[test]
    fn resumed_exactly_72h_after_original_start_is_still_complete() {
        let v = judge(
            Some(&rec(1, T0, T0 + 50_000, 1_000, 0, 1)),
            Liveness::NotRunning,
            T0 + H72,
        );
        assert!(
            v.complete_pass,
            "finish - start == 72 h is within the window (<=)"
        );
    }

    #[test]
    fn resumed_one_second_past_72h_is_not_complete() {
        let v = judge(
            Some(&rec(1, T0, T0 + 50_000, 1_000, 0, 1)),
            Liveness::NotRunning,
            T0 + H72 + 1,
        );
        assert!(!v.complete_pass);
        assert_eq!(
            v.outcome,
            Outcome::Finished,
            "still Finished; just not one pass"
        );
    }

    #[test]
    fn resumed_three_times_is_judged_from_the_original_start() {
        // After three resumes progs still carries the first t_start and the latest t_resumed (scrub.c:822-825).
        let within = judge(
            Some(&rec(1, T0, T0 + 200_000, 90_000, 0, 1)),
            Liveness::NotRunning,
            T0 + 250_000,
        );
        assert!(within.complete_pass);
        let past = judge(
            Some(&rec(1, T0, T0 + 200_000, 90_000, 0, 1)),
            Liveness::NotRunning,
            T0 + 260_000,
        );
        assert!(!past.complete_pass);
    }

    #[test]
    fn never_resumed_long_scrub_is_complete_whatever_its_length() {
        let v = judge(
            Some(&rec(1, T0, 0, H72 + 5_000, 0, 1)),
            Liveness::NotRunning,
            T0 + 1,
        );
        assert!(
            v.complete_pass,
            "the 72 h rule applies only to resumed scrubs"
        );
    }

    #[test]
    fn only_finished_can_be_a_complete_pass() {
        for (c, f, live) in [
            (1, 1, Liveness::NotRunning),
            (1, 0, Liveness::NotRunning),
            (0, 0, Liveness::NotRunning),
            (0, 0, Liveness::Running),
        ] {
            assert!(
                !judge(Some(&rec(1, T0, 0, 5, c, f)), live, T0 + 9).complete_pass,
                "{c}{f}{live:?}"
            );
        }
    }

    #[test]
    fn resume_counts_until_is_original_start_plus_72h() {
        let f = judge(
            Some(&rec(1, T0, T0 + 5, 9, 0, 1)),
            Liveness::NotRunning,
            T0 + 100,
        )
        .record
        .unwrap();
        assert_eq!(f.resume_counts_until, Timestamp::new(T0 + H72));
    }

    #[test]
    fn errors_do_not_stop_a_complete_pass() {
        // rec() carries non-zero error counters (1..7); a pass with errors is still a pass.
        let v = judge(Some(&rec(1, T0, 0, 5, 0, 1)), Liveness::NotRunning, T0 + 9);
        assert!(v.complete_pass);
        let f = v.record.unwrap();
        assert_eq!(
            (f.errors_uncorrected, f.errors_including_corrected),
            (21, 28)
        );
        assert_eq!(f.counters.corrected_errors, 7);
    }

    // ---- attribution gates the pass --------------------------------------------------------------------------

    #[test]
    fn unattributed_record_is_never_a_complete_pass_but_reports_every_fact() {
        let v = judge_with(
            Some(&rec(1, T0, 0, 5, 0, 1)),
            Liveness::NotRunning,
            T0 + 9,
            &LedgerView::Readable(vec![]),
            &ReplaceStatus::Known(None),
        );
        assert_eq!(v.outcome, Outcome::Finished);
        assert!(!v.complete_pass);
        assert!(v.record.is_some());
        match v.attribution {
            Attribution::Unattributed(r) => {
                assert_eq!(r.primary(), UnattributedReason::NoObservationBeforeScrub);
            }
            other => panic!("expected Unattributed, got {other:?}"),
        }
    }

    #[test]
    fn replace_after_scrub_refuses_the_pass_with_a_perfect_ledger() {
        let replace = ReplaceStatus::Known(Some(ReplaceInfo {
            src_devid: 1,
            replace_state: 2,
            time_started: T0 + 100,
            time_stopped: T0 + 200,
        }));
        let v = judge_with(
            Some(&rec(1, T0, 0, 5, 0, 1)),
            Liveness::NotRunning,
            T0 + 9,
            &good_ledger(1),
            &replace,
        );
        assert!(!v.complete_pass);
        assert!(
            matches!(v.attribution, Attribution::Unattributed(ref r) if r.primary() == UnattributedReason::ReplacedAfterScrub)
        );
    }

    #[test]
    fn attribution_is_computed_from_the_original_start_not_the_resume() {
        // The ledger saw the record under the RESUME time, not the original start: it must NOT vouch.
        let line = |t_start| Observation {
            devid: 1,
            hw_identity: HwIdentity::Known("A".into()),
            dev_uuid: "u".into(),
            t_start,
            time: 0,
            boot_id: "b".into(),
        };
        let ledger = LedgerView::Readable(vec![
            line(StartSeen::NoRecord),
            line(StartSeen::At(T0 + 50)),
        ]);
        let v = judge_with(
            Some(&rec(1, T0, T0 + 50, 5, 0, 1)),
            Liveness::NotRunning,
            T0 + 90,
            &ledger,
            &ReplaceStatus::Known(None),
        );
        assert!(!v.complete_pass);
    }

    // ---- impossible times ------------------------------------------------------------------------------------

    fn unknown_time(r: &DeviceRecord, mtime: u64) -> bool {
        let v = judge(Some(r), Liveness::NotRunning, mtime);
        let unknown = v.outcome == Outcome::Unknown(UnknownReason::ImpossibleTime);
        if unknown {
            assert!(
                v.record.is_none() && !v.complete_pass,
                "Unknown carries no facts and no pass"
            );
        }
        unknown
    }

    #[test]
    fn resume_before_start_is_impossible() {
        assert!(unknown_time(&rec(1, T0, T0 - 1, 5, 0, 1), T0 + 50));
        assert!(
            !unknown_time(&rec(1, T0, T0, 5, 0, 1), T0 + 50),
            "equal is fine"
        );
    }

    #[test]
    fn mtime_bound_earlier_than_the_latest_resume_is_impossible() {
        // Resumed at T0+5000, but the file's mtime says T0+4000: the "upper bound" is below the resume.
        assert!(unknown_time(&rec(1, T0, T0 + 5_000, 5, 0, 1), T0 + 4_999));
        assert!(!unknown_time(&rec(1, T0, T0 + 5_000, 5, 0, 1), T0 + 5_000));
    }

    #[test]
    fn unknown_state_file_keys_are_carried_to_the_device_json() {
        let l = line(1, T0, 0, 9, 0, 1).replace("|finished:1", "|new_key:3|finished:1");
        let text = format!("scrub status:1\n{l}");
        let r = parse_state_file(&text, FSID).unwrap().remove(0);
        let j = serde_json::to_value(judge(Some(&r), Liveness::NotRunning, T0 + 100)).unwrap();
        assert_eq!(j["unknown_keys"], serde_json::json!(["new_key"]));
        let plain = serde_json::to_value(judge(
            Some(&rec(1, T0, 0, 9, 0, 1)),
            Liveness::NotRunning,
            T0 + 100,
        ))
        .unwrap();
        assert!(
            plain.get("unknown_keys").is_none(),
            "omitted when there are none"
        );
    }

    #[test]
    fn finish_before_start_is_impossible() {
        // Resumed scrub whose file mtime precedes the original start.
        assert!(unknown_time(&rec(1, T0, T0 + 5, 5, 0, 1), T0 - 1));
        assert!(!unknown_time(&rec(1, T0, T0 + 5, 5, 0, 1), T0 + 5));
    }

    #[test]
    fn start_in_the_future_beyond_slack_is_impossible() {
        let edge = NOW + CLOCK_SLACK_S;
        assert!(!unknown_time(&rec(1, edge, 0, 0, 0, 0), edge));
        assert!(unknown_time(&rec(1, edge + 1, 0, 0, 0, 0), edge + 1));
    }

    #[test]
    fn resume_in_the_future_beyond_slack_is_impossible() {
        let edge = NOW + CLOCK_SLACK_S;
        assert!(!unknown_time(&rec(1, T0, edge, 5, 0, 1), edge));
        assert!(unknown_time(&rec(1, T0, edge + 1, 5, 0, 1), edge + 1));
    }

    #[test]
    fn finish_in_the_future_beyond_slack_is_impossible() {
        let edge = NOW + CLOCK_SLACK_S;
        // never resumed: t_start + duration past the horizon
        assert!(!unknown_time(&rec(1, edge - 10, 0, 10, 0, 1), T0));
        assert!(unknown_time(&rec(1, edge - 10, 0, 11, 0, 1), T0));
        // resumed: mtime past the horizon
        assert!(unknown_time(&rec(1, T0, T0 + 5, 5, 0, 1), edge + 1));
    }

    #[test]
    fn duration_overflow_is_impossible_not_wrapped() {
        assert!(unknown_time(&rec(1, T0, 0, u64::MAX, 0, 1), T0));
    }

    #[test]
    fn interrupted_scrub_is_not_judged_by_a_finish_it_does_not_have() {
        // mtime before start is irrelevant when nothing finished; times still validated against start/resume only.
        let v = judge(
            Some(&rec(1, T0, T0 + 5, 5, 0, 0)),
            Liveness::NotRunning,
            T0 - 1,
        );
        assert_eq!(v.outcome, Outcome::Interrupted);
    }

    // ---- serialisation of a whole device verdict -------------------------------------------------------------

    #[test]
    fn device_json_has_the_spec_fields() {
        let v = judge(
            Some(&rec(1, T0, T0 + 5, 9, 0, 1)),
            Liveness::NotRunning,
            T0 + 100,
        );
        let j = serde_json::to_value(&v).unwrap();
        for key in [
            "devid",
            "path",
            "outcome",
            "true_start",
            "last_resume",
            "resumed",
            "duration_s",
            "finish_time",
            "finish_exact",
            "counters",
            "errors_uncorrected",
            "errors_including_corrected",
            "hw_identity",
            "dev_uuid",
            "attribution",
            "complete_pass",
            "resume_counts_until",
        ] {
            assert!(j.get(key).is_some(), "missing {key} in {j}");
        }
        assert_eq!(j["outcome"], "Finished");
        assert_eq!(j["attribution"], "Attributed");
        assert_eq!(j["true_start"]["unix"], T0);
        assert!(
            j["counters"].get("unverified_errors").is_none(),
            "unverified_errors is absent, never 0"
        );
        assert_eq!(j["counters"].as_object().unwrap().len(), 13);
    }

    #[test]
    fn never_resumed_json_has_null_last_resume() {
        let j = serde_json::to_value(judge(
            Some(&rec(1, T0, 0, 9, 0, 1)),
            Liveness::NotRunning,
            T0 + 100,
        ))
        .unwrap();
        assert!(j["last_resume"].is_null());
        assert_eq!(j["resumed"], false);
    }

    #[test]
    fn unattributed_json_lists_reasons() {
        let v = judge_with(
            Some(&rec(1, T0, 0, 5, 0, 1)),
            Liveness::NotRunning,
            T0 + 9,
            &LedgerView::Unreadable,
            &ReplaceStatus::Known(None),
        );
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["attribution"], "Unattributed");
        assert_eq!(
            j["attribution_reasons"],
            serde_json::json!(["ledger_unreadable"])
        );
        assert_eq!(j["complete_pass"], false);
    }
}
