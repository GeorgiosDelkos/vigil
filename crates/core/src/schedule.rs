//! When a scheduled sweep is due, and what its notifications say: the app's and the CLI's
//! scheduled sweeps share them.

use std::collections::BTreeMap;

use jiff::Timestamp;

use crate::apply::SavedPlan;
use crate::apply::worth_notifying;
use crate::config::Schedule;
use crate::review::Decision;
use crate::review::Plan;

/// How many alert lines a notification lists before "and N more". Arbitrary: what fits in a
/// macOS notification without being cut.
const ALERT_LINES: usize = 3;

/// The targets a scheduled sweep takes at `now`: [`Schedule::due_targets`], with each target
/// dated by its own last sweep, on disk (`on_disk`, [`last_swept`](crate::last_swept)) or
/// started by the caller but not on disk yet (`started`), whichever is later, in sweep order.
/// A target swept on its own (`vigil sweep --target`, the sweep after an applied plan) moves
/// only its own next sweep.
pub fn due_targets(
    schedule: &Schedule,
    on_disk: Vec<(String, Option<Timestamp>)>,
    started: &BTreeMap<String, Timestamp>,
    now: Timestamp,
) -> Vec<String> {
    let last: Vec<_> = on_disk
        .into_iter()
        .map(|(target, swept)| {
            let last = swept.max(started.get(&target).copied());
            (target, last)
        })
        .collect();
    schedule.due_targets(&last, now)
}

/// The title and body of the notification for `alerts`, the new critical or high findings a
/// sweep found ([`alerts`](crate::alerts)), or `None` when there are none.
pub fn alert_notification(alerts: &[String]) -> Option<(String, String)> {
    let title = match alerts.len() {
        0 => return None,
        1 => "1 new critical or high finding".to_owned(),
        n => format!("{n} new critical or high findings"),
    };
    let mut body = alerts[..alerts.len().min(ALERT_LINES)].join("\n");
    if alerts.len() > ALERT_LINES {
        body.push_str(&format!("\nand {} more", alerts.len() - ALERT_LINES));
    }
    Some((title, body))
}

/// The title and body of the notification for `plan`, which a review just wrote after
/// `previous`; `None` when it is not news ([`worth_notifying`]): nothing to fix or dismiss, or
/// the same fixes and dismissals as the plan still waiting.
pub fn plan_notification(previous: Option<&SavedPlan>, plan: &Plan) -> Option<(String, String)> {
    if !worth_notifying(previous, plan) {
        return None;
    }
    let fix = plan.with(Decision::Fix).count();
    let dismiss = plan.with(Decision::Dismiss).count();
    Some((
        format!("A plan is ready: fix {fix}, dismiss {dismiss}"),
        plan.summary.clone(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DataDir;
    use crate::latest_plan;

    #[test]
    fn a_plan_is_notified_once_while_it_waits() {
        let plan = |decision: &str| {
            serde_json::json!({
                "reviewed": "2026-12-15T10:00:00Z",
                "agent": "claude",
                "model": null,
                "summary": "fix sqlite",
                "targets": [],
                "items": [{
                    "key": "00000000000000c1",
                    "findings": ["00000000000000c1"],
                    "target": "mac",
                    "name": "sqlite 3.45",
                    "severity": "high",
                    "known_exploited": false,
                    "fix": "upgrade",
                    "fix_kind": "run",
                    "decision": decision,
                    "reason": "r",
                }],
            })
        };
        let new: Plan = serde_json::from_value(plan("fix")).unwrap();
        assert_eq!(
            plan_notification(None, &new),
            Some((
                "A plan is ready: fix 1, dismiss 0".to_owned(),
                "fix sqlite".to_owned()
            ))
        );
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let dir = tmp.path().join("reviews/20261215T100000Z");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("plan.json"), plan("fix").to_string()).unwrap();
        let waiting = latest_plan(&data_dir).unwrap().unwrap();
        assert_eq!(
            plan_notification(Some(&waiting), &new),
            None,
            "the same plan"
        );
        std::fs::write(dir.join("plan.json"), plan("dismiss").to_string()).unwrap();
        let other = latest_plan(&data_dir).unwrap().unwrap();
        assert!(
            plan_notification(Some(&other), &new).is_some(),
            "a new decision"
        );
    }

    #[test]
    fn each_target_is_due_by_its_own_last_sweep() {
        let at = |s: &str| s.parse::<Timestamp>().unwrap();
        let every = Schedule::EveryHours(6.try_into().unwrap());
        let on_disk = vec![
            ("mac".to_owned(), Some(at("2026-12-15T11:00:00Z"))),
            ("github:o/r".to_owned(), Some(at("2026-12-15T05:00:00Z"))),
            ("server:web".to_owned(), None),
            ("server:db".to_owned(), Some(at("2026-12-15T05:00:00Z"))),
        ];
        // The caller started a sweep of the database server that wrote no folder for it yet.
        let started = BTreeMap::from([
            ("server:db".to_owned(), at("2026-12-15T10:00:00Z")),
            ("mac".to_owned(), at("2026-12-15T01:00:00Z")),
        ]);
        let now = at("2026-12-15T12:00:00Z");
        assert_eq!(
            due_targets(&every, on_disk.clone(), &started, now),
            ["github:o/r", "server:web"],
            "the database server, started 2 hours ago by the caller, waits"
        );
        // Half an interval after their last sweeps, the Mac and the database server go with
        // the others.
        assert_eq!(
            due_targets(
                &every,
                on_disk.clone(),
                &started,
                at("2026-12-15T14:00:00Z")
            ),
            ["mac", "github:o/r", "server:web", "server:db"]
        );
        assert_eq!(
            due_targets(&Schedule::Manual, on_disk, &started, now),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_notification_names_up_to_three_alerts() {
        assert_eq!(alert_notification(&[]), None);
        let one = vec!["mac: CVE-1".to_owned()];
        assert_eq!(
            alert_notification(&one),
            Some((
                "1 new critical or high finding".to_owned(),
                "mac: CVE-1".to_owned()
            ))
        );
        let five: Vec<String> = (1..=5).map(|n| format!("mac: CVE-{n}")).collect();
        let (title, body) = alert_notification(&five).unwrap();
        assert_eq!(title, "5 new critical or high findings");
        assert_eq!(body, "mac: CVE-1\nmac: CVE-2\nmac: CVE-3\nand 2 more");
        let (_, body) = alert_notification(&five[..3]).unwrap();
        assert!(!body.contains("more"), "{body}");
    }
}
