//! The review's plan in the popover: what the newest plan says, whether it can still be
//! applied, and its approval, which shows every fix it runs before the user applies it.
//!
//! Approving works as a fix's confirmation does: [`plan_preview`] checks the plan against the
//! current reports and plans each fix (`vigil_core::plan_apply`), keeps that plan under a
//! number, and the popover's Apply sends the number back to `fix`, which runs exactly it. The
//! user can untick items; each change asks for the preview again.

use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::Serialize;
use tauri::AppHandle;
use tauri::State;
use vigil_core::Batch;
use vigil_core::Decision;
use vigil_core::FindingKey;
use vigil_core::FixKind;
use vigil_core::Latest;
use vigil_core::ParseFindingKeyError;
use vigil_core::Severity;
use vigil_core::error_chain;
use vigil_core::latest_plan;
use vigil_core::plan_apply;
use vigil_core::target_label;

use crate::runner;
use crate::runner::Previewed;
use crate::runner::Runner;

/// The newest plan not yet applied, as the popover lists it.
#[derive(Debug, Serialize)]
pub(crate) struct PlanView {
    /// When the review started.
    reviewed: Timestamp,
    /// The agent that wrote it.
    agent: &'static str,
    /// The agent's one line on it.
    summary: String,
    /// Whether a target was swept since, so it cannot be applied; the user reviews again.
    stale: bool,
    /// How many items it fixes, dismisses and leaves.
    fix: usize,
    dismiss: usize,
    leave: usize,
    /// Its items, to fix first, then to dismiss, then left for the user.
    items: Vec<PlanItemView>,
}

/// One item of a [`PlanView`].
#[derive(Debug, Serialize)]
struct PlanItemView {
    key: FindingKey,
    name: String,
    /// Its target, as `target_label` shows it.
    target: String,
    severity: Severity,
    known_exploited: bool,
    decision: Decision,
    /// Why, in the review agent's words: shown as text, never acted on.
    reason: String,
    /// One line: what its fix does.
    fix: String,
    fix_kind: FixKind,
}

/// The newest plan not yet applied, checked against `targets`, the newest reports; `None`
/// when there is none, or it cannot be read (the review shows why when it is run again).
pub(crate) fn view(runner: &Runner, targets: &[Latest]) -> Option<PlanView> {
    let saved = latest_plan(runner.data_dir()).ok()??;
    if saved.applied().is_some() {
        return None;
    }
    let plan = saved.plan();
    let stale = plan.targets.iter().any(|t| {
        targets
            .iter()
            .find(|l| l.target == t.target)
            .is_none_or(|l| l.swept != Some(t.swept))
    });
    let mut items = Vec::new();
    for decision in [Decision::Fix, Decision::Dismiss, Decision::Leave] {
        items.extend(plan.with(decision).map(|item| PlanItemView {
            key: item.key,
            name: item.name.clone(),
            target: target_label(&item.target).to_owned(),
            severity: item.severity,
            known_exploited: item.known_exploited,
            decision: item.decision,
            reason: item.reason.clone(),
            fix: item.fix.clone(),
            fix_kind: item.fix_kind,
        }));
    }
    Some(PlanView {
        reviewed: plan.reviewed,
        agent: plan.agent.name(),
        summary: plan.summary.clone(),
        stale,
        fix: plan.with(Decision::Fix).count(),
        dismiss: plan.with(Decision::Dismiss).count(),
        leave: plan.with(Decision::Leave).count(),
        items,
    })
}

/// What the plan's approval shows: every dismissal and every fix run it would carry out.
#[derive(Debug, Serialize)]
pub(crate) struct ApplyPreview {
    /// The number `fix` takes to run exactly this plan.
    preview: u64,
    /// The confirming button's label: "Apply: fix 3, dismiss 1".
    confirm: String,
    dismissals: Vec<DismissalView>,
    runs: Vec<RunView>,
}

#[derive(Debug, Serialize)]
struct DismissalView {
    key: FindingKey,
    name: String,
    target: String,
    reason: String,
}

/// One fix run of the approval: where, with which agent, and each fix in order.
#[derive(Debug, Serialize)]
struct RunView {
    /// Where it runs: "this Mac", the repository, or the server and its ssh command.
    destination: String,
    agent: String,
    items: Vec<RunItemView>,
    /// What to read before confirming, one sentence each.
    notes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct RunItemView {
    key: FindingKey,
    name: String,
    summary: String,
    steps: Vec<String>,
    commands: Vec<String>,
}

/// Checks the newest plan, without the items in `skip`, as `vigil apply` does before it asks,
/// and keeps it for `fix` to run.
#[tauri::command(async)]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Tauri hands command arguments over by value"
)]
pub(crate) fn plan_preview(
    runner: State<'_, Runner>,
    skip: Vec<String>,
) -> Result<ApplyPreview, String> {
    let skip = skip
        .iter()
        .map(|k| k.parse())
        .collect::<Result<BTreeSet<FindingKey>, ParseFindingKeyError>>()
        .map_err(|e| e.to_string())?;
    let config = runner.config()?;
    let saved = latest_plan(runner.data_dir())
        .map_err(|e| error_chain(&e))?
        .ok_or("there is no plan; review first")?;
    let plan =
        plan_apply(runner.data_dir(), &config, &saved, &skip).map_err(|e| error_chain(&e))?;
    let runs = plan
        .batches()
        .iter()
        .map(|batch| match batch {
            Batch::All(all) => RunView {
                destination: all.destination().to_owned(),
                agent: all.agent_and_model(),
                items: all
                    .items()
                    .iter()
                    .map(|item| RunItemView {
                        key: item.key(),
                        name: item.name().to_owned(),
                        summary: item.fix().summary.clone(),
                        steps: item.fix().steps.clone(),
                        commands: item.fix().commands.clone(),
                    })
                    .collect(),
                notes: all.notes(),
            },
            Batch::One(one) => RunView {
                destination: one.destination().to_owned(),
                agent: one.agent_and_model(),
                items: vec![RunItemView {
                    key: one.key(),
                    name: one.title().to_owned(),
                    summary: one.fix().summary.clone(),
                    steps: one.fix().steps.clone(),
                    commands: one.fix().commands.clone(),
                }],
                notes: one.notes(),
            },
        })
        .collect();
    let dismissals = plan
        .dismissals()
        .iter()
        .map(|item| DismissalView {
            key: item.key,
            name: item.name.clone(),
            target: target_label(&item.target).to_owned(),
            reason: item.reason.clone(),
        })
        .collect();
    let mut shown = ApplyPreview {
        preview: 0,
        confirm: confirm_label(plan.fixes(), plan.dismissals().len()),
        dismissals,
        runs,
    };
    shown.preview = runner.keep_preview(Previewed::Apply(plan));
    Ok(shown)
}

/// "Apply: fix 3, dismiss 1", leaving out what is none.
fn confirm_label(fixes: usize, dismissals: usize) -> String {
    match (fixes, dismissals) {
        (0, d) => format!("Apply: dismiss {d}"),
        (f, 0) => format!("Apply: fix {f}"),
        (f, d) => format!("Apply: fix {f}, dismiss {d}"),
    }
}

/// Starts a review of what is open (see [`runner::start_review`]).
#[tauri::command(async)]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Tauri hands command arguments over by value"
)]
pub(crate) fn review_now(app: AppHandle) -> Result<(), String> {
    runner::start_review(&app).map_err(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_approval_names_what_it_does() {
        assert_eq!(confirm_label(3, 1), "Apply: fix 3, dismiss 1");
        assert_eq!(confirm_label(2, 0), "Apply: fix 2");
        assert_eq!(confirm_label(0, 4), "Apply: dismiss 4");
    }
}
