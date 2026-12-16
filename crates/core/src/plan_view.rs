//! What the app and the CLI show of a review's plan and of the fixes a confirmation runs: the
//! newest plan while it is not applied, and every fix run with where it runs, its agent and its
//! exact commands. Worked out once here, so the popover, the CLI's text and its JSON agree.

use jiff::Timestamp;
use serde::Serialize;

use crate::FindingKey;
use crate::apply::ApplyPlan;
use crate::apply::Batch;
use crate::apply::latest_plan;
use crate::findings::Severity;
use crate::fix::FixAllPlan;
use crate::fix::FixPlan;
use crate::lifecycle::FixKind;
use crate::lifecycle::Latest;
use crate::paths::DataDir;
use crate::popover::target_label;
use crate::review::Decision;
use crate::review::Plan;
use crate::review::PlanItem;

/// The newest plan not yet applied.
#[derive(Debug, Serialize)]
pub struct PlanView {
    /// When the review started.
    pub reviewed: Timestamp,
    /// The agent that wrote it.
    pub agent: &'static str,
    /// The agent's one line on it.
    pub summary: String,
    /// Whether a target was swept since, so it cannot be applied; the user reviews again.
    pub stale: bool,
    /// How many items it fixes.
    pub fix: usize,
    /// How many items it dismisses.
    pub dismiss: usize,
    /// How many items it leaves for the user.
    pub leave: usize,
    /// Its items, to fix first, then to dismiss, then left for the user.
    pub items: Vec<PlanItemView>,
}

/// One item of a [`PlanView`].
#[derive(Debug, Serialize)]
pub struct PlanItemView {
    /// The item's key.
    pub key: FindingKey,
    /// What it is about.
    pub name: String,
    /// Its target, as [`target_label`] shows it.
    pub target: String,
    /// Its worst severity.
    pub severity: Severity,
    /// Whether a finding of it is exploited in the wild.
    pub known_exploited: bool,
    /// What the plan does with it.
    pub decision: Decision,
    /// Why, in the review agent's words: shown as text, never acted on.
    pub reason: String,
    /// One line: what its fix does.
    pub fix: String,
    /// Whether its fix runs, is manual, or waits for a release.
    pub fix_kind: FixKind,
}

/// The newest plan not yet applied, checked against `targets`, the newest reports; `None`
/// when there is none, or it cannot be read (the review shows why when it is run again).
pub fn pending_plan(data_dir: &DataDir, targets: &[Latest]) -> Option<PlanView> {
    let saved = latest_plan(data_dir).ok()??;
    if saved.applied().is_some() {
        return None;
    }
    Some(plan_view(saved.plan(), targets))
}

fn plan_view(plan: &Plan, targets: &[Latest]) -> PlanView {
    let stale = plan.targets.iter().any(|t| {
        targets
            .iter()
            .find(|l| l.target == t.target)
            .is_none_or(|l| l.swept != Some(t.swept))
    });
    let mut items = Vec::new();
    for decision in [Decision::Fix, Decision::Dismiss, Decision::Leave] {
        items.extend(plan.with(decision).map(item_view));
    }
    PlanView {
        reviewed: plan.reviewed,
        agent: plan.agent.name(),
        summary: plan.summary.clone(),
        stale,
        fix: plan.with(Decision::Fix).count(),
        dismiss: plan.with(Decision::Dismiss).count(),
        leave: plan.with(Decision::Leave).count(),
        items,
    }
}

fn item_view(item: &PlanItem) -> PlanItemView {
    PlanItemView {
        key: item.key,
        name: item.name.clone(),
        target: target_label(&item.target).to_owned(),
        severity: item.severity,
        known_exploited: item.known_exploited,
        decision: item.decision,
        reason: item.reason.clone(),
        fix: item.fix.clone(),
        fix_kind: item.fix_kind,
    }
}

/// What approving a plan carries out: every dismissal and every fix run.
#[derive(Debug, Serialize)]
pub struct ApplyView {
    /// The confirming button's label: "Apply: fix 3, dismiss 1".
    pub confirm: String,
    /// The items it dismisses.
    pub dismissals: Vec<DismissalView>,
    /// The fix runs, in order.
    pub runs: Vec<RunView>,
}

impl ApplyView {
    /// The view of `plan`.
    pub fn of(plan: &ApplyPlan) -> Self {
        Self {
            confirm: confirm_label(plan.fixes(), plan.dismissals().len()),
            dismissals: plan
                .dismissals()
                .iter()
                .map(|item| DismissalView {
                    key: item.key,
                    name: item.name.clone(),
                    target: target_label(&item.target).to_owned(),
                    reason: item.reason.clone(),
                })
                .collect(),
            runs: plan
                .batches()
                .iter()
                .map(|batch| match batch {
                    Batch::All(all) => RunView::of_all(all),
                    Batch::One(one) => RunView::of_one(one),
                })
                .collect(),
        }
    }
}

/// One dismissal of an [`ApplyView`].
#[derive(Debug, Serialize)]
pub struct DismissalView {
    /// The item's key.
    pub key: FindingKey,
    /// What it is about.
    pub name: String,
    /// Its target, as [`target_label`] shows it.
    pub target: String,
    /// Why, in the review agent's words.
    pub reason: String,
}

/// One fix run: where it runs, with which agent, and each fix in order.
#[derive(Debug, Serialize)]
pub struct RunView {
    /// Where it runs: "this Mac", the repository, or the server and its ssh command.
    pub destination: String,
    /// The agent and its model.
    pub agent: String,
    /// Each fix it runs.
    pub items: Vec<RunItemView>,
    /// What to read before confirming, one sentence each.
    pub notes: Vec<String>,
}

impl RunView {
    /// The run of one fix.
    pub fn of_one(plan: &FixPlan) -> Self {
        Self {
            destination: plan.destination().to_owned(),
            agent: plan.agent_and_model(),
            items: vec![RunItemView {
                key: plan.key(),
                name: plan.title().to_owned(),
                summary: plan.fix().summary.clone(),
                steps: plan.fix().steps.clone(),
                commands: plan.fix().commands.clone(),
            }],
            notes: plan.notes(),
        }
    }

    /// The run of a Fix all.
    pub fn of_all(plan: &FixAllPlan) -> Self {
        Self {
            destination: plan.destination().to_owned(),
            agent: plan.agent_and_model(),
            items: plan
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
            notes: plan.notes(),
        }
    }
}

/// One fix of a [`RunView`].
#[derive(Debug, Serialize)]
pub struct RunItemView {
    /// The item's key.
    pub key: FindingKey,
    /// What it is about.
    pub name: String,
    /// What the fix does.
    pub summary: String,
    /// Its steps, in order.
    pub steps: Vec<String>,
    /// The exact commands it runs.
    pub commands: Vec<String>,
}

/// "Apply: fix 3, dismiss 1", leaving out what is none.
fn confirm_label(fixes: usize, dismissals: usize) -> String {
    match (fixes, dismissals) {
        (0, d) => format!("Apply: dismiss {d}"),
        (f, 0) => format!("Apply: fix {f}"),
        (f, d) => format!("Apply: fix {f}, dismiss {d}"),
    }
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
