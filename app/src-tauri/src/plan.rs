//! The review's plan in the popover: what the newest plan says, whether it can still be
//! applied, and its approval, which shows every fix it runs before the user applies it.
//!
//! Approving works as a fix's confirmation does: [`plan_preview`] checks the plan against the
//! current reports and plans each fix (`vigil_core::plan_apply`), keeps that plan under a
//! number, and the popover's Apply sends the number back to `fix`, which runs exactly it. The
//! user can untick items; each change asks for the preview again.

#![expect(
    clippy::needless_pass_by_value,
    reason = "Tauri hands command arguments over by value"
)]

use std::collections::BTreeSet;

use serde::Serialize;
use tauri::AppHandle;
use tauri::State;
use vigil_core::ApplyView;
use vigil_core::FindingKey;
use vigil_core::Latest;
use vigil_core::PlanView;
use vigil_core::error_chain;
use vigil_core::latest_plan;
use vigil_core::pending_plan;
use vigil_core::plan_apply;

use crate::runner;
use crate::runner::Previewed;
use crate::runner::Runner;

/// The newest plan not yet applied, checked against `targets`, the newest reports.
pub(crate) fn view(runner: &Runner, targets: &[Latest]) -> Option<PlanView> {
    pending_plan(runner.data_dir(), targets)
}

/// What the plan's approval shows: every dismissal and every fix run it would carry out.
#[derive(Debug, Serialize)]
pub(crate) struct ApplyPreview {
    /// The number `fix` takes to run exactly this plan.
    preview: u64,
    #[serde(flatten)]
    view: ApplyView,
}

/// Checks the newest plan, without the items in `skip`, as `vigil apply` does before it asks,
/// and keeps it for `fix` to run.
#[tauri::command(async)]
pub(crate) fn plan_preview(
    runner: State<'_, Runner>,
    skip: BTreeSet<FindingKey>,
) -> Result<ApplyPreview, String> {
    let config = runner.config()?;
    let saved = latest_plan(runner.data_dir())
        .map_err(|e| error_chain(&e))?
        .ok_or("there is no plan; review first")?;
    let plan =
        plan_apply(runner.data_dir(), &config, &saved, &skip).map_err(|e| error_chain(&e))?;
    let view = ApplyView::of(&plan);
    Ok(ApplyPreview {
        preview: runner.keep_preview(Previewed::Apply(plan)),
        view,
    })
}

/// Starts a review of what is open (see [`runner::start_review`]).
#[tauri::command(async)]
pub(crate) fn review_now(app: AppHandle) -> Result<(), String> {
    runner::start_review(&app).map_err(ToString::to_string)
}
