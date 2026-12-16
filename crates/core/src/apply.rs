//! Applying a review's plan (see `review`): the user approves it once, and Vigil dismisses
//! what it dismisses and runs the fixes it fixes, target by target.
//!
//! What the user approves is what runs, as for a fix: [`plan_apply`] checks the plan against
//! the current reports and plans every fix as Fix and Fix all plan them, so the approval shows
//! each fix's destination, agent and exact commands; [`run_apply`] runs those plans, whose own
//! checks under the sweeps lock refuse a fix a sweep or dismissal changed meanwhile.
//!
//! - A plan made before a target's newest sweep is refused whole: its decisions were made on
//!   another report, and the user should look at a new review.
//! - The user can leave items out (`skip`); left-out and `leave` items are not touched.
//! - On this Mac and servers, the fixes of one target run as one Fix all of only those items
//!   ([`fix::plan_fix_some`]); in a repository each runs on its own, as its own pull request,
//!   since Fix all is not for repositories.
//! - Dismissals come first, then the fixes. Each finding of a dismissed item is dismissed, with
//!   the review's reason. A fix run that fails does not stop the next target's.
//! - A plan is applied once: `applied.json` in its review folder is written before anything
//!   changes, and records what each run came to when it ends.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::path::PathBuf;

use jiff::Timestamp;
use serde::Deserialize;
use serde::Serialize;

use crate::cancel::Cancel;
use crate::config::Config;
use crate::fix;
use crate::fix::Confirmed;
use crate::fix::FixAllPlan;
use crate::fix::FixError;
use crate::fix::FixPlan;
use crate::fix::FixProgress;
use crate::fix::FixRecord;
use crate::fix::FixRun;
use crate::fix::Outcome;
use crate::lifecycle;
use crate::lifecycle::FindingKey;
use crate::lifecycle::StateError;
use crate::paths;
use crate::paths::DataDir;
use crate::paths::WriteError;
use crate::popover::target_label;
use crate::review;
use crate::review::Decision;
use crate::review::Plan;
use crate::review::PlanItem;
use crate::review::ReviewError;
use crate::sweep;
use crate::text;
use crate::text::error_chain;
use crate::text::plain;

/// The file in a review folder that says the plan was applied.
const APPLIED: &str = "applied.json";

/// The most bytes of `plan.json` and `applied.json` read: Vigil wrote them, and a plan of a
/// few hundred items is well under this.
const FILE_LIMIT: u64 = 8 << 20;

/// The newest review's plan, as saved.
#[derive(Debug)]
pub struct SavedPlan {
    plan: Plan,
    applied: Option<Applied>,
    /// Its review folder.
    dir: PathBuf,
}

impl SavedPlan {
    /// Its review folder.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// The plan.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// What applying it came to, once it was applied or started to be.
    pub fn applied(&self) -> Option<&Applied> {
        self.applied.as_ref()
    }
}

/// What applying a plan did, as `applied.json` keeps it.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Applied {
    /// When the user approved it and applying started.
    pub started: Timestamp,
    /// When it ended; `None` while it runs, or when it was stopped before it could say.
    pub finished: Option<Timestamp>,
    /// The items the user left out.
    pub skipped: Vec<FindingKey>,
    /// The findings dismissed.
    pub dismissed: Vec<FindingKey>,
    /// Each fix run, in order.
    pub runs: Vec<AppliedRun>,
}

/// One fix run of an applied plan.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppliedRun {
    /// Its target.
    pub target: String,
    /// The items it fixed, by their lead's key.
    pub keys: Vec<FindingKey>,
    /// How it ended: as `fix_all_outcome` sums up a Fix all, or one fix's outcome; `None` when
    /// it could not run.
    pub outcome: Option<Outcome>,
    /// One line: "2 of 3 fixed: ...", the fix's summary, or why it could not run.
    pub summary: String,
    /// With no `outcome`: whether it is known the agent never started (a check refused the
    /// run, [`FixError::nothing_ran`]); otherwise it may have run before the error.
    #[serde(default)]
    pub never_started: bool,
}

impl Applied {
    /// The targets to sweep again once the user has read the results, to confirm the fixes:
    /// each, once, in the order they ran, whose fix ran on this Mac or a server and may have
    /// changed it in place: `fixed`, `partial` or `unknown`, or an error that may have come after
    /// the agent ran (`state/fixes.jsonl` not written, say). Not a repository, whose fixes open
    /// pull requests and leave its default branch as it was until one is merged (the schedule
    /// sweeps it then); not a run that reported `failed`, which changed nothing, or one known
    /// never to have started ([`AppliedRun::never_started`]).
    pub fn to_sweep_again(&self) -> Vec<String> {
        let mut targets: Vec<String> = Vec::new();
        for run in &self.runs {
            let changed = match run.outcome {
                Some(outcome) => outcome != Outcome::Failed,
                None => !run.never_started,
            };
            if changed && !run.target.starts_with("github:") && !targets.contains(&run.target) {
                targets.push(run.target.clone());
            }
        }
        targets
    }
}

/// Whether `plan`, which a review just wrote, is worth a notification: it has something to fix
/// or dismiss, and `previous`, the plan before it, is not one still waiting with exactly the
/// same fixes and dismissals. A review that kept every decision writes the same plan again
/// after each scheduled sweep; the user was told of it once. Reasons and summaries are not
/// compared: the agent words them anew each time. Nor are an item's findings, so a new advisory
/// joining an item already planned does not notify again; the sweep that found it raised its
/// own notification when it was critical or high.
pub fn worth_notifying(previous: Option<&SavedPlan>, plan: &Plan) -> bool {
    let proposed = |plan: &Plan| -> BTreeMap<FindingKey, Decision> {
        plan.items
            .iter()
            .filter(|i| i.decision != Decision::Leave)
            .map(|i| (i.key, i.decision))
            .collect()
    };
    let now = proposed(plan);
    !now.is_empty() && !previous.is_some_and(|p| p.applied.is_none() && proposed(&p.plan) == now)
}

/// The newest review that wrote a plan, if any.
///
/// # Errors
///
/// Fails when the reviews folder, the plan or its `applied.json` cannot be read.
pub fn latest_plan(data_dir: &DataDir) -> Result<Option<SavedPlan>, ApplyError> {
    let reviews = data_dir.reviews_dir();
    let read_err = |path: &Path| {
        let path = path.to_owned();
        move |source| ApplyError::Read { path, source }
    };
    // Named like sweep folders, by start time.
    for dir in lifecycle::newest_first(&reviews)? {
        let path = dir.join("plan.json");
        let bytes = match paths::read_capped(&path, FILE_LIMIT) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(read_err(&path)(e)),
        };
        let plan = serde_json::from_slice(&bytes)
            .map_err(|e| read_err(&path)(io::Error::new(io::ErrorKind::InvalidData, e)))?;
        let applied = read_applied(&dir)?;
        return Ok(Some(SavedPlan { plan, applied, dir }));
    }
    Ok(None)
}

fn read_applied(dir: &Path) -> Result<Option<Applied>, ApplyError> {
    let path = dir.join(APPLIED);
    let bytes = match paths::read_capped(&path, FILE_LIMIT) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(ApplyError::Read { path, source }),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| ApplyError::Read {
            path,
            source: io::Error::new(io::ErrorKind::InvalidData, e),
        })
}

/// A plan checked against the current reports, with every fix planned: what the user approves.
#[derive(Debug)]
pub struct ApplyPlan {
    /// The review folder, for `applied.json`.
    dir: PathBuf,
    /// Each target of the plan, its sweep folders' name, and the sweep its items came from.
    swept: Vec<(String, String, Timestamp)>,
    /// The items to dismiss, in plan order.
    dismissals: Vec<PlanItem>,
    /// The fix runs, in plan order of their targets.
    batches: Vec<Batch>,
    /// The items the user left out.
    skipped: Vec<FindingKey>,
}

impl ApplyPlan {
    /// The items to dismiss, each with the review's reason.
    pub fn dismissals(&self) -> &[PlanItem] {
        &self.dismissals
    }

    /// The fix runs, in order.
    pub fn batches(&self) -> &[Batch] {
        &self.batches
    }

    /// How many items it fixes.
    pub fn fixes(&self) -> usize {
        self.batches.iter().map(|b| b.keys().len()).sum()
    }

    /// The labels of its steps, in order: dismissing, when it dismisses anything, then one per
    /// fix run ("fixing 2 on this Mac", "fixing curl 8.1.2"). [`ApplyProgress::step`] says which
    /// runs.
    pub fn labels(&self) -> Vec<String> {
        let dismissing = (!self.dismissals.is_empty())
            .then(|| format!("dismissing {}", text::plural(self.dismissals.len(), "item")));
        dismissing
            .into_iter()
            .chain(self.batches.iter().map(Batch::label))
            .collect()
    }
}

/// One fix run of an [`ApplyPlan`].
#[derive(Debug)]
pub enum Batch {
    /// The fixes of one target on this Mac or a server, in one Fix all run.
    All(FixAllPlan),
    /// One fix in a repository, which opens its own pull request.
    One(FixPlan),
}

impl Batch {
    /// Whether `[unattended]` lets it run with nobody to confirm it.
    pub fn unattended(&self) -> bool {
        match self {
            Self::All(plan) => plan.unattended(),
            Self::One(plan) => plan.unattended(),
        }
    }

    /// Its target.
    pub fn target(&self) -> &str {
        match self {
            Self::All(plan) => plan.target(),
            Self::One(plan) => plan.target(),
        }
    }

    /// Its step's label: "fixing 2 on this Mac", or the one fix's title.
    fn label(&self) -> String {
        match self {
            Self::All(plan) => match plan.items() {
                [one] => format!("fixing {}", one.name()),
                items => format!("fixing {} on {}", items.len(), target_label(plan.target())),
            },
            Self::One(plan) => format!("fixing {}", plan.title()),
        }
    }

    /// The names of the items it fixes, as their rows name them.
    fn names(&self) -> Vec<String> {
        match self {
            Self::All(plan) => plan.items().iter().map(|i| i.name().to_owned()).collect(),
            Self::One(plan) => vec![plan.title().to_owned()],
        }
    }

    /// The keys of the items it fixes.
    pub fn keys(&self) -> Vec<FindingKey> {
        match self {
            Self::All(plan) => plan.items().iter().map(fix::FixAllItem::key).collect(),
            Self::One(plan) => vec![plan.key()],
        }
    }
}

/// What applying a plan is doing, for a progress display.
#[derive(Debug, Clone)]
pub enum ApplyProgress {
    /// Dismissing `count` items.
    Dismissing {
        /// How many items.
        count: usize,
    },
    /// Starting fix run `index` (from 1) of `count`.
    Run {
        /// Which run.
        index: usize,
        /// How many runs.
        count: usize,
        /// Its target.
        target: String,
    },
    /// What the current fix run is doing.
    Fix(FixProgress),
}

impl ApplyProgress {
    /// Which of `plan`'s [`ApplyPlan::labels`] runs; `None` for progress inside a fix run,
    /// which stays on its run's step.
    pub fn step(&self, plan: &ApplyPlan) -> Option<usize> {
        let before = usize::from(!plan.dismissals.is_empty());
        match self {
            Self::Dismissing { .. } => Some(0),
            Self::Run { index, .. } => Some(before + index - 1),
            Self::Fix(_) => None,
        }
    }
}

/// Checks `saved` against the current reports and plans each of its fixes, leaving out the
/// items in `skip`.
///
/// # Errors
///
/// Fails when the plan was applied already ([`ApplyError::Applied`]), `skip` names a key that
/// leads no item of the plan, a target was swept since the review or is no longer configured,
/// or an item to fix or dismiss is no longer open ([`ApplyError::Stale`]), nothing is left to
/// do ([`ApplyError::Nothing`]), or a fix cannot be planned ([`ApplyError::Fix`], naming it).
pub fn plan_apply(
    data_dir: &DataDir,
    config: &Config,
    saved: &SavedPlan,
    skip: &BTreeSet<FindingKey>,
) -> Result<ApplyPlan, ApplyError> {
    if saved.applied.is_some() {
        return Err(ApplyError::Applied);
    }
    let plan = &saved.plan;
    if let Some(key) = skip
        .iter()
        .find(|key| !plan.items.iter().any(|i| i.key == **key))
    {
        return Err(ApplyError::NotInPlan { key: *key });
    }
    check_fresh(data_dir, config, plan, skip)?;
    let configured = sweep::configured_targets(config);
    let chosen = |decision| plan.with(decision).filter(|item| !skip.contains(&item.key));
    let dismissals: Vec<PlanItem> = chosen(Decision::Dismiss).cloned().collect();
    let mut batches = Vec::new();
    for target in &plan.targets {
        let keys: BTreeSet<FindingKey> = chosen(Decision::Fix)
            .filter(|item| item.target == target.target)
            .map(|item| item.key)
            .collect();
        if keys.is_empty() {
            continue;
        }
        let named = |key: FindingKey| {
            let name = plan
                .items
                .iter()
                .find(|i| i.key == key)
                .map_or_else(|| key.to_string(), |i| i.name.clone());
            move |source| ApplyError::Fix {
                name,
                source: Box::new(source),
            }
        };
        if target.target.starts_with("github:") {
            for key in plan
                .items
                .iter()
                .map(|i| i.key)
                .filter(|key| keys.contains(key))
            {
                let one = fix::plan_fix(data_dir, config, key).map_err(named(key))?;
                batches.push(Batch::One(one));
            }
        } else {
            let first = *keys.first().expect("keys is not empty");
            let all =
                fix::plan_fix_some(data_dir, config, &target.target, &keys).map_err(
                    |e| match e {
                        FixError::NotInFixAll { key, .. } => ApplyError::Stale {
                            why: format!(
                                "{} is no longer open with a fix to run",
                                name_of(plan, key)
                            ),
                        },
                        other => named(first)(other),
                    },
                )?;
            batches.push(Batch::All(all));
        }
    }
    if dismissals.is_empty() && batches.is_empty() {
        return Err(ApplyError::Nothing);
    }
    Ok(ApplyPlan {
        dir: saved.dir.clone(),
        swept: plan
            .targets
            .iter()
            .filter_map(|t| {
                let (_, dir_name) = configured.iter().find(|(name, _)| *name == t.target)?;
                Some((t.target.clone(), dir_name.clone(), t.swept))
            })
            .collect(),
        dismissals,
        batches,
        skipped: skip.iter().copied().collect(),
    })
}

fn name_of(plan: &Plan, key: FindingKey) -> String {
    plan.items
        .iter()
        .find(|i| i.key == key)
        .map_or_else(|| key.to_string(), |i| i.name.clone())
}

/// Fails unless every target of `plan` is still configured, its newest sweep is the one the
/// plan was made from, and every item the plan fixes or dismisses, but those in `skip`, is
/// still open.
fn check_fresh(
    data_dir: &DataDir,
    config: &Config,
    plan: &Plan,
    skip: &BTreeSet<FindingKey>,
) -> Result<(), ApplyError> {
    let now = review::open_items(data_dir, config).map_err(|e| match e {
        ReviewError::State(e) => ApplyError::State(e),
        other => ApplyError::Stale {
            why: plain(&error_chain(&other)),
        },
    })?;
    for target in &plan.targets {
        let Some(current) = now.iter().find(|t| t.target == target.target) else {
            return Err(ApplyError::Stale {
                why: format!("{} is not configured or swept any more", target.target),
            });
        };
        if current.swept != target.swept {
            return Err(ApplyError::Stale {
                why: format!("{} was swept again since the review", target.target),
            });
        }
        for item in plan.items.iter().filter(|i| {
            i.target == target.target && i.decision != Decision::Leave && !skip.contains(&i.key)
        }) {
            if !current.items.iter().any(|l| l.lead.key == item.key) {
                return Err(ApplyError::Stale {
                    why: format!(
                        "{} is no longer open: it was fixed, dismissed or changed",
                        item.name
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Applies `apply`, which the user approved: dismisses its items, then runs its fixes one run
/// at a time, calling `progress` at each step. Returns what it did, as also kept in the review
/// folder's `applied.json`.
///
/// # Errors
///
/// Fails before anything changes when the plan was applied meanwhile, a target was swept since
/// the review ([`ApplyError::Stale`]), or `applied.json` cannot be written; part way when a
/// dismissal cannot be written ([`ApplyError::State`]), with no fix run; and with
/// [`ApplyError::Cancelled`] when `cancel` stopped it, after recording what ran. A fix run that
/// fails is recorded in its [`AppliedRun`] and the next run goes on.
pub fn run_apply(
    data_dir: &DataDir,
    apply: &ApplyPlan,
    confirmed: Confirmed,
    progress: &mut dyn FnMut(ApplyProgress),
    cancel: &Cancel,
) -> Result<(Applied, Option<FixRun>), ApplyError> {
    if read_applied(&apply.dir)?.is_some() {
        return Err(ApplyError::Applied);
    }
    // Before anything changes: a plan whose fixes may not all run unattended dismisses nothing
    // either.
    if confirmed == Confirmed::YesFlag
        && let Some(batch) = apply.batches.iter().find(|batch| !batch.unattended())
    {
        return Err(ApplyError::Unattended {
            target: batch.target().to_owned(),
        });
    }
    for (target, dir_name, swept) in &apply.swept {
        if lifecycle::latest_of(data_dir, target, dir_name)?.swept != Some(*swept) {
            return Err(ApplyError::Stale {
                why: format!("{target} was swept again since the review"),
            });
        }
    }
    let mut applied = Applied {
        started: Timestamp::now(),
        finished: None,
        skipped: apply.skipped.clone(),
        dismissed: Vec::new(),
        runs: Vec::new(),
    };
    // Written before anything changes, so a plan is never applied twice.
    write_applied(&apply.dir, &applied)?;

    if !apply.dismissals.is_empty() {
        progress(ApplyProgress::Dismissing {
            count: apply.dismissals.len(),
        });
    }
    for item in &apply.dismissals {
        let reason = format!("the review: {}", item.reason);
        for key in &item.findings {
            if let Err(e) = lifecycle::dismiss(data_dir, *key, &reason) {
                write_applied(&apply.dir, &applied)?;
                return Err(e.into());
            }
            applied.dismissed.push(*key);
        }
    }

    let count = apply.batches.len();
    let mut rows = Vec::new();
    for (i, batch) in apply.batches.iter().enumerate() {
        progress(ApplyProgress::Run {
            index: i + 1,
            count,
            target: batch.target().to_owned(),
        });
        let mut fix_progress = |p| progress(ApplyProgress::Fix(p));
        let ran = match batch {
            Batch::All(plan) => {
                fix::run_fix_all(data_dir, plan, confirmed, &mut fix_progress, cancel).map(
                    |(records, log)| {
                        let outcome = fix::fix_all_outcome(&records);
                        (outcome, FixRun::all(plan, records, log))
                    },
                )
            }
            Batch::One(plan) => fix::run_fix(data_dir, plan, confirmed, &mut fix_progress, cancel)
                .map(|(record, log)| (one_outcome(&record), FixRun::single(record, log))),
        };
        let heading = target_label(batch.target()).to_owned();
        let (outcome, summary, never_started) = match ran {
            Ok(((outcome, summary), run)) => {
                rows.push((heading, run));
                (Some(outcome), summary, false)
            }
            Err(e) => {
                let why = plain(&error_chain(&e));
                rows.push((heading, FixRun::not_run(batch.names(), &why)));
                (None, why, e.nothing_ran())
            }
        };
        applied.runs.push(AppliedRun {
            target: batch.target().to_owned(),
            keys: batch.keys(),
            outcome,
            summary,
            never_started,
        });
        if cancel.is_cancelled() {
            write_applied(&apply.dir, &applied)?;
            return Err(ApplyError::Cancelled);
        }
    }
    applied.finished = Some(Timestamp::now());
    write_applied(&apply.dir, &applied)?;
    let run = (!rows.is_empty()).then(|| FixRun::joined(rows));
    Ok((applied, run))
}

/// One fix's outcome and summary, with its pull request.
fn one_outcome(record: &FixRecord) -> (Outcome, String) {
    let summary = match &record.pull_request {
        Some(url) => format!("{} ({url})", record.summary),
        None => record.summary.clone(),
    };
    (record.outcome, summary)
}

fn write_applied(dir: &Path, applied: &Applied) -> Result<(), ApplyError> {
    let path = dir.join(APPLIED);
    let json = serde_json::to_string_pretty(applied).expect("Applied serializes");
    paths::replace_file(&path, &json).map_err(paths::writing(path))?;
    Ok(())
}

/// Error that stops applying a plan.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// `--yes` asked to apply a plan with nobody to confirm it, and `[unattended]` does not
    /// allow a fix of `target`.
    #[error(
        "the fixes of {target} may not run unattended: confirm the plan at a terminal, or allow \
         it with fixes = true under [unattended] in config.toml"
    )]
    Unattended {
        /// The first target it does not allow.
        target: String,
    },
    /// No review has written a plan.
    #[error("there is no plan; run a review first")]
    NoPlan,
    /// The plan was applied already.
    #[error("this plan was applied already; run a review for a new one")]
    Applied,
    /// The plan no longer matches the reports.
    #[error("the plan is out of date: {why}; run a review again")]
    Stale {
        /// What changed.
        why: String,
    },
    /// A key to leave out is not in the plan.
    #[error("{key} is not an item of the plan")]
    NotInPlan {
        /// The key.
        key: FindingKey,
    },
    /// Every item is left for the user or left out.
    #[error("the plan has nothing to fix or dismiss")]
    Nothing,
    /// A fix of the plan cannot be planned.
    #[error("cannot plan the fix of {name}")]
    Fix {
        /// The item.
        name: String,
        /// Why.
        #[source]
        source: Box<FixError>,
    },
    /// The reports, dismissals or fix history could not be read or written.
    #[error(transparent)]
    State(#[from] StateError),
    /// Reading the open items failed.
    #[error(transparent)]
    Review(#[from] ReviewError),
    /// A file of the review could not be read.
    #[error("cannot read {}", path.display())]
    Read {
        /// The file or folder.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// `applied.json` could not be written.
    #[error(transparent)]
    Write(#[from] WriteError),
    /// Applying was cancelled.
    #[error("applying the plan was cancelled")]
    Cancelled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::Severity;
    use crate::lifecycle::FixKind;

    #[test]
    fn a_plan_that_dismisses_starts_with_a_dismissing_step() {
        let item = |n: u64| PlanItem {
            key: FindingKey::new(&[&n.to_string()]),
            findings: Vec::new(),
            target: "mac".to_owned(),
            name: format!("item {n}"),
            severity: Severity::High,
            known_exploited: false,
            fix: String::new(),
            fix_kind: FixKind::Manual,
            decision: Decision::Dismiss,
            reason: "does not apply".to_owned(),
        };
        let plan = |dismissals: Vec<PlanItem>| ApplyPlan {
            dir: PathBuf::from("/r"),
            swept: Vec::new(),
            dismissals,
            batches: Vec::new(),
            skipped: Vec::new(),
        };
        assert_eq!(plan(Vec::new()).labels(), Vec::<String>::new());
        assert_eq!(plan(vec![item(1)]).labels(), ["dismissing 1 item"]);
        assert_eq!(
            plan(vec![item(1), item(2)]).labels(),
            ["dismissing 2 items"]
        );
    }

    #[test]
    fn only_yes_is_refused_where_unattended_fixes_are_not_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let key = FindingKey::new(&["a"]);
        let report = crate::fix::tests::save_report_of(
            &data_dir,
            "20261105T000000Z",
            "2026-11-05T00:00:00Z",
            &[key],
        );
        let batch = Batch::All(crate::fix::tests::fix_all_of(&[key], &report));
        assert!(!batch.unattended());
        // Swept at a time no sweep of mac has, so a plan that gets past the check stops as
        // stale, before anything runs.
        let plan = ApplyPlan {
            dir: tmp.path().join("review"),
            swept: vec![(
                "mac".to_owned(),
                "mac".to_owned(),
                "2026-01-01T00:00:00Z".parse().unwrap(),
            )],
            dismissals: Vec::new(),
            batches: vec![batch],
            skipped: Vec::new(),
        };
        let run = |confirmed| run_apply(&data_dir, &plan, confirmed, &mut |_| {}, &Cancel::new());
        let err = run(Confirmed::YesFlag).unwrap_err();
        assert!(matches!(err, ApplyError::Unattended { .. }), "{err:?}");
        let err = run(Confirmed::Asked).unwrap_err();
        assert!(
            matches!(err, ApplyError::Stale { .. }),
            "a person confirmed: {err:?}"
        );
    }

    #[test]
    fn the_latest_plan_is_the_newest_review_with_one() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        assert!(latest_plan(&data_dir).unwrap().is_none());
        let reviews = data_dir.reviews_dir();
        let plan = |summary: &str| {
            serde_json::json!({
                "reviewed": "2026-12-15T10:00:00Z",
                "agent": "claude",
                "model": null,
                "summary": summary,
                "targets": [],
                "items": [],
            })
            .to_string()
        };
        // The tenth review of a second is newer than the second, though it sorts before it as
        // text; a newer folder without a plan, a review that failed, is passed over.
        for (name, summary) in [
            ("20261215T100000Z-2", Some("second")),
            ("20261215T100000Z-10", Some("tenth")),
            ("20261215T100001Z", None),
        ] {
            let dir = reviews.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            if let Some(summary) = summary {
                std::fs::write(dir.join("plan.json"), plan(summary)).unwrap();
            }
        }
        let latest = latest_plan(&data_dir).unwrap().unwrap();
        assert_eq!(latest.plan().summary, "tenth");
        assert_eq!(latest.dir(), reviews.join("20261215T100000Z-10"));
    }

    fn applied(runs: &[(&str, Option<Outcome>, bool)]) -> Applied {
        Applied {
            started: Timestamp::UNIX_EPOCH,
            finished: None,
            skipped: Vec::new(),
            dismissed: Vec::new(),
            runs: runs
                .iter()
                .map(|(target, outcome, never_started)| AppliedRun {
                    target: (*target).to_owned(),
                    keys: Vec::new(),
                    outcome: *outcome,
                    summary: String::new(),
                    never_started: *never_started,
                })
                .collect(),
        }
    }

    #[test]
    fn only_targets_a_fix_may_have_changed_in_place_are_swept_again() {
        let ran = applied(&[
            ("mac", Some(Outcome::Partial), false),
            ("server:web", Some(Outcome::Fixed), false),
            ("server:db", Some(Outcome::Unknown), false),
            ("server:old", Some(Outcome::Failed), false),
            ("server:down", None, true),
            ("server:unrecorded", None, false),
            ("github:o/a", Some(Outcome::Fixed), false),
            ("github:o/a", Some(Outcome::Partial), false),
            ("github:o/b", None, false),
            ("mac", Some(Outcome::Fixed), false),
        ]);
        assert_eq!(
            ran.to_sweep_again(),
            ["mac", "server:web", "server:db", "server:unrecorded"]
        );
        assert_eq!(applied(&[]).to_sweep_again(), Vec::<String>::new());
    }

    /// A plan whose items are `(key, decision)`.
    fn plan_of(items: &[(&str, &str)]) -> Plan {
        let items: Vec<_> = items
            .iter()
            .map(|(key, decision)| {
                serde_json::json!({
                    "key": key,
                    "findings": [key],
                    "target": "mac",
                    "name": "openssl 3.0.0",
                    "severity": "high",
                    "known_exploited": false,
                    "fix": "upgrade",
                    "fix_kind": "run",
                    "decision": decision,
                    "reason": format!("{decision} {key}"),
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "reviewed": "2026-12-15T10:00:00Z",
            "agent": "claude",
            "model": null,
            "summary": "s",
            "targets": [],
            "items": items,
        }))
        .unwrap()
    }

    fn saved(plan: Plan, applied: Option<Applied>) -> SavedPlan {
        SavedPlan {
            plan,
            applied,
            dir: PathBuf::new(),
        }
    }

    #[test]
    fn a_plan_is_notified_unless_the_one_waiting_proposes_the_same() {
        const A: &str = "00000000000000aa";
        const B: &str = "00000000000000bb";
        const C: &str = "00000000000000cc";
        let plan = plan_of(&[(A, "fix"), (B, "dismiss")]);
        assert!(worth_notifying(None, &plan), "the first plan");
        assert!(
            !worth_notifying(None, &plan_of(&[(A, "leave")])),
            "nothing to fix or dismiss"
        );
        assert!(!worth_notifying(None, &plan_of(&[])));

        // The same fixes and dismissals, in another order and with an item left for the user
        // besides: not news.
        let same = saved(plan_of(&[(C, "leave"), (B, "dismiss"), (A, "fix")]), None);
        assert!(!worth_notifying(Some(&same), &plan));
        // Applied already: proposing it again is news.
        let applied_one = saved(plan_of(&[(A, "fix"), (B, "dismiss")]), Some(applied(&[])));
        assert!(worth_notifying(Some(&applied_one), &plan));
        // Another decision, one more or one fewer item.
        for other in [
            plan_of(&[(A, "dismiss"), (B, "dismiss")]),
            plan_of(&[(A, "fix")]),
            plan_of(&[(A, "fix"), (B, "dismiss"), (C, "fix")]),
        ] {
            assert!(worth_notifying(Some(&saved(other, None)), &plan));
        }
    }
}
