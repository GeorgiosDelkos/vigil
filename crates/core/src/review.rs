//! The review: after a sweep, an agent reads every open item on every target and writes a plan
//! (owner's decision, 2026-12-14): fix it, dismiss it, or leave it for the user, each with a
//! reason. The user approves the plan with one click instead of confirming each fix.
//!
//! The review is a second, independent look at what the sweep agent found. It runs as a sweep
//! does: restricted, reading the Mac but not credential paths, with no shell or network, and
//! writing only `decisions.json` ([`AgentKind::restricted_command`]). So it may read the sweep's
//! evidence, which came from untrusted text; nothing it writes runs before the user approves.
//!
//! An item is what the popover lists ([`popover::items`]): an installed component with its open
//! findings, or one issue. Its key is its lead finding's, the key a fix of it runs. Items whose
//! fix was reported done, or opened a pull request still waiting, are left out: there is
//! nothing to decide until a sweep has looked again.
//!
//! Each review is a folder `reviews/<time>/`: `bundle/` holds what the agent reads and its
//! `decisions.json`, `agent-<n>.log` its output, and `plan.json` the plan Vigil validated. The
//! plan names the sweep of each target it was made from, so a plan a later sweep overtook can
//! be told apart. A review that ends with a plan removes the older review folders.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;

use jiff::SignedDuration;
use jiff::Timestamp;
use serde::Deserialize;
use serde::Serialize;

use crate::age::MAX_REUSE_AGE;
use crate::age::within;
use crate::agent::AgentError;
use crate::agent::AgentKind;
use crate::agent::Located;
use crate::ask;
use crate::ask::AnswerFile;
use crate::ask::Unanswered;
use crate::cancel::Cancel;
use crate::config::AgentJob;
use crate::config::Config;
use crate::config::ModelName;
use crate::findings;
use crate::findings::Confidence;
use crate::findings::Severity;
use crate::findings::is_forging;
use crate::lifecycle;
use crate::lifecycle::FindingKey;
use crate::lifecycle::FixKind;
use crate::lifecycle::FixState;
use crate::lifecycle::StateError;
use crate::paths;
use crate::paths::DataDir;
use crate::popover;
use crate::popover::Listed;
use crate::popover::PendingFix;
use crate::prompts;
use crate::prompts::Prompt;
use crate::sweep;
use crate::sweep::Lock;
use crate::sweep::SweepError;
use crate::sweep::plain;
use crate::usage::Job;
use crate::usage::Ledger;

/// The one file the review agent writes in its bundle.
const DECISIONS: &str = "decisions.json";

/// The shape of `decisions.json`, given to the agent.
const SCHEMA: &str = include_str!("review.schema.json");

/// The most bytes of the plan's summary and of each reason: one line.
const LINE_LIMIT: usize = 500;

/// The review agent's `decisions.json`. A retry prompt lists fewer problems than a sweep's,
/// each cut shorter.
const DECISIONS_FILE: AnswerFile = AnswerFile {
    file: DECISIONS,
    rejected: "decisions.rejected.json",
    problems: 20,
    problem_chars: 300,
};

/// What to do with an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Run its fix.
    Fix,
    /// Dismiss its findings: they do not apply, or the risk is accepted.
    Dismiss,
    /// Leave it for the user.
    Leave,
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fix => "fix",
            Self::Dismiss => "dismiss",
            Self::Leave => "leave",
        })
    }
}

/// A plan the review agent wrote and Vigil validated.
#[derive(Debug, Deserialize, Serialize)]
pub struct Plan {
    /// When the review started.
    pub reviewed: Timestamp,
    /// When the agent's plan was validated; `None` when the agent did not run, every decision
    /// being the last review's, and in plans written before it was kept. With `reviewed`, how
    /// long the review took, which paces the next one's progress bar.
    #[serde(default)]
    pub finished: Option<Timestamp>,
    /// The agent that wrote it.
    pub agent: AgentKind,
    /// The model it ran with, or `None` for the agent's default.
    pub model: Option<String>,
    /// The agent's one line on the whole plan.
    pub summary: String,
    /// Each target with items in the plan, and the sweep they came from.
    pub targets: Vec<PlanTarget>,
    /// Every item reviewed, in the order the popover ranks them per target.
    pub items: Vec<PlanItem>,
}

impl Plan {
    /// The items with `decision`.
    pub fn with(&self, decision: Decision) -> impl Iterator<Item = &PlanItem> {
        self.items.iter().filter(move |i| i.decision == decision)
    }
}

/// A target a plan covers.
#[derive(Debug, Deserialize, Serialize)]
pub struct PlanTarget {
    /// The target as configured: `mac`, `github:owner/name` or `server:name`.
    pub target: String,
    /// When the sweep the plan's items came from started.
    pub swept: Timestamp,
}

/// One item of a plan.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PlanItem {
    /// Its lead finding's key: the key its fix runs.
    pub key: FindingKey,
    /// Every finding in it, the lead first: what a dismissal dismisses.
    pub findings: Vec<FindingKey>,
    /// Its target as configured.
    pub target: String,
    /// The component and its version, or the issue's subject.
    pub name: String,
    /// The worst severity of its findings.
    pub severity: Severity,
    /// Whether any of its findings is exploited in the wild.
    pub known_exploited: bool,
    /// One line: what its fix does.
    pub fix: String,
    /// What Vigil can do with its fix.
    pub fix_kind: FixKind,
    /// What the agent decided.
    pub decision: Decision,
    /// Why, in the agent's words: one line.
    pub reason: String,
}

/// What a review is doing, for a progress display. The steps come in this order.
#[derive(Debug, Clone, Copy)]
pub enum ReviewProgress {
    /// Reading every target's newest report, the dismissals and the fix history for what is
    /// open.
    Listing,
    /// The agent is reviewing `items` items; `attempt` is 2 when it was given its problems.
    Agent {
        /// The agent.
        agent: AgentKind,
        /// 1, or 2 for the retry.
        attempt: u32,
        /// How many items.
        items: usize,
    },
}

impl fmt::Display for ReviewProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Agent {
                agent,
                attempt: 1,
                items,
            } => write!(
                f,
                "{agent} is reviewing {}",
                popover::plural(*items, "item")
            ),
            Self::Agent { agent, .. } => {
                write!(f, "{agent} is correcting its plan")
            }
            Self::Listing => f.write_str("listing what is open"),
        }
    }
}

impl ReviewProgress {
    /// How far into the review it is when this event arrives, in thousandths, for a progress
    /// bar: listing up to 50, then the agent, from 600 on its second try. Shares as rough as a
    /// sweep's ([`sweep::Progress::thousandths`]); the agent's is shown as
    /// [`open_ended`](Self::open_ended), paced by [`expected_duration`].
    pub fn thousandths(&self) -> usize {
        match self {
            Self::Listing => 0,
            Self::Agent { attempt: 1, .. } => 50,
            Self::Agent { .. } => 600,
        }
    }

    /// Whether the step this event starts has no known length: the agent's run.
    pub fn open_ended(&self) -> bool {
        matches!(self, Self::Agent { .. })
    }
}

/// When no review has kept how long it took: about what one of 25 items took on 2026-12-14
/// (1 min 42 s), rounded up.
const DEFAULT_DURATION: SignedDuration = SignedDuration::from_secs(120);

/// How long the next review is expected to take, for its progress bar: as long as the newest
/// plan took, from its start to its validation, kept between 20 seconds and 30 minutes, or
/// [`DEFAULT_DURATION`] without one. A plan says nothing about a review that failed, so a
/// guess is all it is.
pub fn expected_duration(data_dir: &DataDir) -> SignedDuration {
    let took = crate::apply::latest_plan(data_dir)
        .ok()
        .flatten()
        .and_then(|saved| {
            let plan = saved.plan();
            plan.finished
                .map(|finished| finished.duration_since(plan.reviewed))
        });
    match took {
        Some(took) => took.clamp(SignedDuration::from_secs(20), SignedDuration::from_mins(30)),
        None => DEFAULT_DURATION,
    }
}

/// Reviews every open item on every configured target and returns the plan, after saving it
/// as `reviews/<time>/plan.json`. Returns `None`, without running the agent, when no item is
/// open. Holds the sweeps lock throughout: one agent run at a time, and no sweep replaces a
/// report while its items are read.
///
/// # Errors
///
/// Fails when a sweep or fix is running, no agent is configured or found, a report, the
/// dismissals or the fix history cannot be read (a plan must not rest on a guess), the review
/// folder cannot be written, the agent writes no valid plan in two attempts
/// ([`ReviewError::NoPlan`]), or `cancel` stops it ([`ReviewError::Cancelled`], with its
/// folder removed).
pub fn review(
    data_dir: &DataDir,
    config: &Config,
    progress: &mut dyn FnMut(ReviewProgress),
    cancel: &Cancel,
) -> Result<Option<Plan>, ReviewError> {
    let _lock = Lock::acquire(&data_dir.sweeps_dir())?;
    let reviewed = Timestamp::now();
    progress(ReviewProgress::Listing);
    let open = open_items(data_dir, config)?;
    if open.iter().all(|t| t.items.is_empty()) {
        return Ok(None);
    }
    let (agent, located) = sweep::locate_configured(config, AgentJob::Review)?;
    let reviews = data_dir.reviews_dir();
    fs::create_dir_all(&reviews).map_err(|source| ReviewError::Write {
        path: reviews.clone(),
        source,
    })?;
    let dir = sweep::create_unique_dir(&reviews, &reviewed.strftime("%Y%m%dT%H%M%SZ").to_string())?;
    let bundle = dir.join("bundle");
    let write = |path: PathBuf, text: &str| {
        fs::create_dir_all(&bundle)
            .and_then(|()| fs::write(&path, text))
            .map_err(|source| ReviewError::Write { path, source })
    };
    let prompt = prompts::render(data_dir, Prompt::Review, "")?;
    write(bundle.join("PROMPT.md"), &prompt)?;
    write(bundle.join("decisions.schema.json"), SCHEMA)?;
    let judge_now = Judge {
        agent: agent.name().to_owned(),
        model: located.model().map(|m| m.as_str().to_owned()),
        effort: located.effort().map(|e| e.as_str().to_owned()),
    };
    let reused = reusable(data_dir, &prompt, &judge_now, &open, reviewed);
    let input = serde_json::to_string_pretty(&input(&open, &reused)).expect("the items serialize");
    write(bundle.join("items.json"), &input)?;

    let run = Run {
        data_dir,
        dir: &dir,
        agent,
        located: &located,
        cancel,
        reused: &reused,
    };
    let asked = count_items(&open) - reused.len();
    let answer = if asked == 0 {
        Decided {
            summary: format!(
                "Nothing changed since the last review: all {} items keep its decisions.",
                reused.len()
            ),
            decisions: Vec::new(),
        }
    } else {
        match judge(&run, &open, progress) {
            Ok(mut answer) => {
                if !reused.is_empty() {
                    answer.summary = format!(
                        "{} {} unchanged items keep the last review's decisions.",
                        answer.summary,
                        reused.len()
                    );
                }
                answer
            }
            Err(e) => {
                if matches!(e, ReviewError::Cancelled) {
                    // Nothing in it is of use, and it is the newest folder.
                    drop(fs::remove_dir_all(&dir));
                }
                return Err(e);
            }
        }
    };
    let mut answer = answer;
    answer.decisions.extend(
        reused
            .iter()
            .map(|(key, (decision, reason, _))| (*key, *decision, reason.clone())),
    );
    let decided = record(&judge_now, &open, &answer, &reused, reviewed);
    let path = dir.join(DECIDED);
    let json = serde_json::to_string(&decided).expect("the decisions serialize");
    paths::replace_file(&path, &json).map_err(|source| ReviewError::Write { path, source })?;
    let mut plan = plan(reviewed, agent, located.model(), answer, open);
    if asked == 0 {
        // It took no time, which says nothing of how long the agent takes.
        plan.finished = None;
    }
    let path = dir.join("plan.json");
    let json = serde_json::to_string_pretty(&plan).expect("the plan serializes");
    paths::replace_file(&path, &json).map_err(|source| ReviewError::Write { path, source })?;
    remove_older(&reviews, &dir);
    Ok(Some(plan))
}

/// The file in a review folder with each item the agent judged, as it judged it, and the
/// decision, which the next review reuses for the items that have not changed.
const DECIDED: &str = "decided.json";

/// Decisions the last review made that hold for items unchanged since, by item key, each with
/// when the agent made it.
type Reused = BTreeMap<FindingKey, (Decision, String, Timestamp)>;

/// The agent and model of a review.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Judge {
    agent: String,
    model: Option<String>,
    /// Left out when the CLI's default ran, as in records from before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effort: Option<String>,
}

/// What [`DECIDED`] holds.
#[derive(Debug, Serialize, Deserialize)]
struct DecidedFile {
    judge: Judge,
    items: Vec<DecidedItem>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DecidedItem {
    key: FindingKey,
    /// The item as the agent judged it ([`judged_input`]).
    input: serde_json::Value,
    decision: Decision,
    reason: String,
    /// When the review whose agent made the decision started, carried by every review that
    /// reuses it. `None` in a file written before it was recorded: such a decision counts as
    /// made when that file's review started.
    #[serde(default)]
    decided_at: Option<Timestamp>,
}

/// The last review's decisions that still hold: those of the newest review with a plan, when
/// it ran the same prompt with the same agent and model, for each open item whose input is the
/// same as when its decision was made, and whose decision the agent made within
/// [`MAX_REUSE_AGE`] of `now`, this review's start. An item with a fix reported is asked
/// about again: its entry does not show that fix. Anything that cannot be read reuses nothing.
fn reusable(
    data_dir: &DataDir,
    prompt: &str,
    judge: &Judge,
    open: &[TargetItems],
    now: Timestamp,
) -> Reused {
    let Ok(Some(last)) = crate::apply::latest_plan(data_dir) else {
        return Reused::new();
    };
    let dir = last.dir();
    let last_reviewed = last.plan().reviewed;
    let same_prompt = paths::read_capped(&dir.join("bundle").join("PROMPT.md"), 1 << 20)
        .is_ok_and(|bytes| bytes == prompt.as_bytes());
    let decided = paths::read_capped(&dir.join(DECIDED), 64 << 20)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DecidedFile>(&bytes).ok());
    let Some(decided) = decided.filter(|d| same_prompt && d.judge == *judge) else {
        return Reused::new();
    };
    open.iter()
        .flat_map(|t| t.items.iter().map(move |item| (t, item)))
        .filter_map(|(t, item)| {
            let key = item.lead.key;
            if item
                .findings()
                .any(|f| matches!(f.fix_state, Some(FixState::Reported { .. })))
            {
                return None;
            }
            let input = judged_input(t, item);
            let earlier = decided
                .items
                .iter()
                .find(|d| d.key == key && d.input == input)?;
            let decided_at = earlier.decided_at.unwrap_or(last_reviewed);
            within(decided_at, now, MAX_REUSE_AGE)
                .then(|| (key, (earlier.decision, earlier.reason.clone(), decided_at)))
        })
        .collect()
}

/// [`DECIDED`] for this review, which started at `reviewed`: every open item with its decision,
/// the agent's, made now, or reused, made when `reused` says.
fn record(
    judge: &Judge,
    open: &[TargetItems],
    answer: &Decided,
    reused: &Reused,
    reviewed: Timestamp,
) -> DecidedFile {
    let items = open
        .iter()
        .flat_map(|t| t.items.iter().map(move |item| (t, item)))
        .filter_map(|(t, item)| {
            let key = item.lead.key;
            let (decision, reason) = answer
                .decisions
                .iter()
                .find(|(k, _, _)| *k == key)
                .map(|(_, d, r)| (*d, r.clone()))?;
            let decided_at = reused.get(&key).map_or(reviewed, |(_, _, at)| *at);
            Some(DecidedItem {
                key,
                input: judged_input(t, item),
                decision,
                reason,
                decided_at: Some(decided_at),
            })
        })
        .collect();
    DecidedFile {
        judge: Judge {
            agent: judge.agent.clone(),
            model: judge.model.clone(),
            effort: judge.effort.clone(),
        },
        items,
    }
}

/// One target's open items, as the review sees them.
pub(crate) struct TargetItems {
    pub(crate) target: String,
    pub(crate) swept: Timestamp,
    /// Its newest sweep's bundle, for the agent to read the advisories and inventory.
    bundle: PathBuf,
    pub(crate) items: Vec<Listed>,
}

/// The items to review on each configured target with a sweep: the open ones, without those
/// whose fix opened a pull request still open. Fails when anything cannot be read.
pub(crate) fn open_items(
    data_dir: &DataDir,
    config: &Config,
) -> Result<Vec<TargetItems>, ReviewError> {
    let sweeps = data_dir.sweeps_dir();
    let mut all = Vec::new();
    for (target, dir_name) in sweep::configured_targets(config) {
        let Some((report, _)) = lifecycle::newest_verdict(&sweeps, &dir_name)? else {
            continue;
        };
        let latest = lifecycle::latest_of(data_dir, &target, &dir_name)?;
        let Some(swept) = latest.swept else {
            continue;
        };
        let items = popover::items(&target, latest.open)
            .open
            .into_iter()
            .filter(|item| !matches!(item.pending_fix, Some(PendingFix::PullRequest)))
            .collect();
        let bundle = report.with_file_name("bundle");
        all.push(TargetItems {
            target,
            swept,
            bundle,
            items,
        });
    }
    Ok(all)
}

/// `items.json`: the items the last review's decisions do not cover (`reused`), with what the
/// agent needs to judge each.
fn input<'a>(open: &'a [TargetItems], reused: &Reused) -> Vec<InputItem<'a>> {
    open.iter()
        .flat_map(|t| t.items.iter().map(move |item| (t, item)))
        .filter(|(_, item)| !reused.contains_key(&item.lead.key))
        .map(|(t, item)| input_item(t, item))
        .collect()
}

/// The items to review across `open`.
fn count_items(open: &[TargetItems]) -> usize {
    open.iter().map(|t| t.items.len()).sum()
}

/// `item` of `t` as `items.json` shows it.
fn input_item<'a>(t: &'a TargetItems, item: &'a Listed) -> InputItem<'a> {
    let lead = &item.lead;
    InputItem {
        key: lead.key,
        target: &t.target,
        name: &item.name,
        version: lead.version.as_deref(),
        severity: item.severity,
        known_exploited: item.known_exploited,
        place: &lead.place,
        fix: InputFix {
            summary: &lead.fix,
            steps: &lead.steps,
            commands: &lead.commands,
        },
        fix_kind: lead.fix_kind,
        earlier_fix: item
            .findings()
            .any(|f| matches!(f.fix_state, Some(FixState::NotHeld { .. })))
            .then_some("not_held"),
        sweep_bundle: Some(&t.bundle),
        findings: item
            .findings()
            .map(|f| InputFinding {
                key: f.key,
                title: &f.title,
                advisories: &f.advisories,
                confidence: f.confidence,
                evidence: &f.evidence,
                explanation: &f.explanation,
            })
            .collect(),
    }
}

/// What the agent judged of `item`: its `items.json` entry without the sweep folder, whose name
/// changes with every sweep although what is in it may not.
fn judged_input(t: &TargetItems, item: &Listed) -> serde_json::Value {
    let mut input = input_item(t, item);
    input.sweep_bundle = None;
    serde_json::to_value(input).expect("an item serializes")
}

#[derive(Serialize)]
struct InputItem<'a> {
    key: FindingKey,
    target: &'a str,
    name: &'a str,
    version: Option<&'a str>,
    severity: Severity,
    known_exploited: bool,
    place: &'a str,
    fix: InputFix<'a>,
    fix_kind: FixKind,
    earlier_fix: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sweep_bundle: Option<&'a Path>,
    findings: Vec<InputFinding<'a>>,
}

#[derive(Serialize)]
struct InputFix<'a> {
    summary: &'a str,
    steps: &'a [String],
    commands: &'a [String],
}

#[derive(Serialize)]
struct InputFinding<'a> {
    key: FindingKey,
    title: &'a str,
    advisories: &'a [String],
    confidence: Option<Confidence>,
    evidence: &'a str,
    explanation: &'a str,
}

/// `decisions.json` as the agent wrote it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    summary: String,
    items: Vec<AnswerItem>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerItem {
    key: String,
    decision: Decision,
    reason: String,
}

/// A validated answer: the summary, and each reviewed key's decision and reason.
#[derive(Debug)]
struct Decided {
    summary: String,
    decisions: Vec<(FindingKey, Decision, String)>,
}

/// Where and how the review agent runs.
#[derive(Clone, Copy)]
struct Run<'a> {
    data_dir: &'a DataDir,
    /// The review folder.
    dir: &'a Path,
    agent: AgentKind,
    located: &'a Located,
    cancel: &'a Cancel,
    /// The items the last review's decisions cover, which the agent is not asked about.
    reused: &'a Reused,
}

/// Runs the agent and validates its answer, once more with the problems if it is rejected, as
/// a sweep judges its findings ([`AnswerFile::ask`]).
fn judge(
    run: &Run<'_>,
    open: &[TargetItems],
    progress: &mut dyn FnMut(ReviewProgress),
) -> Result<Decided, ReviewError> {
    let Run {
        data_dir,
        dir,
        agent,
        located,
        cancel,
        reused,
    } = *run;
    let items = count_items(open) - reused.len();
    let ledger = Ledger {
        data_dir,
        job: Job::Review,
        target: "all",
        counted: None,
    };
    let asked = ask::Run {
        agent,
        dir,
        cancel,
        ledger: &ledger,
    };
    DECISIONS_FILE
        .ask(
            &asked,
            |bundle, prompt| agent.restricted_command(located, bundle, prompt, DECISIONS),
            |text| validate(text, open, reused),
            |attempt| {
                progress(ReviewProgress::Agent {
                    agent,
                    attempt: attempt.into(),
                    items,
                });
            },
        )
        .map_err(|e| match e {
            Unanswered::Agent(AgentError::Cancelled { .. }) => ReviewError::Cancelled,
            Unanswered::Agent(e) => e.into(),
            Unanswered::Unwritten(why) => ReviewError::NoPlan { why },
            Unanswered::SetAside { path, source } => ReviewError::Write { path, source },
            Unanswered::Rejected(problems) => ReviewError::NoPlan {
                why: format!("{agent}'s plan was rejected twice: {}", problems.join("; ")),
            },
        })
}

/// Checks `text` as `decisions.json` for the items in `open`: every item decided exactly once,
/// no other key, `fix` only for an item Vigil can run the fix of, and each line one line of
/// plain text. Returns every problem found.
fn validate(text: &str, open: &[TargetItems], reused: &Reused) -> Result<Decided, Vec<String>> {
    let answer: Answer = serde_json::from_str(text).map_err(|e| {
        vec![format!(
            "{DECISIONS} is not valid: {}",
            plain(&e.to_string())
        )]
    })?;
    let mut problems = Vec::new();
    check_line("summary", &answer.summary, &mut problems);
    let kinds: Vec<(FindingKey, FixKind)> = open
        .iter()
        .flat_map(|t| &t.items)
        .filter(|item| !reused.contains_key(&item.lead.key))
        .map(|item| (item.lead.key, item.lead.fix_kind))
        .collect();
    let mut decisions: Vec<(FindingKey, Decision, String)> = Vec::new();
    for (i, entry) in answer.items.iter().enumerate() {
        let at = format!("items[{i}]");
        check_line(&format!("{at}.reason"), &entry.reason, &mut problems);
        let Some((key, kind)) = entry
            .key
            .parse::<FindingKey>()
            .ok()
            .and_then(|key| kinds.iter().find(|(k, _)| *k == key))
        else {
            problems.push(format!(
                "{at}.key {:?} is not the key of an item in items.json",
                plain(&entry.key)
            ));
            continue;
        };
        if decisions.iter().any(|(k, _, _)| k == key) {
            problems.push(format!("{at}.key {key} is decided more than once"));
            continue;
        }
        if entry.decision == Decision::Fix && *kind != FixKind::Run {
            problems.push(format!(
                "{at}: {key} cannot be `fix`: its fix_kind is {}, so Vigil has nothing to run; \
                 decide `dismiss` or `leave`",
                kind_name(*kind)
            ));
        }
        decisions.push((*key, entry.decision, entry.reason.clone()));
    }
    let missing: Vec<String> = kinds
        .iter()
        .filter(|(key, _)| !decisions.iter().any(|(k, _, _)| k == key))
        .map(|(key, _)| key.to_string())
        .collect();
    if !missing.is_empty() {
        problems.push(format!("no decision for {}", missing.join(", ")));
    }
    if problems.is_empty() {
        Ok(Decided {
            summary: answer.summary,
            decisions,
        })
    } else {
        Err(problems)
    }
}

fn kind_name(kind: FixKind) -> &'static str {
    match kind {
        FixKind::Run => "run",
        FixKind::Manual => "manual",
        FixKind::NoRelease => "no_release",
    }
}

/// Checks one line the user reads: not empty, at most [`LINE_LIMIT`] bytes, without control or
/// invisible characters, and with every web address in ASCII.
fn check_line(at: &str, value: &str, problems: &mut Vec<String>) {
    if value.trim().is_empty() {
        problems.push(format!("{at} is empty"));
    }
    if value.chars().any(is_forging) {
        problems.push(format!(
            "{at} is not one line without control or invisible characters"
        ));
    }
    findings::check_length_and_addresses(at, value, LINE_LIMIT, problems);
}

/// The plan from a validated answer, in the order of `open`.
fn plan(
    reviewed: Timestamp,
    agent: AgentKind,
    model: Option<&ModelName>,
    answer: Decided,
    open: Vec<TargetItems>,
) -> Plan {
    let mut targets = Vec::new();
    let mut items = Vec::new();
    for t in open {
        if t.items.is_empty() {
            continue;
        }
        targets.push(PlanTarget {
            target: t.target.clone(),
            swept: t.swept,
        });
        for item in t.items {
            let (_, decision, reason) = answer
                .decisions
                .iter()
                .find(|(k, _, _)| *k == item.lead.key)
                .expect("every item is decided, by the agent or the last review");
            items.push(PlanItem {
                key: item.lead.key,
                findings: item.findings().map(|f| f.key).collect(),
                target: t.target.clone(),
                name: match &item.lead.version {
                    Some(version) => plain(&format!("{} {version}", item.name)),
                    None => plain(&item.name),
                },
                severity: item.severity,
                known_exploited: item.known_exploited,
                fix: plain(&item.lead.fix),
                fix_kind: item.lead.fix_kind,
                decision: *decision,
                reason: reason.clone(),
            });
        }
    }
    Plan {
        reviewed,
        finished: Some(Timestamp::now()),
        agent,
        model: model.map(|m| m.as_str().to_owned()),
        summary: answer.summary,
        targets,
        items,
    }
}

/// Removes every review folder in `reviews` but `keep`. Best effort: a folder left behind is
/// removed by the next review.
fn remove_older(reviews: &Path, keep: &Path) {
    let Ok(entries) = fs::read_dir(reviews) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path != keep && entry.file_type().is_ok_and(|t| t.is_dir()) {
            drop(fs::remove_dir_all(&path));
        }
    }
}

/// Error that ends a review without a plan.
#[derive(Debug, thiserror::Error)]
pub enum ReviewError {
    /// The sweeps lock, the agent or the prompt.
    #[error(transparent)]
    Sweep(#[from] SweepError),
    /// The agent could not be started or followed.
    #[error(transparent)]
    Agent(#[from] AgentError),
    /// A report, the dismissals or the fix history could not be read.
    #[error(transparent)]
    State(#[from] StateError),
    /// The review folder could not be written.
    #[error("cannot write {}", path.display())]
    Write {
        /// The file or folder.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The agent wrote no valid plan.
    #[error("no plan: {why}")]
    NoPlan {
        /// Why, with where its log is.
        why: String,
    },
    /// The review was cancelled.
    #[error("the review was cancelled")]
    Cancelled,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(keys: &[(u64, FixKind)]) -> TargetItems {
        TargetItems {
            target: "mac".to_owned(),
            swept: Timestamp::UNIX_EPOCH,
            bundle: PathBuf::from("/b"),
            items: keys.iter().map(|&(k, kind)| listed(k, kind)).collect(),
        }
    }

    fn listed(key: u64, fix_kind: FixKind) -> Listed {
        let open = lifecycle::Open {
            key: fk(key),
            severity: Severity::High,
            title: "t".to_owned(),
            name: "curl".to_owned(),
            version: Some("8.1.2".to_owned()),
            component: None,
            advisories: vec!["CVE-2023-38545".to_owned()],
            place: "Homebrew".to_owned(),
            known_exploited: false,
            confidence: None,
            evidence: "e".to_owned(),
            explanation: "x".to_owned(),
            fix: "upgrade curl".to_owned(),
            steps: Vec::new(),
            commands: vec!["brew upgrade curl".to_owned()],
            fix_kind,
            first_seen: None,
            new: false,
            fix_state: None,
        };
        popover::items("mac", vec![open]).open.remove(0)
    }

    fn fk(n: u64) -> FindingKey {
        FindingKey::new(&[&n.to_string()])
    }

    fn key(n: u64) -> String {
        fk(n).to_string()
    }

    fn answer(entries: &[(String, &str, &str)]) -> String {
        let items: Vec<serde_json::Value> = entries
            .iter()
            .map(|(k, d, r)| serde_json::json!({"key": k, "decision": d, "reason": r}))
            .collect();
        serde_json::json!({"summary": "Fix 1, leave 1.", "items": items}).to_string()
    }

    #[test]
    fn a_plan_deciding_every_item_once_is_valid() {
        let open = [target(&[(1, FixKind::Run), (2, FixKind::Manual)])];
        let text = answer(&[
            (key(1), "fix", "8.1.2 is in range; 8.4.0 fixes it"),
            (key(2), "leave", "manual step"),
        ]);
        let decided = validate(&text, &open, &Reused::new()).unwrap();
        assert_eq!(decided.summary, "Fix 1, leave 1.");
        assert_eq!(decided.decisions.len(), 2);
        assert_eq!(decided.decisions[0].1, Decision::Fix);
    }

    #[test]
    fn what_was_judged_leaves_out_the_sweep_folder_alone() {
        let first = target(&[(1, FixKind::Run)]);
        let judged = judged_input(&first, &first.items[0]);
        assert_eq!(judged["key"], key(1));
        assert_eq!(judged["severity"], "high");
        assert!(judged.get("sweep_bundle").is_none(), "{judged}");
        let mut next = target(&[(1, FixKind::Run)]);
        next.bundle = PathBuf::from("/another-sweep");
        assert_eq!(judged_input(&next, &next.items[0]), judged);
        next.items[0].lead.evidence = "other".to_owned();
        assert_ne!(judged_input(&next, &next.items[0]), judged);
    }

    #[test]
    fn items_decided_by_the_last_review_are_not_asked_about() {
        let open = [target(&[(1, FixKind::Run), (2, FixKind::Run)])];
        let reused = Reused::from([(fk(2), (Decision::Dismiss, "r".to_owned(), Timestamp::now()))]);
        let decided = validate(&answer(&[(key(1), "fix", "r")]), &open, &reused).unwrap();
        assert_eq!(decided.decisions.len(), 1);
        let problems = validate(
            &answer(&[(key(1), "fix", "r"), (key(2), "fix", "r")]),
            &open,
            &reused,
        )
        .unwrap_err();
        assert!(
            problems
                .join("\n")
                .contains(&format!("{:?} is not the key", key(2))),
            "{problems:?}"
        );
        assert!(validate(&answer(&[]), &open, &reused).is_err());
    }

    /// Saves a review started at `reviewed` in `data_dir` that decided every item of `keys`,
    /// those in `reused` as that says, the rest by its agent, and returns its `decided.json`.
    fn save_review(
        data_dir: &DataDir,
        reviewed: Timestamp,
        keys: &[u64],
        reused: &Reused,
    ) -> PathBuf {
        let items = || {
            let pairs: Vec<(u64, FixKind)> = keys.iter().map(|&k| (k, FixKind::Run)).collect();
            vec![target(&pairs)]
        };
        let answer = || Decided {
            summary: "s".to_owned(),
            decisions: keys
                .iter()
                .map(|&k| (fk(k), Decision::Leave, "r".to_owned()))
                .collect(),
        };
        let dir = data_dir
            .reviews_dir()
            .join(reviewed.strftime("%Y%m%dT%H%M%SZ").to_string());
        fs::create_dir_all(dir.join("bundle")).unwrap();
        fs::write(dir.join("bundle/PROMPT.md"), "prompt").unwrap();
        let decided = record(&judge(), &items(), &answer(), reused, reviewed);
        fs::write(dir.join(DECIDED), serde_json::to_string(&decided).unwrap()).unwrap();
        let plan = plan(reviewed, AgentKind::Claude, None, answer(), items());
        fs::write(dir.join("plan.json"), serde_json::to_string(&plan).unwrap()).unwrap();
        dir.join(DECIDED)
    }

    fn judge() -> Judge {
        Judge {
            agent: "claude".to_owned(),
            model: None,
            effort: None,
        }
    }

    #[test]
    fn decisions_are_reused_for_a_week_from_when_the_agent_made_them() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path().to_owned());
        let open = [target(&[(1, FixKind::Run), (2, FixKind::Run)])];
        let days = |n: i64| SignedDuration::from_hours(24 * n);
        let start: Timestamp = "2026-11-05T10:00:00Z".parse().unwrap();
        let reused_at = |now: Timestamp| reusable(&data_dir, "prompt", &judge(), &open, now);

        // The agent decided item 1 at the start; item 2 is new a day later.
        save_review(&data_dir, start, &[1], &Reused::new());
        let kept = reused_at(start + days(1));
        assert_eq!(kept.keys().copied().collect::<Vec<_>>(), [fk(1)]);
        assert_eq!(kept[&fk(1)].2, start, "dated by the agent's decision");
        save_review(&data_dir, start + days(1), &[1, 2], &kept);

        // Six days on, both are kept, item 1 still dated by the first review.
        let six = start + days(7) - SignedDuration::from_secs(1);
        let kept = reused_at(six);
        assert_eq!(kept[&fk(1)].2, start);
        assert_eq!(kept[&fk(2)].2, start + days(1));
        let decided = save_review(&data_dir, six, &[1, 2], &kept);

        // A week after the first decision, item 1 is asked about again, though the review that
        // last kept it is a second old; item 2 is not.
        let kept = reused_at(start + days(7));
        assert_eq!(kept.keys().copied().collect::<Vec<_>>(), [fk(2)]);
        assert!(reused_at(start + days(8)).is_empty());
        assert!(
            reused_at(start - SignedDuration::from_secs(1)).is_empty(),
            "nothing is decided in the future"
        );

        // A file from before the time was recorded: each decision counts as made when that
        // review started.
        let mut file: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&decided).unwrap()).unwrap();
        for item in file["items"].as_array_mut().unwrap() {
            item.as_object_mut().unwrap().remove("decided_at").unwrap();
        }
        fs::write(&decided, file.to_string()).unwrap();
        let kept = reused_at(start + days(7));
        assert_eq!(kept.len(), 2, "{kept:?}");
        assert_eq!(kept[&fk(1)].2, six);
        assert!(reused_at(six + days(7)).is_empty());
    }

    #[test]
    fn missing_unknown_and_repeated_keys_are_refused() {
        let open = [target(&[(1, FixKind::Run), (2, FixKind::Run)])];
        let text = answer(&[
            (key(1), "fix", "r"),
            (key(1), "leave", "r"),
            (key(9), "dismiss", "r"),
            ("nope".to_owned(), "dismiss", "r"),
        ]);
        let problems = validate(&text, &open, &Reused::new()).unwrap_err();
        let all = problems.join("\n");
        assert!(all.contains("decided more than once"), "{all}");
        assert!(
            all.contains(&format!("{:?} is not the key", key(9))),
            "{all}"
        );
        assert!(all.contains("\"nope\" is not the key"), "{all}");
        assert!(
            all.contains(&format!("no decision for {}", key(2))),
            "{all}"
        );
    }

    #[test]
    fn fix_is_refused_for_a_fix_vigil_cannot_run() {
        for kind in [FixKind::Manual, FixKind::NoRelease] {
            let open = [target(&[(1, kind)])];
            let problems =
                validate(&answer(&[(key(1), "fix", "r")]), &open, &Reused::new()).unwrap_err();
            assert!(problems[0].contains("cannot be `fix`"), "{problems:?}");
            assert!(validate(&answer(&[(key(1), "dismiss", "r")]), &open, &Reused::new()).is_ok());
        }
    }

    #[test]
    fn reasons_and_the_summary_must_be_plain_lines() {
        let open = [target(&[(1, FixKind::Run)])];
        for reason in ["", "two\nlines", "a\u{202e}b", &"x".repeat(LINE_LIMIT + 1)] {
            let problems =
                validate(&answer(&[(key(1), "fix", reason)]), &open, &Reused::new()).unwrap_err();
            assert!(
                problems[0].starts_with("items[0].reason"),
                "{reason:?}: {problems:?}"
            );
        }
        let text = serde_json::json!({"summary": " ", "items": [
            {"key": key(1), "decision": "fix", "reason": "r"}]})
        .to_string();
        assert_eq!(
            validate(&text, &open, &Reused::new()).unwrap_err(),
            ["summary is empty"]
        );
    }

    #[test]
    fn unknown_fields_and_decisions_are_refused() {
        let open = [target(&[(1, FixKind::Run)])];
        for text in [
            r#"{"summary": "s", "items": [], "extra": 1}"#.to_owned(),
            answer(&[(key(1), "ignore", "r")]),
            "not json".to_owned(),
        ] {
            let problems = validate(&text, &open, &Reused::new()).unwrap_err();
            assert!(
                problems[0].starts_with("decisions.json is not valid"),
                "{problems:?}"
            );
        }
    }

    #[test]
    fn the_plan_keeps_the_order_and_names_each_target_sweep() {
        let open = vec![
            target(&[(1, FixKind::Run), (2, FixKind::Manual)]),
            TargetItems {
                target: "server:web".to_owned(),
                ..target(&[])
            },
        ];
        let text = answer(&[(key(2), "leave", "manual"), (key(1), "fix", "in range")]);
        let decided = validate(&text, &open, &Reused::new()).unwrap();
        let plan = plan(
            Timestamp::UNIX_EPOCH,
            AgentKind::Claude,
            None,
            decided,
            open,
        );
        assert_eq!(
            plan.targets.len(),
            1,
            "a target with nothing open is left out"
        );
        assert_eq!(plan.targets[0].target, "mac");
        let keys: Vec<String> = plan.items.iter().map(|i| i.key.to_string()).collect();
        assert_eq!(keys, [key(1), key(2)]);
        assert_eq!(plan.items[0].name, "curl 8.1.2");
        assert_eq!(plan.with(Decision::Fix).count(), 1);
    }

    #[test]
    fn progress_moves_forward_and_marks_the_agent_open_ended() {
        let agent = |attempt| ReviewProgress::Agent {
            agent: AgentKind::Claude,
            attempt,
            items: 25,
        };
        let steps = [ReviewProgress::Listing, agent(1), agent(2)];
        let at: Vec<usize> = steps.iter().map(ReviewProgress::thousandths).collect();
        assert_eq!(at, [0, 50, 600]);
        let open: Vec<bool> = steps.iter().map(ReviewProgress::open_ended).collect();
        assert_eq!(open, [false, true, true]);
        assert_eq!(ReviewProgress::Listing.to_string(), "listing what is open");
        assert_eq!(agent(1).to_string(), "claude is reviewing 25 items");
    }

    #[test]
    fn the_next_review_is_expected_to_take_as_long_as_the_last_plan() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(home.path().to_owned());
        assert_eq!(
            expected_duration(&data_dir),
            DEFAULT_DURATION,
            "no review yet"
        );

        let save = |stamp: &str, took: Option<i64>| {
            let reviewed: Timestamp = "2026-12-14T11:37:38Z".parse().unwrap();
            let mut plan = plan(
                reviewed,
                AgentKind::Claude,
                None,
                validate(&answer(&[]), &[], &Reused::new()).unwrap(),
                Vec::new(),
            );
            plan.finished = took.map(|s| reviewed + SignedDuration::from_secs(s));
            let dir = data_dir.reviews_dir().join(stamp);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("plan.json"), serde_json::to_string(&plan).unwrap()).unwrap();
        };
        save("20261214T113738Z", Some(102));
        assert_eq!(expected_duration(&data_dir), SignedDuration::from_secs(102));
        save("20261214T120000Z", Some(3));
        assert_eq!(
            expected_duration(&data_dir),
            SignedDuration::from_secs(20),
            "the newest plan counts, kept to at least 20 seconds"
        );
        save("20261214T130000Z", None);
        assert_eq!(
            expected_duration(&data_dir),
            DEFAULT_DURATION,
            "a plan written before the finish was kept"
        );
    }

    #[test]
    fn the_retry_prompt_lists_the_problems() {
        let prompt = DECISIONS_FILE.retry_prompt(None, &["no decision for 1".to_owned()]);
        assert!(
            prompt.starts_with("Your decisions.json was rejected"),
            "a resumed run gets it alone, a fresh one after the prompt line: {prompt}"
        );
        assert!(prompt.contains("- no decision for 1"));
        let long = DECISIONS_FILE.retry_prompt(None, &["x".repeat(1000)]);
        assert!(long.ends_with(&format!("- {}", "x".repeat(DECISIONS_FILE.problem_chars))));
        let missing = io::Error::from(io::ErrorKind::NotFound);
        assert!(
            DECISIONS_FILE
                .retry_prompt(Some(&missing), &[])
                .contains("Your decisions.json is missing;"),
            "a review's retry says a file was missing, as a sweep's does"
        );
    }
}
