//! What agent runs cost, as the agent reports it, kept one line per run in
//! `state/usage.jsonl` so it outlives sweep retention and fix folders (spec, "Agent usage").
//!
//! Only Claude Code reports it for now: run with `--output-format json`, its whole stdout is one
//! JSON object with the final message in `result` and the tokens and cost beside it. Its text
//! mode prints only that final message too, so taking `result` back out keeps the log as it
//! was. The other CLIs' JSON modes stream events instead of their readable progress; they are
//! not switched.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::io::Write;
use std::path::Path;

use jiff::SignedDuration;
use jiff::Timestamp;
use serde::Deserialize;
use serde::Serialize;

use crate::agent::AgentKind;
use crate::paths;
use crate::paths::DataDir;

/// The ledger's name in the state folder.
const LEDGER: &str = "usage.jsonl";

/// The most of an agent log read for its result: 16 MiB. Arbitrary, far above a final message;
/// a longer log is left as it is and records nothing.
const LOG_LIMIT: u64 = 16 << 20;

/// Which job an agent run was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Job {
    /// A sweep of one target.
    Sweep,
    /// A review of every open item.
    Review,
    /// A fix of one item.
    Fix,
    /// A Fix all of one target.
    FixAll,
}

impl Job {
    /// The name the ledger and `vigil usage` give it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Sweep => "sweep",
            Self::Review => "review",
            Self::Fix => "fix",
            Self::FixAll => "fix_all",
        }
    }
}

/// Where a run's usage is recorded, and for what.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ledger<'a> {
    pub(crate) data_dir: &'a DataDir,
    pub(crate) job: Job,
    /// `mac`, `github:owner/name`, `server:name`, or `all` for a review.
    pub(crate) target: &'a str,
    /// For a run that resumes a Claude Code session, the session's totals so far
    /// ([`Session::usage`]): a resumed run reports the totals of the whole session, so only what
    /// it adds to these is its own.
    pub(crate) counted: Option<&'a Models>,
}

/// Usage by model id.
pub(crate) type Models = BTreeMap<String, ModelUsage>;

/// A Claude Code session a later run can continue (`--resume`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Session {
    /// Its id, as [`session_id`] accepts it.
    pub(crate) id: String,
    /// Its usage up to the end of the run that reported it, by model: the totals of the whole
    /// session, which a resumed run's result reports, not of that run alone.
    pub(crate) usage: Models,
}

/// Tokens and cost of one model in one run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelUsage {
    /// Input tokens read neither from nor into the prompt cache.
    pub input: u64,
    /// Output tokens, thinking included.
    pub output: u64,
    /// Input tokens read from the prompt cache.
    pub cache_read: u64,
    /// Input tokens written to the prompt cache.
    pub cache_write: u64,
    /// The cost the agent computed, in US dollars, at list price.
    pub cost_usd: f64,
}

impl ModelUsage {
    /// What `self`, a session's totals, adds to `earlier`, the same session's totals before:
    /// field by field, none below zero.
    fn since(&self, earlier: &Self) -> Self {
        Self {
            input: self.input.saturating_sub(earlier.input),
            output: self.output.saturating_sub(earlier.output),
            cache_read: self.cache_read.saturating_sub(earlier.cache_read),
            cache_write: self.cache_write.saturating_sub(earlier.cache_write),
            cost_usd: (self.cost_usd - earlier.cost_usd).max(0.0),
        }
    }

    fn add(&mut self, other: &Self) {
        self.input += other.input;
        self.output += other.output;
        self.cache_read += other.cache_read;
        self.cache_write += other.cache_write;
        self.cost_usd += other.cost_usd;
    }
}

/// One ledger line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Entry {
    /// When the run ended.
    pub at: Timestamp,
    /// What it was for.
    pub job: Job,
    /// See [`Ledger::target`].
    pub target: String,
    /// The agent CLI.
    pub agent: String,
    /// Model turns.
    pub turns: u64,
    /// How long it ran, in milliseconds.
    pub duration_ms: u64,
    /// Whether the agent reported an error.
    pub error: bool,
    /// Usage by model id.
    pub models: BTreeMap<String, ModelUsage>,
}

/// The part of Claude Code's `--output-format json` result read here (Claude Code 2.1.346).
#[derive(Debug, Deserialize)]
struct ClaudeResult {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    subtype: Option<String>,
    #[serde(default)]
    result: Option<String>,
    /// Why a run failed, where an error result has no `result` (`error_max_turns`,
    /// `error_during_execution`; Agent SDK result types).
    #[serde(default)]
    errors: Vec<serde_json::Value>,
    #[serde(default)]
    is_error: bool,
    #[serde(default)]
    num_turns: u64,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default, rename = "modelUsage")]
    model_usage: BTreeMap<String, ClaudeModelUsage>,
    /// The session, which a retry continues (`--resume`); not recorded.
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClaudeModelUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cache_read_input_tokens: u64,
    #[serde(default)]
    cache_creation_input_tokens: u64,
    #[serde(default, rename = "costUSD")]
    cost_usd: f64,
}

/// After a Claude Code run: finds its JSON result in `log`, puts the final message back in its
/// place so the log reads as in text mode, and records the usage in `ledger`: for a resumed run,
/// what it adds to [`Ledger::counted`]. Returns the run's session, when the result names one
/// that [`session_id`] accepts. Best effort: a log without a result (the run was stopped, or a
/// stand-in agent wrote text) stays as it is and gives no session, and a ledger that cannot be
/// written loses that run's line, not the run.
pub(crate) fn take_claude_result(log: &Path, ledger: &Ledger<'_>) -> Option<Session> {
    let bytes = paths::read_capped(log, LOG_LIMIT + 1).ok()?;
    if bytes.len() as u64 > LOG_LIMIT {
        return None;
    }
    let mut start = 0;
    let (line, result) = bytes.split(|b| *b == b'\n').find_map(|line| {
        let at = start;
        start += line.len() + 1;
        let result: ClaudeResult = serde_json::from_slice(line).ok()?;
        (result.kind == "result").then_some((at..at + line.len(), result))
    })?;
    // Only the result's line changes; whatever else the log holds stays byte for byte.
    let mut readable = bytes[..line.start].to_vec();
    readable.extend_from_slice(message(&result).as_bytes());
    readable.extend_from_slice(&bytes[line.end..]);
    drop(paths::overwrite_regular(log, &readable));

    let totals: Models = result
        .model_usage
        .into_iter()
        .map(|(model, u)| {
            let usage = ModelUsage {
                input: u.input_tokens,
                output: u.output_tokens,
                cache_read: u.cache_read_input_tokens,
                cache_write: u.cache_creation_input_tokens,
                cost_usd: u.cost_usd,
            };
            (model, usage)
        })
        .collect();
    let models = totals
        .iter()
        .map(|(model, total)| {
            let earlier = ledger.counted.and_then(|counted| counted.get(model));
            let usage = earlier.map_or_else(|| total.clone(), |earlier| total.since(earlier));
            (model.clone(), usage)
        })
        .collect();
    let entry = Entry {
        at: Timestamp::now(),
        job: ledger.job,
        target: ledger.target.to_owned(),
        agent: AgentKind::Claude.to_string(),
        turns: result.num_turns,
        duration_ms: result.duration_ms,
        error: result.is_error,
        models,
    };
    drop(append(ledger.data_dir, &entry));
    let id = session_id(result.session_id.as_deref()?)?;
    Some(Session { id, usage: totals })
}

/// `id` as a session id to pass to `--resume`: Claude Code's are UUIDs. Anything else is refused
/// rather than passed on as an argument: 1 to 64 ASCII letters, digits and hyphens, starting
/// with a letter or digit, so it cannot read as a flag.
fn session_id(id: &str) -> Option<String> {
    let plain = id.len() <= 64
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    plain.then(|| id.to_owned())
}

/// What a text-mode run would have printed: the final message, or for an error result without
/// one its subtype and errors, so a failed run's log still says why.
fn message(result: &ClaudeResult) -> String {
    if let Some(message) = &result.result {
        return message.clone();
    }
    let errors: Vec<String> = result
        .errors
        .iter()
        .map(|e| e.as_str().map_or_else(|| e.to_string(), str::to_owned))
        .collect();
    let subtype = result.subtype.as_deref().unwrap_or("no result");
    if errors.is_empty() {
        subtype.to_owned()
    } else {
        format!("{subtype}: {}", errors.join("; "))
    }
}

/// Appends `entry` to the ledger in one write, so lines from the app and the CLI at once do not
/// interleave.
fn append(data_dir: &DataDir, entry: &Entry) -> io::Result<()> {
    let dir = data_dir.state_dir();
    fs::create_dir_all(&dir)?;
    let mut line = serde_json::to_string(entry).map_err(io::Error::other)?;
    line.push('\n');
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(LEDGER))?
        .write_all(line.as_bytes())
}

/// The ledger's runs from `since` on, summed by job and model.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Summary {
    /// Runs counted.
    pub runs: usize,
    /// Each job's runs and usage by model.
    pub jobs: BTreeMap<Job, JobUsage>,
    /// Lines that could not be read.
    pub unreadable: usize,
}

/// One job's part of a [`Summary`].
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct JobUsage {
    /// Runs of it.
    pub runs: usize,
    /// Usage by model id.
    pub models: BTreeMap<String, ModelUsage>,
}

/// Sums the ledger's runs of the last `days` days. No ledger is no runs.
///
/// # Errors
///
/// Fails when the ledger exists but cannot be read.
pub fn summary(data_dir: &DataDir, days: u16) -> io::Result<Summary> {
    let since = Timestamp::now() - SignedDuration::from_hours(24 * i64::from(days));
    summary_since(data_dir, since)
}

/// Sums the ledger's runs that ended at `since` or later.
fn summary_since(data_dir: &DataDir, since: Timestamp) -> io::Result<Summary> {
    let bytes = match fs::read(data_dir.state_dir().join(LEDGER)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut summary = Summary::default();
    for line in bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.trim_ascii().is_empty())
    {
        let Ok(entry) = serde_json::from_slice::<Entry>(line) else {
            summary.unreadable += 1;
            continue;
        };
        if entry.at < since {
            continue;
        }
        summary.runs += 1;
        let job = summary.jobs.entry(entry.job).or_default();
        job.runs += 1;
        for (model, usage) in &entry.models {
            job.models.entry(model.clone()).or_default().add(usage);
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn ledger(data_dir: &DataDir) -> Ledger<'_> {
        Ledger {
            data_dir,
            job: Job::Sweep,
            target: "mac",
            counted: None,
        }
    }

    fn result(message: &str) -> String {
        json!({
            "type": "result", "subtype": "success", "is_error": false, "num_turns": 7,
            "duration_ms": 1200, "result": message, "total_cost_usd": 0.5,
            "credential_expires_at": "2026-12-26T20:37:42.539Z",
            "session_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
            "modelUsage": {"claude-opus-5-5": {
                "inputTokens": 10, "outputTokens": 200, "cacheReadInputTokens": 3000,
                "cacheCreationInputTokens": 400, "costUSD": 0.5, "contextWindow": 1_000_000
            }}
        })
        .to_string()
    }

    #[test]
    fn the_result_becomes_the_message_and_a_ledger_line() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let log = tmp.path().join("agent-1.log");
        let stderr = "warning: something on stderr";
        fs::write(
            &log,
            format!("{stderr}\n{}\n", result("Wrote findings.json.\nDone.")),
        )
        .unwrap();

        let session = take_claude_result(&log, &ledger(&data_dir)).unwrap();

        assert_eq!(session.id, "0f8fad5b-d9cb-469f-a165-70867728950e");
        assert_eq!(
            session.usage["claude-opus-5-5"].output, 200,
            "the session's totals"
        );
        assert_eq!(
            fs::read_to_string(&log).unwrap(),
            format!("{stderr}\nWrote findings.json.\nDone.\n")
        );
        let ledger = fs::read_to_string(data_dir.state_dir().join(LEDGER)).unwrap();
        assert!(
            !ledger.contains("credential") && !ledger.contains("0f8fad5b"),
            "only the usage is kept: {ledger}"
        );
        let entry: Entry = serde_json::from_str(ledger.trim()).unwrap();
        assert_eq!((entry.job, entry.target.as_str()), (Job::Sweep, "mac"));
        assert_eq!(
            (entry.turns, entry.duration_ms, entry.error),
            (7, 1200, false)
        );
        assert_eq!(entry.agent, "claude");
        assert_eq!(
            entry.models["claude-opus-5-5"],
            ModelUsage {
                input: 10,
                output: 200,
                cache_read: 3000,
                cache_write: 400,
                cost_usd: 0.5,
            }
        );
    }

    #[test]
    fn a_resumed_run_records_what_it_added_to_the_session() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let log = tmp.path().join("agent-2.log");
        fs::write(&log, format!("{}\n", result("Fixed."))).unwrap();
        let earlier = ModelUsage {
            input: 4,
            output: 50,
            cache_read: 3000,
            cache_write: 500,
            cost_usd: 0.2,
        };
        let counted = Models::from([
            ("claude-opus-5-5".to_owned(), earlier),
            ("other".to_owned(), ModelUsage::default()),
        ]);
        let resumed = Ledger {
            counted: Some(&counted),
            ..ledger(&data_dir)
        };

        let session = take_claude_result(&log, &resumed).unwrap();

        assert_eq!(
            session.usage["claude-opus-5-5"].output, 200,
            "the next run is counted from the session's totals"
        );
        let ledger = fs::read_to_string(data_dir.state_dir().join(LEDGER)).unwrap();
        let entry: Entry = serde_json::from_str(ledger.trim()).unwrap();
        let added = &entry.models["claude-opus-5-5"];
        assert_eq!(
            (
                added.input,
                added.output,
                added.cache_read,
                added.cache_write
            ),
            (6, 150, 0, 0),
            "per field, none below zero"
        );
        assert!((added.cost_usd - 0.3).abs() < 1e-9, "{}", added.cost_usd);
        assert_eq!(entry.models.len(), 1, "only the models in the result");
    }

    #[test]
    fn the_since_of_usage_never_goes_below_zero() {
        let less = ModelUsage {
            input: 1,
            output: 1,
            cache_read: 1,
            cache_write: 1,
            cost_usd: 0.1,
        };
        let more = ModelUsage {
            input: 3,
            output: 5,
            cache_read: 7,
            cache_write: 9,
            cost_usd: 0.5,
        };
        assert_eq!(less.since(&more), ModelUsage::default());
        let added = more.since(&less);
        assert_eq!(
            (
                added.input,
                added.output,
                added.cache_read,
                added.cache_write
            ),
            (2, 4, 6, 8)
        );
        assert!((added.cost_usd - 0.4).abs() < 1e-9);
    }

    #[test]
    fn only_a_plain_session_id_is_passed_on() {
        for id in ["0f8fad5b-d9cb-469f-a165-70867728950e", "a", &"a".repeat(64)] {
            assert_eq!(session_id(id).as_deref(), Some(id), "{id}");
        }
        for id in [
            "",
            "-x",
            "--fork-session",
            "a b",
            "a/b",
            "é",
            &"a".repeat(65),
        ] {
            assert_eq!(session_id(id), None, "{id}");
        }
    }

    #[test]
    fn only_the_result_line_changes_byte_for_byte() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let log = tmp.path().join("agent-1.log");
        let mut bytes = b"bad \xff byte\r\n".to_vec();
        bytes.extend_from_slice(result("Done.").as_bytes());
        bytes.extend_from_slice(b"\nafter, no newline");
        fs::write(&log, &bytes).unwrap();
        take_claude_result(&log, &ledger(&data_dir));
        assert_eq!(
            fs::read(&log).unwrap(),
            b"bad \xff byte\r\nDone.\nafter, no newline"
        );
    }

    #[test]
    fn an_error_result_without_a_message_says_why() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let log = tmp.path().join("agent.log");
        let error = json!({"type": "result", "subtype": "error_max_turns", "is_error": true,
            "errors": ["Reached the turn limit", {"code": 7}]});
        let bare = json!({"type": "result", "subtype": "error_during_execution"});
        for (result, says) in [
            (
                error,
                "error_max_turns: Reached the turn limit; {\"code\":7}\n",
            ),
            (bare, "error_during_execution\n"),
        ] {
            fs::write(&log, format!("{result}\n")).unwrap();
            take_claude_result(&log, &ledger(&data_dir));
            assert_eq!(fs::read_to_string(&log).unwrap(), says);
        }
        let ledger = fs::read_to_string(data_dir.state_dir().join(LEDGER)).unwrap();
        assert!(ledger.contains(r#""error":true"#), "{ledger}");
    }

    #[test]
    fn a_log_past_the_limit_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let log = tmp.path().join("agent.log");
        let padding = usize::try_from(LOG_LIMIT).unwrap() + 1 - result("x").len() - 1;
        let text = format!("{}\n{}", result("x"), "p".repeat(padding));
        assert_eq!(text.len() as u64, LOG_LIMIT + 1);
        fs::write(&log, &text).unwrap();
        take_claude_result(&log, &ledger(&data_dir));
        assert_eq!(fs::read(&log).unwrap().len() as u64, LOG_LIMIT + 1);
        assert!(!data_dir.state_dir().join(LEDGER).exists());

        let at_limit = &text[..text.len() - 1];
        fs::write(&log, at_limit).unwrap();
        take_claude_result(&log, &ledger(&data_dir));
        assert!(fs::read_to_string(&log).unwrap().starts_with("x\n"));
    }

    #[test]
    fn a_log_without_a_result_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let log = tmp.path().join("agent.log");
        for text in ["plain text\n", "{\"type\": \"system\"}\n", ""] {
            fs::write(&log, text).unwrap();
            take_claude_result(&log, &ledger(&data_dir));
            assert_eq!(fs::read_to_string(&log).unwrap(), text);
        }
        take_claude_result(&tmp.path().join("missing.log"), &ledger(&data_dir));
        assert!(!data_dir.state_dir().join(LEDGER).exists());
    }

    #[test]
    fn the_summary_sums_runs_since_a_time_by_job_and_model() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let usage = |output| ModelUsage {
            output,
            cost_usd: 1.0,
            ..ModelUsage::default()
        };
        let entry = |at: &str, job, output| Entry {
            at: at.parse().unwrap(),
            job,
            target: "mac".to_owned(),
            agent: "claude".to_owned(),
            turns: 1,
            duration_ms: 1,
            error: false,
            models: BTreeMap::from([("m".to_owned(), usage(output))]),
        };
        assert_eq!(
            summary_since(&data_dir, Timestamp::UNIX_EPOCH).unwrap(),
            Summary::default(),
            "no ledger is no runs"
        );
        for e in [
            entry("2026-01-01T00:00:00Z", Job::Sweep, 1),
            entry("2026-02-01T00:00:00Z", Job::Sweep, 2),
            entry("2026-02-01T00:00:00Z", Job::Sweep, 3),
            entry("2026-02-02T00:00:00Z", Job::Review, 4),
        ] {
            append(&data_dir, &e).unwrap();
        }
        let path = data_dir.state_dir().join(LEDGER);
        let mut ledger = fs::read_to_string(&path).unwrap();
        ledger.push_str("not json\n\n");
        let mut ledger = ledger.into_bytes();
        ledger.extend_from_slice(b"{\"cut\xe2\x82\n");
        fs::write(&path, ledger).unwrap();

        let sum = summary_since(&data_dir, "2026-02-01T00:00:00Z".parse().unwrap()).unwrap();
        assert_eq!(
            (sum.runs, sum.unreadable),
            (3, 2),
            "a line cut mid-character too"
        );
        let sweep = &sum.jobs[&Job::Sweep];
        assert_eq!(sweep.runs, 2);
        assert_eq!(
            sweep.models["m"],
            ModelUsage {
                output: 5,
                cost_usd: 2.0,
                ..ModelUsage::default()
            }
        );
        assert_eq!(sum.jobs[&Job::Review].models["m"].output, 4);
    }

    #[test]
    fn every_figure_adds_up() {
        let mut sum = ModelUsage {
            input: 1,
            output: 2,
            cache_read: 3,
            cache_write: 4,
            cost_usd: 0.5,
        };
        sum.add(&ModelUsage {
            input: 10,
            output: 20,
            cache_read: 30,
            cache_write: 40,
            cost_usd: 0.25,
        });
        let expected = ModelUsage {
            input: 11,
            output: 22,
            cache_read: 33,
            cache_write: 44,
            cost_usd: 0.75,
        };
        assert_eq!(sum, expected);
    }

    #[test]
    fn the_summary_counts_the_last_days_and_fails_on_an_unreadable_ledger() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let entry = |hours_ago: i64| Entry {
            at: Timestamp::now() - SignedDuration::from_hours(hours_ago),
            job: Job::Fix,
            target: "mac".to_owned(),
            agent: "claude".to_owned(),
            turns: 1,
            duration_ms: 1,
            error: false,
            models: BTreeMap::new(),
        };
        for hours_ago in [1, 47, 49, 24 * 40] {
            append(&data_dir, &entry(hours_ago)).unwrap();
        }
        assert_eq!(summary(&data_dir, 1).unwrap().runs, 1);
        assert_eq!(summary(&data_dir, 2).unwrap().runs, 2);
        assert_eq!(summary(&data_dir, 30).unwrap().runs, 3);

        let other = DataDir::new(tmp.path().join("other"));
        fs::create_dir_all(other.state_dir().join(LEDGER)).unwrap();
        assert!(
            summary(&other, 30).is_err(),
            "a folder in its place is not no runs"
        );
    }
}
