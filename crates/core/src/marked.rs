//! Marking an item fixed by hand (owner's request, 2026-12-14): the user updated Chrome
//! themselves and says so, instead of waiting for the next sweep to notice.
//!
//! It is recorded as a fix is, in `state/fixes.jsonl`, one line per finding of the item, with
//! `confirmed: "marked"`, no agent and the user's note as its summary. So it shows as any
//! reported fix does: "Fixed · the next sweep confirms it", out of the open counts, and
//! "Still found after a fix" when the next sweep still finds it. Nothing runs, so nothing is
//! asked; the next sweep is the check.

use std::collections::BTreeSet;

use jiff::Timestamp;

use crate::config::Config;
use crate::findings;
use crate::findings::is_forging;
use crate::fix;
use crate::fix::Confirmed;
use crate::fix::FixError;
use crate::fix::FixRecord;
use crate::fix::Outcome;
use crate::lifecycle;
use crate::lifecycle::FindingKey;
use crate::lifecycle::StateError;
use crate::paths::DataDir;
use crate::popover;
use crate::sweep;

/// The most bytes of the note, as of a review's reason: one line.
const NOTE_LIMIT: usize = 500;

/// The summary of a fix marked without a note.
const NO_NOTE: &str = "you marked it fixed";

/// What marking an item fixed recorded.
#[derive(Debug)]
pub struct Marked {
    /// The item's target, as configured.
    pub target: String,
    /// The item's name: the component's, or the issue's subject.
    pub name: String,
    /// Every finding of the item, each recorded as fixed.
    pub keys: Vec<FindingKey>,
}

/// Records the open item that holds `key` as fixed by the user, every finding of it: for a
/// component, all its advisories, since updating it is what fixes them. `note` says what the
/// user did, one plain line, or nothing.
///
/// # Errors
///
/// Fails when the note is not one plain line ([`MarkError::Note`]), no open item on a
/// configured target holds `key` ([`MarkError::NotOpen`]: dismissed, already reported fixed,
/// no longer found, or unknown), or the reports or the fix history cannot be read or written.
pub fn mark_fixed(
    data_dir: &DataDir,
    config: &Config,
    key: FindingKey,
    note: &str,
) -> Result<Marked, MarkError> {
    let note = note.trim();
    let mut problems = Vec::new();
    if note.chars().any(is_forging) {
        problems.push("the note is not one line without control or invisible characters".into());
    }
    findings::check_length_and_addresses("the note", note, NOTE_LIMIT, &mut problems);
    if !problems.is_empty() {
        return Err(MarkError::Note {
            problems: problems.join("; "),
        });
    }
    let summary = if note.is_empty() { NO_NOTE } else { note };

    for (target, dir_name) in sweep::configured_targets(config) {
        let latest = lifecycle::latest_of(data_dir, &target, &dir_name)?;
        let Some(found) = latest.swept else {
            continue;
        };
        let listed = popover::items(&target, latest.open);
        let Some(item) = listed
            .open
            .into_iter()
            .find(|item| item.findings().any(|f| f.key == key))
        else {
            continue;
        };
        let now = Timestamp::now();
        let records: Vec<FixRecord> = item
            .findings()
            .map(|f| FixRecord {
                key: f.key,
                title: f.title.clone(),
                found,
                target: target.clone(),
                agent: None,
                started: now,
                finished: now,
                exit_code: None,
                outcome: Outcome::Fixed,
                summary: summary.to_owned(),
                pull_request: None,
                confirmed: Confirmed::Marked,
            })
            .collect();
        // One finding can sit in a component only once, but a set says so for certain.
        let keys: BTreeSet<FindingKey> = records.iter().map(|r| r.key).collect();
        fix::append(data_dir, &records)?;
        return Ok(Marked {
            target,
            name: item.name,
            keys: keys.into_iter().collect(),
        });
    }
    Err(MarkError::NotOpen { key })
}

/// Error from marking an item fixed.
#[derive(Debug, thiserror::Error)]
pub enum MarkError {
    /// The note is not one plain line of at most 500 bytes.
    #[error("{problems}")]
    Note {
        /// What is wrong with it.
        problems: String,
    },
    /// No open item on a configured target holds the key.
    #[error(
        "{key} is not open: it is dismissed, already reported fixed, no longer found, or unknown"
    )]
    NotOpen {
        /// The key.
        key: FindingKey,
    },
    /// A report, the dismissals or the fix history could not be read.
    #[error(transparent)]
    State(#[from] StateError),
    /// The fix history could not be written.
    #[error(transparent)]
    Fix(#[from] FixError),
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use serde_json::json;

    use super::*;

    /// A Mac report with the findings `a` and `b` in one Chrome, and `c` in another app.
    fn setup() -> (tempfile::TempDir, DataDir, Config, [FindingKey; 3]) {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = DataDir::new(tmp.path());
        let config_path = tmp.path().join("config.toml");
        fs::write(&config_path, "agent = \"claude\"\n").unwrap();
        let config = Config::load(&config_path, Path::new("/home")).unwrap();
        let keys = [
            FindingKey::new(&["a"]),
            FindingKey::new(&["b"]),
            FindingKey::new(&["c"]),
        ];
        let finding = |key: FindingKey, name: &str, app: &str| {
            json!({"key": key, "title": format!("CVE in {name}"), "name": name,
                "severity": "critical", "modified": "2026-12-01T00:00:00Z",
                "fix": {"summary": "Update it from its menu", "steps": ["Open About"],
                    "commands": []},
                "installed": {"version": "158.0", "lookup": {"cpe": name},
                    "found_in": {"app": app}}})
        };
        let report = json!({
            "started": "2026-12-14T11:00:06Z", "target": "mac", "failure": null,
            "issues": [],
            "findings": [
                finding(keys[0], "google:chrome", "/Applications/Google Chrome.app"),
                finding(keys[1], "google:chrome", "/Applications/Google Chrome.app"),
                finding(keys[2], "apple:pages", "/Applications/Pages.app"),
            ],
        });
        let dir = data_dir.sweeps_dir().join("20261214T110006Z").join("mac");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report.json"), report.to_string()).unwrap();
        (tmp, data_dir, config, keys)
    }

    #[test]
    fn marking_one_advisory_marks_its_whole_component_and_nothing_else() {
        let (_tmp, data_dir, config, [a, b, c]) = setup();
        let marked = mark_fixed(&data_dir, &config, b, "  updated Chrome by hand ").unwrap();
        assert_eq!(marked.target, "mac");
        assert_eq!(
            marked.keys,
            BTreeSet::from([a, b]).into_iter().collect::<Vec<_>>()
        );

        let runs = fix::runs(&data_dir).unwrap();
        assert_eq!(runs.len(), 2);
        for run in &runs {
            assert!(run.succeeded(), "a marked fix counts with no agent to exit");
            assert_eq!(run.summary, "updated Chrome by hand");
            assert_eq!(run.found, Some("2026-12-14T11:00:06Z".parse().unwrap()));
        }

        // Chrome left the open items; Pages did not.
        let latest = lifecycle::latest_of(&data_dir, "mac", "mac").unwrap();
        let open = popover::items("mac", latest.open).open;
        let names: Vec<&str> = open.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(open[0].findings().all(|f| f.key == c));
        assert!(matches!(
            mark_fixed(&data_dir, &config, a, ""),
            Err(MarkError::NotOpen { .. })
        ));
    }

    #[test]
    fn the_note_is_one_plain_line_and_the_key_must_be_open() {
        let (_tmp, data_dir, config, [_, _, c]) = setup();
        for bad in ["two\nlines", "red \u{1b}[31m", &"x".repeat(501)] {
            assert!(
                matches!(
                    mark_fixed(&data_dir, &config, c, bad),
                    Err(MarkError::Note { .. })
                ),
                "{bad:?}"
            );
        }
        lifecycle::dismiss(&data_dir, c, "accepted").unwrap();
        assert!(matches!(
            mark_fixed(&data_dir, &config, c, ""),
            Err(MarkError::NotOpen { .. })
        ));
        assert!(matches!(
            mark_fixed(&data_dir, &config, FindingKey::new(&["nowhere"]), ""),
            Err(MarkError::NotOpen { .. })
        ));
        assert!(fix::runs(&data_dir).unwrap().is_empty(), "nothing recorded");
    }
}
