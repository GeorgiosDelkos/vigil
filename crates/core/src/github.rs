//! One GitHub repository as a sweep target, collected through `gh api` with the user's login.
//!
//! Layout and decisions: spec, "GitHub repositories". Every part is fetched on its own and a
//! part that fails is a problem, so one refused endpoint never hides the rest. GitHub answers a
//! feature that is off (Dependabot alerts disabled, no code scanning, an unprotected branch)
//! with a 403 or 404 and a message; that answer is recorded as the setting's value in
//! `settings.json`, for the agent to judge, not as a failure; so is a 403 for a login without
//! the rights. A rate limit, bad credentials, or a token whose scopes do not cover the
//! endpoint also answers 403, and is a failure (see [`is_failure`]).
//!
//! Values in `settings.json` take one of five shapes, which the GitHub prompt explains: the
//! answer itself; `{"status": 204}` for an empty success (vulnerability alerts on); `{"status",
//! "message"}` for GitHub's refusal; [`NOT_VISIBLE`] for a field GitHub leaves out for this
//! login; and [`NOT_COLLECTED`] for a part that failed, whose reason is a problem in the
//! report.
//!
//! Everything here is untrusted: package names come from the repository's manifests and
//! workflow files are the repository's own text. Nothing is run; names that cannot be file
//! names are skipped.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;
use serde_json::json;

use crate::cancel::Cancel;
use crate::config::RepoSlug;
use crate::feeds::cache_key;
use crate::inventory::Component;
use crate::inventory::FoundIn;
use crate::inventory::InventoryError;
use crate::inventory::InventorySource;
use crate::inventory::Lookup;
use crate::inventory::command;
use crate::package::Ecosystem;
use crate::package::Package;
use crate::parallel;

/// The most workflow files read from one repository. Arbitrary: real repositories have a
/// handful; a cap keeps a repository with thousands from stalling the sweep.
#[cfg(not(test))]
const WORKFLOW_LIMIT: usize = 100;
// Tests read every workflow at the limit through a fake `gh`, one process per file. On CI's
// macOS runners a process takes about 0.35 s, so 100 made `limits_hold_at_their_edge` 70 of
// the core suite's 75 s, paid again for every mutant. A small limit tests the same edges. It
// stays above the 7 workflow files of the main fixture, `o/r`.
#[cfg(test)]
const WORKFLOW_LIMIT: usize = 8;

/// The largest workflow file put in the bundle, in bytes. Arbitrary: real workflows are a few
/// kilobytes; the cap keeps one file from filling the agent's context.
const WORKFLOW_SIZE_LIMIT: usize = 256 * 1024;

/// The most alerts of one kind put in the bundle. Arbitrary, for the same reason. When GitHub
/// links a page past the last one read, or sends more than this, `settings.json` says `"N or
/// more"`, N being the alerts kept, since the pages after the limit are not fetched.
const ALERT_LIMIT: usize = ALERT_PAGES * ALERTS_PER_PAGE;

/// The most pages of one kind of alert fetched.
const ALERT_PAGES: usize = 5;

/// Alerts asked for per page: GitHub's most.
const ALERTS_PER_PAGE: usize = 100;

/// Where the workflow files are in the bundle; an issue names one by its path there.
pub(crate) const WORKFLOWS: &str = "github/workflows/";

/// The key in `github/settings.json` of the open alerts of `name` (`code-scanning`).
pub(crate) fn alerts_key(name: &str) -> String {
    format!("{}_alerts", name.replace('-', "_"))
}

/// The bundle file listing the open alerts of `name` (`code-scanning`).
pub(crate) fn alerts_file(name: &str) -> String {
    format!("github/{name}-alerts.json")
}

/// The value of a setting that could not be collected; the reason is a problem in the report.
const NOT_COLLECTED: &str = "not collected; see the problems in the report";

/// The `settings.json` key of the organization's 2FA requirement.
const TWO_FACTOR: &str = "organization_two_factor_requirement";

/// The value of a setting GitHub shows only to the repository's admins or the organization's
/// owners.
const NOT_VISIBLE: &str = "not visible to this login (admins or owners only)";

/// A collected repository: its components and the files that go into its bundle.
#[derive(Debug, Default)]
pub(crate) struct Repo {
    /// Packages from the dependency graph.
    pub(crate) components: Vec<Component>,
    /// Bundle files, as a path relative to the bundle (`github/settings.json`) and the text.
    pub(crate) files: Vec<(String, String)>,
    /// The keys of `github/settings.json`, which an issue may name.
    pub(crate) settings: Vec<String>,
    /// Parts that could not be collected.
    pub(crate) problems: Vec<String>,
    /// The parts that could not be read for a reason that may pass (a rate limit, `gh`
    /// offline, an answer of the wrong shape). A refusal lasts and is only a problem.
    pub(crate) failed: BTreeSet<InventorySource>,
}

impl Repo {
    /// Adds the dependency graph's packages as components, or a problem saying why not.
    fn sbom(&mut self, gh: &str, repo: &RepoSlug, base: &str) {
        let path = format!("{base}/dependency-graph/sbom");
        match api(gh, &path) {
            Ok(Answer::Ok(sbom)) => {
                let (components, skipped) = components_from_sbom(&sbom, &repo.to_string());
                self.components = components;
                if !skipped.is_empty() {
                    let list: Vec<String> = skipped
                        .iter()
                        .map(|(kind, n)| format!("{kind} ({n})"))
                        .collect();
                    self.problems.push(format!(
                        "dependency graph packages that were not checked: {}",
                        list.join(", ")
                    ));
                }
            }
            // A refusal is a graph turned off (404) or one this login may not see (403): lasting,
            // like a tool not installed on a Mac, so no failed source. Counting it would keep a
            // repository that turned its graph off from ever being clear. A rate limit or a
            // server error is an `Err`.
            Ok(Answer::Refused { status, message }) => {
                let advice = if status == 404 {
                    "; turn on the dependency graph under Settings, Code security"
                } else {
                    ""
                };
                self.problems.push(format!(
                    "dependency graph ({status}: {message}), so the repository's dependencies \
                     were not checked{advice}"
                ));
            }
            Err(e) => {
                self.failed.insert(InventorySource::DependencyGraph);
                self.problems.push(format!("dependency graph: {e}"));
            }
        }
    }

    /// Writes `github/<name>-alerts.json` and returns the setting value: the open count (or
    /// `"N or more"` when more pages are linked), or GitHub's refusal.
    fn alerts(&mut self, gh: &str, name: &str, path: &str) -> Value {
        let why = match alert_pages(gh, path) {
            Ok(Alerts::All(alerts)) => {
                let open = alerts.len();
                self.alert_file(name, alerts);
                return json!({ "open": open });
            }
            Ok(Alerts::First(alerts)) => {
                // The count read, not the limit: five short pages that still link a sixth
                // (GitHub misbehaving) hold fewer than the limit.
                let read = alerts.len();
                self.problems.push(format!(
                    "{name} alerts: {read} or more open, only the first {read} are in the bundle"
                ));
                self.alert_file(name, alerts);
                return json!({ "open": format!("{read} or more") });
            }
            Ok(Alerts::Other(Answer::Refused { status, message })) => {
                return refused(status, &message);
            }
            Ok(Alerts::Other(Answer::Ok(other))) => {
                format!("expected a list, got {}", kind_of(&other))
            }
            Err(e) => e.to_string(),
        };
        self.failed.insert(InventorySource::Alerts {
            name: name.to_owned(),
        });
        self.problems.push(format!("{name} alerts: {why}"));
        json!(NOT_COLLECTED)
    }

    /// Adds `github/<name>-alerts.json`, every secret value removed, as [`remove_volatile`]
    /// leaves each alert.
    fn alert_file(&mut self, name: &str, mut alerts: Vec<Value>) {
        for alert in &mut alerts {
            // The request asks GitHub to leave the secret out; this is the second guard, so a
            // secret never reaches the bundle or the agent's context.
            remove_secrets(alert);
            remove_volatile(alert);
        }
        self.files
            .push((alerts_file(name), pretty(&Value::Array(alerts))));
    }

    /// Adds the default branch's workflow files under `github/workflows/`.
    fn workflows(&mut self, gh: &str, base: &str) {
        // The contents API reads the default branch when no `ref` is given.
        let list = format!("{base}/contents/.github/workflows");
        let why = match api(gh, &list) {
            Ok(Answer::Ok(Value::Array(entries))) => {
                self.workflow_files(gh, base, &entries);
                return;
            }
            // No workflows folder.
            Ok(Answer::Refused { status: 404, .. }) => return,
            Ok(Answer::Refused { status, message }) => {
                self.problems
                    .push(format!("workflows: {status}: {message}"));
                return;
            }
            Ok(Answer::Ok(other)) => format!("expected a folder listing, got {}", kind_of(&other)),
            Err(e) => e.to_string(),
        };
        self.failed.insert(InventorySource::Workflows);
        self.problems.push(format!("workflows: {why}"));
    }

    /// Adds the workflow files among the folder listing's `entries`.
    fn workflow_files(&mut self, gh: &str, base: &str, entries: &[Value]) {
        // Workflow files "must have either a `.yml` or `.yaml` file extension"
        // (<https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax>,
        // no versioned copy; checked 2026-11-12), so nothing else here is a workflow. Left out
        // without a note, and before the limit: a `CLAUDE.md` or `AGENTS.md` here would reach
        // the bundle, where agents read such files as instructions.
        let names: Vec<(&str, Option<u64>)> = entries
            .iter()
            .filter(|e| e["type"] == "file")
            .filter_map(|e| Some((e["name"].as_str()?, e["size"].as_u64())))
            .filter(|(name, _)| {
                Path::new(name).extension().is_some_and(|e| {
                    e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")
                })
            })
            .collect();
        if names.len() > WORKFLOW_LIMIT {
            self.problems.push(format!(
                "workflows: {} files, only the first {WORKFLOW_LIMIT} were read",
                names.len()
            ));
        }
        // macOS file names ignore case, so `CI.yml` would overwrite `ci.yml` in the bundle and
        // one of them would go unread.
        let mut seen = BTreeSet::new();
        // Each file to read, or why it is not read, in listing order.
        let steps: Vec<Result<&str, String>> = names
            .into_iter()
            .take(WORKFLOW_LIMIT)
            .map(|(name, size)| {
                if cache_key(name).is_err() {
                    return Err(format!(
                        "workflows: {name:?} is not a safe file name; not read"
                    ));
                }
                if !seen.insert(name.to_ascii_lowercase()) {
                    return Err(format!(
                        "workflows: {name:?} differs from another file only in case; not read"
                    ));
                }
                // The listing gives each size, so a file over the limit is not even downloaded.
                if let Some(size) = size.filter(|s| *s > WORKFLOW_SIZE_LIMIT as u64) {
                    return Err(format!(
                        "workflow {name}: {size} bytes, over the {WORKFLOW_SIZE_LIMIT}-byte \
                         limit; not read"
                    ));
                }
                Ok(name)
            })
            .collect();
        // One `gh` process per file, several at once; the answers are taken in listing order.
        let reads: Vec<&str> = steps
            .iter()
            .filter_map(|s| s.as_ref().ok().copied())
            .collect();
        let answers = parallel::map(&reads, parallel::DOWNLOADS, |name| {
            raw(gh, &format!("{base}/contents/.github/workflows/{name}"))
        });
        let mut answers = answers.into_iter();
        for step in steps {
            match step {
                Ok(name) => {
                    let answer = answers.next().expect("one answer per file read");
                    self.workflow(name, answer);
                }
                Err(problem) => self.problems.push(problem),
            }
        }
    }

    /// Adds workflow `name`, given what fetching it answered.
    fn workflow(&mut self, name: &str, answer: Result<Raw, GitHubError>) {
        match answer {
            Ok(Raw::Text(text)) if text.len() > WORKFLOW_SIZE_LIMIT => self.problems.push(format!(
                "workflow {name}: {} bytes, over the {WORKFLOW_SIZE_LIMIT}-byte limit; not read",
                text.len()
            )),
            Ok(Raw::Text(text)) => self.files.push((format!("{WORKFLOWS}{name}"), text)),
            // Lasting, like a refused setting: the listing named it, yet this login may not
            // read it, or the branch moved.
            Ok(Raw::Refused { status, message }) => self
                .problems
                .push(format!("workflow {name}: {status}: {message}")),
            Err(e) => {
                self.failed.insert(InventorySource::Workflow {
                    name: name.to_owned(),
                });
                self.problems.push(format!("workflow {name}: {e}"));
            }
        }
    }

    /// One setting's value: the answer, GitHub's refusal, or [`NOT_COLLECTED`] with a problem.
    fn setting(&mut self, gh: &str, key: &str, path: &str) -> Value {
        match api(gh, path) {
            Ok(Answer::Ok(value)) => value,
            Ok(Answer::Refused { status, message }) => refused(status, &message),
            Err(e) => {
                self.failed.insert(InventorySource::Setting {
                    key: key.to_owned(),
                });
                self.problems.push(format!("setting {key}: {e}"));
                json!(NOT_COLLECTED)
            }
        }
    }

    /// The organization's 2FA requirement. Only its owners see the field; a refusal or a
    /// failure stays as it is.
    fn two_factor(&mut self, gh: &str, login: &str) -> Value {
        let path = format!("orgs/{}", path_segment(login));
        match api(gh, &path) {
            Ok(Answer::Ok(org)) => org
                .get("two_factor_requirement_enabled")
                .cloned()
                .unwrap_or_else(|| json!(NOT_VISIBLE)),
            Ok(Answer::Refused { status, message }) => refused(status, &message),
            Err(e) => {
                self.failed.insert(InventorySource::Setting {
                    key: TWO_FACTOR.to_owned(),
                });
                self.problems.push(format!("setting {TWO_FACTOR}: {e}"));
                json!(NOT_COLLECTED)
            }
        }
    }
}

/// What `gh api` answered.
#[derive(Debug)]
enum Answer {
    /// The JSON body; `{"status": 204}` for an empty success.
    Ok(Value),
    /// A 403 or 404 with GitHub's message: the feature is off, or the login may not see it.
    Refused { status: u16, message: String },
}

/// A failure that stops a repository's sweep, or one part of it.
#[derive(Debug, thiserror::Error)]
pub(crate) enum GitHubError {
    /// `gh` is not on `PATH`.
    #[error("gh is not installed; install it (brew install gh) and run `gh auth login`")]
    NoGh,
    /// The repository cannot be read.
    #[error(
        "cannot read {repo} on GitHub: {message} (is the name right, and can your gh login see it?)"
    )]
    Repo {
        /// The repository.
        repo: String,
        /// GitHub's message.
        message: String,
    },
    /// GitHub refused for a reason that says nothing about the setting: a rate limit, a token
    /// without the permission, a server error.
    #[error("GitHub answered {status} for {path}: {message}")]
    Api {
        /// The API path.
        path: String,
        /// The HTTP status.
        status: u16,
        /// GitHub's message.
        message: String,
    },
    /// `gh` failed without GitHub's answer (not logged in, offline).
    #[error(transparent)]
    Gh(#[from] InventoryError),
    /// GitHub's link to the next page has no cursor that can be passed on.
    #[error("GitHub's link to the page after {path} has no usable cursor")]
    Cursor {
        /// The API path of the page whose link this is.
        path: String,
    },
    /// `gh` printed something that is not JSON.
    #[error("unexpected answer from GitHub for {path}")]
    Answer {
        /// The API path.
        path: String,
        /// What did not parse.
        #[source]
        source: serde_json::Error,
    },
}

/// Collects `repo` with `gh`, the program to run.
///
/// Not cancellable: the sweep checks its cancel before each repository, and each `gh` call is
/// bounded by the command time limit.
///
/// # Errors
///
/// Fails when `gh` is not installed or the repository itself cannot be read; every later part
/// that fails is a problem in the result instead.
pub(crate) fn collect(gh: &str, repo: &RepoSlug) -> Result<Repo, GitHubError> {
    let base = format!("repos/{repo}");
    let meta = match api(gh, &base)? {
        Answer::Ok(meta) => meta,
        Answer::Refused { message, .. } => {
            return Err(GitHubError::Repo {
                repo: repo.to_string(),
                message,
            });
        }
    };
    let mut out = Repo::default();
    let mut settings = BTreeMap::new();
    // GitHub leaves the field out for a login without admin rights on the repository.
    let security = match meta.get("security_and_analysis") {
        Some(value) if !value.is_null() => value.clone(),
        _ => json!(NOT_VISIBLE),
    };
    settings.insert("security_and_analysis".to_owned(), security);
    out.files.push((
        "github/repository.json".to_owned(),
        pretty(&repository_summary(&meta)),
    ));

    out.sbom(gh, repo, &base);
    let page = format!("state=open&per_page={ALERTS_PER_PAGE}");
    for (name, path) in [
        ("dependabot", format!("{base}/dependabot/alerts?{page}")),
        (
            "code-scanning",
            format!("{base}/code-scanning/alerts?{page}"),
        ),
        (
            "secret-scanning",
            format!("{base}/secret-scanning/alerts?{page}&hide_secret=true"),
        ),
    ] {
        let value = out.alerts(gh, name, &path);
        settings.insert(alerts_key(name), value);
    }
    out.workflows(gh, &base);

    let mut parts = vec![
        (
            "vulnerability_alerts",
            format!("{base}/vulnerability-alerts"),
        ),
        ("rulesets", format!("{base}/rulesets")),
        ("actions_permissions", format!("{base}/actions/permissions")),
        (
            "actions_workflow_permissions",
            format!("{base}/actions/permissions/workflow"),
        ),
    ];
    match meta["default_branch"].as_str() {
        Some(branch) => parts.push((
            "default_branch_protection",
            format!("{base}/branches/{}/protection", path_segment(branch)),
        )),
        None => out.problems.push(
            "the repository names no default branch, so its protection was not checked".to_owned(),
        ),
    }
    for (key, path) in parts {
        let value = out.setting(gh, key, &path);
        settings.insert(key.to_owned(), value);
    }
    if meta["owner"]["type"] == "Organization"
        && let Some(login) = meta["owner"]["login"].as_str()
    {
        let value = out.two_factor(gh, login);
        settings.insert(TWO_FACTOR.to_owned(), value);
    }

    out.settings = settings.keys().cloned().collect();
    out.files.push((
        "github/settings.json".to_owned(),
        pretty(&Value::Object(settings.into_iter().collect())),
    ));
    Ok(out)
}

/// The parts of `repos/{repo}` that matter to a security review, without the dozens of URLs.
/// Not `pushed_at`: any push changes it, Vigil's own `vigil/fix-*` branch among them, and a
/// sweep reuses its last verdict only on an unchanged bundle.
fn repository_summary(meta: &Value) -> Value {
    let mut kept = serde_json::Map::new();
    for key in [
        "full_name",
        "private",
        "visibility",
        "archived",
        "fork",
        "default_branch",
        "allow_forking",
        "has_issues",
        "has_wiki",
        "has_pages",
    ] {
        if let Some(value) = meta.get(key) {
            kept.insert(key.to_owned(), value.clone());
        }
    }
    kept.insert("owner_type".to_owned(), meta["owner"]["type"].clone());
    Value::Object(kept)
}

/// Removes what changes while an alert stays the same, since a sweep reuses its last verdict
/// only on a bundle unchanged byte for byte: `updated_at`, and the commit a code scanning alert
/// was last seen at (`most_recent_instance.commit_sha`), which is each newly analysed one. Its
/// state, severity, rule, location and created, fixed and dismissed fields stay.
fn remove_volatile(alert: &mut Value) {
    if let Value::Object(object) = alert {
        object.remove("updated_at");
        if let Some(Value::Object(instance)) = object.get_mut("most_recent_instance") {
            instance.remove("commit_sha");
        }
    }
}

/// Removes every `secret` key, at any depth.
fn remove_secrets(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.remove("secret");
            object.values_mut().for_each(remove_secrets);
        }
        Value::Array(items) => items.iter_mut().for_each(remove_secrets),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn refused(status: u16, message: &str) -> Value {
    json!({ "status": status, "message": message })
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "nothing",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    }
}

/// `value` as indented JSON, for a bundle file.
pub(crate) fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("a JSON value always serializes")
}

/// `text` percent-encoded for one URL path segment: everything but ASCII letters, digits and
/// `-._~` (RFC 3986 unreserved), so a branch named `a#b` or `a/b` stays one segment.
fn path_segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Whether a refusal says nothing about the setting itself: a rate limit, a token without the
/// permission, bad credentials. Matched on GitHub's messages ("API rate limit exceeded",
/// "You have exceeded a secondary rate limit", "Resource not accessible by personal access
/// token", "Bad credentials"), since the status is the same 403 as for a feature that is off.
fn is_failure(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    ["rate limit", "resource not accessible", "bad credentials"]
        .iter()
        .any(|m| message.contains(m))
}

/// Runs `gh api` on `path`. A 403 or 404 that GitHub explains is a [`Answer::Refused`]; any
/// other failure is an error.
fn api(gh: &str, path: &str) -> Result<Answer, GitHubError> {
    let output =
        command::run_any_status(gh, &["api", path], &Cancel::new())?.ok_or(GitHubError::NoGh)?;
    answer(path, &output.stdout, &output)
}

/// The open alerts of one kind, as far as they are read.
#[derive(Debug)]
enum Alerts {
    /// Every open alert.
    All(Vec<Value>),
    /// The first alerts, at most [`ALERT_LIMIT`]: GitHub links more pages, or sent too many.
    First(Vec<Value>),
    /// A page that is not a list, or GitHub's refusal.
    Other(Answer),
}

/// Open alerts from `path`, which carries its filters as a query (`...?state=open&per_page=100`),
/// at most [`ALERT_PAGES`] pages of them.
///
/// `gh api --paginate` would fetch every page before the limit applies: a burnt rate limit and a
/// timed-out request on a repository with thousands of alerts. Each next page is the original
/// path plus the cursor from GitHub's `Link` header: `after=` for Dependabot, which takes no
/// page number (GitHub's REST docs, "List Dependabot alerts for a repository", read
/// 2026-11-12), and `after=` or `page=` for the others. So the request's own filters,
/// `hide_secret=true` among them, hold on every page whatever the header's link says.
fn alert_pages(gh: &str, path: &str) -> Result<Alerts, GitHubError> {
    assert!(
        path.contains('?'),
        "alert paths carry their filters as a query: {path}"
    );
    let mut alerts = Vec::new();
    let mut page = path.to_owned();
    for _ in 0..ALERT_PAGES {
        let output = command::run_any_status(gh, &["api", "--include", &page], &Cancel::new())?
            .ok_or(GitHubError::NoGh)?;
        // `--include` prints the status line (ending in `\n`), each header (ending in `\r\n`)
        // and an empty `\r\n` line before the body (checked with gh 2.96 on 2026-11-12).
        // Without them (gh failed before any answer) the whole output is the body.
        let (head, body) = output
            .stdout
            .split_once("\r\n\r\n")
            .unwrap_or(("", &output.stdout));
        match answer(&page, body, &output)? {
            Answer::Ok(Value::Array(items)) => alerts.extend(items),
            other => return Ok(Alerts::Other(other)),
        }
        let Some(cursor) = next_cursor(head, &page)? else {
            // A page longer than asked for would otherwise take the bundle past the limit.
            if alerts.len() > ALERT_LIMIT {
                alerts.truncate(ALERT_LIMIT);
                return Ok(Alerts::First(alerts));
            }
            return Ok(Alerts::All(alerts));
        };
        page = format!("{path}&{cursor}");
    }
    alerts.truncate(ALERT_LIMIT);
    Ok(Alerts::First(alerts))
}

/// The cursor of the next page from the `Link` header among `headers` (`Link:
/// <https://api.github.com/...?per_page=100&after=X>; rel="next", ...`), or `None` on the last
/// page. `after=` wins over `page=`: GitHub's links can carry both, and a cursor endpoint
/// ignores the page number. A next link without a cursor that can be passed on is an error:
/// stopping there would report a partial list as complete.
fn next_cursor(headers: &str, path: &str) -> Result<Option<String>, GitHubError> {
    let link = headers.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("link").then_some(value)
    });
    let next = link.and_then(|link| {
        link.split(',').find_map(|entry| {
            let (url, params) = entry.split_once(';')?;
            // RFC 8288 allows the relation quoted or not. A list of relations (`rel="next
            // last"`) is not split: GitHub sends one per link.
            let is_next = params
                .split(';')
                .any(|p| matches!(p.trim(), "rel=\"next\"" | "rel=next"));
            is_next.then_some(url)
        })
    });
    let Some(url) = next else {
        return Ok(None);
    };
    let (_, query) = url
        .trim()
        .trim_matches(['<', '>'])
        .split_once('?')
        .unwrap_or_default();
    let named = |name: &str| {
        query
            .split('&')
            .find(|pair| pair.split_once('=').is_some_and(|(key, _)| key == name))
    };
    named("after")
        .or_else(|| named("page"))
        // A cursor is URL-encoded, so this keeps it one argument and one query parameter.
        .filter(|pair| {
            let (_, value) = pair.split_once('=').unwrap_or_default();
            !value.is_empty()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"=%-_.~".contains(&b))
        })
        .map(|pair| Some(pair.to_owned()))
        .ok_or_else(|| GitHubError::Cursor {
            path: path.to_owned(),
        })
}

/// What `gh api` answered on `path`, from its `body` and how it exited.
fn answer(path: &str, body: &str, output: &command::Output) -> Result<Answer, GitHubError> {
    if output.success {
        if body.trim().is_empty() {
            return Ok(Answer::Ok(json!({ "status": 204 })));
        }
        let body: Value = serde_json::from_str(body).map_err(|source| GitHubError::Answer {
            path: path.to_owned(),
            source,
        })?;
        return Ok(Answer::Ok(body));
    }
    let (status, message) = refusal(path, body, output)?;
    Ok(Answer::Refused { status, message })
}

/// The status and message of a request that failed with GitHub's refusal (a 403 or 404 that
/// says nothing about rate limits or permissions of the token), or the error it was.
fn refusal(path: &str, body: &str, output: &command::Output) -> Result<(u16, String), GitHubError> {
    match error_body(body) {
        Some((status @ (403 | 404), message)) if !is_failure(&message) => Ok((status, message)),
        Some((status, message)) => Err(GitHubError::Api {
            path: path.to_owned(),
            status,
            message,
        }),
        None => Err(GitHubError::Gh(InventoryError::Command {
            command: output.command.clone(),
            detail: output.detail.clone(),
        })),
    }
}

/// The status and message of GitHub's error body, as a failed `gh api` prints it: an object
/// with the status as a string or a number. `None` for anything else (an HTML error page),
/// whose explanation is gh's own message.
fn error_body(body: &str) -> Option<(u16, String)> {
    let error: Value = serde_json::from_str(body).ok()?;
    let status = error["status"]
        .as_str()
        .and_then(|s| s.parse::<u16>().ok())
        .or_else(|| error["status"].as_u64().and_then(|s| u16::try_from(s).ok()))?;
    Some((status, error["message"].as_str()?.to_owned()))
}

/// What a fetch of a file's raw text answered.
#[derive(Debug)]
enum Raw {
    Text(String),
    /// GitHub's refusal, as [`api`] tells one apart.
    Refused {
        status: u16,
        message: String,
    },
}

/// Fetches a file's raw text through the contents API.
fn raw(gh: &str, path: &str) -> Result<Raw, GitHubError> {
    let args = ["api", "-H", "Accept: application/vnd.github.raw", path];
    let output = command::run_any_status(gh, &args, &Cancel::new())?.ok_or(GitHubError::NoGh)?;
    if output.success {
        return Ok(Raw::Text(output.stdout));
    }
    let (status, message) = refusal(path, &output.stdout, &output)?;
    Ok(Raw::Refused { status, message })
}

/// The packages of an SPDX SBOM as components, and the count of packages that cannot be
/// looked up, by package-URL type (an ecosystem OSV is not asked about) or by what is wrong.
/// The repository itself (the package the document describes) has no package URL and is left
/// out; any other package without one is counted as such.
fn components_from_sbom(sbom: &Value, repo: &str) -> (Vec<Component>, BTreeMap<String, usize>) {
    let mut components = Vec::new();
    let mut skipped: BTreeMap<String, usize> = BTreeMap::new();
    let packages = sbom["sbom"]["packages"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let described = &sbom["sbom"]["documentDescribes"];
    for package in packages {
        let itself = described
            .as_array()
            .is_some_and(|ids| ids.contains(&package["SPDXID"]));
        let purl = package["externalRefs"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["referenceType"] == "purl")
            .and_then(|r| r["referenceLocator"].as_str());
        let Some(purl) = purl else {
            if !itself {
                *skipped.entry("no package URL".to_owned()).or_default() += 1;
            }
            continue;
        };
        let listed = package["versionInfo"].as_str().filter(|v| !v.is_empty());
        match parse_purl(purl) {
            Ok((package, version)) => {
                let version = version
                    .or_else(|| listed.map(str::to_owned))
                    .unwrap_or_else(|| "unknown".to_owned());
                components.push(Component {
                    lookup: Lookup::Package(package),
                    version,
                    found_in: FoundIn::DependencyGraph {
                        repo: repo.to_owned(),
                    },
                });
            }
            Err(kind) => *skipped.entry(kind).or_default() += 1,
        }
    }
    (components, skipped)
}

/// Parses a package URL (<https://github.com/package-url/purl-spec>) into a package and its
/// version, or says why it cannot be looked up: its type, when that is not an ecosystem the app
/// looks up, or what is wrong with it.
fn parse_purl(purl: &str) -> Result<(Package, Option<String>), String> {
    let malformed = || "not a package URL".to_owned();
    let rest = purl.strip_prefix("pkg:").ok_or_else(malformed)?;
    // Qualifiers (`?`) and a subpath (`#`) do not name the package.
    let rest = rest.split_once(['?', '#']).map_or(rest, |(r, _)| r);
    let (kind, path) = rest.split_once('/').ok_or_else(malformed)?;
    let ecosystem = match kind.to_ascii_lowercase().as_str() {
        "cargo" => Ecosystem::CratesIo,
        "npm" => Ecosystem::Npm,
        "pypi" => Ecosystem::PyPI,
        "golang" => Ecosystem::Go,
        "gem" => Ecosystem::RubyGems,
        "githubactions" => Ecosystem::GitHubActions,
        other => return Err(other.to_owned()),
    };
    // The version follows an `@` in the last segment; an `@` before it (an npm scope that was
    // not percent-encoded) belongs to the name.
    let (namespace, last) = match path.rsplit_once('/') {
        Some((namespace, last)) => (Some(namespace), last),
        None => (None, path),
    };
    let (last, version) = match last.rsplit_once('@') {
        Some((name, version)) if !name.is_empty() => (name, Some(percent_decode(version))),
        _ => (last, None),
    };
    let mut parts: Vec<String> = namespace
        .into_iter()
        .flat_map(|n| n.split('/'))
        .chain([last])
        .map(percent_decode)
        .collect();
    // An action in a subfolder (`github/codeql-action/analyze`) is published by its
    // repository, which is the name OSV knows: `owner/repo`.
    if ecosystem == Ecosystem::GitHubActions {
        parts.truncate(2);
    }
    let name = parts.join("/");
    let package = format!("{}:{name}", ecosystem.osv_name())
        .parse()
        .map_err(|_| format!("{kind} with an invalid name"))?;
    Ok((package, version.filter(|v| !v.is_empty())))
}

/// Decodes `%XX` escapes; a malformed escape is kept as written.
fn percent_decode(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        let hex = tail
            .get(..2)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (first, hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                rest = &tail[2..];
            }
            (byte, _) => {
                out.push(byte);
                rest = tail;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use super::*;

    /// A fake `gh` that answers by the API path (its last argument), as `gh api` does: JSON on
    /// stdout, exit 1 for an HTTP error, with GitHub's error body. Fixtures (`<name>.json`) sit
    /// beside it. A raw file is served only with the raw `Accept` header, and secret alerts only
    /// with `hide_secret=true`, so dropping either fails a test. `paged` serves page `<n>` of a
    /// list as `gh api --include` prints it, with a `Link` to page `<n + 1>` up to its last page.
    /// Every path asked for is appended to `calls`.
    const FAKE_GH: &str = r#"#!/bin/sh
for last; do :; done
d=$(dirname "$0")
echo "$last" >>"$d/calls"
args="$*"
ok() { cat "$d/$1.json"; }
no() { cat "$d/$1.json"; exit 1; }
refuse() { echo "{\"message\":\"$2\",\"status\":\"$1\"}"; exit 1; }
file() {
  case "$*" in *application/vnd.github.raw*) ;; *) echo "not raw" >&2; exit 3 ;; esac
}
# paged <fixture> <cursor parameter> <last page>
paged() {
  case "$args" in *--include*) ;; *) echo "no headers asked for" >&2; exit 3 ;; esac
  n=0
  case "$last" in *"&$2="*) n=${last##*&"$2"=} ;; esac
  printf 'HTTP/2.0 200 OK\nContent-Type: application/json\r\n'
  if [ "$n" -lt "$3" ]; then
    printf 'Link: <https://api.github.com/repositories/1/x?state=open&%s=%s>; rel="next", ' \
      "$2" $((n + 1))
    printf '<https://api.github.com/repositories/1/x?state=open&%s=%s>; rel="last"\r\n' "$2" "$3"
  fi
  printf '\r\n'
  cat "$d/$1-$n.json"
}
case "$last" in
  repos/o/r) ok repo ;;
  repos/o/r/dependency-graph/sbom) ok sbom ;;
  repos/o/r/dependabot/alerts*) no dependabot ;;
  repos/o/r/code-scanning/alerts*) no code-scanning ;;
  repos/o/r/secret-scanning/alerts*hide_secret=true*) paged secret-scanning after 1 ;;
  repos/o/paged) echo '{"default_branch":"main","owner":{"type":"User","login":"o"}}' ;;
  repos/o/paged/dependabot/alerts*) paged hundred after 9 ;;
  repos/o/paged/code-scanning/alerts*) paged hundred page 2 ;;
  repos/o/paged/secret-scanning/alerts*hide_secret=true*) paged ten after 99 ;;
  repos/o/paged/*) echo '[]' ;;
  repos/o/r/contents/.github/workflows) ok workflows ;;
  repos/o/r/contents/.github/workflows/ci.yml) file "$@"; echo 'on: push' ;;
  repos/o/r/contents/.github/workflows/release.yaml) file "$@"; echo 'on: release' ;;
  repos/o/r/contents/.github/workflows/big.yml) file "$@"; head -c 300000 /dev/zero | tr '\0' a ;;
  repos/o/r/contents/.github/workflows/gone.yml) refuse 404 "Not Found" ;;
  repos/o/r/vulnerability-alerts) ;;
  repos/o/r/branches/release%2F1/protection) refuse 404 "Branch not protected" ;;
  repos/o/r/rulesets) echo '[["kept as listed"]]' ;;
  repos/o/r/actions/permissions) echo '{"enabled":true,"allowed_actions":"all"}' ;;
  repos/o/r/actions/permissions/workflow) echo 'not json' ;;
  orgs/o) echo '{"login":"o","message":"hi","two_factor_requirement_enabled":true}' ;;
  repos/o/limited) ok limited ;;
  repos/o/limited/dependency-graph/sbom) refuse 403 "API rate limit exceeded for user ID 1." ;;
  repos/o/limited/dependabot/alerts*) echo '[]'; exit 1 ;;
  repos/o/limited/code-scanning/alerts*) echo '<html>502</html>'; echo 'HTTP 502' >&2; exit 1 ;;
  repos/o/limited/secret-scanning/alerts*) ok many-alerts ;;
  repos/o/limited/contents/.github/workflows) refuse 403 "Must have admin rights" ;;
  repos/o/limited/*) echo '{}' ;;
  orgs/lim) refuse 403 "Resource not accessible by personal access token" ;;
  repos/o/many) echo '{"default_branch":"main","owner":{"type":"Organization","login":"viewer"}}' ;;
  orgs/viewer) echo '{"login":"viewer"}' ;;
  orgs/hidden) refuse 404 "Not Found" ;;
  repos/o/many/dependency-graph/sbom) refuse 404 "Not Found" ;;
  repos/o/many/secret-scanning/alerts*) ok limit-alerts ;;
  repos/o/many/contents/.github/workflows) ok limit-workflows ;;
  repos/o/many/contents/.github/workflows/w0.yml) file "$@"; ok limit-file ;;
  repos/o/many/contents/.github/workflows/*) file "$@"; echo 'on: push' ;;
  repos/o/many/*) echo '[]' ;;
  repos/o/over) echo '{"default_branch":"main","owner":{"type":"Organization","login":"hidden"}}' ;;
  repos/o/over/contents/.github/workflows) ok many-workflows ;;
  repos/o/over/contents/.github/workflows/*) file "$@"; echo 'on: push' ;;
  repos/o/over/*) echo '[]' ;;
  repos/o/broken/contents/.github/workflows) echo '[{"type":"file","name":"ci.yml","size":9}]' ;;
  repos/o/broken/contents/.github/workflows/ci.yml) echo 'HTTP 502' >&2; exit 1 ;;
  repos/o/flaky|repos/o/shape|repos/o/broken) echo '{"default_branch":"main"}' ;;
  repos/o/flaky/contents/.github/workflows) echo 'HTTP 502' >&2; exit 1 ;;
  repos/o/flaky/dependabot/alerts*) echo '{"alerts":[]}' ;;
  repos/o/shape/contents/.github/workflows) echo '{"name":"workflows"}' ;;
  repos/o/flaky/*|repos/o/shape/*|repos/o/broken/*) echo '[]' ;;
  repos/o/missing) refuse 404 "Not Found" ;;
  repos/o/offline) echo 'error connecting to api.github.com' >&2; exit 1 ;;
  *) echo "unexpected $last" >&2; exit 2 ;;
esac
"#;

    fn fake_gh(dir: &Path) -> String {
        let path = dir.join("gh");
        fs::write(&path, FAKE_GH).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let purl = |p: &str| json!([{"referenceType": "purl", "referenceLocator": p}]);
        let many_alerts: Vec<Value> = (0..=ALERT_LIMIT).map(|n| json!({"number": n})).collect();
        let workflows = |n: usize| -> Value {
            (0..n)
                .map(|n| json!({"type": "file", "name": format!("w{n}.yml"), "size": 1}))
                .collect()
        };
        let mut at_limit = workflows(WORKFLOW_LIMIT);
        // Exactly at the size limit, as the listing reports it.
        at_limit[0]["size"] = json!(WORKFLOW_SIZE_LIMIT);
        let limit_alerts: Vec<Value> = (0..ALERT_LIMIT).map(|n| json!({"number": n})).collect();
        fs::write(dir.join("limit-file.json"), "a".repeat(WORKFLOW_SIZE_LIMIT)).unwrap();
        let fixtures = [
            (
                "sbom",
                json!({"sbom": {"documentDescribes": ["SPDXRef-repo"], "packages": [
                    {"SPDXID": "SPDXRef-repo", "name": "com.github.o/r", "versionInfo": "main"},
                    {"SPDXID": "SPDXRef-orphan", "name": "orphan"},
                    {"SPDXID": "SPDXRef-orphan-2", "name": "orphan 2"},
                    {"versionInfo": "4.17.20", "externalRefs": purl("pkg:npm/lodash@4.17.20")},
                    {"versionInfo": "^1.0.0", "externalRefs": purl("pkg:npm/%40s/p")},
                    {"versionInfo": "4.12", "externalRefs": purl("pkg:maven/junit/junit@4.12")}
                ]}}),
            ),
            (
                "repo",
                json!({
                    "default_branch": "release/1",
                    "private": false,
                    "owner": {"type": "Organization", "login": "o"},
                    "security_and_analysis": {"secret_scanning": {"status": "enabled"}},
                    "url": "x"
                }),
            ),
            (
                "limited",
                json!({
                    "owner": {"type": "Organization", "login": "lim"},
                    "security_and_analysis": null
                }),
            ),
            (
                "dependabot",
                json!({
                    "message": "Dependabot alerts are disabled for this repository.",
                    "status": "403"
                }),
            ),
            (
                "code-scanning",
                json!({"message": "no analysis found", "status": "404"}),
            ),
            (
                "secret-scanning-0",
                json!([{"number": 1, "secret": "hunter2", "secret_type": "t"}]),
            ),
            (
                "secret-scanning-1",
                json!([{"number": 2, "secret": "x", "nested": [{"secret": "deep"}]}]),
            ),
            (
                "workflows",
                json!([
                    {"type": "file", "name": "ci.yml"},
                    {"type": "file", "name": "CI.yml"},
                    {"type": "dir", "name": "sub"},
                    {"type": "file", "name": ".evil.yml"},
                    {"type": "file", "name": "big.yml"},
                    {"type": "file", "name": "gone.yml"},
                    {"type": "file", "name": "huge.yml", "size": 10_000_000},
                    {"type": "file", "name": "CLAUDE.md"},
                    {"type": "file", "name": "AGENTS.md"},
                    {"type": "file", "name": "notes.txt"},
                    {"type": "file", "name": "release.yaml"}
                ]),
            ),
            ("many-alerts", json!(many_alerts)),
            ("many-workflows", workflows(WORKFLOW_LIMIT + 1)),
            ("limit-workflows", at_limit),
            ("limit-alerts", json!(limit_alerts)),
        ];
        for (name, value) in fixtures {
            fs::write(dir.join(format!("{name}.json")), value.to_string()).unwrap();
        }
        for page in 0..10 {
            let alerts: Vec<Value> = (0..100)
                .map(|n| json!({"number": page * 100 + n}))
                .collect();
            let path = dir.join(format!("hundred-{page}.json"));
            fs::write(path, Value::Array(alerts).to_string()).unwrap();
            // Short pages that always link another: only five are read.
            let ten: Vec<Value> = (0..10).map(|n| json!({"number": page * 10 + n})).collect();
            let path = dir.join(format!("ten-{page}.json"));
            fs::write(path, Value::Array(ten).to_string()).unwrap();
        }
        path.to_str().unwrap().to_owned()
    }

    fn slug(s: &str) -> RepoSlug {
        s.parse().unwrap()
    }

    fn file<'a>(repo: &'a Repo, name: &str) -> &'a str {
        let found = repo.files.iter().find(|(n, _)| n == name);
        &found.unwrap_or_else(|| panic!("no {name}")).1
    }

    fn settings(repo: &Repo) -> Value {
        serde_json::from_str(file(repo, "github/settings.json")).unwrap()
    }

    #[test]
    fn collects_every_part_and_records_what_is_off() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = fake_gh(tmp.path());
        let repo = collect(&gh, &slug("o/r")).unwrap();

        let names: Vec<String> = repo
            .components
            .iter()
            .map(|c| match &c.lookup {
                Lookup::Package(p) => {
                    format!("{}:{} {}", p.ecosystem.osv_name(), p.name, c.version)
                }
                Lookup::Product(p) => p.to_string(),
            })
            .collect();
        assert_eq!(names, ["npm:lodash 4.17.20", "npm:@s/p ^1.0.0"]);
        let found_in = &repo.components[0].found_in;
        assert!(matches!(found_in, FoundIn::DependencyGraph { repo } if repo == "o/r"));

        let settings = settings(&repo);
        assert_eq!(settings["dependabot_alerts"]["status"], 403);
        assert_eq!(
            settings["code_scanning_alerts"]["message"],
            "no analysis found"
        );
        assert_eq!(settings["secret_scanning_alerts"], json!({"open": 2}));
        assert_eq!(
            settings["vulnerability_alerts"],
            json!({"status": 204}),
            "on: no content"
        );
        assert_eq!(
            settings["default_branch_protection"]["message"], "Branch not protected",
            "the branch is one encoded path segment"
        );
        assert_eq!(
            settings["rulesets"],
            json!([["kept as listed"]]),
            "one page is not flattened"
        );
        assert_eq!(settings["actions_permissions"]["allowed_actions"], "all");
        assert_eq!(settings["actions_workflow_permissions"], NOT_COLLECTED);
        assert_eq!(settings["organization_two_factor_requirement"], true);
        assert_eq!(
            settings["security_and_analysis"]["secret_scanning"]["status"],
            "enabled"
        );
        let keys: Vec<&str> = settings
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(repo.settings, keys);

        let secrets = file(&repo, "github/secret-scanning-alerts.json");
        assert!(
            !secrets.contains("hunter2"),
            "the secret is removed: {secrets}"
        );
        assert!(!secrets.contains("deep"), "at any depth: {secrets}");
        assert!(secrets.contains("\"secret_type\""), "{secrets}");
        assert!(
            !repo.files.iter().any(|(n, _)| n.contains("dependabot")),
            "refused: no file"
        );
        assert_eq!(file(&repo, "github/workflows/ci.yml").trim(), "on: push");
        assert_eq!(
            file(&repo, "github/workflows/release.yaml").trim(),
            "on: release"
        );
        let workflows: Vec<&str> = repo
            .files
            .iter()
            .map(|(n, _)| n.as_str())
            .filter(|n| n.contains("workflows/"))
            .collect();
        assert_eq!(
            workflows,
            ["github/workflows/ci.yml", "github/workflows/release.yaml"],
            "only YAML files are workflows: no CLAUDE.md, AGENTS.md or notes.txt"
        );
        let summary: Value = serde_json::from_str(file(&repo, "github/repository.json")).unwrap();
        assert_eq!(summary["owner_type"], "Organization");
        assert!(summary.get("url").is_none(), "{summary}");

        let problems = repo.problems.join("\n");
        for expected in [
            "not checked: maven (1), no package URL (2)",
            "\".evil.yml\" is not a safe file name",
            "\"CI.yml\" differs from another file only in case",
            "workflow big.yml: 300000 bytes, over the 262144-byte limit",
            "workflow gone.yml:",
            "workflow huge.yml: 10000000 bytes, over the 262144-byte limit",
            "setting actions_workflow_permissions: unexpected answer",
        ] {
            assert!(problems.contains(expected), "{expected}: {problems}");
        }
        assert_eq!(repo.problems.len(), 7, "{problems}");
    }

    #[test]
    fn only_requests_that_failed_are_failed_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = fake_gh(tmp.path());
        let repo = collect(&gh, &slug("o/r")).unwrap();
        // Files left out by a limit or a name stay so on the next sweep, as does the refused
        // gone.yml, so only the broken answer is a failure.
        assert_eq!(
            repo.failed,
            [InventorySource::Setting {
                key: "actions_workflow_permissions".to_owned()
            },]
            .into()
        );
    }

    #[test]
    fn a_listing_or_alerts_that_could_not_be_read_are_failed_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = fake_gh(tmp.path());

        let flaky = collect(&gh, &slug("o/flaky")).unwrap();
        let dependabot = InventorySource::Alerts {
            name: "dependabot".to_owned(),
        };
        assert_eq!(
            flaky.failed,
            [dependabot, InventorySource::Workflows].into(),
            "a listing that failed, and alerts that are no list"
        );
        let shape = collect(&gh, &slug("o/shape")).unwrap();
        assert_eq!(
            shape.failed,
            [InventorySource::Workflows].into(),
            "a listing that is no folder"
        );
        let broken = collect(&gh, &slug("o/broken")).unwrap();
        let ci = InventorySource::Workflow {
            name: "ci.yml".to_owned(),
        };
        assert_eq!(broken.failed, [ci].into(), "a file that failed");
    }

    #[test]
    fn rate_limits_and_broken_answers_are_failures_not_settings() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = fake_gh(tmp.path());
        let repo = collect(&gh, &slug("o/limited")).unwrap();
        let settings = settings(&repo);
        assert_eq!(
            settings["dependabot_alerts"], NOT_COLLECTED,
            "an empty list from a failed request"
        );
        assert_eq!(
            settings["code_scanning_alerts"], NOT_COLLECTED,
            "an HTML error page"
        );
        assert_eq!(
            settings["organization_two_factor_requirement"],
            NOT_COLLECTED
        );
        assert_eq!(
            settings["secret_scanning_alerts"],
            json!({"open": "500 or more"})
        );
        assert!(
            settings.get("default_branch_protection").is_none(),
            "no default branch"
        );
        assert_eq!(
            settings["security_and_analysis"], NOT_VISIBLE,
            "null for a non-admin"
        );
        let alerts: Value =
            serde_json::from_str(file(&repo, "github/secret-scanning-alerts.json")).unwrap();
        assert_eq!(alerts.as_array().unwrap().len(), ALERT_LIMIT);

        let problems = repo.problems.join("\n");
        for expected in [
            "dependency graph: GitHub answered 403 for repos/o/limited/dependency-graph/sbom: \
             API rate limit exceeded",
            "dependabot alerts: `",
            "code-scanning alerts: `",
            "HTTP 502",
            "secret-scanning alerts: 500 or more open, only the first 500 are in the bundle",
            "workflows: 403: Must have admin rights",
            "names no default branch",
            "setting organization_two_factor_requirement: GitHub answered 403",
        ] {
            assert!(problems.contains(expected), "{expected}: {problems}");
        }
        assert!(
            !problems.contains("turn on the dependency graph"),
            "{problems}"
        );
        let alerts = |name: &str| InventorySource::Alerts {
            name: name.to_owned(),
        };
        let two_factor = InventorySource::Setting {
            key: TWO_FACTOR.to_owned(),
        };
        assert_eq!(
            repo.failed,
            [
                InventorySource::DependencyGraph,
                alerts("dependabot"),
                alerts("code-scanning"),
                two_factor,
            ]
            .into(),
            "a rate limit and a broken answer pass; the workflows' refusal lasts"
        );
    }

    /// Alerts are fetched a page at a time, following the cursor in each `Link` header, and
    /// no page past the limit is asked for.
    #[test]
    fn alerts_stop_at_the_page_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = fake_gh(tmp.path());
        let repo = collect(&gh, &slug("o/paged")).unwrap();
        let settings = settings(&repo);

        // Ten pages of 100 Dependabot alerts: five are read.
        assert_eq!(
            settings["dependabot_alerts"],
            json!({"open": "500 or more"})
        );
        let alerts: Value =
            serde_json::from_str(file(&repo, "github/dependabot-alerts.json")).unwrap();
        let numbers: Vec<u64> = alerts
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["number"].as_u64().unwrap())
            .collect();
        assert_eq!(numbers, (0..500).collect::<Vec<_>>());
        assert!(
            repo.problems.contains(
                &"dependabot alerts: 500 or more open, only the first 500 are in the bundle"
                    .to_owned()
            ),
            "{:?}",
            repo.problems
        );
        // Three pages of code scanning alerts, by page number: all are read.
        assert_eq!(settings["code_scanning_alerts"], json!({"open": 300}));
        // Five short pages that still link a sixth: the count read, not the limit.
        assert_eq!(
            settings["secret_scanning_alerts"],
            json!({"open": "50 or more"})
        );
        assert!(
            repo.problems.contains(
                &"secret-scanning alerts: 50 or more open, only the first 50 are in the bundle"
                    .to_owned()
            ),
            "{:?}",
            repo.problems
        );

        let calls = fs::read_to_string(tmp.path().join("calls")).unwrap();
        let dependabot: Vec<&str> = calls.lines().filter(|c| c.contains("dependabot")).collect();
        let first = "repos/o/paged/dependabot/alerts?state=open&per_page=100";
        assert_eq!(
            dependabot,
            [0, 1, 2, 3, 4].map(|n| if n == 0 {
                first.to_owned()
            } else {
                format!("{first}&after={n}")
            })
        );
    }

    #[test]
    fn next_cursor_takes_only_a_plain_cursor_of_the_next_link() {
        let head = |link: &str| format!("HTTP/2.0 200 OK\nX-A: b\r\n{link}\r\nX-C: d");
        let next = |link: &str| next_cursor(&head(link), "p");
        let link = "link: <https://x/repositories/1/a?state=open&page=1>; rel=\"prev\", \
                    <https://x/repositories/1/a?per_page=100&after=Y3U%3D&x=1>; rel=\"next\"";
        assert_eq!(next(link).unwrap().as_deref(), Some("after=Y3U%3D"));
        let last_only = "Link: <https://x/a?page=9>; rel=\"last\"";
        assert_eq!(next(last_only).unwrap(), None);
        assert_eq!(next_cursor("HTTP/2.0 200 OK\n", "p").unwrap(), None);
        let odd = "Link: <https://x/a?after=a&b>; rel=\"next\"";
        assert_eq!(next(odd).unwrap().as_deref(), Some("after=a"));
        // As GitHub sends it for issues: the cursor, then a page number it ignores.
        let both = "Link: <https://x/a?page=2&state=open&after=Y3U%3D>; rel=next";
        assert_eq!(next(both).unwrap().as_deref(), Some("after=Y3U%3D"));
        let page = "Link: <https://x/a?per_page=100&page=3>; rel=\"next\"";
        assert_eq!(next(page).unwrap().as_deref(), Some("page=3"));
        let lookalike = "Link: <https://x/a?pages=2&page=3>; rel=\"next\"";
        assert_eq!(next(lookalike).unwrap().as_deref(), Some("page=3"));
        for unusable in [
            "Link: <https://x/a?after=a%20b c>; rel=\"next\"",
            "Link: <https://x/a?after=&page=2>; rel=\"next\"",
            "Link: <https://x/a?per_page=100>; rel=\"next\"",
            "Link: <https://x/a>; rel=\"next\"",
        ] {
            let err = next(unusable).unwrap_err();
            assert!(matches!(err, GitHubError::Cursor { .. }), "{unusable}");
        }
    }

    #[test]
    fn limits_hold_at_their_edge() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = fake_gh(tmp.path());

        // Exactly at every limit: everything is kept and nothing is reported but the SBOM.
        let repo = collect(&gh, &slug("o/many")).unwrap();
        let workflows = repo
            .files
            .iter()
            .filter(|(n, _)| n.contains("workflows/"))
            .count();
        assert_eq!(workflows, WORKFLOW_LIMIT);
        assert_eq!(
            file(&repo, "github/workflows/w0.yml").len(),
            WORKFLOW_SIZE_LIMIT
        );
        let alerts: Value =
            serde_json::from_str(file(&repo, "github/secret-scanning-alerts.json")).unwrap();
        assert_eq!(alerts.as_array().unwrap().len(), ALERT_LIMIT);
        assert_eq!(repo.problems.len(), 1, "{:?}", repo.problems);
        assert_eq!(
            settings(&repo)[TWO_FACTOR],
            NOT_VISIBLE,
            "an org that hides the field"
        );
        assert!(
            repo.problems[0].contains("(404: Not Found)")
                && repo.problems[0]
                    .ends_with("turn on the dependency graph under Settings, Code security"),
            "{:?}",
            repo.problems
        );
        assert!(repo.failed.is_empty(), "a graph turned off stays off");

        let repo = collect(&gh, &slug("o/over")).unwrap();
        let refusal = json!({"status": 404, "message": "Not Found"});
        assert_eq!(
            settings(&repo)[TWO_FACTOR],
            refusal,
            "an org this login cannot see"
        );
        let workflows = repo
            .files
            .iter()
            .filter(|(n, _)| n.contains("workflows/"))
            .count();
        assert_eq!(workflows, WORKFLOW_LIMIT);
        let problems = repo.problems.join("\n");
        assert!(
            problems.contains(&format!(
                "workflows: {} files, only the first {WORKFLOW_LIMIT} were read",
                WORKFLOW_LIMIT + 1
            )),
            "{problems}"
        );
    }

    #[test]
    fn a_repository_that_cannot_be_read_stops_its_target() {
        let tmp = tempfile::tempdir().unwrap();
        let gh = fake_gh(tmp.path());
        let err = collect(&gh, &slug("o/missing")).unwrap_err();
        assert!(
            matches!(&err, GitHubError::Repo { message, .. } if message == "Not Found"),
            "{err:?}"
        );
        assert!(
            err.to_string().contains("can your gh login see it"),
            "{err}"
        );

        let err = collect(&gh, &slug("o/offline")).unwrap_err();
        assert!(matches!(err, GitHubError::Gh(_)), "{err:?}");
        assert!(err.to_string().contains("error connecting"), "{err}");

        let missing = tmp.path().join("no-gh");
        let err = collect(missing.to_str().unwrap(), &slug("o/r")).unwrap_err();
        assert!(matches!(err, GitHubError::NoGh), "{err:?}");
    }

    #[test]
    fn parses_package_urls() {
        let ok = |purl: &str| {
            let (package, version) = parse_purl(purl).unwrap();
            (
                format!("{}:{}", package.ecosystem.osv_name(), package.name),
                version,
            )
        };
        let v = |s: &str| Some(s.to_owned());
        assert_eq!(
            ok("pkg:npm/%40scope/name@1.2.3"),
            ("npm:@scope/name".into(), v("1.2.3"))
        );
        assert_eq!(
            ok("pkg:npm/@scope/name@1.2.3"),
            ("npm:@scope/name".into(), v("1.2.3"))
        );
        assert_eq!(ok("pkg:npm/@scope/name"), ("npm:@scope/name".into(), None));
        assert_eq!(
            ok("pkg:npm/@types"),
            ("npm:@types".into(), None),
            "a leading @ is the name"
        );
        assert_eq!(
            ok("pkg:cargo/serde@1.0.0"),
            ("crates.io:serde".into(), v("1.0.0"))
        );
        assert_eq!(
            ok("pkg:pypi/django@4.2?extra=x"),
            ("PyPI:django".into(), v("4.2"))
        );
        assert_eq!(
            ok("pkg:golang/github.com/cli/go-gh/v2@v2.13.0"),
            ("Go:github.com/cli/go-gh/v2".into(), v("v2.13.0"))
        );
        assert_eq!(
            ok("pkg:githubactions/actions/checkout@v4#sub"),
            ("GitHub Actions:actions/checkout".into(), v("v4"))
        );
        assert_eq!(ok("pkg:gem/rails"), ("RubyGems:rails".into(), None));
        assert_eq!(
            ok("pkg:githubactions/github/codeql-action/analyze@v3"),
            ("GitHub Actions:github/codeql-action".into(), v("v3")),
            "an action in a subfolder is its repository"
        );
        assert_eq!(ok("pkg:npm/left-pad@"), ("npm:left-pad".into(), None));

        assert_eq!(
            parse_purl("pkg:maven/junit/junit@4.12").unwrap_err(),
            "maven"
        );
        assert_eq!(parse_purl("npm/lodash").unwrap_err(), "not a package URL");
        assert_eq!(parse_purl("pkg:npm").unwrap_err(), "not a package URL");
        assert_eq!(
            parse_purl("pkg:npm/a%0Ab@1").unwrap_err(),
            "npm with an invalid name"
        );
        assert_eq!(percent_decode("a%2"), "a%2");
        assert_eq!(percent_decode("%zz%41"), "%zzA");
    }

    #[test]
    fn prompt_names_every_value_it_must_explain() {
        let prompt = include_str!("prompts/sweep-github.md");
        for value in [NOT_VISIBLE, NOT_COLLECTED] {
            assert!(prompt.contains(&format!("`\"{value}\"`")), "{value}");
        }
    }

    #[test]
    fn helpers() {
        assert_eq!(path_segment("release/1.0_a~b#c"), "release%2F1.0_a~b%23c");
        assert!(is_failure("API rate limit exceeded for user ID 1."));
        assert!(is_failure("You have exceeded a secondary rate limit."));
        assert!(is_failure("Resource not accessible by integration"));
        assert!(is_failure("Bad credentials"));
        assert!(!is_failure(
            "Dependabot alerts are disabled for this repository."
        ));
        assert_eq!(kind_of(&json!(null)), "nothing");
        assert_eq!(kind_of(&json!(true)), "a boolean");
        assert_eq!(kind_of(&json!(1)), "a number");
        assert_eq!(kind_of(&json!("s")), "a string");
        assert_eq!(kind_of(&json!([])), "a list");
        assert_eq!(kind_of(&json!({})), "an object");
    }

    #[test]
    fn what_changes_on_every_push_or_analysis_is_left_out_and_the_rest_kept() {
        let meta = |pushed: &str| {
            json!({"full_name": "o/r", "private": true, "default_branch": "main",
                "pushed_at": pushed, "owner": {"type": "User"}})
        };
        let summary = pretty(&repository_summary(&meta("2026-12-01T00:00:00Z")));
        assert_eq!(
            summary,
            pretty(&repository_summary(&meta("2026-12-15T09:00:00Z")))
        );
        assert!(!summary.contains("pushed_at"), "{summary}");
        assert!(summary.contains("\"default_branch\""), "{summary}");

        let alert = |updated: &str, sha: &str| {
            json!({"number": 3, "state": "open", "created_at": "2026-01-01T00:00:00Z",
                "updated_at": updated, "fixed_at": null, "dismissed_at": null,
                "rule": {"id": "js/xss", "severity": "error"},
                "most_recent_instance": {"ref": "refs/heads/main", "commit_sha": sha,
                    "state": "open", "location": {"path": "a.js", "start_line": 4}}})
        };
        let written = |updated: &str, sha: &str| {
            let mut alerts = vec![alert(updated, sha), json!("not an object")];
            alerts.iter_mut().for_each(remove_volatile);
            pretty(&Value::Array(alerts))
        };
        let first = written("2026-12-01T00:00:00Z", "aaaa");
        assert_eq!(first, written("2026-12-15T00:00:00Z", "bbbb"));
        let kept: Value = serde_json::from_str(&first).unwrap();
        let mut expected = alert("", "");
        expected.as_object_mut().unwrap().remove("updated_at");
        expected["most_recent_instance"]
            .as_object_mut()
            .unwrap()
            .remove("commit_sha");
        assert_eq!(kept, json!([expected, "not an object"]));
    }
}

#[cfg(test)]
mod percent_properties {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// Decoding what `path_segment` encoded gives the text back.
        #[test]
        fn decodes_what_was_encoded(text in any::<String>()) {
            prop_assert_eq!(percent_decode(&path_segment(&text)), text);
        }
    }
}
