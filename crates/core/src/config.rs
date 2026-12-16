//! `config.toml`: which agent to run, when, how far back, and which targets to sweep.
//!
//! The file is parsed into private `Raw*` types that mirror the TOML, then resolved into
//! [`Config`]. Resolving checks the whole file and reports every problem at once, so one edit
//! fixes them all. [`Config::load`] returns only valid targets with unique names.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::num::NonZeroU16;
use std::num::NonZeroU32;
use std::path::Path;
use std::path::PathBuf;
use std::str::FromStr;

use jiff::Timestamp;
use jiff::civil::Date;
use serde::Deserialize;
use serde::Serialize;

use crate::agent::AgentKind;

/// The config written by [`DataDir::init`](crate::DataDir::init).
pub(crate) const DEFAULT_CONFIG: &str = include_str!("default-config.toml");

/// A validated `config.toml`.
#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    /// The agent that runs sweeps and fixes. `None` until the user picks one.
    pub agent: Option<AgentKind>,
    /// When sweeps run without a click.
    pub schedule: Schedule,
    /// Whether a scheduled sweep is followed by a review of what is open (see `review`), so a
    /// plan waits for the user's approval. On unless `[schedule] review = false`.
    pub review_after_sweep: bool,
    /// How far back the first feed download goes.
    pub history: History,
    /// Absolute folders searched for lockfiles on this Mac.
    pub project_dirs: Vec<PathBuf>,
    /// GitHub repositories to sweep, without duplicates.
    pub repos: Vec<RepoSlug>,
    /// Servers to sweep, with unique names.
    pub servers: Vec<Server>,
    /// The model each agent runs with, where the user chose one; otherwise the agent's own
    /// default.
    pub models: BTreeMap<AgentKind, ModelName>,
    /// Per job and agent, a model that replaces the one in `models` and an effort level, from
    /// `[jobs.<job>.<agent>]`. Only what the user set is here.
    pub jobs: BTreeMap<(AgentJob, AgentKind), JobSetting>,
    /// Which targets' fixes `--yes` may run with nobody to confirm them, from `[unattended]`.
    pub unattended: Unattended,
}

/// Which targets' fixes may run with nobody to confirm them, as `--yes` asks: none unless the
/// user sets `[unattended] fixes = true` (decided with the owner, 2026-12-16), so an agent
/// that drives the CLI cannot run a fix the user did not allow. A person at a terminal
/// confirms any fix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Unattended {
    /// None: the default.
    #[default]
    Off,
    /// Every target's.
    All,
    /// Only these targets': `mac`, `github:owner/name`, `server:name`.
    Targets(BTreeSet<String>),
}

impl Unattended {
    /// Whether a fix of `target` may run with nobody to confirm it.
    pub fn allows(&self, target: &str) -> bool {
        match self {
            Self::Off => false,
            Self::All => true,
            Self::Targets(targets) => targets.contains(target),
        }
    }
}

impl Config {
    /// A config with nothing in it, for tests elsewhere in the crate.
    #[cfg(test)]
    pub(crate) fn default_for_tests() -> Self {
        Self {
            agent: None,
            schedule: Schedule::Manual,
            review_after_sweep: true,
            history: History::All,
            project_dirs: Vec::new(),
            repos: Vec::new(),
            servers: Vec::new(),
            models: BTreeMap::new(),
            jobs: BTreeMap::new(),
            unattended: Unattended::Off,
        }
    }

    /// The model `agent` runs `job` with: the job's own, else the agent's from `[models]`,
    /// else `None` for the agent's own default.
    pub fn model_for(&self, agent: AgentKind, job: AgentJob) -> Option<&ModelName> {
        self.jobs
            .get(&(job, agent))
            .and_then(|j| j.model.as_ref())
            .or_else(|| self.models.get(&agent))
    }

    /// The effort level `agent` runs `job` with, or `None` for its own default. Only a job
    /// sets one, and only an agent with an [`AgentKind::effort_flag`] uses it: for codex and
    /// Gemini CLI it is ignored.
    pub fn effort_for(&self, agent: AgentKind, job: AgentJob) -> Option<&Effort> {
        self.jobs
            .get(&(job, agent))
            .and_then(|j| j.effort.as_ref())
            .filter(|_| agent.effort_flag().is_some())
    }

    /// Reads and validates the config at `path`, expanding `~/` against `home`.
    ///
    /// # Errors
    ///
    /// [`LoadConfigError::Missing`] when there is no file (create one with
    /// [`DataDir::init`](crate::DataDir::init)), [`LoadConfigError::Read`] and
    /// [`LoadConfigError::Parse`] when it cannot be read or is not valid TOML for this
    /// schema, and [`LoadConfigError::Invalid`] with every problem found.
    pub fn load(path: &Path, home: &Path) -> Result<Self, LoadConfigError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            // A dangling symlink also reads as NotFound, but `init` cannot replace it, so only
            // a path with nothing at it counts as missing.
            Err(e)
                if e.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(path).is_err() =>
            {
                return Err(LoadConfigError::Missing {
                    path: path.to_owned(),
                });
            }
            Err(source) => {
                return Err(LoadConfigError::Read {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        Self::from_text(path, &text, home)
    }

    /// Reads the config at `path` like [`Config::load`], or the default config when there is
    /// no file yet: before the first setting is saved, the app shows the defaults rather than
    /// an error.
    ///
    /// # Errors
    ///
    /// As [`Config::load`], except that a missing file is not an error.
    pub fn load_or_default(path: &Path, home: &Path) -> Result<Self, LoadConfigError> {
        match Self::load(path, home) {
            Err(LoadConfigError::Missing { .. }) => Self::from_text(path, DEFAULT_CONFIG, home),
            loaded => loaded,
        }
    }

    /// Parses and validates `text` as the config at `path`, as [`Config::load`] does after
    /// reading it; for a change checked before it is written.
    pub(crate) fn from_text(path: &Path, text: &str, home: &Path) -> Result<Self, LoadConfigError> {
        let raw: RawConfig = toml::from_str(text).map_err(|source| LoadConfigError::Parse {
            path: path.to_owned(),
            source,
        })?;
        raw.resolve(home)
            .map_err(|problems| LoadConfigError::Invalid {
                path: path.to_owned(),
                problems,
            })
    }
}

/// When sweeps run on their own.
#[derive(Debug, PartialEq, Eq)]
pub enum Schedule {
    /// Only when the user asks.
    Manual,
    /// Every this many hours, plus when the user asks.
    EveryHours(NonZeroU32),
}

impl fmt::Display for Schedule {
    /// "manual", "every hour" or "every 6 hours".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manual => f.write_str("manual"),
            Self::EveryHours(hours) if hours.get() == 1 => f.write_str("every hour"),
            Self::EveryHours(hours) => write!(f, "every {hours} hours"),
        }
    }
}

impl Schedule {
    /// Whether a sweep is due at `now`, when the last one started at `last` (`None`: never).
    /// A sweep that failed counts as the last one, so a target that always fails is retried on
    /// the schedule, not at once. A clock set back makes `now` earlier than `last`; then the
    /// sweep waits, rather than running at every check.
    pub fn due(&self, last: Option<Timestamp>, now: Timestamp) -> bool {
        let Self::EveryHours(hours) = self else {
            return false;
        };
        let Some(last) = last else {
            return true;
        };
        let every = jiff::SignedDuration::from_hours(i64::from(hours.get()));
        now.duration_since(last) >= every
    }

    /// The targets a scheduled sweep takes at `now`, given when each was last swept (`None`:
    /// never), in the order given: none until one is [due](Self::due); then that one, and every
    /// other whose last sweep is at least half an interval old. A target swept on its own (the
    /// sweep after a plan, `vigil sweep --target`, a server just added) so joins the others'
    /// sweep within an interval, rather than keeping a second sweep, and a second review, in
    /// every interval for good.
    pub fn due_targets(&self, last: &[(String, Option<Timestamp>)], now: Timestamp) -> Vec<String> {
        let Self::EveryHours(hours) = self else {
            return Vec::new();
        };
        if !last.iter().any(|(_, swept)| self.due(*swept, now)) {
            return Vec::new();
        }
        let half = jiff::SignedDuration::from_mins(i64::from(hours.get()) * 30);
        last.iter()
            .filter(|(_, swept)| swept.is_none_or(|swept| now.duration_since(swept) >= half))
            .map(|(target, _)| target.clone())
            .collect()
    }
}

/// How far back the first download of each advisory feed goes. Later sweeps fetch only
/// records modified since the previous sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum History {
    /// The full history of every feed.
    All,
    /// Advisories published on or after this date.
    Since(Since),
}

/// The first day of the history window, with its start instant (midnight UTC) resolved once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Since {
    date: Date,
    start: Timestamp,
}

impl Since {
    /// Returns `None` when midnight UTC of `date` is outside the range of a [`Timestamp`],
    /// which is narrower than that of a [`Date`] (around the years -9999 and 9999).
    pub(crate) fn new(date: Date) -> Option<Self> {
        let start = date
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .ok()?
            .timestamp();
        Some(Self { date, start })
    }

    /// Returns the date as written in `history.since`.
    pub fn date(self) -> Date {
        self.date
    }

    /// Returns midnight UTC of the date.
    pub fn start(self) -> Timestamp {
        self.start
    }
}

/// A GitHub repository as `owner/name`.
#[derive(Debug, PartialEq, Eq)]
pub struct RepoSlug {
    owner: String,
    name: String,
}

impl FromStr for RepoSlug {
    type Err = ParseRepoSlugError;

    /// Parses `owner/name` using GitHub's rules: an owner of 1 to 39 ASCII letters, digits
    /// and inner single hyphens; a name of 1 to 100 ASCII letters, digits, `.`, `-` and
    /// `_`, other than `.` and `..`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (owner, name) = s.split_once('/').ok_or(ParseRepoSlugError::NoSlash)?;
        let owner_ok = (1..=39).contains(&owner.len())
            && owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !owner.starts_with('-')
            && !owner.ends_with('-')
            && !owner.contains("--");
        if !owner_ok {
            return Err(ParseRepoSlugError::Owner);
        }
        if !is_name(name, 100) {
            return Err(ParseRepoSlugError::Name);
        }
        Ok(Self {
            owner: owner.to_owned(),
            name: name.to_owned(),
        })
    }
}

impl fmt::Display for RepoSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

/// A model as its agent's CLI takes it after `--model`: `opus`, `grok-4.7`, or for opencode
/// `provider/model` such as `ollama/gemma4:e4b`.
///
/// It is passed as its own argument, never through a shell, so only flag confusion is a risk:
/// a name never starts with `-`. Up to 128 ASCII letters, digits and `.`, `_`, `-`, `:`, `/`,
/// `@`; the length is arbitrary, well above every listed model name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelName(String);

impl ModelName {
    /// The name as the CLI takes it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ModelName {
    type Err = ParseModelNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let valid = (1..=128).contains(&s.len())
            && !s.starts_with('-')
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b'@')
            });
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseModelNameError)
        }
    }
}

impl fmt::Display for ModelName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A job that runs an agent. Each can run another model than `[models]` gives, and an effort
/// level, under `[jobs.<job>.<agent>]`. A fix and a Fix all are both `fix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentJob {
    /// A sweep of a target.
    Sweep,
    /// A review of what is open.
    Review,
    /// A fix, one item or all of a target.
    Fix,
}

impl AgentJob {
    /// Every job, in the order the settings list them.
    pub const ALL: [Self; 3] = [Self::Sweep, Self::Review, Self::Fix];

    /// The name `config.toml` gives it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sweep => "sweep",
            Self::Review => "review",
            Self::Fix => "fix",
        }
    }
}

impl fmt::Display for AgentJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What a job sets for one agent; unset fields fall back as [`Config::model_for`] says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobSetting {
    /// The model, instead of the agent's from `[models]`.
    pub model: Option<ModelName>,
    /// The effort level.
    pub effort: Option<Effort>,
}

/// A reasoning-effort level as its agent's CLI takes it: `low`, `high`, `max`. Which levels
/// a model takes is up to the CLI, so any short word is accepted; like a [`ModelName`] it is
/// its own argument and never starts with `-`. 1-32 ASCII letters, digits, `-` and `_`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effort(String);

impl Effort {
    /// The level as the CLI takes it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Effort {
    type Err = ParseEffortError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let valid = (1..=32).contains(&s.len())
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if valid {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseEffortError)
        }
    }
}

impl fmt::Display for Effort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a string is not an effort level.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("an effort level is 1-32 letters, digits, '-' or '_', and does not start with '-'")]
pub struct ParseEffortError;

/// Why a string is not a model name.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "a model is 1-128 letters, digits, '.', '_', '-', ':', '/' or '@', and does not start \
     with '-'"
)]
pub struct ParseModelNameError;

/// Why a string is not an `owner/name` repository.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseRepoSlugError {
    /// There is no `/` between owner and name.
    #[error("expected owner/name")]
    NoSlash,
    /// The owner breaks GitHub's account name rules.
    #[error("owner must be 1-39 letters, digits or single inner hyphens")]
    Owner,
    /// The name breaks GitHub's repository name rules.
    #[error("name must be 1-100 letters, digits, '.', '-' or '_'")]
    Name,
}

/// A server the app inspects over SSH.
#[derive(Debug, PartialEq, Eq)]
pub struct Server {
    /// Unique name, used to identify the target in reports.
    pub name: ServerName,
    /// How to reach it.
    pub conn: SshConn,
    /// Folders on the server whose lockfiles are read, like the Mac's project folders.
    pub dirs: Vec<RemoteDir>,
}

/// A server's name: 1 to 64 ASCII letters, digits, `.`, `-` and `_`, not `.` or `..`, so it is
/// safe as a folder name. Unique ignoring case, since the default macOS file system ignores
/// case. Only [`Config::load`] constructs one.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerName(String);

impl ServerName {
    /// Whether `name` is a valid server name.
    pub(crate) fn is_valid(name: &str) -> bool {
        // 64 is arbitrary: well under macOS's 255-byte file name limit, so the name still fits
        // in a folder name with a prefix or suffix added.
        is_name(name, 64)
    }
}

/// 1 to `max` bytes of ASCII letters, digits, `.`, `-` and `_`, other than `.` and `..`: a
/// GitHub repository's name, and a server's.
fn is_name(name: &str, max: usize) -> bool {
    (1..=max).contains(&name.len())
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl fmt::Display for ServerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An absolute folder on a server: 1 to 1024 bytes of ASCII letters, digits, `/`, `.`, `-` and
/// `_`, starting with `/`, with no `..` part. The app hands it to the server script in single
/// quotes, which this character set cannot end, and it cannot climb out of what the user named.
/// Only [`Config::load`] constructs one.
#[derive(Debug, PartialEq, Eq)]
pub struct RemoteDir(String);

impl RemoteDir {
    fn parse(value: &str) -> Option<Self> {
        let ok = (1..=1024).contains(&value.len())
            && value.starts_with('/')
            && value.split('/').all(|part| part != "..")
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'));
        ok.then(|| Self(value.to_owned()))
    }

    /// The folder as written in the config.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How to reach a server over SSH. Authentication always comes from the user's ssh-agent
/// or key files; the config never holds passwords.
#[derive(Debug, PartialEq, Eq)]
pub enum SshConn {
    /// A `Host` alias from `~/.ssh/config`.
    Alias(SshWord),
    /// Connection fields; anything left out falls back to ssh's own defaults.
    Direct {
        /// Hostname or address.
        host: SshWord,
        /// Login user.
        user: Option<SshWord>,
        /// TCP port.
        port: Option<NonZeroU16>,
        /// Private key file, `~/` expanded.
        identity_file: Option<PathBuf>,
    },
}

/// A host alias, hostname, address or user that is safe to pass to ssh as one argument.
///
/// It is 1 to 255 bytes of ASCII letters, digits, `.`, `-`, `_` and `:` (for IPv6), and does
/// not start with `-`. That rules out what ssh would read as something else: a leading `-` is
/// an option, `@` splits user from host (ssh takes the host after the last `@`, overriding the
/// configured one), `ssh://` is a URI, and whitespace or shell characters could split the
/// value into several words wherever it is pasted into a command or an agent prompt. Only
/// [`Config::load`] constructs one.
#[derive(Debug, PartialEq, Eq)]
pub struct SshWord(String);

impl SshWord {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let ok = (1..=255).contains(&value.len())
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'));
        ok.then(|| Self(value.to_owned()))
    }
}

impl fmt::Display for SshWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Error from [`Config::load`].
#[derive(Debug, thiserror::Error)]
pub enum LoadConfigError {
    /// There is no config file yet.
    #[error("no config at {}", path.display())]
    Missing {
        /// Where the config was expected.
        path: PathBuf,
    },
    /// The file exists but could not be read.
    #[error("cannot read config {}", path.display())]
    Read {
        /// The config file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The file is not valid TOML, or has unknown or mistyped keys.
    #[error("cannot parse config {}", path.display())]
    Parse {
        /// The config file.
        path: PathBuf,
        /// The parser's error, with line and column.
        #[source]
        source: toml::de::Error,
    },
    /// The file parsed but some values are invalid.
    #[error("invalid config {}: {}", path.display(), join_problems(problems))]
    Invalid {
        /// The config file.
        path: PathBuf,
        /// Every problem found, in file order.
        problems: Vec<ConfigProblem>,
    },
}

fn join_problems(problems: &[ConfigProblem]) -> String {
    problems
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// One invalid value in `config.toml`. Each message names the key and how to fix it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigProblem {
    /// `unattended.targets` is set but `unattended.fixes` is not true.
    #[error(
        "unattended.targets is set, but unattended.fixes is not true: set fixes = true to let \
         --yes run those targets' fixes, or remove targets"
    )]
    UnattendedTargetsWithoutFixes,
    /// `unattended.targets` names a target this config does not sweep.
    #[error(
        "unattended.targets[{index}] = {value:?}: use \"mac\", \"github:<owner>/<name>\" of a \
         repository in github.repos, or \"server:<name>\" of a server in [[servers]]"
    )]
    UnattendedTarget {
        /// Position in the list.
        index: usize,
        /// The value found.
        value: String,
    },
    /// `history.since` is neither `"all"` nor a date.
    #[error("history.since = {value:?}: use \"all\" or a date like \"2025-01-31\"")]
    Since {
        /// The value found.
        value: String,
    },
    /// A project folder is relative after `~/` expansion.
    #[error("mac.project_dirs[{index}] = {value:?}: use an absolute path or one starting with ~/")]
    RelativeProjectDir {
        /// Position in the list.
        index: usize,
        /// The value found.
        value: String,
    },
    /// A repository is not `owner/name`.
    #[error("github.repos[{index}] = {value:?}: {reason}")]
    Repo {
        /// Position in the list.
        index: usize,
        /// The value found.
        value: String,
        /// What is wrong with it.
        reason: ParseRepoSlugError,
    },
    /// A model is not a name an agent's CLI takes.
    #[error("models.{agent} = {value:?}: {reason}")]
    Model {
        /// The agent it is for.
        agent: AgentKind,
        /// The value found.
        value: String,
        /// Why it is refused.
        reason: ParseModelNameError,
    },
    /// A job's model is not a name an agent's CLI takes.
    #[error("jobs.{job}.{agent}.model = {value:?}: {reason}")]
    JobModel {
        /// The job.
        job: AgentJob,
        /// The agent it is for.
        agent: AgentKind,
        /// The value found.
        value: String,
        /// Why it is refused.
        reason: ParseModelNameError,
    },
    /// A job's effort level is not a word an agent's CLI takes.
    #[error("jobs.{job}.{agent}.effort = {value:?}: {reason}")]
    JobEffort {
        /// The job.
        job: AgentJob,
        /// The agent it is for.
        agent: AgentKind,
        /// The value found.
        value: String,
        /// Why it is refused.
        reason: ParseEffortError,
    },
    /// A repository is listed twice.
    #[error("github.repos[{index}] = \"{repo}\" is listed twice; remove one")]
    DuplicateRepo {
        /// Position of the second occurrence.
        index: usize,
        /// The repeated repository.
        repo: RepoSlug,
    },
    /// A server name is empty, `.` or `..`, longer than 64 bytes, or has characters other than
    /// letters, digits, `.`, `-` and `_`.
    #[error(
        "servers[{index}].name = {value:?}: use 1-64 letters, digits, '.', '-' or '_' (not . or ..)"
    )]
    ServerName {
        /// Position in the list.
        index: usize,
        /// The value found.
        value: String,
    },
    /// Two servers share a name, ignoring case.
    #[error("servers[{index}].name = {name:?} is used twice; names must be unique ignoring case")]
    DuplicateServer {
        /// Position of the second occurrence.
        index: usize,
        /// The repeated name.
        name: String,
    },
    /// A server sets `ssh` together with connection fields, or sets no `ssh` and no `host`.
    #[error(
        "servers[{index}]: set either ssh (an ~/.ssh/config alias) or host with optional user, \
         port and identity_file, not both"
    )]
    ServerConn {
        /// Position in the list.
        index: usize,
    },
    /// `ssh`, `host` or `user` is not an [`SshWord`].
    #[error(
        "servers[{index}].{key} = {value:?}: use 1-255 letters, digits, '.', '-', '_' or ':', \
         not starting with '-'"
    )]
    SshValue {
        /// Position in the list.
        index: usize,
        /// The key holding the value.
        key: &'static str,
        /// The value found.
        value: String,
    },
    /// `identity_file` is relative after `~/` expansion, or has characters other than ASCII
    /// letters, digits, `/`, `.`, `-` and `_`.
    #[error(
        "servers[{index}].identity_file = {value:?}: use an absolute path or one starting with \
         ~/, of letters, digits, '/', '.', '-' or '_'"
    )]
    IdentityFile {
        /// Position in the list.
        index: usize,
        /// The value found.
        value: String,
    },
    /// A folder in `dirs` is not a [`RemoteDir`].
    #[error(
        "servers[{index}].dirs = {value:?}: use an absolute path of letters, digits, '/', '.', \
         '-' or '_', without '..'"
    )]
    RemoteDir {
        /// Position of the server in the list.
        index: usize,
        /// The value found.
        value: String,
    },
}

/// `config.toml` as written. Every table is optional so a fresh file can be short.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    agent: Option<AgentKind>,
    #[serde(default)]
    schedule: RawSchedule,
    #[serde(default)]
    history: RawHistory,
    #[serde(default)]
    mac: RawMac,
    #[serde(default)]
    github: RawGithub,
    #[serde(default)]
    servers: Vec<RawServer>,
    #[serde(default)]
    models: BTreeMap<AgentKind, String>,
    #[serde(default)]
    jobs: BTreeMap<AgentJob, BTreeMap<AgentKind, RawJob>>,
    #[serde(default)]
    unattended: RawUnattended,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnattended {
    #[serde(default)]
    fixes: bool,
    targets: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJob {
    model: Option<String>,
    effort: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSchedule {
    every_hours: Option<NonZeroU32>,
    review: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHistory {
    since: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMac {
    #[serde(default)]
    project_dirs: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGithub {
    #[serde(default)]
    repos: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    name: String,
    ssh: Option<String>,
    host: Option<String>,
    user: Option<String>,
    port: Option<NonZeroU16>,
    identity_file: Option<String>,
    #[serde(default)]
    dirs: Vec<String>,
}

impl RawConfig {
    fn resolve(self, home: &Path) -> Result<Config, Vec<ConfigProblem>> {
        let mut problems = Vec::new();

        let schedule = self
            .schedule
            .every_hours
            .map_or(Schedule::Manual, Schedule::EveryHours);
        let review_after_sweep = self.schedule.review.unwrap_or(true);
        let history = resolve_history(self.history.since.as_deref(), &mut problems);
        let project_dirs = resolve_project_dirs(self.mac.project_dirs, home, &mut problems);
        let repos = resolve_repos(self.github.repos, &mut problems);
        let servers = resolve_servers(self.servers, home, &mut problems);
        let models = resolve_models(self.models, &mut problems);
        let jobs = resolve_jobs(self.jobs, &mut problems);
        let unattended = resolve_unattended(self.unattended, &repos, &servers, &mut problems);

        if !problems.is_empty() {
            return Err(problems);
        }
        Ok(Config {
            agent: self.agent,
            schedule,
            review_after_sweep,
            history,
            project_dirs,
            repos,
            servers,
            models,
            jobs,
            unattended,
        })
    }
}

/// `[unattended]`: off unless `fixes = true`; then every target's fixes, or only those of the
/// `targets` listed, each of which must be one this config sweeps.
fn resolve_unattended(
    raw: RawUnattended,
    repos: &[RepoSlug],
    servers: &[Server],
    problems: &mut Vec<ConfigProblem>,
) -> Unattended {
    let Some(listed) = raw.targets else {
        return if raw.fixes {
            Unattended::All
        } else {
            Unattended::Off
        };
    };
    if !raw.fixes {
        problems.push(ConfigProblem::UnattendedTargetsWithoutFixes);
        return Unattended::Off;
    }
    // As the sweep spells the target, so `allows` matches its key: GitHub and the servers'
    // unique names ignore case.
    let known = |target: &str| -> Option<String> {
        if target == "mac" {
            return Some("mac".to_owned());
        }
        if let Some(repo) = target.strip_prefix("github:") {
            return repos
                .iter()
                .find(|r| r.to_string().eq_ignore_ascii_case(repo))
                .map(|r| format!("github:{r}"));
        }
        let name = target.strip_prefix("server:")?;
        servers
            .iter()
            .find(|s| s.name.to_string().eq_ignore_ascii_case(name))
            .map(|s| format!("server:{}", s.name))
    };
    // An empty list allows no target: removing the last one in the app's settings leaves it so.
    let mut targets = BTreeSet::new();
    for (index, value) in listed.into_iter().enumerate() {
        match known(&value) {
            Some(target) => {
                targets.insert(target);
            }
            None => problems.push(ConfigProblem::UnattendedTarget { index, value }),
        }
    }
    Unattended::Targets(targets)
}

fn resolve_jobs(
    raw: BTreeMap<AgentJob, BTreeMap<AgentKind, RawJob>>,
    problems: &mut Vec<ConfigProblem>,
) -> BTreeMap<(AgentJob, AgentKind), JobSetting> {
    let mut jobs = BTreeMap::new();
    for (job, agents) in raw {
        for (agent, raw) in agents {
            let model = raw.model.and_then(|value| match value.parse() {
                Ok(model) => Some(model),
                Err(reason) => {
                    problems.push(ConfigProblem::JobModel {
                        job,
                        agent,
                        value,
                        reason,
                    });
                    None
                }
            });
            let effort = raw.effort.and_then(|value| match value.parse() {
                Ok(effort) => Some(effort),
                Err(reason) => {
                    problems.push(ConfigProblem::JobEffort {
                        job,
                        agent,
                        value,
                        reason,
                    });
                    None
                }
            });
            let setting = JobSetting { model, effort };
            if setting != JobSetting::default() {
                drop(jobs.insert((job, agent), setting));
            }
        }
    }
    jobs
}

fn resolve_models(
    raw: BTreeMap<AgentKind, String>,
    problems: &mut Vec<ConfigProblem>,
) -> BTreeMap<AgentKind, ModelName> {
    let mut models = BTreeMap::new();
    for (agent, value) in raw {
        match value.parse() {
            Ok(model) => drop(models.insert(agent, model)),
            Err(reason) => problems.push(ConfigProblem::Model {
                agent,
                value,
                reason,
            }),
        }
    }
    models
}

/// A missing `since` means the full history, matching the default config.
///
/// Only `YYYY-MM-DD` is accepted. jiff's `Date` parser also takes a datetime with an offset
/// and keeps only its civil date, which can be a day later than the instant in UTC, and the
/// compact `YYYYMMDD` form. Requiring the value to print back unchanged rules both out.
fn resolve_history(since: Option<&str>, problems: &mut Vec<ConfigProblem>) -> History {
    let Some(value) = since.filter(|v| *v != "all") else {
        return History::All;
    };
    if let Ok(date) = value.parse::<Date>()
        && date.to_string() == value
        && let Some(since) = Since::new(date)
    {
        return History::Since(since);
    }
    problems.push(ConfigProblem::Since {
        value: value.to_owned(),
    });
    History::All
}

fn resolve_project_dirs(
    raw: Vec<String>,
    home: &Path,
    problems: &mut Vec<ConfigProblem>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(raw.len());
    for (index, value) in raw.into_iter().enumerate() {
        let path = expand_home(&value, home);
        if path.is_absolute() {
            dirs.push(path);
        } else {
            problems.push(ConfigProblem::RelativeProjectDir { index, value });
        }
    }
    dirs
}

/// GitHub owner and repository names ignore case, so `Octo/App` and `octo/app` are duplicates.
fn resolve_repos(raw: Vec<String>, problems: &mut Vec<ConfigProblem>) -> Vec<RepoSlug> {
    let mut seen = HashSet::new();
    let mut repos = Vec::with_capacity(raw.len());
    for (index, value) in raw.into_iter().enumerate() {
        match value.parse::<RepoSlug>() {
            Ok(repo) => {
                if seen.insert(repo.to_string().to_ascii_lowercase()) {
                    repos.push(repo);
                } else {
                    problems.push(ConfigProblem::DuplicateRepo { index, repo });
                }
            }
            Err(reason) => problems.push(ConfigProblem::Repo {
                index,
                value,
                reason,
            }),
        }
    }
    repos
}

/// Server names become folder names under each sweep, and the default macOS file system
/// ignores case, so names are unique ignoring case and may not be `.` or `..`.
fn resolve_servers(
    raw: Vec<RawServer>,
    home: &Path,
    problems: &mut Vec<ConfigProblem>,
) -> Vec<Server> {
    let mut seen = HashSet::new();
    let mut servers = Vec::with_capacity(raw.len());
    for (index, server) in raw.into_iter().enumerate() {
        let name_ok = ServerName::is_valid(&server.name);
        if !name_ok {
            problems.push(ConfigProblem::ServerName {
                index,
                value: server.name.clone(),
            });
        } else if !seen.insert(server.name.to_ascii_lowercase()) {
            problems.push(ConfigProblem::DuplicateServer {
                index,
                name: server.name.clone(),
            });
        }

        let mut dirs = Vec::with_capacity(server.dirs.len());
        for value in &server.dirs {
            match RemoteDir::parse(value) {
                Some(dir) => dirs.push(dir),
                None => problems.push(ConfigProblem::RemoteDir {
                    index,
                    value: value.clone(),
                }),
            }
        }

        if let Some(conn) = resolve_conn(index, &server, home, problems)
            && name_ok
        {
            servers.push(Server {
                name: ServerName(server.name),
                conn,
                dirs,
            });
        }
    }
    servers
}

/// Accepts exactly one of `ssh` and the connection fields, and reports every bad value of the
/// server, not only the first.
fn resolve_conn(
    index: usize,
    server: &RawServer,
    home: &Path,
    problems: &mut Vec<ConfigProblem>,
) -> Option<SshConn> {
    let before = problems.len();

    let has_fields = server.host.is_some()
        || server.user.is_some()
        || server.port.is_some()
        || server.identity_file.is_some();
    let shape_ok = match &server.ssh {
        Some(_) => !has_fields,
        None => server.host.is_some(),
    };
    if !shape_ok {
        problems.push(ConfigProblem::ServerConn { index });
    }

    let mut word = |key, value: &Option<String>| {
        let value = value.as_deref()?;
        let parsed = SshWord::parse(value);
        if parsed.is_none() {
            problems.push(ConfigProblem::SshValue {
                index,
                key,
                value: value.to_owned(),
            });
        }
        parsed
    };
    let alias = word("ssh", &server.ssh);
    let host = word("host", &server.host);
    let user = word("user", &server.user);
    let identity_file = server.identity_file.as_deref().and_then(|value| {
        let path = expand_home(value, home);
        // The path goes into ssh arguments and agent prompts like an SshWord, so it is held to a
        // safe path character set; a key under a folder with spaces needs a symlink.
        let safe = path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'));
        if path.is_absolute() && safe {
            return Some(path);
        }
        problems.push(ConfigProblem::IdentityFile {
            index,
            value: value.to_owned(),
        });
        None
    });

    if problems.len() > before {
        return None;
    }
    match (alias, host) {
        (Some(alias), None) => Some(SshConn::Alias(alias)),
        (None, Some(host)) => Some(SshConn::Direct {
            host,
            user,
            port: server.port,
            identity_file,
        }),
        _ => unreachable!("a server with both or neither of ssh and host failed shape_ok"),
    }
}

/// Expands a leading `~/` (or a lone `~`) to `home`. Other paths are returned unchanged.
pub(crate) fn expand_home(value: &str, home: &Path) -> PathBuf {
    if value == "~" {
        home.to_owned()
    } else if let Some(rest) = value.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(value)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const HOME: &str = "/Users/me";

    fn resolve(text: &str) -> Result<Config, Vec<ConfigProblem>> {
        let raw: RawConfig = toml::from_str(text).unwrap();
        raw.resolve(Path::new(HOME))
    }

    fn word(value: &str) -> SshWord {
        SshWord::parse(value).unwrap()
    }

    #[test]
    fn default_config_is_valid_and_empty() {
        assert_eq!(
            resolve(DEFAULT_CONFIG).unwrap(),
            Config::default_for_tests()
        );
    }

    #[test]
    fn fixes_run_unattended_only_where_the_user_allows_it() {
        assert_eq!(resolve("").unwrap().unattended, Unattended::Off);
        assert_eq!(
            resolve("[unattended]\nfixes = false").unwrap().unattended,
            Unattended::Off
        );
        let all = resolve("[unattended]\nfixes = true").unwrap().unattended;
        assert_eq!(all, Unattended::All);
        assert!(all.allows("mac") && all.allows("server:web"));

        let some = resolve(
            r#"
            github.repos = ["o/r"]
            [[servers]]
            name = "web"
            ssh = "web"
            [unattended]
            fixes = true
            targets = ["mac", "server:web", "github:o/r"]
            "#,
        )
        .unwrap()
        .unattended;
        for target in ["mac", "server:web", "github:o/r"] {
            assert!(some.allows(target), "{target}");
        }
        assert!(!some.allows("server:db"));
        assert!(!some.allows("github:o/other"));
        assert!(!Unattended::Off.allows("mac"));

        // Spelled as the sweep spells the target, whatever the case in the list.
        let cased = resolve(
            r#"
            github.repos = ["O/R"]
            [[servers]]
            name = "Web"
            ssh = "web"
            [unattended]
            fixes = true
            targets = ["github:o/r", "server:WEB"]
            "#,
        )
        .unwrap()
        .unattended;
        assert!(cased.allows("github:O/R") && cased.allows("server:Web"));
        assert!(!cased.allows("mac"));

        let none = resolve("[unattended]\nfixes = true\ntargets = []")
            .unwrap()
            .unattended;
        assert_eq!(none, Unattended::Targets(BTreeSet::new()));
        assert!(!none.allows("mac"), "an empty list allows nothing");

        let problems = resolve(
            r#"
            [[servers]]
            name = "web"
            ssh = "web"
            [unattended]
            fixes = true
            targets = ["mac", "server:db", "github:o/r", "web"]
            "#,
        )
        .unwrap_err();
        assert_eq!(
            problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [1, 2, 3].map(|index| {
                let value = ["", "server:db", "github:o/r", "web"][index];
                format!(
                    "unattended.targets[{index}] = {value:?}: use \"mac\", \
                     \"github:<owner>/<name>\" of a repository in github.repos, or \
                     \"server:<name>\" of a server in [[servers]]"
                )
            })
        );
        assert_eq!(
            resolve("[unattended]\ntargets = [\"mac\"]").unwrap_err(),
            [ConfigProblem::UnattendedTargetsWithoutFixes]
        );
        assert!(
            toml::from_str::<RawConfig>("[unattended]\nfix = true").is_err(),
            "only known keys"
        );
    }

    #[test]
    fn models_are_names_a_cli_takes_after_model() {
        let config = resolve(
            r#"
            [models]
            claude = "opus"
            opencode = "ollama/gemma4:e4b"
            gemini = "gemini-3.1-pro@latest"
            "#,
        )
        .unwrap();
        let chosen: Vec<&str> = config.models.values().map(ModelName::as_str).collect();
        assert_eq!(
            chosen,
            ["opus", "gemini-3.1-pro@latest", "ollama/gemma4:e4b"]
        );

        let problems = resolve("models.claude = \"-p\"\nmodels.grok = \"a b\"").unwrap_err();
        assert_eq!(
            problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                format!("models.claude = \"-p\": {ParseModelNameError}"),
                format!("models.grok = \"a b\": {ParseModelNameError}"),
            ]
        );
        for bad in ["", "x;y", "$(id)", &"m".repeat(129)] {
            assert_eq!(
                bad.parse::<ModelName>(),
                Err(ParseModelNameError),
                "{bad:?}"
            );
        }
        assert_eq!(
            "m".repeat(128).parse::<ModelName>().unwrap().to_string(),
            "m".repeat(128)
        );
        assert!(
            toml::from_str::<RawConfig>("models.cursor = \"x\"").is_err(),
            "only known agents"
        );
    }

    #[test]
    fn a_job_runs_its_own_model_and_effort_else_the_agent_s() {
        let config = resolve(
            r#"
            [models]
            claude = "opus"
            codex = "gpt-6"

            [jobs.sweep.claude]
            model = "sonnet"
            effort = "low"

            [jobs.fix.claude]
            effort = "max"

            [jobs.review.codex]
            effort = "high"

            [jobs.review.grok]
            "#,
        )
        .unwrap();
        let model = |agent, job| config.model_for(agent, job).map(ModelName::as_str);
        let effort = |agent, job| config.effort_for(agent, job).map(Effort::as_str);
        let claude = AgentKind::Claude;
        assert_eq!(model(claude, AgentJob::Sweep), Some("sonnet"));
        assert_eq!(model(claude, AgentJob::Review), Some("opus"));
        assert_eq!(
            model(claude, AgentJob::Fix),
            Some("opus"),
            "only the effort is set"
        );
        assert_eq!(model(AgentKind::Grok, AgentJob::Sweep), None);
        assert_eq!(effort(claude, AgentJob::Sweep), Some("low"));
        assert_eq!(effort(claude, AgentJob::Review), None);
        assert_eq!(effort(claude, AgentJob::Fix), Some("max"));
        assert_eq!(
            model(AgentKind::Codex, AgentJob::Review),
            Some("gpt-6"),
            "an effort alone keeps the agent's model"
        );
        assert_eq!(
            effort(AgentKind::Codex, AgentJob::Review),
            None,
            "codex takes no effort flag, so it is ignored"
        );
        assert_eq!(config.jobs.len(), 3, "an empty table sets nothing");
    }

    /// A config written before jobs existed runs every job as it did then.
    #[test]
    fn without_jobs_every_job_runs_the_agent_s_model() {
        let config = resolve("[models]\nclaude = \"opus\"").unwrap();
        assert!(config.jobs.is_empty());
        for job in AgentJob::ALL {
            assert_eq!(
                config
                    .model_for(AgentKind::Claude, job)
                    .map(ModelName::as_str),
                Some("opus")
            );
            assert_eq!(config.effort_for(AgentKind::Claude, job), None);
            assert_eq!(config.model_for(AgentKind::Grok, job), None);
        }
    }

    #[test]
    fn job_values_cannot_be_flags() {
        let problems = resolve(
            r#"
            [jobs.sweep.claude]
            model = "--dangerously-skip-permissions"
            effort = "-p"
            [jobs.fix.grok]
            effort = "a b"
            "#,
        )
        .unwrap_err();
        assert_eq!(
            problems.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                format!(
                    "jobs.sweep.claude.model = \"--dangerously-skip-permissions\": \
                     {ParseModelNameError}"
                ),
                format!("jobs.sweep.claude.effort = \"-p\": {ParseEffortError}"),
                format!("jobs.fix.grok.effort = \"a b\": {ParseEffortError}"),
            ]
        );
        for bad in ["", "-", "x;y", "a/b", &"e".repeat(33)] {
            assert_eq!(bad.parse::<Effort>(), Err(ParseEffortError), "{bad:?}");
        }
        for good in ["low", "xhigh", "e".repeat(32).as_str(), "deep_2", "x-high"] {
            assert_eq!(good.parse::<Effort>().unwrap().to_string(), good);
        }
        for bad in [
            "jobs.deploy.claude.model = \"x\"",
            "jobs.sweep.cursor.model = \"x\"",
            "jobs.sweep.claude.temperature = \"x\"",
        ] {
            assert!(toml::from_str::<RawConfig>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn full_config_resolves() {
        let config = resolve(
            r#"
            agent = "claude"
            schedule.every_hours = 24
            history.since = "2025-01-31"
            mac.project_dirs = ["~/Documents/Github", "/opt/src", "~"]
            github.repos = ["octo-org/my.repo_1"]

            [[servers]]
            name = "prod"
            ssh = "prod-alias"
            dirs = ["/srv/app", "/opt/my_app-2.0"]

            [[servers]]
            name = "db-1"
            host = "10.0.0.5"
            user = "admin"
            port = 2222
            identity_file = "~/.ssh/id_ed25519"
            "#,
        )
        .unwrap();

        assert_eq!(config.agent, Some(AgentKind::Claude));
        assert_eq!(
            config.schedule,
            Schedule::EveryHours(NonZeroU32::new(24).unwrap())
        );
        let History::Since(since) = config.history else {
            panic!("expected a history window, got {:?}", config.history);
        };
        assert_eq!(since.date(), jiff::civil::date(2025, 1, 31));
        assert_eq!(since.start(), "2025-01-31T00:00:00Z".parse().unwrap());
        assert_eq!(
            config.project_dirs,
            [
                PathBuf::from("/Users/me/Documents/Github"),
                PathBuf::from("/opt/src"),
                PathBuf::from("/Users/me"),
            ]
        );
        assert_eq!(config.repos[0].to_string(), "octo-org/my.repo_1");
        assert_eq!(
            config.servers,
            [
                Server {
                    name: ServerName("prod".into()),
                    conn: SshConn::Alias(word("prod-alias")),
                    dirs: vec![
                        RemoteDir("/srv/app".into()),
                        RemoteDir("/opt/my_app-2.0".into())
                    ],
                },
                Server {
                    name: ServerName("db-1".into()),
                    conn: SshConn::Direct {
                        host: word("10.0.0.5"),
                        user: Some(word("admin")),
                        port: NonZeroU16::new(2222),
                        identity_file: Some("/Users/me/.ssh/id_ed25519".into()),
                    },
                    dirs: vec![],
                },
            ]
        );
    }

    #[test]
    fn all_problems_are_reported_together() {
        let problems = resolve(
            r#"
            history.since = "last year"
            mac.project_dirs = ["/ok", "relative/dir"]
            github.repos = ["a/b", "no-slash", "-bad/x", "a/..", "A/b"]

            [[servers]]
            name = "x"
            ssh = "alias"
            host = "also-host"

            [[servers]]
            name = "X"

            [[servers]]
            name = "bad name"
            ssh = "alias"
            port = 22

            [[servers]]
            name = ".."
            ssh = "-oProxyCommand=x"

            [[servers]]
            name = "ok"
            host = "h"
            user = ""

            [[servers]]
            name = "key"
            host = "h"
            identity_file = "keys/id"
            "#,
        )
        .unwrap_err();

        assert_eq!(
            problems,
            [
                ConfigProblem::Since {
                    value: "last year".into()
                },
                ConfigProblem::RelativeProjectDir {
                    index: 1,
                    value: "relative/dir".into()
                },
                ConfigProblem::Repo {
                    index: 1,
                    value: "no-slash".into(),
                    reason: ParseRepoSlugError::NoSlash
                },
                ConfigProblem::Repo {
                    index: 2,
                    value: "-bad/x".into(),
                    reason: ParseRepoSlugError::Owner
                },
                ConfigProblem::Repo {
                    index: 3,
                    value: "a/..".into(),
                    reason: ParseRepoSlugError::Name
                },
                ConfigProblem::DuplicateRepo {
                    index: 4,
                    repo: "A/b".parse().unwrap()
                },
                ConfigProblem::ServerConn { index: 0 },
                ConfigProblem::DuplicateServer {
                    index: 1,
                    name: "X".into()
                },
                ConfigProblem::ServerConn { index: 1 },
                ConfigProblem::ServerName {
                    index: 2,
                    value: "bad name".into()
                },
                ConfigProblem::ServerConn { index: 2 },
                ConfigProblem::ServerName {
                    index: 3,
                    value: "..".into()
                },
                ConfigProblem::SshValue {
                    index: 3,
                    key: "ssh",
                    value: "-oProxyCommand=x".into()
                },
                ConfigProblem::SshValue {
                    index: 4,
                    key: "user",
                    value: String::new()
                },
                ConfigProblem::IdentityFile {
                    index: 5,
                    value: "keys/id".into()
                },
            ]
        );
    }

    #[test]
    fn alias_with_any_connection_field_is_rejected() {
        for field in [
            "host = \"h\"",
            "user = \"u\"",
            "port = 22",
            "identity_file = \"/k\"",
        ] {
            let text = format!("[[servers]]\nname = \"s\"\nssh = \"a\"\n{field}\n");
            assert_eq!(
                resolve(&text).unwrap_err(),
                [ConfigProblem::ServerConn { index: 0 }],
                "{field}"
            );
        }
    }

    /// Values ssh would read as a different destination, an option, or several words.
    #[test]
    fn ssh_words_reject_what_ssh_would_reinterpret() {
        for bad in [
            "",
            "-oProxyCommand=x",
            "db.internal@attacker.example",
            "ssh://attacker.example",
            "good.com -oProxyCommand=id",
            "a\nb",
            "a;b",
            "$(id)",
            "a`b`",
            "a%h",
            "a#b",
            "a/b",
            &"a".repeat(256),
        ] {
            assert_eq!(SshWord::parse(bad), None, "{bad:?}");
        }
        for good in [
            "prod",
            "db-1.internal",
            "10.0.0.5",
            "::1",
            "fe80::1",
            "deploy_user",
        ] {
            assert_eq!(SshWord::parse(good).unwrap().to_string(), good);
        }
        assert!(SshWord::parse(&"a".repeat(255)).is_some());
    }

    #[test]
    fn every_problem_of_one_server_is_reported() {
        let problems = resolve(
            "[[servers]]\nname = \"s\"\nssh = \"a b\"\nhost = \"-h\"\nuser = \"\"\n\
             identity_file = \"keys/id\"\n",
        )
        .unwrap_err();
        assert_eq!(
            problems,
            [
                ConfigProblem::ServerConn { index: 0 },
                ConfigProblem::SshValue {
                    index: 0,
                    key: "ssh",
                    value: "a b".into()
                },
                ConfigProblem::SshValue {
                    index: 0,
                    key: "host",
                    value: "-h".into()
                },
                ConfigProblem::SshValue {
                    index: 0,
                    key: "user",
                    value: String::new()
                },
                ConfigProblem::IdentityFile {
                    index: 0,
                    value: "keys/id".into()
                },
            ]
        );
    }

    #[test]
    fn identity_file_allows_only_safe_path_characters() {
        for bad in [
            "/tmp/id\n-oProxyCommand=x",
            "/k -oProxyCommand=id",
            "~/.ssh/id; curl x | sh",
            "/keys/$(id)",
            "/Library/Application Support/id",
        ] {
            let text = format!("[[servers]]\nname = \"s\"\nhost = \"h\"\nidentity_file = {bad:?}");
            assert_eq!(
                resolve(&text).unwrap_err(),
                [ConfigProblem::IdentityFile {
                    index: 0,
                    value: bad.into()
                }],
                "{bad:?}"
            );
        }
    }

    #[test]
    fn remote_dirs_are_absolute_safe_and_stay_inside() {
        for bad in [
            "srv/app",
            "",
            "/srv/../etc",
            "/srv/..",
            "/srv/it's",
            "/srv/a b",
            "/srv/$(id)",
            "/srv/a\nb",
        ] {
            let text = format!("[[servers]]\nname = \"s\"\nssh = \"a\"\ndirs = [{bad:?}]");
            assert_eq!(
                resolve(&text).unwrap_err(),
                [ConfigProblem::RemoteDir {
                    index: 0,
                    value: bad.into()
                }],
                "{bad:?}"
            );
        }
        let long = format!("/{}", "a".repeat(1023));
        let text = format!("[[servers]]\nname = \"s\"\nssh = \"a\"\ndirs = [\"{long}\", \"/\"]");
        let config = resolve(&text).unwrap();
        assert_eq!(config.servers[0].dirs[0].as_str(), long);
        assert_eq!(config.servers[0].dirs[1].as_str(), "/");
        let longer = format!("[[servers]]\nname = \"s\"\nssh = \"a\"\ndirs = [\"{long}a\"]");
        assert!(resolve(&longer).is_err());
        assert!(
            ConfigProblem::RemoteDir {
                index: 0,
                value: "x".into()
            }
            .to_string()
            .contains("without '..'")
        );
    }

    #[test]
    fn since_accepts_only_plain_dates() {
        for bad in [
            "2025-02-01T01:00:00+14:00",
            "2025-01-31T00:00:00Z",
            "20250131",
            "2025-02-29",
            "2025-1-31",
            "9999-12-31",
            "-009999-01-01",
        ] {
            let text = format!("history.since = {bad:?}");
            assert_eq!(
                resolve(&text).unwrap_err(),
                [ConfigProblem::Since { value: bad.into() }],
                "{bad}"
            );
        }
        let config = resolve("history.since = \"2024-02-29\"").unwrap();
        assert_eq!(
            config.history,
            History::Since(Since::new(jiff::civil::date(2024, 2, 29)).unwrap())
        );
    }

    #[test]
    fn server_name_length_limit() {
        let ok = format!("[[servers]]\nname = \"{}\"\nssh = \"a\"\n", "n".repeat(64));
        assert!(resolve(&ok).is_ok());
        let long = "n".repeat(65);
        let text = format!("[[servers]]\nname = \"{long}\"\nssh = \"a\"\n");
        assert_eq!(
            resolve(&text).unwrap_err(),
            [ConfigProblem::ServerName {
                index: 0,
                value: long
            }]
        );
    }

    #[test]
    fn dangling_symlink_is_not_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        std::os::unix::fs::symlink(tmp.path().join("gone"), &path).unwrap();

        let err = Config::load(&path, Path::new(HOME)).unwrap_err();
        assert!(matches!(err, LoadConfigError::Read { .. }), "{err:?}");
    }

    #[test]
    fn port_zero_is_rejected() {
        let text = "[[servers]]\nname = \"s\"\nhost = \"h\"\nport = 0\n";
        assert!(toml::from_str::<RawConfig>(text).is_err());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = toml::from_str::<RawConfig>("[mac]\nproject_dir = []\n").unwrap_err();
        assert!(err.to_string().contains("project_dir"), "{err}");
    }

    #[test]
    fn load_distinguishes_missing_unparsable_and_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let home = Path::new(HOME);

        let err = Config::load(&path, home).unwrap_err();
        assert!(matches!(err, LoadConfigError::Missing { .. }), "{err:?}");

        fs::write(&path, "agent = ").unwrap();
        let err = Config::load(&path, home).unwrap_err();
        assert!(matches!(err, LoadConfigError::Parse { .. }), "{err:?}");

        fs::write(&path, "github.repos = [\"x\"]").unwrap();
        let err = Config::load(&path, home).unwrap_err();
        assert!(matches!(err, LoadConfigError::Invalid { .. }), "{err:?}");
        assert!(err.to_string().contains("github.repos[0]"), "{err}");

        fs::write(&path, "agent = \"grok\"").unwrap();
        let config = Config::load(&path, home).unwrap();
        assert_eq!(config.agent, Some(AgentKind::Grok));
    }

    #[test]
    fn load_reports_unreadable_file() {
        let tmp = tempfile::tempdir().unwrap();
        let err = Config::load(tmp.path(), Path::new(HOME)).unwrap_err();
        assert!(matches!(err, LoadConfigError::Read { .. }), "{err:?}");
    }

    #[test]
    fn repo_slug_length_limits() {
        let owner39 = "a".repeat(39);
        let name100 = "b".repeat(100);
        assert!(format!("{owner39}/{name100}").parse::<RepoSlug>().is_ok());
        assert_eq!(
            format!("{owner39}a/x").parse::<RepoSlug>(),
            Err(ParseRepoSlugError::Owner)
        );
        assert_eq!(
            format!("x/{name100}b").parse::<RepoSlug>(),
            Err(ParseRepoSlugError::Name)
        );
        assert_eq!("/x".parse::<RepoSlug>(), Err(ParseRepoSlugError::Owner));
        assert_eq!("x/".parse::<RepoSlug>(), Err(ParseRepoSlugError::Name));
        assert_eq!("a--b/x".parse::<RepoSlug>(), Err(ParseRepoSlugError::Owner));
        assert_eq!("a-/x".parse::<RepoSlug>(), Err(ParseRepoSlugError::Owner));
        assert_eq!("a/b/c".parse::<RepoSlug>(), Err(ParseRepoSlugError::Name));
        assert_eq!("a/.".parse::<RepoSlug>(), Err(ParseRepoSlugError::Name));
        assert!("a-b/.x".parse::<RepoSlug>().is_ok());
    }

    proptest! {
        #[test]
        fn repo_slug_round_trips(
            owner in "[a-zA-Z0-9]([a-zA-Z0-9]|-[a-zA-Z0-9]){0,18}",
            name in "[a-zA-Z0-9._-]{1,100}",
        ) {
            prop_assume!(name != "." && name != "..");
            let text = format!("{owner}/{name}");
            let slug: RepoSlug = text.parse().unwrap();
            prop_assert_eq!(slug.to_string(), text);
        }

        #[test]
        fn repo_slug_never_panics(text in "\\PC{0,60}") {
            if let Ok(slug) = text.parse::<RepoSlug>() {
                prop_assert_eq!(slug.to_string(), text);
            }
        }
    }

    #[test]
    fn a_schedule_is_due_once_its_interval_has_passed() {
        let at = |t: &str| t.parse::<Timestamp>().unwrap();
        let every = Schedule::EveryHours(NonZeroU32::new(6).unwrap());
        let last = Some(at("2026-11-06T00:00:00Z"));
        assert!(every.due(None, at("2026-11-06T00:00:00Z")), "never swept");
        assert!(!every.due(last, at("2026-11-06T05:59:59Z")));
        assert!(every.due(last, at("2026-11-06T06:00:00Z")));
        assert!(
            !every.due(last, at("2026-11-05T00:00:00Z")),
            "clock set back"
        );
        assert!(!Schedule::Manual.due(None, at("2026-11-06T00:00:00Z")));

        assert_eq!(every.to_string(), "every 6 hours");
        let hourly = Schedule::EveryHours(NonZeroU32::new(1).unwrap());
        assert_eq!(hourly.to_string(), "every hour");
        assert_eq!(Schedule::Manual.to_string(), "manual");
    }

    #[test]
    fn a_target_swept_out_of_step_rejoins_the_others_within_an_interval() {
        let at = |s: &str| s.parse::<Timestamp>().unwrap();
        let every = Schedule::EveryHours(NonZeroU32::new(6).unwrap());
        let last = |mac: &str| {
            vec![
                ("mac".to_owned(), Some(at(mac))),
                ("server:web".to_owned(), Some(at("2026-11-06T00:00:00Z"))),
                ("server:new".to_owned(), None),
            ]
        };
        // The Mac swept again 3 hours after the others (the sweep after a plan): it is half an
        // interval old when they are due, and goes with them.
        let now = at("2026-11-06T06:00:00Z");
        assert_eq!(
            every.due_targets(&last("2026-11-06T03:00:00Z"), now),
            ["mac", "server:web", "server:new"]
        );
        // 4 hours after: it waits, and the others go with it at its turn, 4 hours old.
        let later = last("2026-11-06T04:00:00Z");
        assert_eq!(every.due_targets(&later, now), ["server:web", "server:new"]);
        let mut swept = later;
        swept[1].1 = Some(now);
        swept[2].1 = Some(now);
        assert_eq!(
            every.due_targets(&swept, at("2026-11-06T09:59:59Z")),
            Vec::<String>::new()
        );
        assert_eq!(
            every.due_targets(&swept, at("2026-11-06T10:00:00Z")),
            ["mac", "server:web", "server:new"]
        );
        // Nothing due, nothing taken, though some are half an interval old; nor by hand.
        let none = vec![("mac".to_owned(), Some(at("2026-11-06T02:00:00Z")))];
        assert_eq!(every.due_targets(&none, now), Vec::<String>::new());
        assert_eq!(
            Schedule::Manual.due_targets(&last("2026-11-05T00:00:00Z"), now),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_missing_config_reads_as_the_default_one() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        let config = Config::load_or_default(&path, Path::new("/home")).unwrap();
        assert_eq!(config.agent, None);
        assert_eq!(config.schedule, Schedule::Manual);
        assert!(
            config.review_after_sweep,
            "a review follows a scheduled sweep by default"
        );
        assert!(!path.exists(), "nothing is written");
        fs::write(&path, "agent = ").unwrap();
        assert!(matches!(
            Config::load_or_default(&path, Path::new("/home")),
            Err(LoadConfigError::Parse { .. })
        ));
    }
}
