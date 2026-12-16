//! `vigil set` and `vigil target add|remove`: the app's settings from the command line. Each
//! goes through the core's [`save_setting`], as the app's do, so the file keeps its comments
//! and layout, a change that would make it invalid is refused with nothing written, and two
//! saves at once never drop one another's change.

use std::num::NonZeroU32;

use clap::Subcommand;
use vigil_core::AgentJob;
use vigil_core::AgentKind;
use vigil_core::Config;
use vigil_core::Setting;

/// Every agent, by the name `config.toml` gives it.
const AGENTS: [AgentKind; 5] = [
    AgentKind::Claude,
    AgentKind::Grok,
    AgentKind::Codex,
    AgentKind::Gemini,
    AgentKind::Opencode,
];

/// What `none`, `manual` and `default` say: unset.
const UNSET: [&str; 3] = ["none", "manual", "default"];

/// The agent `name` names, as `config.toml` writes it.
fn agent(name: &str) -> Result<AgentKind, String> {
    AGENTS
        .into_iter()
        .find(|agent| agent.binary() == name)
        .ok_or_else(|| format!("expected one of {}", names(AGENTS.map(AgentKind::binary))))
}

/// A value, or `None` where the word says to unset it. Its own type, as clap reads an
/// `Option` field as an argument that may be left out.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Or<T>(Option<T>);

/// The agent `name` names, or none for `none`.
fn agent_or_none(name: &str) -> Result<Or<AgentKind>, String> {
    if name.eq_ignore_ascii_case("none") {
        return Ok(Or(None));
    }
    agent(name)
        .map(|agent| Or(Some(agent)))
        .map_err(|e| format!("{e}, or none to unset it"))
}

/// The job `name` names.
fn job(name: &str) -> Result<AgentJob, String> {
    AgentJob::ALL
        .into_iter()
        .find(|job| job.name() == name)
        .ok_or_else(|| {
            format!(
                "expected one of {}",
                names(AgentJob::ALL.map(AgentJob::name))
            )
        })
}

/// The interval `text` gives in whole hours, or none for `manual`.
fn hours(text: &str) -> Result<Or<u32>, String> {
    if text.eq_ignore_ascii_case("manual") {
        return Ok(Or(None));
    }
    text.parse::<NonZeroU32>()
        .map(|hours| Or(Some(hours.get())))
        .map_err(|_| {
            "expected a number of hours from 1, or manual to sweep only on demand".to_owned()
        })
}

/// `on` or `off`.
fn on_off(text: &str) -> Result<bool, String> {
    match text {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("expected on or off".to_owned()),
    }
}

/// `names` as `a, b or c`.
fn names<const N: usize>(names: [&str; N]) -> String {
    match names.split_last() {
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// `text`, or `None` when it says to unset the value.
fn value(text: &str) -> Option<String> {
    let word = text.trim();
    (!UNSET.iter().any(|unset| unset.eq_ignore_ascii_case(word))).then(|| text.to_owned())
}

/// A setting `vigil set` changes.
#[derive(Debug, Subcommand)]
pub(crate) enum SetAction {
    /// The agent sweeps, reviews and fixes run with: claude, grok, codex, gemini or opencode,
    /// or none to unset it.
    Agent {
        /// The agent.
        #[arg(value_parser = agent_or_none, value_name = "AGENT|none")]
        agent: Or<AgentKind>,
    },
    /// Sweep every this many hours, or manual to sweep only when asked.
    Schedule {
        /// The interval in hours.
        #[arg(value_parser = hours, value_name = "HOURS|manual")]
        every_hours: Or<u32>,
    },
    /// Whether a review follows each scheduled sweep: on (the default) or off.
    Review {
        /// On or off.
        #[arg(value_parser = on_off, value_name = "on|off", action = clap::ArgAction::Set)]
        after_sweep: bool,
    },
    /// How far back the first advisory download goes: all, or a date like 2025-01-31.
    History {
        /// All, or a date.
        #[arg(value_name = "all|DATE")]
        since: String,
    },
    /// The model an agent runs with, as its CLI takes it, or default to leave it to the agent.
    Model {
        /// The agent.
        #[arg(value_parser = agent)]
        agent: AgentKind,
        /// The model.
        #[arg(value_name = "MODEL|default")]
        model: String,
    },
    /// What an agent runs one job with: sweep, review or fix. One of --model and --effort left
    /// out keeps what it was; given as default it is unset, and the job then runs the agent's
    /// model, at its CLI's own effort.
    #[command(group(clap::ArgGroup::new("what").args(["model", "effort"]).required(true).multiple(true)))]
    Job {
        /// The job.
        #[arg(value_parser = job)]
        job: AgentJob,
        /// The agent.
        #[arg(value_parser = agent)]
        agent: AgentKind,
        /// The model, as the agent's CLI takes it.
        #[arg(long)]
        model: Option<String>,
        /// The effort level, as the agent's CLI takes it: low, high, max, ...
        #[arg(long)]
        effort: Option<String>,
    },
}

/// What to add or remove with `vigil target`.
#[derive(Debug, Subcommand)]
pub(crate) enum TargetKind {
    /// A folder searched for lockfiles on this Mac, absolute or starting with ~/.
    Folder {
        /// The folder.
        dir: String,
    },
    /// A GitHub repository, as owner/name, read with `gh` and your gh login.
    Repo {
        /// The repository.
        #[arg(value_name = "OWNER/NAME")]
        repo: String,
    },
    /// A server reached through an alias from ~/.ssh/config, named after the alias; refused when
    /// a server has that name already. Removed by its name.
    Server {
        /// The ssh alias, or the server's name to remove it.
        #[arg(value_name = "ALIAS|NAME")]
        name: String,
    },
}

/// Adding or removing a target.
#[derive(Debug, Subcommand)]
pub(crate) enum TargetAction {
    /// Add a target to sweep. A folder or repository there already is left as it is.
    Add {
        #[command(subcommand)]
        kind: TargetKind,
    },
    /// Stop sweeping a target. Its sweeps stay in the data folder until it is added again or
    /// they are deleted by hand.
    Remove {
        #[command(subcommand)]
        kind: TargetKind,
    },
}

impl SetAction {
    /// The core's change for this action on `config`, the config as it is when it is valid: a
    /// job keeps the model or effort the command leaves out.
    pub(crate) fn setting(&self, config: Option<&Config>) -> Setting {
        match self {
            Self::Agent { agent } => Setting::Agent { agent: agent.0 },
            Self::Schedule { every_hours } => Setting::Schedule {
                every_hours: every_hours.0,
            },
            Self::Review { after_sweep } => Setting::Review {
                after_sweep: *after_sweep,
            },
            Self::History { since } => Setting::History {
                since: since.clone(),
            },
            Self::Model { agent, model } => Setting::Model {
                agent: *agent,
                model: value(model),
            },
            Self::Job {
                job,
                agent,
                model,
                effort,
            } => {
                let now = config.and_then(|config| config.jobs.get(&(*job, *agent)));
                Setting::Job {
                    job: *job,
                    agent: *agent,
                    model: model.as_deref().map_or_else(
                        || {
                            now.and_then(|own| own.model.as_ref())
                                .map(ToString::to_string)
                        },
                        value,
                    ),
                    effort: effort.as_deref().map_or_else(
                        || {
                            now.and_then(|own| own.effort.as_ref())
                                .map(ToString::to_string)
                        },
                        value,
                    ),
                }
            }
        }
    }
}

impl TargetAction {
    /// The core's change for this action.
    pub(crate) fn setting(&self) -> Setting {
        match self {
            Self::Add { kind } => match kind {
                TargetKind::Folder { dir } => Setting::AddFolder { dir: dir.clone() },
                TargetKind::Repo { repo } => Setting::AddRepo { repo: repo.clone() },
                TargetKind::Server { name } => Setting::AddServer { ssh: name.clone() },
            },
            Self::Remove { kind } => match kind {
                TargetKind::Folder { dir } => Setting::RemoveFolder { dir: dir.clone() },
                TargetKind::Repo { repo } => Setting::RemoveRepo { repo: repo.clone() },
                TargetKind::Server { name } => Setting::RemoveServer { name: name.clone() },
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_parse_to_what_they_name() {
        assert_eq!(agent("codex"), Ok(AgentKind::Codex));
        assert!(matches!(agent_or_none("none"), Ok(Or(None))));
        let error = agent_or_none("Claude").unwrap_err();
        assert_eq!(
            error,
            "expected one of claude, grok, codex, gemini or opencode, or none to unset it"
        );
        assert_eq!(job("review"), Ok(AgentJob::Review));
        assert_eq!(
            job("audit").unwrap_err(),
            "expected one of sweep, review or fix"
        );
        assert!(matches!(hours("6"), Ok(Or(Some(6)))));
        assert!(matches!(hours("manual"), Ok(Or(None))));
        assert!(hours("-1").is_err());
        assert_eq!(on_off("off"), Ok(false));
        assert_eq!(on_off("on"), Ok(true));
        assert!(on_off("yes").is_err());
        assert_eq!(names(["a"]), "a");
    }

    #[test]
    fn default_unsets_a_model_and_an_effort() {
        let set = SetAction::Job {
            job: AgentJob::Fix,
            agent: AgentKind::Claude,
            model: Some("default".to_owned()),
            effort: Some("high".to_owned()),
        };
        assert!(matches!(
            set.setting(None),
            Setting::Job { model: None, effort: Some(effort), .. } if effort == "high"
        ));
        let set = SetAction::Model {
            agent: AgentKind::Grok,
            model: "grok-5".to_owned(),
        };
        assert!(matches!(
            set.setting(None),
            Setting::Model { model: Some(model), .. } if model == "grok-5"
        ));
        assert_eq!(value(" none "), None);
    }
}
