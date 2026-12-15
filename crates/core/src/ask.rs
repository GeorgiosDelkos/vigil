//! Asking a restricted agent for the one file it writes in its bundle: a sweep's
//! `findings.json`, a review's `decisions.json`. The agent runs, Vigil checks the file, and a
//! file it rejects is set aside and asked for once more, with the problems listed, in the same
//! session where the agent can continue one.

use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use crate::agent::AgentError;
use crate::agent::AgentKind;
use crate::agent::Exited;
use crate::agent::PROMPT_LINE;
use crate::cancel::Cancel;
use crate::findings;
use crate::sweep::plain;
use crate::usage::Ledger;
use crate::usage::Session;

/// The file an agent is asked for, and how a retry asks for it again.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AnswerFile {
    /// Its name in the bundle: `findings.json`.
    pub(crate) file: &'static str,
    /// Where a rejected one is moved, kept for the agent to correct and so that it cannot pass
    /// for the next answer: `findings.rejected.json`.
    pub(crate) rejected: &'static str,
    /// The most problems a retry prompt lists.
    pub(crate) problems: usize,
    /// The most characters of each problem a retry prompt lists: a problem can quote the
    /// agent's text.
    pub(crate) problem_chars: usize,
}

/// Where and as what the agent runs.
#[derive(Clone, Copy)]
pub(crate) struct Run<'a> {
    pub(crate) agent: AgentKind,
    /// The run's folder: the agent reads `bundle/` in it, and each agent run logs to
    /// `agent-<n>.log`, `n` counting runs from 1.
    pub(crate) dir: &'a Path,
    pub(crate) cancel: &'a Cancel,
    pub(crate) ledger: &'a Ledger<'a>,
}

/// Why an agent gave no answer that passed.
#[derive(Debug)]
pub(crate) enum Unanswered {
    /// The command could not be built, or the agent could not start, be followed, or was
    /// cancelled.
    Agent(AgentError),
    /// It exited non-zero without writing the file: the reason, naming its log.
    Unwritten(String),
    /// A rejected file could not be moved to `path`.
    SetAside { path: PathBuf, source: io::Error },
    /// The file was rejected twice: the second time's problems.
    Rejected(Vec<String>),
}

/// One agent run of an attempt, and what it left at the answer file's path.
struct Ran {
    exited: Exited,
    log: PathBuf,
    answer: io::Result<String>,
}

impl Ran {
    /// Whether it exited non-zero without writing the file.
    fn unwritten(&self) -> bool {
        !self.exited.status.success()
            && matches!(&self.answer, Err(e) if e.kind() == io::ErrorKind::NotFound)
    }
}

impl AnswerFile {
    /// Runs the agent with the command `command` builds for the bundle and prompt, and checks
    /// the file it wrote with `validate`, once more with the problems if it is rejected.
    /// `progress` is told each attempt, from 1, before it starts.
    ///
    /// The second attempt continues the first run's session when the agent reported one
    /// (Claude Code), so it is given only [`Self::retry_prompt`] and keeps what it read, and its
    /// usage is recorded as what it added to the session. Otherwise, or when that resumed run
    /// exits non-zero without writing the file (its session may not have been kept), the retry
    /// is one fresh run with [`PROMPT_LINE`] before the retry prompt. So an answer takes at most
    /// three runs, each logged to `agent-<n>.log`, `n` counting runs from 1.
    ///
    /// A file that passes counts even when the agent then exits non-zero: the answer is in the
    /// file. An agent that cannot start, or exits non-zero without a file, is not retried, since
    /// the same command would fail the same way; one that wrote a file that cannot be read (a
    /// link, a FIFO, a file too large) is, as for a rejected file. The second attempt's rejected
    /// file stays where it is: moving it would replace the first one's, and a failed move would
    /// hide that the answer was rejected.
    pub(crate) fn ask<T>(
        &self,
        run: &Run<'_>,
        command: impl Fn(&Path, &str) -> Result<Command, AgentError>,
        validate: impl Fn(&str) -> Result<T, Vec<String>>,
        mut progress: impl FnMut(u8),
    ) -> Result<T, Unanswered> {
        let file = self.file;
        let agent = run.agent;
        let bundle = run.dir.join("bundle");
        let path = bundle.join(file);
        let rejected = bundle.join(self.rejected);
        // Run `n`, logged in `agent-<n>.log`: `prompt` alone, continuing `resumes` when given.
        let start = |n: u8, prompt: &str, resumes: Option<&Session>| {
            let log = run.dir.join(format!("agent-{n}.log"));
            let mut built = command(&bundle, prompt).map_err(Unanswered::Agent)?;
            if let Some(session) = resumes {
                agent.resume(&mut built, &session.id);
            }
            let ledger = Ledger {
                counted: resumes.map(|session| &session.usage),
                ..*run.ledger
            };
            let exited = agent
                .run(&built, &log, run.cancel, &ledger)
                .map_err(Unanswered::Agent)?;
            let answer = findings::read(&path);
            Ok(Ran {
                exited,
                log,
                answer,
            })
        };
        // After a rejected first attempt: the retry prompt alone, and the session to continue.
        let mut retry: Option<(String, Option<Session>)> = None;
        let mut last = Vec::new();
        for attempt in 1..=2 {
            progress(attempt);
            let ran = match &retry {
                None => start(1, PROMPT_LINE, None)?,
                Some((retry, Some(session))) => {
                    let resumed = start(2, retry, Some(session))?;
                    // Its session may not have been kept: the retry is run once more, afresh.
                    if resumed.unwritten() {
                        start(3, &format!("{PROMPT_LINE} {retry}"), None)?
                    } else {
                        resumed
                    }
                }
                Some((retry, None)) => start(2, &format!("{PROMPT_LINE} {retry}"), None)?,
            };
            let status = ran.exited.status;
            if ran.unwritten() {
                return Err(Unanswered::Unwritten(format!(
                    "{agent} exited with {status} without writing {file}; see {} (is it logged \
                     in?)",
                    ran.log.display()
                )));
            }
            let (problems, unread) = match ran.answer {
                Ok(text) => match validate(&text) {
                    Ok(valid) => return Ok(valid),
                    Err(problems) => (problems, None),
                },
                Err(e) => (vec![format!("{file} could not be read: {e}")], Some(e)),
            };
            if attempt == 2 {
                last = problems;
                break;
            }
            if let Err(source) = fs::rename(&path, &rejected)
                && source.kind() != io::ErrorKind::NotFound
            {
                return Err(Unanswered::SetAside {
                    path: rejected,
                    source,
                });
            }
            let prompt = self.retry_prompt(unread.as_ref(), &problems);
            retry = Some((prompt, ran.exited.session));
        }
        Err(Unanswered::Rejected(last))
    }

    /// What happened to the first attempt's file, for the retry prompt: rejected, or, when
    /// `findings::read` refused it with `unread`, missing or set aside (a link, a FIFO, a file
    /// too large).
    pub(crate) fn previous(&self, unread: Option<&io::Error>) -> String {
        match unread {
            Some(e) if e.kind() == io::ErrorKind::NotFound => "is missing".to_owned(),
            Some(_) => {
                format!("could not be read and was moved to {}", self.rejected)
            }
            None => format!("was rejected and moved to {}", self.rejected),
        }
    }

    /// What the second attempt is told: what happened to the first one's file (see
    /// [`Self::previous`]), and its first [`Self::problems`] problems, each cut to
    /// [`Self::problem_chars`]. It is the whole prompt of a resumed run, which still has the
    /// instructions; a fresh run gets [`PROMPT_LINE`] before it.
    pub(crate) fn retry_prompt(&self, unread: Option<&io::Error>, problems: &[String]) -> String {
        let listed: Vec<String> = problems
            .iter()
            .take(self.problems)
            .map(|p| plain(p).chars().take(self.problem_chars).collect())
            .collect();
        let more = match problems.len().saturating_sub(self.problems) {
            0 => String::new(),
            n => format!("\n- and {n} more like these"),
        };
        format!(
            "Your {file} {previous}; fix these problems and write {file} again:\n- \
             {}{more}",
            listed.join("\n- "),
            file = self.file,
            previous = self.previous(unread),
        )
    }
}
