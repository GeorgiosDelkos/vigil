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
use crate::agent::PROMPT_LINE;
use crate::cancel::Cancel;
use crate::findings;
use crate::sweep::plain;
use crate::usage::Ledger;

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
    /// The run's folder: the agent reads `bundle/` in it and logs to `agent-<attempt>.log`.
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

impl AnswerFile {
    /// Runs the agent with the command `command` builds for the bundle and prompt, and checks
    /// the file it wrote with `validate`, once more with the problems if it is rejected.
    /// `progress` is told each attempt, from 1, before it starts.
    ///
    /// The second attempt continues the first run's session when the agent reported one
    /// (Claude Code), so it is given only [`Self::retry_prompt`] and keeps what it read;
    /// otherwise, or when that resumed run exits non-zero without writing the file (its session
    /// may not have been kept), it starts afresh with [`PROMPT_LINE`] before the retry prompt.
    /// Each run logs to `agent-<n>.log`, `n` counting runs from 1.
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
        let mut prompt = PROMPT_LINE.to_owned();
        // The first run's session and the retry prompt alone, to continue it with.
        let mut resume: Option<(String, String)> = None;
        let mut runs = 0;
        let mut last = Vec::new();
        for attempt in 1..=2 {
            progress(attempt);
            let mut resuming = resume.take();
            let (exited, log, answer) = loop {
                runs += 1;
                let log = run.dir.join(format!("agent-{runs}.log"));
                let (text, session) = match &resuming {
                    Some((session, retry)) => (retry.as_str(), Some(session)),
                    None => (prompt.as_str(), None),
                };
                let mut built = command(&bundle, text).map_err(Unanswered::Agent)?;
                if let Some(session) = session {
                    agent.resume(&mut built, session);
                }
                let exited = agent
                    .run(&built, &log, run.cancel, run.ledger)
                    .map_err(Unanswered::Agent)?;
                let answer = findings::read(&path);
                let unwritten = !exited.status.success()
                    && matches!(&answer, Err(e) if e.kind() == io::ErrorKind::NotFound);
                if resuming.take().is_some() && unwritten {
                    continue;
                }
                break (exited, log, answer);
            };
            let status = exited.status;
            let (problems, unread) = match answer {
                Ok(text) => match validate(&text) {
                    Ok(valid) => return Ok(valid),
                    Err(problems) => (problems, None),
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound && !status.success() => {
                    return Err(Unanswered::Unwritten(format!(
                        "{agent} exited with {status} without writing {file}; see {} (is it \
                         logged in?)",
                        log.display()
                    )));
                }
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
            let retry = self.retry_prompt(unread.as_ref(), &problems);
            prompt = format!("{PROMPT_LINE} {retry}");
            resume = exited.session.map(|session| (session, retry));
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
