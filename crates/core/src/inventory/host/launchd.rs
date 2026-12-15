//! What launchd has loaded now, from one `launchctl dumpstate` (owner's request, 2026-12-14).
//!
//! The launch folders and Background Task Management's records say what should start; launchd
//! says what is loaded. A job loaded with `launchctl bootstrap` from a property list anywhere
//! else (an app's own folder under `~/Library/Application Support`), and a helper an app
//! registered and that stays registered after the app is gone, are in neither. On the Mac this
//! was written on, one of each was found among 963 loaded jobs.
//!
//! `dumpstate` prints every domain this user may see (`system`, `gui/<uid>`, a `user/<uid>` for
//! each account, the system's own among them, and one `pid/<pid>` per process for its XPC
//! services) as blocks: `<domain>/<label> = {`, then
//! one key per line, indented by one tab (`path = ...`, `program = ...`, `arguments = {`), and
//! `}` at the start of a line. The layout is launchd's own and not documented; it was read on
//! macOS 27.2, as `launchctl print` shows each job. A block that does not fit is skipped, never
//! guessed at.

use std::collections::BTreeSet;

/// The domains read: the system's and this user's. `pid/<pid>` domains hold the XPC services of
/// running processes, which go with the process, not with startup; other accounts' `user/<uid>`
/// domains are theirs, as their launch agents are.
const DOMAINS: [&str; 3] = ["system", "gui", "user"];

/// One job launchd has loaded.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Job {
    /// `system`, `gui` or `user`, without the user id: one Mac, one user.
    pub(super) domain: String,
    pub(super) label: String,
    /// The property list it was loaded from, or launchd's note in its place:
    /// `(submitted by smd.444)` for one an app registered.
    pub(super) path: Option<String>,
    pub(super) program: Option<String>,
    pub(super) arguments: Vec<String>,
    /// The bundle identifier of the app that registered it, for a helper.
    pub(super) parent_bundle: Option<String>,
    /// Which part of macOS manages it: `com.apple.xpc.ServiceManagement` for a helper an app
    /// registered.
    pub(super) managed_by: Option<String>,
}

impl Job {
    /// The name its item and an issue use: `launchd:<domain>/<label>`, not an absolute path, so
    /// it is never taken for a file another source reads.
    pub(super) fn name(&self) -> String {
        format!("{PREFIX}{}/{}", self.domain, self.label)
    }

    /// Who submitted it, from a `path` that is launchd's note rather than a file:
    /// `smd` from `(submitted by smd.444)`.
    pub(super) fn submitted_by(&self) -> Option<&str> {
        let note = self.path.as_deref()?.strip_prefix("(submitted by ")?;
        let name = note.trim_end_matches(')');
        Some(name.split(['.', '[']).next().unwrap_or(name))
    }

    /// Its `path` as the bundle shows it: launchd's note without the submitter's process id,
    /// `(submitted by smd)` for `(submitted by smd.444)`, since the id changes with each start of
    /// `smd` and the job is the same. A path stays as it is.
    pub(super) fn loaded_from(&self) -> Option<String> {
        match self.submitted_by() {
            Some(name) => Some(format!("(submitted by {name})")),
            None => self.path.clone(),
        }
    }
}

/// What every item this module gives is named with.
pub(crate) const PREFIX: &str = "launchd:";

/// The jobs of the system's domain and of the domains of the user `uid` in `dumpstate`'s
/// output, in its order, each once. Without `uid` (`id` failed), the system's only. Every block
/// is read to its end, so a block of a domain not read cannot be taken for jobs.
pub(super) fn parse(dump: &str, uid: Option<u32>) -> Vec<Job> {
    let mut jobs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut lines = dump.lines();
    while let Some(line) = lines.next() {
        let Some((owner, mut job)) = header(line) else {
            continue;
        };
        let read = owner.is_none_or(|owner| Some(owner) == uid);
        let mut in_arguments = false;
        for line in lines.by_ref() {
            if line.starts_with('}') {
                break;
            }
            if in_arguments {
                if line == "\t}" {
                    in_arguments = false;
                } else if let Some(argument) = line.strip_prefix("\t\t") {
                    job.arguments.push(argument.to_owned());
                }
                continue;
            }
            // One tab: the job's own keys. Deeper lines belong to a nested block.
            let Some(own) = line.strip_prefix('\t').filter(|l| !l.starts_with('\t')) else {
                continue;
            };
            if own == "arguments = {" {
                in_arguments = true;
                continue;
            }
            let Some((key, value)) = own.split_once(" = ") else {
                continue;
            };
            let value = Some(value.to_owned());
            match key {
                "path" => job.path = value,
                "program" => job.program = value,
                "parent bundle identifier" => job.parent_bundle = value,
                "managed_by" => job.managed_by = value,
                _ => {}
            }
        }
        if read && seen.insert(job.name()) {
            jobs.push(job);
        }
    }
    jobs
}

/// The job a block's first line starts, `gui/501/<label> = {`, with the user whose domain it
/// is in (`None` for the system's).
fn header(line: &str) -> Option<(Option<u32>, Job)> {
    let (name, rest) = line.split_once(" = ")?;
    if rest != "{" {
        return None;
    }
    let (owner, domain, label) = match name.split_once('/')? {
        ("system", label) => (None, "system", label),
        (domain @ ("gui" | "user"), rest) => {
            let (uid, label) = rest.split_once('/')?;
            if !uid.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (Some(uid.parse().ok()?), domain, label)
        }
        _ => return None,
    };
    debug_assert!(DOMAINS.contains(&domain));
    // A label never holds a space or a slash; a line that has one is not a job's header.
    if label.is_empty() || label.contains([' ', '/']) {
        return None;
    }
    let job = Job {
        domain: domain.to_owned(),
        label: label.to_owned(),
        ..Job::default()
    };
    Some((owner, job))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A `dumpstate` excerpt shaped as macOS 27.2 prints it.
    pub(crate) const DUMP: &str = "\
gui/501 = {
\ttype = login
\tservices = {
\t\t     907      - \tcom.apple.syncdefaultsd
\t}
}

gui/501/com.superlogical.rex.server.83 = {
\tactive count = 1
\tpath = /Users/me/Library/Application Support/rex/servers/83/com.superlogical.rex.server.83.plist
\ttype = LaunchAgent
\tstate = running

\tprogram = /Users/me/Library/Application Support/com.superlogical.rex/Rex Server.app/Contents/MacOS/rex
\targuments = {
\t\t/Users/me/Library/Application Support/com.superlogical.rex/Rex Server.app/Contents/MacOS/rex
\t\tserve
\t}

\tenvironment = {
\t\tpath = /not/the/job's
\t}
}

gui/501/com.spotify.client.startuphelper = {
\tpath = (submitted by smd.444)
\ttype = Submitted
\tmanaged_by = com.apple.xpc.ServiceManagement
\tstate = not running
\tparent bundle identifier = com.spotify.client
}

user/501/com.spotify.client.startuphelper = {
\tpath = (submitted by smd.444)
\tparent bundle identifier = com.spotify.client
}

user/502/com.example.other-account = {
\tpath = /Users/other/Library/LaunchAgents/x.plist
}

pid/921/com.apple.something.xpc = {
\tpath = /System/Library/x.plist
}

system/com.docker.vmnetd = {
\tpath = /Library/LaunchDaemons/com.docker.vmnetd.plist
\tstate = running
\tprogram = /Library/PrivilegedHelperTools/com.docker.vmnetd
}
";

    #[test]
    fn reads_each_job_of_the_system_and_this_user_once() {
        let jobs = parse(DUMP, Some(501));
        let names: Vec<String> = jobs.iter().map(Job::name).collect();
        assert_eq!(
            names,
            [
                "launchd:gui/com.superlogical.rex.server.83",
                "launchd:gui/com.spotify.client.startuphelper",
                "launchd:user/com.spotify.client.startuphelper",
                "launchd:system/com.docker.vmnetd",
            ]
        );
        let rex = &jobs[0];
        assert_eq!(
            rex.path.as_deref(),
            Some(
                "/Users/me/Library/Application Support/rex/servers/83/\
                 com.superlogical.rex.server.83.plist"
            ),
            "a nested block's path is not the job's"
        );
        assert_eq!(rex.arguments.len(), 2);
        assert_eq!(rex.arguments[1], "serve");
        assert_eq!(rex.submitted_by(), None);
        assert_eq!(rex.loaded_from(), rex.path);

        let spotify = &jobs[1];
        assert_eq!(spotify.program, None);
        assert_eq!(spotify.parent_bundle.as_deref(), Some("com.spotify.client"));
        assert_eq!(
            spotify.managed_by.as_deref(),
            Some("com.apple.xpc.ServiceManagement")
        );
        assert_eq!(spotify.submitted_by(), Some("smd"));
        assert_eq!(spotify.loaded_from().as_deref(), Some("(submitted by smd)"));

        let system: Vec<String> = parse(DUMP, None).iter().map(Job::name).collect();
        assert_eq!(
            system,
            ["launchd:system/com.docker.vmnetd"],
            "no user, no user's jobs"
        );
    }

    #[test]
    fn skips_what_is_not_a_job_header() {
        for line in [
            "gui/501 = {",
            "gui/me/x = {",
            "gui//x = {",
            "pid/1/x = {",
            "system/a b = {",
            "system/x = 1",
            "launchd = {",
        ] {
            assert_eq!(header(line), None, "{line}");
        }
        let submitted = |path: &str| Job {
            path: Some(path.to_owned()),
            ..Job::default()
        };
        assert_eq!(
            submitted("(submitted by smd[94095])").submitted_by(),
            Some("smd")
        );
        assert_eq!(
            submitted("(submitted by smd[94095])").loaded_from(),
            submitted("(submitted by smd.17)").loaded_from(),
            "no process id"
        );
        assert_eq!(Job::default().loaded_from(), None);
        assert_eq!(
            submitted("(submitted by runningboardd.521)").submitted_by(),
            Some("runningboardd")
        );
        assert_eq!(
            submitted("/Library/LaunchDaemons/x.plist").submitted_by(),
            None
        );
    }
}
