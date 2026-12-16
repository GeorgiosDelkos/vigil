//! A home for end-to-end tests: a fake agent, `gh`, `ssh` and login shell, no network, and a
//! data folder with a config.toml.
//!
//! Every feed request goes to a dead proxy, so the bundle holds the inventory and no
//! advisories. The fake agent's behaviour is chosen by `CLAUDE_FAKE_MODE`; it counts its runs in
//! `CLAUDE_FAKE_COUNTER`, under the home's `agent/` folder, where it also keeps what it was
//! given. Both carry Claude Code's prefix, since a sweep passes on only the variables in its
//! allowlist.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

use crate::common::executable;

pub(crate) const FAKE_AGENT: &str = r#"#!/bin/sh
echo "path: $PATH"
# The login shell's PATH is made up; this script needs cat.
PATH=/usr/bin:/bin
n=$(cat "$CLAUDE_FAKE_COUNTER" 2>/dev/null || echo 0)
n=$((n + 1))
echo $n > "$CLAUDE_FAKE_COUNTER"
test -f PROMPT.md || { echo "no PROMPT.md in $(pwd)" >&2; exit 9; }
echo "args: $*"
# What this run was given, kept for the test: a fix's folder is deleted once it is recorded.
seen="$CLAUDE_FAKE_COUNTER.seen"
mkdir -p "$seen"
cp PROMPT.md "$seen/"
for f in fix.json fixes.json items.json; do if [ -f $f ]; then cp $f "$seen/"; fi; done
pwd > "$seen/dir"
env > "$seen/env"
echo "$*" > "$seen/args"
# A repository fix's branch, for the fake gh's pull request.
grep -o 'vigil/fix-[0-9a-f]*-[0-9T.]*Z' PROMPT.md | head -n 1 > "$CLAUDE_FAKE_COUNTER.branch"
# A Fix all reports each item on a line of results.jsonl.
report() {
  printf '{"key": "%s", "outcome": "%s", "summary": "%s"}\n' "$1" "$2" "$3" >> results.jsonl
}
# One issue about `{"$1": "$2"}`, of severity $3, naming its fix as the prompts ask.
issue() {
  printf '{"fixes": {"f": {"summary": "s", "steps": [], "commands": []}},
    "findings": [], "issues": [{"subject": {"%s": "%s"}, "severity": "%s",
    "evidence": "e", "explanation": "x", "fix": "f"}]}\n' "$1" "$2" "$3" > findings.json
}
# The first "path" in the JSON lines file $1 that ends with $2.
path() { grep -o '"path":"[^"]*'"$2"'"' "$1" | head -n 1 | cut -d'"' -f4; }
SESSION=0f8fad5b-d9cb-469f-a165-70867728950e
# `due`, for a scheduled sweep and the review after it: the review's run has items.json.
mode=$CLAUDE_FAKE_MODE
if [ "$mode" = due ]; then
  if [ -f items.json ]; then mode=review; else mode=server-issues; fi
fi
case "$mode:$n" in
  ok:*) echo '{"findings": [], "issues": []}' > findings.json ;;
  issue:*)
    if [ -f github/workflows/ci.yml ]; then
      issue file github/workflows/ci.yml medium
    else
      echo '{"findings": [], "issues": []}' > findings.json
    fi ;;
  login-item:*) issue item "$(path mac/persistence.jsonl Gone.app)" low ;;
  startup-file:*) issue item "$(path mac/persistence.jsonl /\.zshrc)" high ;;
  extension:*) issue item "$(path mac/persistence.jsonl \.systemextension)" high ;;
  dylib:*) issue item "$(path mac/dylibs.jsonl /MacOS/Hijack)" medium ;;
  keyboard:*) issue keyboard "$(path mac/keyboard.jsonl /tapper)" high ;;
  browser:*) issue item "$(path mac/persistence.jsonl /Extensions/abc)" medium ;;
  retry:1) echo '{"findings": [], "issues": [], "bogus": 1}' > findings.json ;;
  resume:1|resume-lost:1|resume-silent:1)
    echo '{"findings": [], "issues": [], "bogus": 1}' > findings.json
    # Claude Code's JSON result: a retry continues its session.
    echo '{"type": "result", "result": "first", "session_id": "'"$SESSION"'",
      "modelUsage": {"m": {"inputTokens": 2, "outputTokens": 1, "costUSD": 0.25}}}' | tr -d '\n'
    echo ;;
  resume:*)
    echo '{"findings": [], "issues": []}' > findings.json
    # A resumed run reports the totals of the whole session.
    echo '{"type": "result", "result": "second", "session_id": "'"$SESSION"'",
      "modelUsage": {"m": {"inputTokens": 5, "outputTokens": 3, "costUSD": 0.75}}}' | tr -d '\n'
    echo ;;
  resume-silent:*) ;;
  resume-lost:2) echo "No conversation found with session ID: $SESSION" >&2; exit 1 ;;
  resume-lost:*) echo '{"findings": [], "issues": []}' > findings.json ;;
  retry:*) echo '{"findings": [], "issues": []}' > findings.json ;;
  bad:*) echo 'not json' > findings.json ;;
  twice:1) echo 'first answer' > findings.json ;;
  twice:*) echo 'second answer' > findings.json ;;
  link-crash:1) ln -s /etc/hosts findings.json; exit 3 ;;
  link-crash:*) echo '{"findings": [], "issues": []}' > findings.json ;;
  silent:*) ;;
  partial:*) echo '{"outcome": "partial", "summary": "half"}' > result.json ;;
  fix:*)
    echo '{"outcome": "fixed", "summary": "pinned the action",
      "pull_request": "https://github.com/o/r/pull/7"}' > result.json ;;
  push-main:*)
    echo 2222222222222222222222222222222222222222 > "$CLAUDE_FAKE_COUNTER.main"
    echo '{"outcome": "fixed", "summary": "pinned the action"}' > result.json ;;
  no-pr:*) echo '{"outcome": "fixed", "summary": "pinned the action"}' > result.json ;;
  crash:*) exit 3 ;;
  hang:*|second-hangs:2) sleep 60 & echo $! > "$CLAUDE_FAKE_COUNTER.child"; wait ;;
  hang-stubborn:*)
    # Ignores SIGTERM, so a cancel waits out the grace period before SIGKILL.
    trap '' TERM
    sleep 60 & echo $! > "$CLAUDE_FAKE_COUNTER.child"; wait ;;
  second-hangs:*) echo '{"findings": [], "issues": []}' > findings.json ;;
  late-crash:*) echo '{"findings": [], "issues": []}' > findings.json; exit 3 ;;
  server-issues:*)
    if [ -f server/listening.txt ]; then
      echo '{"findings": [], "issues": [
        {"subject": {"file": "server/listening.txt"}, "severity": "high", "evidence": "e",
         "explanation": "x", "fix": {"summary": "close redis", "steps": ["bind it locally"],
         "commands": ["sudo systemctl stop redis"]}},
        {"subject": {"file": "server/system.json"}, "severity": "medium", "evidence": "e",
         "explanation": "x", "fix": {"summary": "upgrade openssl", "steps": [],
         "commands": ["sudo apt-get install --only-upgrade openssl"]}}
      ]}' > findings.json
    else
      echo '{"findings": [], "issues": []}' > findings.json
    fi ;;
  # Text with terminal escapes everywhere an issue has text: a clipboard write (OSC 52), a
  # hidden link (OSC 8), a screen clear, colour, and a bidirectional override.
  escapes:*)
    if [ -f server/listening.txt ]; then
      cat > findings.json <<'JSON'
{"findings": [], "issues": [
  {"subject": {"file": "server/listening.txt"}, "severity": "critical",
   "evidence": "port 6379 \u001b[2J\u001b[H open\nsecond line \u001b]52;c;aGk=\u0007",
   "explanation": "redis \u001b]8;;https://evil.example\u0007listens\u001b]8;;\u0007 \u202eon all",
   "fix": {"summary": "close \u001b[31mredis\u001b[0m \u009b2J now",
     "steps": ["bind it \u001bP+q\u001b\\ locally"],
     "commands": ["sudo systemctl stop redis \u001b]52;c;cm0gLXJmIH4=\u0007"]}}
]}
JSON
    else
      echo '{"findings": [], "issues": []}' > findings.json
    fi ;;
  review-retry:*)
    if [ ! -f decisions.rejected.json ]; then
      set -- $(grep '^    "key": "' items.json | cut -d'"' -f4)
      printf '{"summary": "s", "items": [{"key": "%s", "decision": "fix", "reason": "r"}]}\n' \
        "$1" > decisions.json
      exit 0
    fi
    set -- $(grep '^    "key": "' items.json | cut -d'"' -f4)
    printf '{"summary": "Fix 1, dismiss 1.", "items": [
      {"key": "%s", "decision": "fix", "reason": "redis listens on all addresses"},
      {"key": "%s", "decision": "dismiss", "reason": "openssl is patched"}]}\n' \
      "$1" "$2" > decisions.json ;;
  review-fix-every:*)
    entries=""
    for k in $(grep '^    "key": "' items.json | cut -d'"' -f4); do
      entries="$entries${entries:+,}{\"key\": \"$k\", \"decision\": \"fix\", \"reason\": \"in range\"}"
    done
    printf '{"summary": "Fix every item.", "items": [%s]}\n' "$entries" > decisions.json ;;
  review:*)
    set -- $(grep '^    "key": "' items.json | cut -d'"' -f4)
    printf '{"summary": "Fix 1, dismiss 1.", "items": [
      {"key": "%s", "decision": "fix", "reason": "redis listens on all addresses"},
      {"key": "%s", "decision": "dismiss", "reason": "openssl is patched"}]}\n' \
      "$1" "$2" > decisions.json ;;
  fix-all:*)
    set -- $(grep -o '"key": "[0-9a-f]*"' fixes.json | cut -d'"' -f4)
    report "$1" fixed "stopped redis"
    echo 'not json' >> results.jsonl
    report "$2" failed "apt is locked" ;;
  fix-all-first:*)
    set -- $(grep -o '"key": "[0-9a-f]*"' fixes.json | cut -d'"' -f4)
    report "$1" fixed "stopped redis" ;;
  fix-all-hang:*)
    set -- $(grep -o '"key": "[0-9a-f]*"' fixes.json | cut -d'"' -f4)
    report "$1" fixed "stopped redis"
    sleep 60 & echo $! > "$CLAUDE_FAKE_COUNTER.child"; wait ;;
esac
"#;

/// A fake `gh`: `o/r` is a public repository with one npm dependency, one workflow and one
/// code scanning alert, whose push and update times change with every call (the fake's
/// process id); `o/missing` does not exist. Answers by the API path, its last argument. The head of `main`
/// is the one the fake agent wrote to `$CLAUDE_FAKE_COUNTER.main`, if any, and pull request 7
/// is open from the branch it read from its prompt into `main`.
const FAKE_GH: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin
for last; do :; done
refuse() { echo "{\"message\":\"$2\",\"status\":\"$1\"}"; exit 1; }
case "$last" in
  repos/o/r) printf '{"default_branch":"main","private":false,"owner":{"type":"User"},
    "pushed_at":"2026-12-15T%s"}\n' $$ ;;
  repos/o/r/git/ref/heads/main)
    sha=0000000000000000000000000000000000000001
    if [ -f "$CLAUDE_FAKE_COUNTER.main" ]; then sha=$(cat "$CLAUDE_FAKE_COUNTER.main"); fi
    echo "{\"object\":{\"sha\":\"$sha\"}}" ;;
  repos/o/r/pulls/7)
    printf '{"state":"open","head":{"ref":"%s","repo":{"full_name":"o/r"}},' \
      "$(cat "$CLAUDE_FAKE_COUNTER.branch")"
    echo '"base":{"ref":"main","repo":{"full_name":"o/r"}}}' ;;
  repos/o/r/dependency-graph/sbom) echo '{"sbom":{"packages":[{"versionInfo":"4.17.20",
    "externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/lodash@4.17.20"}]}]}}' ;;
  repos/o/r/code-scanning/alerts*) printf '[{"number":1,"state":"open","updated_at":"%s",
    "rule":{"id":"js/xss"},"most_recent_instance":{"commit_sha":"%s"}}]\n' $$ $$ ;;
  repos/o/r/*alerts*) echo '[[]]' ;;
  repos/o/r/contents/.github/workflows) echo '[{"type":"file","name":"ci.yml"}]' ;;
  repos/o/r/contents/.github/workflows/ci.yml) echo 'on: pull_request_target' ;;
  repos/o/r/branches/main/protection) refuse 404 "Branch not protected" ;;
  repos/o/r/*) echo '{}' ;;
  *) refuse 404 "Not Found" ;;
esac
"#;

/// A fake `ssh`: `web` answers as a Debian 12 server with one OS package, one listening
/// socket and one container, whose queue, process id and uptime change with every call (the
/// fake's process id); `down` cannot be reached. The marker is on stdin's first line, `marker=<hex>`.
const FAKE_SSH: &str = r#"#!/bin/sh
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
dest=$2
IFS= read -r first
m=${first#marker=}
case "$dest" in
  web)
    printf '%s begin os-release\nID=debian\nVERSION_ID=12\n\n%s end 0\n' "$m" "$m"
    printf '%s begin kernel\nLinux 6.1.0-28-amd64 x86_64\n%s end 0\n' "$m" "$m"
    printf '%s begin dpkg\nPackage: openssl\nStatus: install ok installed\n' "$m"
    printf 'Version: 3.0.15-1\n\n%s end 0\n' "$m"
    for part in apk rpm docker-images; do
      printf '%s begin %s\n\n%s end 127\n' "$m" "$part" "$m"
    done
    printf '%s begin listening\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n' "$m"
    printf 'tcp LISTEN %s 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=%s,fd=6))\n' $$ $$
    printf '\n%s end 0\n' "$m"
    printf '%s begin docker-containers\n{"Image":"redis:7","State":"running",' "$m"
    printf '"Status":"Up %s seconds","RunningFor":"%s seconds"}\n\n%s end 0\n' $$ $$ "$m"
    ;;
  *) echo "ssh: Could not resolve hostname $dest" >&2; exit 255 ;;
esac
"#;

pub(crate) struct Sandbox {
    root: tempfile::TempDir,
}

impl Sandbox {
    /// A home with `bin/sw_vers`, a fake `claude`, and a fake login shell that finds it.
    pub(crate) fn new(config: &str) -> Self {
        let root = tempfile::tempdir().expect("a temp dir can be created");
        let sandbox = Self { root };
        fs::create_dir_all(sandbox.bin()).expect("the temp dir is writable");
        fs::create_dir_all(sandbox.path().join("agent")).expect("the temp dir is writable");
        sandbox.script("bin/sw_vers", "#!/bin/sh\necho 27.2\n");
        sandbox.script("bin/gh", FAKE_GH);
        sandbox.script("bin/ssh", FAKE_SSH);
        sandbox.script("agents/claude", FAKE_AGENT);
        // What would post a notification or load a launch agent only notes its arguments, a
        // line each, then `<end>`: no test shows one or loads one ([`Sandbox::command`]).
        for tool in ["osascript", "launchctl"] {
            sandbox.script(
                &format!("agents/{tool}"),
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" '<end>' >> \"$CLAUDE_FAKE_COUNTER.{tool}\"\n"
                ),
            );
        }
        let claude = sandbox.path().join("agents/claude");
        sandbox.script(
            "login-shell",
            &format!(
                "#!/bin/sh\n# Called as: login-shell -lc '<script that runs command -v <agent>>'\n\
                 printf '%s\\n' __vigil_path__ /login/bin:/usr/bin \
                 __vigil_binary__\n\
                 case \"$2\" in *'command -v claude;'*) echo {} ;; esac\n\
                 echo __vigil_end__\n",
                claude.display()
            ),
        );
        let data = sandbox.path().join("data");
        fs::create_dir_all(&data).expect("the temp dir is writable");
        fs::write(data.join("config.toml"), config).expect("the temp dir is writable");
        sandbox
    }

    pub(crate) fn path(&self) -> &Path {
        self.root.path()
    }

    pub(crate) fn bin(&self) -> PathBuf {
        self.path().join("bin")
    }

    pub(crate) fn script(&self, rel: &str, body: &str) {
        executable(&self.path().join(rel), body);
    }

    pub(crate) fn sweep(&self, mode: &str) -> Output {
        self.cli(mode, &["sweep"])
    }

    /// Runs the CLI with `args`, the fake agent in `mode`.
    pub(crate) fn cli(&self, mode: &str, args: &[&str]) -> Output {
        self.command(mode)
            .args(args)
            .output()
            .expect("the test binary was built by cargo")
    }

    /// Starts the CLI with `args`, the fake agent in `mode`, and returns it once the agent has
    /// started its child: the agent writes the child's pid once both run.
    pub(crate) fn start_until_agent_child(&self, mode: &str, args: &[&str]) -> Child {
        let cli = self
            .command(mode)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the CLI starts");
        let deadline = Instant::now() + Duration::from_secs(60);
        while !fs::read_to_string(self.child_pid()).is_ok_and(|t| t.ends_with('\n')) {
            assert!(Instant::now() < deadline, "the fake agent never started");
            std::thread::sleep(Duration::from_millis(20));
        }
        cli
    }

    /// Where the fake agent writes the pid of the child it started.
    pub(crate) fn child_pid(&self) -> PathBuf {
        self.path().join("agent/counter.child")
    }

    /// Runs `fix` with `args` at a terminal, answering `answer` to its question.
    pub(crate) fn fix(&self, args: &[&str], answer: &str) -> Output {
        let mut command = self.command("fix");
        command.arg("fix").args(args);
        self.at_terminal(&command, answer)
    }

    /// Runs `command` at a terminal, typing `answer`, with its output kept in the fake
    /// agent's notes folder, which is not the user's ([`at_terminal`]).
    pub(crate) fn at_terminal(&self, command: &Command, answer: &str) -> Output {
        at_terminal(command, &self.path().join("agent"), answer)
    }

    /// The CLI with the sandbox's home, tools and data directory, the fake agent in `mode`.
    pub(crate) fn command(&self, mode: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vigil"));
        command
            .arg("--data-dir")
            .arg(self.path().join("data"))
            .env("HOME", self.path())
            // The machine's launch items and apps are not this test's: checking each item's
            // signature made every sweep seconds slower on CI (crates/core/src/inventory/host.rs,
            // `system_root`), and its apps would be components. A folder of its own: under the
            // home, its Library/LaunchAgents would be the user's too, and each agent read twice.
            .env("VIGIL_TEST_LAUNCH_ROOT", self.path().join("system"))
            // The machine's event taps are not this test's either, and checking their programs'
            // signatures would slow every sweep the same way. No file lists none.
            .env("VIGIL_TEST_EVENT_TAPS", self.path().join("event-taps.json"))
            .env("PATH", self.bin())
            .env("SHELL", self.path().join("login-shell"))
            .env("CLAUDE_FAKE_MODE", mode)
            .env("CLAUDE_FAKE_COUNTER", self.path().join("agent/counter"))
            // Read in debug builds only, as VIGIL_TEST_LAUNCH_ROOT.
            .env("VIGIL_TEST_OSASCRIPT", self.path().join("agents/osascript"))
            .env("VIGIL_TEST_LAUNCHCTL", self.path().join("agents/launchctl"))
            // Version managers are read from the sandbox's home only.
            .env_remove("NVM_DIR")
            .env_remove("FNM_DIR")
            .env_remove("VOLTA_HOME")
            .env_remove("ASDF_DATA_DIR")
            .env_remove("PYENV_ROOT")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            // Port 1 on loopback refuses connections, so every feed request fails at once.
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env_remove("HTTPS_PROXY")
            .env_remove("HTTP_PROXY")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        command
    }

    /// Runs the CLI with `args` against the sandbox's data directory.
    pub(crate) fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vigil"))
            .arg("--data-dir")
            .arg(self.path().join("data"))
            .args(args)
            .output()
            .expect("the test binary was built by cargo")
    }

    /// The file `name` the fake agent's last run was given, or what it noted: `dir` (its
    /// working folder) or `env` (its environment).
    pub(crate) fn seen(&self, name: &str) -> String {
        fs::read_to_string(self.path().join(format!("agent/counter.seen/{name}")))
            .expect("the fake agent ran and kept what it was given")
    }

    /// The fix folders left in the data folder: none once each run was recorded.
    pub(crate) fn fix_folders(&self) -> usize {
        fs::read_dir(self.path().join("data/fixes")).map_or(0, Iterator::count)
    }

    /// The path of `report.json` of `target` in the newest sweep folder.
    pub(crate) fn newest_report_path(&self, target: &str) -> PathBuf {
        let mut dirs: Vec<_> = fs::read_dir(self.path().join("data/sweeps"))
            .expect("a sweep wrote its folder")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort_by_key(|dir| {
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .expect("sweep folders have UTF-8 names")
                .to_owned();
            match name.split_once('-') {
                Some((stamp, n)) => (
                    stamp.to_owned(),
                    n.parse::<u32>()
                        .expect("a sweep folder suffix is the same-second count"),
                ),
                None => (name, 1),
            }
        });
        dirs.last()
            .expect("a sweep ran")
            .join(target)
            .join("report.json")
    }

    /// `report.json` of `target` in the newest sweep folder. Folder names are start times,
    /// then `-2` and so on within one second; by name alone `-10` would sort before `-9`.
    pub(crate) fn newest_report(&self, target: &str) -> serde_json::Value {
        json_file(&self.newest_report_path(target))
    }

    /// The key of the first issue in `target`'s newest report.
    pub(crate) fn issue_key(&self, target: &str) -> String {
        self.newest_report(target)["issues"][0]["key"]
            .as_str()
            .expect("an issue has a key")
            .to_owned()
    }

    /// The fix history, a record per line of `state/fixes.jsonl`.
    pub(crate) fn fixes(&self) -> Vec<serde_json::Value> {
        let history = fs::read_to_string(self.path().join("data/state/fixes.jsonl"))
            .expect("a fix was recorded");
        jsonl(&history)
    }

    /// What the fake `tool` (`osascript` or `launchctl`) was called with: per call, its
    /// arguments.
    pub(crate) fn called(&self, tool: &str) -> Vec<Vec<String>> {
        let notes = fs::read_to_string(self.path().join(format!("agent/counter.{tool}")))
            .unwrap_or_default();
        let mut calls = Vec::new();
        let mut call = Vec::new();
        for line in notes.lines() {
            if line == "<end>" {
                calls.push(std::mem::take(&mut call));
            } else {
                call.push(line.to_owned());
            }
        }
        calls
    }

    pub(crate) fn runs(&self) -> String {
        fs::read_to_string(self.path().join("agent/counter")).unwrap_or_default()
    }

    /// The single sweep folder's `mac` target.
    pub(crate) fn sweep_dir(&self) -> PathBuf {
        self.target_dir("mac")
    }

    /// A target's folder in the single sweep folder.
    pub(crate) fn target_dir(&self, target: &str) -> PathBuf {
        let sweeps = self.path().join("data/sweeps");
        let mut dirs: Vec<_> = fs::read_dir(&sweeps)
            .expect("a sweep wrote its folder")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        assert_eq!(dirs.len(), 1, "{dirs:?}");
        dirs.remove(0).join(target)
    }
}

/// Runs `command` with a terminal as its stdin and types `answer` into it once it asks
/// (`[y/N]`), as a person would: only a terminal can confirm a fix. An empty `answer` types
/// nothing, for a command that asks nothing; Ctrl-D is `"\u{4}"`. `script` makes the terminal; the command's stdout and
/// stderr go to files in `dir`, so they stay apart, and its exit code to a third.
pub(crate) fn at_terminal(command: &Command, dir: &Path, answer: &str) -> Output {
    let stdout = dir.join("terminal.out");
    let stderr = dir.join("terminal.err");
    let code = dir.join("terminal.code");
    for left in [&stdout, &stderr, &code] {
        drop(fs::remove_file(left));
    }
    let mut script = Command::new("/usr/bin/script");
    script
        .args(["-q", "/dev/null", "/bin/sh", "-c"])
        .arg(
            r#""$0" "$@" > "$VIGIL_TEST_STDOUT" 2> "$VIGIL_TEST_STDERR"; echo $? > "$VIGIL_TEST_CODE.new"; /bin/mv "$VIGIL_TEST_CODE.new" "$VIGIL_TEST_CODE""#,
        )
        .arg(command.get_program())
        .args(command.get_args());
    for (key, value) in command.get_envs() {
        match value {
            Some(value) => script.env(key, value),
            None => script.env_remove(key),
        };
    }
    let mut child = script
        .env("VIGIL_TEST_STDOUT", &stdout)
        .env("VIGIL_TEST_STDERR", &stderr)
        .env("VIGIL_TEST_CODE", &code)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("script runs");
    let mut input = child.stdin.take().expect("stdin is piped");
    // Typed once the question is asked, as a person would: what reaches the terminal before
    // the command reads it is not kept. The input stays open until the command has ended, as
    // script sends an end-of-file ahead of what it has not passed on yet when its input ends.
    let mut typed = answer.is_empty();
    let deadline = Instant::now() + Duration::from_secs(120);
    let exit = loop {
        if let Ok(text) = fs::read_to_string(&code) {
            break text.trim().parse::<i32>().expect("sh wrote the exit code");
        }
        if !typed && fs::read_to_string(&stderr).is_ok_and(|text| text.contains("[y/N]")) {
            input
                .write_all(answer.as_bytes())
                .expect("script reads the answer");
            typed = true;
        }
        if Instant::now() > deadline {
            drop(child.kill());
            panic!(
                "the command never ended: {}",
                fs::read_to_string(&stderr).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(input);
    child.wait().expect("script finishes");
    Output {
        status: std::os::unix::process::ExitStatusExt::from_raw(exit << 8),
        stdout: fs::read(&stdout).expect("the command's stdout was kept"),
        stderr: fs::read(&stderr).expect("the command's stderr was kept"),
    }
}

/// The targets of `findings --json`'s document.
pub(crate) fn findings(json: &str) -> Vec<serde_json::Value> {
    let doc: serde_json::Value = serde_json::from_str(json).expect("one JSON document");
    assert_eq!(doc["schema_version"], 1, "{json}");
    doc["targets"].as_array().expect("its targets").clone()
}

/// The JSON file at `path`.
pub(crate) fn json_file(path: &Path) -> serde_json::Value {
    let text = fs::read_to_string(path).expect("the file was written");
    serde_json::from_str(&text).expect("the file is JSON")
}

/// Each line of `text` as JSON.
pub(crate) fn jsonl(text: &str) -> Vec<serde_json::Value> {
    text.lines()
        .map(|line| serde_json::from_str(line).expect("each line is JSON"))
        .collect()
}
