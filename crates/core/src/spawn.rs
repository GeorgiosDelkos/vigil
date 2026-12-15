//! Starts child processes one at a time.
//!
//! On macOS std makes a child's pipes with `pipe()` and only then marks them close-on-exec,
//! and does not start children with `POSIX_SPAWN_CLOEXEC_DEFAULT`. A child started on one
//! thread in that gap inherits the pipe ends another thread is making for its own child, and
//! holds them open as long as it runs: the other thread then sees its tool's output stay open
//! until this unrelated process exits, or reports at its deadline that something the tool
//! started kept its output open. Starting children one at a time closes the gap, since std
//! makes the pipes inside `spawn`, while the children themselves still run side by side.
//!
//! Every child the core starts outside tests goes through [`spawn_locked`]: the inventory
//! sources, GitHub's `gh` calls, host checks and agents run on several threads, and the
//! menu-bar app runs a sweep while other commands start their own children. The app starts
//! its own children through it too.
//!
//! Known limits. TCP sockets are also made in two steps on macOS (`socket()`, then
//! close-on-exec), so a socket a feed thread opens at the moment a child starts can leak into
//! that child. Nothing hangs from it, since nothing waits for EOF on a socket; closing that gap
//! too would need `POSIX_SPAWN_CLOEXEC_DEFAULT`, which std does not use. Children started
//! inside dependencies (the Tauri updater's restart) cannot take the lock.

use std::io;
use std::process::Child;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::PoisonError;

/// Held while a child process is started, and only then, not while it runs.
static SPAWN: Mutex<()> = Mutex::new(());

/// Starts `command` as [`Command::spawn`] does, while no other thread of this process starts a
/// child through here (see the module docs). The lock is released once the child has started;
/// waiting for it is the caller's.
///
/// # Errors
///
/// Fails as [`Command::spawn`] does.
pub fn spawn_locked(command: &mut Command) -> io::Result<Child> {
    // A poisoned lock guards no data: a panic while starting a child leaves nothing to repair.
    let _spawning = SPAWN.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn()
}

/// Runs `command` as [`Command::output`] does, started through [`spawn_locked`]. It always
/// sets stdin to null and stdout and stderr to piped, replacing any stdio the caller set.
pub(crate) fn output_locked(command: &mut Command) -> io::Result<Output> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    spawn_locked(command)?.wait_with_output()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_locked_captures_stdout_and_stderr_with_stdin_closed() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "cat; echo out; echo err >&2; exit 3"]);
        let output = output_locked(&mut command).unwrap();
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
        assert_eq!(output.status.code(), Some(3));
    }

    #[test]
    fn spawn_locked_reports_a_missing_program() {
        let mut command = Command::new("/nonexistent/vigil-test-program");
        let error = spawn_locked(&mut command).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}
