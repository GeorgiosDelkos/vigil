//! Where Vigil keeps its files.

use std::fs;
use std::io;
use std::io::Read as _;
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::path::PathBuf;

use crate::config::DEFAULT_CONFIG;

/// The app's bundle id, as `identifier` in `app/src-tauri/tauri.conf.json`. It names the data
/// folder and the Keychain service, as `vigil` alone is generic enough for another app to use.
pub(crate) const BUNDLE_ID: &str = "io.github.georgiosdelkos.vigil";

/// The data directory: config, feed cache, state and sweep reports.
///
/// Everything is a plain file so the user and agents can read and edit it.
#[derive(Debug)]
pub struct DataDir {
    root: PathBuf,
}

impl DataDir {
    /// Uses `root` as the data directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Returns the standard macOS location for the user whose home is `home`:
    /// `~/Library/Application Support/io.github.georgiosdelkos.vigil`.
    pub fn for_home(home: &Path) -> Self {
        Self::new(home.join("Library/Application Support").join(BUNDLE_ID))
    }

    /// Returns the path of `config.toml`.
    pub fn config_file(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    /// Returns the path of `report.html`, the HTML report.
    pub(crate) fn report_html_file(&self) -> PathBuf {
        self.root.join("report.html")
    }

    /// Returns the folder holding one subfolder per sweep.
    pub(crate) fn sweeps_dir(&self) -> PathBuf {
        self.root.join("sweeps")
    }

    /// Returns the folder of state that outlives sweeps: dismissals.
    pub(crate) fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    /// Returns the folder holding one subfolder per fix run.
    pub(crate) fn fixes_dir(&self) -> PathBuf {
        self.root.join("fixes")
    }

    /// Returns the folder holding the newest review of the open findings (see `review`).
    pub(crate) fn reviews_dir(&self) -> PathBuf {
        self.root.join("reviews")
    }

    /// Returns the folder of user-editable prompt templates.
    pub(crate) fn prompts_dir(&self) -> PathBuf {
        self.root.join("prompts")
    }

    /// Returns the feed cache folder. Deleting it is always safe; it is refilled on demand.
    pub(crate) fn feeds_dir(&self) -> PathBuf {
        self.root.join("feeds")
    }

    /// Creates the data directory if it is missing, open to this user alone (mode 0700), or
    /// checks the one there: a real folder, not a symlink, that no other user can write to.
    /// Then drops every permission it gives other users, which also proves this user owns it,
    /// since only the owner may change a folder's mode. So the inventory, reports and agent
    /// logs inside stay private, and no other user can plant a symlink where a sweep deletes.
    ///
    /// Inside it, Vigil's own folders must be real folders too, when they are there; what is
    /// in them was created by Vigil. Its parent folders are the user's to keep.
    ///
    /// # Errors
    ///
    /// Fails when the folder cannot be created or read, is not a real folder, is writable by
    /// other users, or belongs to another user.
    pub fn ensure_private(&self) -> Result<(), DataDirError> {
        let root = &self.root;
        let io_err = |source| DataDirError::Io {
            path: root.clone(),
            source,
        };
        // A no-op when the folder exists. Parents it creates get the same mode, which keeps
        // a new `--data-dir /tmp/a/b` private too.
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)
            .map_err(io_err)?;
        let meta = fs::symlink_metadata(root).map_err(io_err)?;
        if !meta.is_dir() {
            return Err(DataDirError::NotAFolder { path: root.clone() });
        }
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(DataDirError::Shared {
                path: root.clone(),
                mode: mode & 0o777,
            });
        }
        fs::set_permissions(root, fs::Permissions::from_mode(mode & 0o700))
            .map_err(|e| chmod_error(root, e))?;
        // Vigil's own folders inside are made by it, so a link in place of one was put there:
        // what is written in it would land in a folder of the user's. Refused, as for the root.
        for folder in [
            self.sweeps_dir(),
            self.state_dir(),
            self.fixes_dir(),
            self.reviews_dir(),
            self.prompts_dir(),
            self.feeds_dir(),
        ] {
            if fs::symlink_metadata(&folder).is_ok_and(|meta| !meta.is_dir()) {
                return Err(DataDirError::NotItsFolder { path: folder });
            }
        }
        Ok(())
    }

    /// Creates the data directory (see [`DataDir::ensure_private`]) and writes the default
    /// `config.toml`.
    ///
    /// Returns the config path. Never overwrites an existing config.
    ///
    /// # Errors
    ///
    /// Returns [`InitError::ConfigExists`] if `config.toml` is already there,
    /// [`InitError::DataDir`] if the directory cannot be made private, and [`InitError::Io`]
    /// if the file cannot be created.
    pub fn init(&self) -> Result<PathBuf, InitError> {
        let path = self.config_file();
        let io_err = |source| InitError::Io {
            path: path.clone(),
            source,
        };

        self.ensure_private()?;
        let mut file = match fs::File::create_new(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(InitError::ConfigExists { path });
            }
            Err(e) => return Err(io_err(e)),
        };
        if let Err(e) = file
            .write_all(DEFAULT_CONFIG.as_bytes())
            .and_then(|()| file.sync_all())
        {
            // Best effort: a partial file would make every later `init` report ConfigExists, and
            // the write error returned below is the one the user needs to see.
            drop(fs::remove_file(&path));
            return Err(io_err(e));
        }
        Ok(path)
    }
}

/// Error from [`DataDir::init`].
#[derive(Debug, thiserror::Error)]
pub enum InitError {
    /// A config file already exists and was left untouched.
    #[error("config {} already exists", path.display())]
    ConfigExists {
        /// The existing config file.
        path: PathBuf,
    },
    /// The data directory could not be created or made private.
    #[error(transparent)]
    DataDir(#[from] DataDirError),
    /// The config file could not be created.
    #[error("cannot create {}", path.display())]
    Io {
        /// The path being created.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
}

/// What a failed chmod of the data folder `root` means. Only the owner may change a folder's
/// mode, so a refusal (`EPERM`) means another user owns it; anything else (a read-only
/// volume's `EROFS`) is reported as it is.
fn chmod_error(root: &Path, error: io::Error) -> DataDirError {
    if error.kind() == io::ErrorKind::PermissionDenied {
        DataDirError::NotOwned {
            path: root.to_owned(),
        }
    } else {
        DataDirError::Io {
            path: root.to_owned(),
            source: error,
        }
    }
}

/// Error from [`DataDir::ensure_private`].
#[derive(Debug, thiserror::Error)]
pub enum DataDirError {
    /// The folder could not be created, read or changed.
    #[error("cannot create or read the data folder {}", path.display())]
    Io {
        /// The data folder.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: io::Error,
    },
    /// The path is a symlink to a folder. A file in its place fails to be created, as
    /// [`DataDirError::Io`].
    #[error(
        "the data folder {} is a symlink; use the folder it points to",
        path.display()
    )]
    NotAFolder {
        /// The data folder.
        path: PathBuf,
    },
    /// One of Vigil's own folders inside it is a link or not a folder: Vigil makes them, so
    /// something else put it there.
    #[error(
        "{} is a link or a file, not the folder Vigil makes there; move it away, and Vigil \
         makes the folder again",
        path.display()
    )]
    NotItsFolder {
        /// The folder.
        path: PathBuf,
    },
    /// Other users can write to the folder, so they could have changed what is in it.
    #[error(
        "other users can write to the data folder {} (mode {mode:o}); check what is in it, \
         then run `chmod 700` on it, or use another folder",
        path.display()
    )]
    Shared {
        /// The data folder.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The folder belongs to another user.
    #[error("the data folder {} belongs to another user; use a folder of your own", path.display())]
    NotOwned {
        /// The data folder.
        path: PathBuf,
    },
}

/// A file or folder could not be written.
#[derive(Debug, thiserror::Error)]
#[error("cannot write {}", path.display())]
pub struct WriteError {
    /// The file or folder.
    pub path: PathBuf,
    /// The underlying error.
    #[source]
    pub source: io::Error,
}

/// Turns an io error from writing `path` into a [`WriteError`], for `map_err`.
pub(crate) fn writing(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> WriteError {
    let path = path.into();
    move |source| WriteError { path, source }
}

/// Writes `files`, by name and text, into the folder `dir` in their order with `write`
/// ([`fs::write`] or [`replace_file`]), stopping at the first that fails.
pub(crate) fn write_files(
    dir: &Path,
    files: &[(&str, &str)],
    write: impl Fn(&Path, &str) -> io::Result<()>,
) -> Result<(), WriteError> {
    for (name, text) in files {
        let path = dir.join(name);
        write(&path, text).map_err(writing(path))?;
    }
    Ok(())
}

/// How many sweep or fix folders may share one start second before the run gives up. Arbitrary:
/// sweeps run one at a time and each takes seconds at least, so two is already rare.
pub(crate) const SAME_SECOND_LIMIT: u32 = 100;

/// Creates `<parent>/<stamp>`, or `<stamp>-2` and so on when that exists: a run never reuses
/// an earlier run's folder, whose files it would mix with its own. Numbering goes on after the
/// highest number of `stamp` there, not from the first free one: runs are ordered by their
/// folder names, and once an earlier run's `<stamp>` was removed with the oldest folders, a
/// later run there would sort before `<stamp>-2` (seen in a test, 2026-12-14).
pub(crate) fn create_unique_dir(parent: &Path, stamp: &str) -> Result<PathBuf, WriteError> {
    let number = |name: &str| match name.strip_prefix(stamp)? {
        "" => Some(1),
        rest => rest.strip_prefix('-')?.parse::<u32>().ok(),
    };
    // From the highest, which exists, so the loop goes on to the next.
    let first = fs::read_dir(parent)
        .into_iter()
        .flatten()
        .filter_map(|entry| number(entry.ok()?.file_name().to_str()?))
        .max()
        .unwrap_or(1);
    let name = |n: u32| match n {
        1 => parent.join(stamp),
        n => parent.join(format!("{stamp}-{n}")),
    };
    for n in first..=SAME_SECOND_LIMIT {
        let path = name(n);
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(WriteError { path, source }),
        }
    }
    Err(WriteError {
        path: name(SAME_SECOND_LIMIT),
        source: io::ErrorKind::AlreadyExists.into(),
    })
}

/// Writes `text` to a temporary name beside `path`, syncs it, and renames it over `path`, so
/// neither a reader nor a crash sees half a file. Two writers of one path at once would share
/// the temporary file, so callers hold a lock.
pub(crate) fn replace_file(path: &Path, text: &str) -> io::Result<()> {
    let name = path
        .file_name()
        .expect("the path names a file")
        .to_string_lossy();
    let partial = path.with_file_name(format!(".{name}.partial"));
    // Removed, then made new: a link left in its place is replaced, never written through.
    match fs::remove_file(&partial) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_data()
        })
        .and_then(|()| fs::rename(&partial, path))
        // Best effort: the write's error is what matters, and a leftover partial file is
        // harmless, since readers open files by their own names.
        .inspect_err(|_| drop(fs::remove_file(&partial)))?;
    // Syncs the folder too, so a crash after this returns cannot undo the rename.
    let folder = path
        .parent()
        .expect("a path that names a file has a parent");
    fs::File::open(folder)?.sync_all()
}

/// Opens `path` to append to it, made when it is not there. A link in its place is removed
/// first, so a line is never written through it to a file outside the data folder; one put
/// back meanwhile makes the open fail rather than follow it.
///
/// Refused, with nothing written, when what is there is not a plain file of its own: a FIFO
/// (opened without waiting, so it cannot hang a writer that holds a lock) or a file with other
/// hard links, whose writes would land in a file of the user's too.
pub(crate) fn open_append(path: &Path, read: bool) -> io::Result<fs::File> {
    unlink_link(path)?;
    let file = fs::OpenOptions::new()
        .create(true)
        .read(read)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    plain_file(&file, path)?;
    Ok(file)
}

/// Removes `path` when it is a link, so what is made there next is a file of its own. Gone
/// already, as when another process removed it first, is no failure.
fn unlink_link(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        match fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Fails unless `file`, opened at `path`, is a regular file with no other hard link.
fn plain_file(file: &fs::File, path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() > 1 {
        return Err(io::Error::other(format!(
            "{} is not a file of Vigil's own (a FIFO, a device or a file with other hard \
             links); move it away",
            path.display()
        )));
    }
    Ok(())
}

/// Opens `path` for reading only when it is a regular file, not a link: every file an agent
/// may have written is opened through this, the fix agent's while it runs (the activity and
/// step polls) and after, and each agent's log once it exits. The fix agent has full access in
/// its folder and can put a link or a FIFO in a file's place: a link shows nothing it could
/// not have written, but opening a FIFO would block the reading thread for good, and the
/// threads that read after the agent exits hold the sweeps lock.
///
/// The open itself refuses both, so there is no gap between a check and the open for a swap:
/// `O_NOFOLLOW` fails on a link (`ELOOP`), and `O_NONBLOCK` makes opening a FIFO return at once
/// (POSIX `open`), after which the open file's own metadata is checked.
pub(crate) fn open_regular(path: &Path) -> io::Result<fs::File> {
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => not_regular(),
            _ => e,
        })?;
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

/// Replaces the contents of `path`, a file an agent may have swapped, in place, only when it is
/// a regular file: like [`open_regular`], the open refuses a link and does not block on a FIFO
/// (opening one to write with no reader fails at once). Not atomic; for a file read only once
/// its writer has ended, such as an agent's log.
pub(crate) fn overwrite_regular(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    file.set_len(0)?;
    file.write_all(bytes)
}

/// Opens the lock file `name` in the folder `dir`, creating both, for the caller to lock.
/// Returns it and its path. Not truncated: the file only carries the lock, and truncating would
/// empty whatever a link planted under its name points to. Never deleted either: a holder that
/// deleted it could let the next one lock a new file of the same name while a third still holds
/// the old one. The system releases a lock when the file closes.
///
/// # Errors
///
/// Fails with the path that could not be made, the folder or the file, and why.
pub(crate) fn open_lock(
    dir: &Path,
    name: &str,
) -> Result<(fs::File, PathBuf), (PathBuf, io::Error)> {
    fs::create_dir_all(dir).map_err(|e| (dir.to_owned(), e))?;
    let path = dir.join(name);
    // A link in its place would make or open a file of the user's; a lock needs no content,
    // so one of its own replaces it.
    if let Err(e) = unlink_link(&path) {
        return Err((path, e));
    }
    match fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => Ok((file, path)),
        Err(e) => Err((path, e)),
    }
}

/// Opens the lock file `name` in `dir` as [`open_lock`] does and waits until it holds the
/// lock, which lasts until the returned file closes.
///
/// # Errors
///
/// Fails as [`open_lock`] does, or with the file's path when it cannot be locked.
pub(crate) fn hold_lock(dir: &Path, name: &str) -> Result<fs::File, (PathBuf, io::Error)> {
    let (file, path) = open_lock(dir, name)?;
    match file.lock() {
        Ok(()) => Ok(file),
        Err(e) => Err((path, e)),
    }
}

/// At most `limit` bytes from the start of `path`, a file an agent wrote, opened with
/// [`open_regular`].
pub(crate) fn read_capped(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Makes a FIFO at `path`, as an agent could in place of a file the app reads, that cannot
/// hang a test: for the next few seconds a thread keeps opening it for writing without
/// blocking, which releases a reader that wrongly blocked on opening it. A correct reader never
/// blocks, so those opens find no reader and fail at once, harmlessly. Without this, code that
/// regressed to a blocking open would hang its test until the harness times it out.
#[cfg(test)]
pub(crate) fn releasing_fifo(path: &Path) {
    let made = std::process::Command::new("/usr/bin/mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo runs");
    assert!(made.success(), "mkfifo {}", path.display());
    release_fifo(path);
}

/// Starts the thread [`releasing_fifo`] describes, for a FIFO at `path` that something else
/// makes, now or in the next few seconds. Only code that wrongly blocks needs it, so correct
/// code passes whatever its timing.
#[cfg(test)]
pub(crate) fn release_fifo(path: &Path) {
    let path = path.to_owned();
    // Detached on purpose: it ends by itself after its tries, and holds nothing a test waits on.
    // 50 tries 100 ms apart: arbitrary, a few seconds, far below the harness's timeout.
    std::thread::spawn(move || {
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(
                fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appending_and_replacing_never_write_through_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let mine = tmp.path().join("mine.txt");
        fs::write(&mine, "mine\n").unwrap();

        let ledger = tmp.path().join("usage.jsonl");
        std::os::unix::fs::symlink(&mine, &ledger).unwrap();
        open_append(&ledger, false)
            .unwrap()
            .write_all(b"line\n")
            .unwrap();
        open_append(&ledger, false)
            .unwrap()
            .write_all(b"two\n")
            .unwrap();
        assert_eq!(fs::read_to_string(&ledger).unwrap(), "line\ntwo\n");
        assert!(
            !fs::symlink_metadata(&ledger)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let state = tmp.path().join("dismissals.json");
        std::os::unix::fs::symlink(&mine, tmp.path().join(".dismissals.json.partial")).unwrap();
        replace_file(&state, "{}\n").unwrap();
        assert_eq!(fs::read_to_string(&state).unwrap(), "{}\n");
        assert_eq!(fs::read_to_string(&mine).unwrap(), "mine\n");
        assert!(!tmp.path().join(".dismissals.json.partial").exists());

        // A hard link to a file of the user's, and a FIFO, are refused rather than written.
        let hard = tmp.path().join("fixes.jsonl");
        fs::hard_link(&mine, &hard).unwrap();
        let error = open_append(&hard, true).unwrap_err();
        assert!(error.to_string().contains("hard"), "{error}");
        assert_eq!(fs::read_to_string(&mine).unwrap(), "mine\n");
        let fifo = tmp.path().join("fifo.jsonl");
        let made = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(
            open_append(&fifo, false).is_err(),
            "refused without waiting"
        );

        // A lock in a link's place is a file of its own; the link's target is not made.
        let nowhere = tmp.path().join("made-by-the-lock");
        std::os::unix::fs::symlink(&nowhere, tmp.path().join(".lock")).unwrap();
        let (_lock, path) = open_lock(tmp.path(), ".lock").unwrap();
        assert!(!nowhere.exists());
        assert!(fs::symlink_metadata(path).unwrap().is_file());
    }

    #[test]
    fn overwrite_regular_replaces_a_file_and_refuses_a_link_or_fifo() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("agent.log");
        fs::write(&file, "a long first text").unwrap();
        overwrite_regular(&file, b"short").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"short");

        let elsewhere = tmp.path().join("elsewhere");
        fs::write(&elsewhere, "kept").unwrap();
        let link = tmp.path().join("link.log");
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        assert!(overwrite_regular(&link, b"x").is_err());
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "kept");

        let fifo = tmp.path().join("fifo.log");
        let made = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(
            overwrite_regular(&fifo, b"x").is_err(),
            "and it did not block"
        );
    }

    #[test]
    fn init_writes_default_config_once() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir::new(tmp.path().join("nested/data"));

        let path = dir.init().unwrap();
        assert_eq!(path, dir.config_file());
        assert_eq!(fs::read_to_string(&path).unwrap(), DEFAULT_CONFIG);

        fs::write(&path, "edited").unwrap();
        let err = dir.init().unwrap_err();
        assert!(matches!(err, InitError::ConfigExists { .. }), "{err:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "edited");
    }

    #[test]
    fn init_reports_unwritable_root() {
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("file");
        fs::write(&blocker, "").unwrap();

        let root = blocker.join("data");
        let err = DataDir::new(&root).init().unwrap_err();
        assert!(
            matches!(&err, InitError::DataDir(DataDirError::Io { path, .. }) if *path == root),
            "{err:?}"
        );
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_new_data_folder_is_private_and_an_existing_one_is_made_private() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("new/data");
        DataDir::new(&root).ensure_private().unwrap();
        assert_eq!(mode(&root), 0o700);
        assert_eq!(
            mode(&tmp.path().join("new")),
            0o700,
            "a parent it created too"
        );

        let old = tmp.path().join("old");
        fs::create_dir(&old).unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
        DataDir::new(&old).ensure_private().unwrap();
        assert_eq!(mode(&old), 0o700, "readable by others before 2026-11-12");

        // Only other users' bits go: a folder the user made read-only stays read-only.
        fs::set_permissions(&old, fs::Permissions::from_mode(0o555)).unwrap();
        DataDir::new(&old).ensure_private().unwrap();
        assert_eq!(mode(&old), 0o500);
    }

    /// A read-only volume refuses the chmod too (GitHub's runners return `EROFS` for `/usr`),
    /// which says nothing about the owner. No folder gives that on every Mac, so the mapping
    /// is checked on the errors themselves.
    #[test]
    fn only_a_refused_chmod_means_another_owner() {
        let root = Path::new("/data");
        let refused = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(matches!(
            chmod_error(root, refused),
            DataDirError::NotOwned { .. }
        ));
        let read_only = io::Error::from(io::ErrorKind::ReadOnlyFilesystem);
        assert!(matches!(
            chmod_error(root, read_only),
            DataDirError::Io { source, .. } if source.kind() == io::ErrorKind::ReadOnlyFilesystem
        ));
    }

    #[test]
    fn a_data_folder_others_could_change_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let shared = tmp.path().join("shared");
        fs::create_dir(&shared).unwrap();
        for bits in [0o775, 0o757] {
            fs::set_permissions(&shared, fs::Permissions::from_mode(bits)).unwrap();
            let err = DataDir::new(&shared).ensure_private().unwrap_err();
            assert!(
                matches!(err, DataDirError::Shared { mode, .. } if mode == bits),
                "{err:?}"
            );
            assert_eq!(mode(&shared), bits, "left as it was");
        }
        let err = DataDir::new("/tmp").ensure_private().unwrap_err();
        assert!(
            matches!(err, DataDirError::NotAFolder { .. }),
            "a symlink on macOS: {err:?}"
        );
        let err = DataDir::new("/private/tmp").ensure_private().unwrap_err();
        assert!(
            matches!(err, DataDirError::Shared { mode: 0o777, .. }),
            "{err:?}"
        );

        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&shared, &link).unwrap();
        let err = DataDir::new(&link).ensure_private().unwrap_err();
        assert!(matches!(err, DataDirError::NotAFolder { .. }), "{err:?}");

        // A link in place of one of Vigil's own folders inside.
        let data = tmp.path().join("data");
        fs::create_dir(&data).unwrap();
        let mine = tmp.path().join("mine");
        fs::create_dir(&mine).unwrap();
        std::os::unix::fs::symlink(&mine, data.join("state")).unwrap();
        let err = DataDir::new(&data).ensure_private().unwrap_err();
        assert!(
            matches!(&err, DataDirError::NotItsFolder { path } if path.ends_with("state")),
            "{err:?}"
        );
        fs::remove_file(data.join("state")).unwrap();
        fs::create_dir(data.join("state")).unwrap();
        DataDir::new(&data).ensure_private().unwrap();
        let file = tmp.path().join("file");
        fs::write(&file, "").unwrap();
        let err = DataDir::new(&file).ensure_private().unwrap_err();
        assert!(matches!(err, DataDirError::Io { .. }), "{err:?}");

        // A root-owned folder on a writable volume: `/usr` is on the read-only system volume,
        // where the chmod fails as read-only before ownership is checked (seen on the GitHub
        // macOS runner, 2026-11-12). As root the chmod would succeed and change /Library: only
        // run it as another user.
        let uid = |path: &Path| std::os::unix::fs::MetadataExt::uid(&fs::metadata(path).unwrap());
        assert_ne!(
            uid(&file),
            uid(Path::new("/Library")),
            "run the tests as a user"
        );
        let err = DataDir::new("/Library").ensure_private().unwrap_err();
        assert!(matches!(err, DataDirError::NotOwned { .. }), "{err:?}");
        assert!(err.to_string().contains("another user"), "{err}");
    }

    #[test]
    fn init_reports_read_only_root_as_io() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("data");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();

        let dir = DataDir::new(&root);
        let err = dir.init().unwrap_err();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(&err, InitError::Io { path, .. } if *path == dir.config_file()),
            "{err:?}"
        );
    }

    #[test]
    fn for_home_uses_application_support() {
        let dir = DataDir::for_home(Path::new("/Users/me"));
        assert_eq!(
            dir.config_file(),
            Path::new(
                "/Users/me/Library/Application Support/io.github.georgiosdelkos.vigil/config.toml"
            )
        );
        assert_eq!(
            dir.feeds_dir(),
            Path::new("/Users/me/Library/Application Support/io.github.georgiosdelkos.vigil/feeds")
        );
    }
}
