//! Helpers shared by the end-to-end tests.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

/// The CLI's output `bytes` as text.
pub(crate) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Writes `body` to `path` as an executable script, creating its folder.
pub(crate) fn executable(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().expect("a script path has a parent"))
        .expect("the temp dir is writable");
    fs::write(path, body).expect("the temp dir is writable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("the script exists");
}

// Each test binary uses only some of these; naming them here keeps the rest from being dead code.
const _: () = {
    let _ = (text, executable);
};
