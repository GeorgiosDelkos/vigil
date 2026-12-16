//! One JSON file per cached record, under `<feeds dir>/<kind>/<key>.json`.
//!
//! Writes go to `<key>.json.tmp`, then rename over the old file, with no fsync: a cache can be
//! rebuilt from the network, so durability is not worth a sync per record. After a crash, or
//! with two overlapping writers of one key (the spec runs one sweep at a time, but nothing here
//! enforces it), a file may be empty or partial. It then fails to parse, reads as absent, and
//! is fetched again, which is the recovery for any damage.

use std::fs;
use std::fs::File;
use std::io;
use std::io::BufReader;
use std::io::BufWriter;
use std::path::PathBuf;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::feeds::FeedError;
use crate::feeds::cache_key;

#[derive(Debug)]
pub(crate) struct Cache {
    dir: PathBuf,
}

impl Cache {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self, kind: &str, key: &str) -> Result<PathBuf, FeedError> {
        Ok(self
            .dir
            .join(kind)
            .join(format!("{}.json", cache_key(key)?)))
    }

    /// Returns the cached value, or `None` when there is none or it does not parse.
    ///
    /// Any other read failure (permissions, a failing disk) is an error, so it is not mistaken
    /// for an empty cache. The file is parsed as it is read, never held whole: a product's NVD
    /// cache can be over 30 MB.
    pub(crate) fn read<T: DeserializeOwned>(
        &self,
        kind: &str,
        key: &str,
    ) -> Result<Option<T>, FeedError> {
        let path = self.path(kind, key)?;
        let parsed = File::open(&path).and_then(|file| {
            match serde_json::from_reader(BufReader::new(file)) {
                Ok(value) => Ok(Some(value)),
                Err(e) if e.is_io() => Err(io::Error::from(e)),
                Err(_) => Ok(None),
            }
        });
        match parsed {
            Ok(value) => Ok(value),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(FeedError::Cache { path, source }),
        }
    }

    pub(crate) fn write(
        &self,
        kind: &str,
        key: &str,
        value: &impl Serialize,
    ) -> Result<(), FeedError> {
        let path = self.path(kind, key)?;
        let tmp = path.with_extension("json.tmp");
        // Streamed, so a large value is never held as text as well.
        let write = || {
            // Removed, then made new: a link left in its place is replaced, never written
            // through.
            match fs::remove_file(&tmp) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut file = BufWriter::new(File::create_new(&tmp)?);
            serde_json::to_writer(&mut file, value)?;
            file.into_inner().map_err(io::IntoInnerError::into_error)?;
            Ok(())
        };
        let result = path
            .parent()
            .map_or(Ok(()), fs::create_dir_all)
            .and_then(|()| write())
            .and_then(|()| fs::rename(&tmp, &path));
        result.map_err(|source: io::Error| FeedError::Cache { path, source })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_treats_damage_as_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().to_owned());

        assert_eq!(cache.read::<Vec<u32>>("osv", "A-1").unwrap(), None);
        cache.write("osv", "A-1", &vec![1, 2]).unwrap();
        assert_eq!(
            cache.read::<Vec<u32>>("osv", "A-1").unwrap(),
            Some(vec![1, 2])
        );

        // A link in place of the temporary file is replaced, never written through.
        let mine = tmp.path().join("mine.txt");
        fs::write(&mine, "mine\n").unwrap();
        std::os::unix::fs::symlink(&mine, tmp.path().join("osv/A-1.json.tmp")).unwrap();
        cache.write("osv", "A-1", &vec![3]).unwrap();
        assert_eq!(fs::read_to_string(&mine).unwrap(), "mine\n");
        assert_eq!(cache.read::<Vec<u32>>("osv", "A-1").unwrap(), Some(vec![3]));

        fs::write(tmp.path().join("osv/A-1.json"), "[1, 2").unwrap();
        assert_eq!(cache.read::<Vec<u32>>("osv", "A-1").unwrap(), None);
        assert!(!tmp.path().join("osv/A-1.json.tmp").exists());
    }

    #[test]
    fn refuses_unsafe_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().join("feeds"));
        assert!(matches!(
            cache.write("osv", "../escape", &1),
            Err(FeedError::BadId { .. })
        ));
        assert!(matches!(
            cache.read::<u32>("osv", "a/b"),
            Err(FeedError::BadId { .. })
        ));
        assert!(!tmp.path().join("escape.json").exists());
    }

    #[test]
    fn unreadable_file_is_an_error_not_absent() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().to_owned());
        cache.write("osv", "A-1", &1).unwrap();
        let file = tmp.path().join("osv/A-1.json");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();

        let result = cache.read::<u32>("osv", "A-1");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(result, Err(FeedError::Cache { .. })), "{result:?}");
    }

    #[test]
    fn a_read_failure_while_parsing_is_an_error_not_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().to_owned());
        // A folder opens, but reading it fails.
        fs::create_dir_all(tmp.path().join("osv/A-1.json")).unwrap();
        let result = cache.read::<u32>("osv", "A-1");
        assert!(matches!(result, Err(FeedError::Cache { .. })), "{result:?}");
    }

    #[test]
    fn reports_unwritable_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("file");
        fs::write(&blocker, "").unwrap();
        let cache = Cache::new(blocker);
        assert!(matches!(
            cache.write("osv", "A-1", &1),
            Err(FeedError::Cache { .. })
        ));
    }
}
