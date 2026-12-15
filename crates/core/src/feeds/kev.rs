//! The CISA Known Exploited Vulnerabilities catalog: CVEs exploited in the wild.
//!
//! Catalog and schema: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>. It is
//! a megabyte or two, so its CVE ids are cached under `<feeds dir>/kev/catalog.json` with the
//! response's `ETag` and `Last-Modified`: within [`FRESH`] of the last check it is used without
//! a request, and after that CISA is asked whether it changed, sending the whole catalog only
//! when it did.

use std::collections::BTreeSet;
use std::collections::HashSet;

use jiff::SignedDuration;
use jiff::Timestamp;
use serde::Deserialize;
use serde::Serialize;

use crate::feeds::FeedError;
use crate::feeds::Feeds;
use crate::feeds::KevCatalog;
use crate::feeds::http::Conditional;
use crate::feeds::http::Validators;
use crate::feeds::http::decode;

/// The CVE ids in the KEV catalog.
#[derive(Debug)]
pub struct Kev {
    cves: HashSet<String>,
}

impl Kev {
    /// A catalog of exactly `ids`, for tests elsewhere in the crate.
    #[cfg(test)]
    pub(crate) fn from_ids(ids: &[&str]) -> Self {
        Self {
            cves: ids.iter().map(|id| (*id).to_owned()).collect(),
        }
    }

    /// Returns whether `id` is a CVE in the catalog.
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.cves.contains(id)
    }
}

/// The fewest entries a catalog may have. The catalog passed 1000 entries in 2023 and had over
/// 1400 by late 2025, and CISA removes an entry only when it was added in error. A catalog far
/// below that is truncated or not the catalog, and an empty one would mark nothing exploited.
/// Set well under the real size, so the odd removal never trips it; the margin is arbitrary.
const MIN_ENTRIES: usize = 1000;

/// How long after CISA last served or confirmed the catalog it is used without asking again.
/// Arbitrary: CISA adds entries a few times a week, so an hour-old catalog misses little, and a
/// sweep run again within the hour sends no request.
const FRESH: SignedDuration = SignedDuration::from_hours(1);

/// How long after CISA last served or confirmed the catalog it may stand in when CISA cannot be
/// asked or its catalog is refused. Past this the catalog counts as not checked, as when nothing
/// is cached, so a sweep is never all clear on a catalog weeks out of date. A week, as for NVD's
/// stand-in cache (`nvd::STALE_LIMIT`): long enough to ride out an outage, short enough that
/// the gap shows.
const STALE_LIMIT: SignedDuration = SignedDuration::from_hours(24 * 7);

/// The cache file: `<feeds dir>/kev/catalog.json`.
const KIND: &str = "kev";
const KEY: &str = "catalog";

/// The cached catalog: its CVE ids, already checked, and what identifies the response they
/// came from.
#[derive(Debug, Serialize, Deserialize)]
struct Cached {
    /// When CISA last served the catalog or answered that it had not changed.
    checked: Timestamp,
    validators: Validators,
    /// Sorted.
    cves: BTreeSet<String>,
}

impl Cached {
    fn catalog(self, stale: Option<FeedError>, cache_error: Option<FeedError>) -> KevCatalog {
        KevCatalog {
            kev: Kev {
                cves: self.cves.into_iter().collect(),
            },
            stale,
            cache_error,
        }
    }
}

/// Returns the catalog, from the cache while it is fresh, else asking CISA whether it changed
/// since it was cached. When asking fails, or CISA serves a catalog that fails the checks of
/// [`parse`], a cached catalog checked within [`STALE_LIMIT`] is returned with the error as
/// `stale`; an older one is not used, and the error is returned.
///
/// The cache only saves requests, so it never costs the catalog: a cache that cannot be read is
/// treated as absent, and one that cannot be written leaves the catalog CISA sent returned, with
/// the error as `cache_error` either way.
pub(super) fn fetch(feeds: &Feeds) -> Result<KevCatalog, FeedError> {
    let (cached, read_error): (Option<Cached>, _) = match feeds.cache.read(KIND, KEY) {
        Ok(cached) => (cached, None),
        Err(error) => (None, Some(error)),
    };
    let now = Timestamp::now();
    let cached = match cached {
        Some(cached) if is_fresh(cached.checked, now) => return Ok(cached.catalog(None, None)),
        cached => cached,
    };
    let url = &feeds.endpoints.kev;
    // Without a cache nothing is sent that a 304 could answer.
    let validators = cached
        .as_ref()
        .map_or_else(Validators::default, |c| c.validators.clone());
    let answer = feeds
        .http
        .get_conditional(url, &validators)
        .and_then(|answer| match answer {
            Conditional::Modified { body, validators } => Ok(Some(Cached {
                checked: now,
                validators,
                cves: parse(url, &body)?,
            })),
            Conditional::NotModified => Ok(None),
        });
    let current = match (answer, cached) {
        (Ok(Some(fetched)), _) => fetched,
        (Ok(None), Some(cached)) => Cached {
            checked: now,
            ..cached
        },
        (Ok(None), None) => {
            return Err(FeedError::Unexpected {
                url: url.clone(),
                what: "the catalog was not modified, though none was asked about",
            });
        }
        (Err(error), Some(cached)) if within(cached.checked, now, STALE_LIMIT) => {
            return Ok(cached.catalog(Some(error), None));
        }
        (Err(error), _) => return Err(error),
    };
    let write_error = feeds.cache.write(KIND, KEY, &current).err();
    Ok(current.catalog(None, write_error.or(read_error)))
}

/// Whether a catalog checked at `checked` is fresh at `now`. One checked in the future (the
/// clock moved back) is not.
fn is_fresh(checked: Timestamp, now: Timestamp) -> bool {
    within(checked, now, FRESH)
}

/// Whether `at` lies within `span` before `now`. A time in the future (the clock moved back) does
/// not.
fn within(at: Timestamp, now: Timestamp, span: SignedDuration) -> bool {
    let age = now.duration_since(at);
    age >= SignedDuration::ZERO && age < span
}

/// Parses and checks a catalog served from `url`: it must name its version, list at least
/// [`MIN_ENTRIES`] vulnerabilities, and give each a CVE id (surrounding whitespace is ignored).
fn parse(url: &str, body: &str) -> Result<BTreeSet<String>, FeedError> {
    let catalog: Catalog = decode(url, body)?;
    let unexpected = |what| FeedError::Unexpected {
        url: url.to_owned(),
        what,
    };
    if catalog.catalog_version.trim().is_empty() {
        return Err(unexpected("the catalog has no catalogVersion"));
    }
    if catalog.vulnerabilities.len() < MIN_ENTRIES {
        return Err(unexpected(
            "the catalog lists far fewer vulnerabilities than CISA's",
        ));
    }
    let mut cves = BTreeSet::new();
    for entry in catalog.vulnerabilities {
        let id = entry.cve_id.trim();
        if !is_cve_id(id) {
            return Err(unexpected("a cveID is not a CVE id"));
        }
        cves.insert(id.to_owned());
    }
    Ok(cves)
}

/// Whether `id` is shaped as a CVE id: `CVE-`, a four-digit year, `-`, and four or more digits,
/// the syntax CVE ids have had since 2014.
fn is_cve_id(id: &str) -> bool {
    let Some((year, number)) = id
        .strip_prefix("CVE-")
        .and_then(|rest| rest.split_once('-'))
    else {
        return false;
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    year.len() == 4 && digits(year) && number.len() >= 4 && digits(number)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Catalog {
    catalog_version: String,
    vulnerabilities: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(rename = "cveID")]
    cve_id: String,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Arc;
    use std::sync::Mutex;

    use serde_json::Value;
    use serde_json::json;

    use super::*;
    use crate::feeds::Advisory;
    use crate::feeds::Endpoints;
    use crate::feeds::NvdAccess;
    use crate::feeds::Source;
    use crate::feeds::test_server::TestServer;

    /// A catalog of `ids`, padded with made-up CVEs to the size a real catalog has.
    fn catalog(ids: &[&str]) -> Value {
        let filler = (0..MIN_ENTRIES).map(|n| format!("CVE-1999-{n:05}"));
        let ids = ids.iter().map(|id| (*id).to_owned()).chain(filler);
        let entries: Vec<Value> = ids
            .map(|id| json!({"cveID": id, "vendorProject": "x"}))
            .collect();
        json!({"catalogVersion": "2026.11.12", "vulnerabilities": entries})
    }

    fn feeds(server: &TestServer, dir: &std::path::Path) -> Feeds {
        Feeds::with_endpoints(
            dir.to_owned(),
            NvdAccess::Anonymous,
            Endpoints {
                osv: String::new(),
                nvd: String::new(),
                kev: server.url.clone(),
            },
        )
    }

    fn fetch_served(body: &Value) -> Result<Kev, FeedError> {
        let body = body.to_string();
        let server = TestServer::start(move |_| (200, body.clone()));
        let tmp = tempfile::tempdir().unwrap();
        feeds(&server, tmp.path()).kev().map(|catalog| catalog.kev)
    }

    /// What the scripted CISA answers: a status, the `ETag` it sends, and the body.
    type Answer = (u16, Option<&'static str>, String);

    /// Serves whatever `answer` holds at the time of each request.
    fn scripted(answer: &Arc<Mutex<Answer>>) -> TestServer {
        let answer = Arc::clone(answer);
        TestServer::start_raw(move |_| {
            let (status, etag, body) = answer.lock().unwrap().clone();
            let mut headers = vec![(
                "last-modified".to_owned(),
                "Mon, 14 Dec 2026 10:00:00 GMT".to_owned(),
            )];
            headers.extend(etag.map(|e| ("etag".to_owned(), e.to_owned())));
            (status, headers, body.into_bytes())
        })
    }

    /// Makes the cached catalog look checked `ago`.
    fn age_cache(dir: &std::path::Path, ago: SignedDuration) {
        let path = dir.join("kev/catalog.json");
        let mut cached: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        cached["checked"] = json!((Timestamp::now() - ago).to_string());
        fs::write(&path, cached.to_string()).unwrap();
    }

    fn served(ids: &[&str]) -> Answer {
        (200, Some("\"v1\""), catalog(ids).to_string())
    }

    #[test]
    fn a_fresh_cache_is_used_without_asking() {
        let answer = Arc::new(Mutex::new(served(&["CVE-2024-0001"])));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        let feeds = feeds(&server, tmp.path());

        let first = feeds.kev().unwrap();
        assert!(first.kev.contains("CVE-2024-0001"));
        assert!(first.stale.is_none());
        let request = &server.requests()[0];
        assert_eq!(
            request.header("if-none-match"),
            None,
            "nothing cached to ask about"
        );
        assert_eq!(request.header("if-modified-since"), None);

        *answer.lock().unwrap() = served(&["CVE-2024-0002"]);
        age_cache(tmp.path(), FRESH - SignedDuration::from_mins(1));
        let again = feeds.kev().unwrap();
        assert!(again.kev.contains("CVE-2024-0001"), "the cached catalog");
        assert!(!again.kev.contains("CVE-2024-0002"));
        assert!(again.stale.is_none());
        assert_eq!(server.requests().len(), 1, "no request within the hour");

        age_cache(tmp.path(), FRESH);
        let later = feeds.kev().unwrap();
        assert!(
            later.kev.contains("CVE-2024-0002"),
            "an hour on, CISA is asked"
        );
        assert_eq!(server.requests().len(), 2);
    }

    #[test]
    fn an_unchanged_catalog_is_not_sent_again() {
        let answer = Arc::new(Mutex::new(served(&["CVE-2024-0001"])));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        let feeds = feeds(&server, tmp.path());
        feeds.kev().unwrap();

        *answer.lock().unwrap() = (304, None, String::new());
        age_cache(tmp.path(), SignedDuration::from_hours(5));
        let unchanged = feeds.kev().unwrap();
        assert!(
            unchanged.kev.contains("CVE-2024-0001"),
            "the cached catalog"
        );
        assert!(unchanged.stale.is_none(), "a 304 is a check, not a failure");
        let request = &server.requests()[1];
        assert_eq!(request.header("if-none-match"), Some("\"v1\""));
        assert_eq!(
            request.header("if-modified-since"),
            Some("Mon, 14 Dec 2026 10:00:00 GMT")
        );

        feeds.kev().unwrap();
        assert_eq!(
            server.requests().len(),
            2,
            "the 304 restarted the hour without a request"
        );
    }

    #[test]
    fn a_changed_catalog_replaces_the_cache() {
        let answer = Arc::new(Mutex::new(served(&["CVE-2024-0001"])));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        let feeds = feeds(&server, tmp.path());
        feeds.kev().unwrap();

        *answer.lock().unwrap() = (200, Some("\"v2\""), catalog(&["CVE-2024-0002"]).to_string());
        age_cache(tmp.path(), SignedDuration::from_hours(5));
        let changed = feeds.kev().unwrap();
        assert!(changed.kev.contains("CVE-2024-0002"));
        assert!(!changed.kev.contains("CVE-2024-0001"));

        *answer.lock().unwrap() = (304, None, String::new());
        age_cache(tmp.path(), SignedDuration::from_hours(5));
        let cached = feeds.kev().unwrap();
        assert!(
            cached.kev.contains("CVE-2024-0002"),
            "the new catalog was cached"
        );
        assert_eq!(
            server.requests()[2].header("if-none-match"),
            Some("\"v2\""),
            "with its own ETag"
        );
    }

    #[test]
    fn a_failure_uses_a_cache_under_a_week_old() {
        let answer = Arc::new(Mutex::new(served(&["CVE-2024-0001"])));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        let feeds = feeds(&server, tmp.path());
        feeds.kev().unwrap();
        age_cache(tmp.path(), STALE_LIMIT - SignedDuration::from_mins(1));

        *answer.lock().unwrap() = (503, None, "down".to_owned());
        let down = feeds.kev().unwrap();
        assert!(down.kev.contains("CVE-2024-0001"));
        assert!(
            matches!(down.stale, Some(FeedError::Status { status: 503, .. })),
            "{:?}",
            down.stale
        );

        *answer.lock().unwrap() = (
            200,
            Some("\"v2\""),
            json!({"catalogVersion": "1", "vulnerabilities": []}).to_string(),
        );
        let refused = feeds.kev().unwrap();
        assert!(
            refused.kev.contains("CVE-2024-0001"),
            "a refused catalog is not cached"
        );
        assert!(
            matches!(refused.stale, Some(FeedError::Unexpected { .. })),
            "{:?}",
            refused.stale
        );

        *answer.lock().unwrap() = (304, None, String::new());
        feeds.kev().unwrap();
        assert_eq!(
            server.requests()[3].header("if-none-match"),
            Some("\"v1\""),
            "failures leave the cache as it was, so CISA is asked again"
        );
    }

    #[test]
    fn a_cache_a_week_old_does_not_stand_in() {
        let answer = Arc::new(Mutex::new(served(&["CVE-2024-0001"])));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        let feeds = feeds(&server, tmp.path());
        feeds.kev().unwrap();
        age_cache(tmp.path(), STALE_LIMIT);

        *answer.lock().unwrap() = (503, None, "down".to_owned());
        assert!(
            matches!(feeds.kev(), Err(FeedError::Status { status: 503, .. })),
            "a week-old catalog counts as not checked"
        );

        *answer.lock().unwrap() = (
            200,
            Some("\"v2\""),
            json!({"catalogVersion": "1", "vulnerabilities": []}).to_string(),
        );
        assert!(
            matches!(feeds.kev(), Err(FeedError::Unexpected { .. })),
            "nor when the catalog is refused"
        );

        *answer.lock().unwrap() = (304, None, String::new());
        let confirmed = feeds.kev().unwrap();
        assert!(
            confirmed.kev.contains("CVE-2024-0001"),
            "the old cache still answers a 304: CISA confirmed it"
        );
        assert!(confirmed.stale.is_none());
    }

    #[test]
    fn the_stand_in_limit_is_a_week_and_never_starts_in_the_future() {
        assert_eq!(STALE_LIMIT, SignedDuration::from_hours(168));
        let now = Timestamp::now();
        assert!(within(
            now - STALE_LIMIT + SignedDuration::from_secs(1),
            now,
            STALE_LIMIT
        ));
        assert!(!within(now - STALE_LIMIT, now, STALE_LIMIT));
        assert!(!within(
            now + SignedDuration::from_secs(1),
            now,
            STALE_LIMIT
        ));
    }

    #[test]
    fn a_failure_with_nothing_cached_is_an_error() {
        let answer = Arc::new(Mutex::new((503, None, "down".to_owned())));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        let feeds = feeds(&server, tmp.path());
        assert!(matches!(
            feeds.kev(),
            Err(FeedError::Status { status: 503, .. })
        ));

        *answer.lock().unwrap() = (304, None, String::new());
        assert!(
            matches!(feeds.kev(), Err(FeedError::Unexpected { .. })),
            "a 304 to a request that named no catalog"
        );
        assert!(!tmp.path().join("kev/catalog.json").exists());
    }

    /// A folder where the cache file belongs can be neither read nor replaced.
    #[test]
    fn a_cache_that_cannot_be_read_or_written_never_costs_the_catalog() {
        let answer = Arc::new(Mutex::new(served(&["CVE-2024-0001"])));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir_all(tmp.path().join("kev/catalog.json")).unwrap();
        let feeds = feeds(&server, tmp.path());

        let fetched = feeds.kev().unwrap();
        assert!(fetched.kev.contains("CVE-2024-0001"), "CISA was asked");
        assert!(fetched.stale.is_none());
        assert!(
            matches!(fetched.cache_error, Some(FeedError::Cache { .. })),
            "{:?}",
            fetched.cache_error
        );
        assert_eq!(
            server.requests()[0].header("if-none-match"),
            None,
            "an unreadable cache is no cache"
        );

        feeds.kev().unwrap();
        assert_eq!(server.requests().len(), 2, "nothing cached, so asked again");
    }

    #[test]
    fn a_failed_write_after_a_304_still_returns_the_catalog() {
        use std::os::unix::fs::PermissionsExt as _;

        let answer = Arc::new(Mutex::new(served(&["CVE-2024-0001"])));
        let server = scripted(&answer);
        let tmp = tempfile::tempdir().unwrap();
        let feeds = feeds(&server, tmp.path());
        let first = feeds.kev().unwrap();
        assert!(first.cache_error.is_none(), "{:?}", first.cache_error);
        age_cache(tmp.path(), SignedDuration::from_hours(5));

        *answer.lock().unwrap() = (304, None, String::new());
        let dir = tmp.path().join("kev");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let result = feeds.kev();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let unchanged = result.unwrap();
        assert!(unchanged.kev.contains("CVE-2024-0001"));
        assert!(unchanged.stale.is_none(), "CISA answered");
        assert!(
            matches!(unchanged.cache_error, Some(FeedError::Cache { .. })),
            "{:?}",
            unchanged.cache_error
        );
    }

    #[test]
    fn freshness_ends_after_an_hour_and_never_starts_in_the_future() {
        let now = Timestamp::now();
        assert!(is_fresh(now, now));
        assert!(is_fresh(now - FRESH + SignedDuration::from_secs(1), now));
        assert!(!is_fresh(now - FRESH, now));
        assert!(!is_fresh(now + SignedDuration::from_secs(1), now));
    }

    #[test]
    fn marks_known_exploited_ids_and_aliases() {
        let kev = fetch_served(&catalog(&[" CVE-2024-0001\n", "CVE-2024-0002"])).unwrap();
        assert!(kev.contains("CVE-2024-0001"), "ids are trimmed");
        assert!(!kev.contains("CVE-2024-0003"));

        let advisory = |id: &str, aliases: &[&str]| Advisory {
            source: Source::Osv,
            id: id.to_owned(),
            aliases: aliases.iter().map(|a| (*a).to_owned()).collect(),
            modified: None,
            record: serde_json::value::RawValue::from_string("{}".to_owned()).unwrap(),
        };
        assert!(advisory("GHSA-x", &["CVE-2024-0002"]).is_known_exploited(&kev));
        assert!(advisory("CVE-2024-0001", &[]).is_known_exploited(&kev));
        assert!(!advisory("GHSA-y", &["CVE-2024-0003"]).is_known_exploited(&kev));

        let exploited = advisory("GHSA-x", &["CVE-2024-0002"]);
        let line: Value = serde_json::from_str(&exploited.to_json_line(Some(&kev))).unwrap();
        assert_eq!(
            line,
            json!({
                "source": "osv",
                "id": "GHSA-x",
                "known_exploited": true,
                "record": {},
            })
        );
        let nvd = Advisory {
            source: Source::Nvd,
            ..advisory("CVE-2024-0003", &[])
        };
        let line: Value = serde_json::from_str(&nvd.to_json_line(Some(&kev))).unwrap();
        assert_eq!(line["source"], "nvd");
        assert_eq!(line["known_exploited"], false);

        let line: Value = serde_json::from_str(&nvd.to_json_line(None)).unwrap();
        assert!(line["known_exploited"].is_null());
    }

    #[test]
    fn a_catalog_that_is_not_cisa_s_is_refused() {
        let unexpected = |body: &Value| match fetch_served(body) {
            Err(FeedError::Unexpected { what, .. }) => what,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            unexpected(&json!({"catalogVersion": "1", "vulnerabilities": []})),
            "the catalog lists far fewer vulnerabilities than CISA's",
            "an empty catalog"
        );
        let mut short = catalog(&[]);
        short["vulnerabilities"].as_array_mut().unwrap().pop();
        assert!(unexpected(&short).contains("far fewer"), "one short");

        let mut versionless = catalog(&[]);
        versionless["catalogVersion"] = json!(" ");
        assert_eq!(
            unexpected(&versionless),
            "the catalog has no catalogVersion"
        );
        assert!(
            matches!(
                fetch_served(&json!({"vulnerabilities": []})),
                Err(FeedError::Decode { .. })
            ),
            "no catalogVersion at all"
        );

        for bad in [
            "CVE-2024-1",
            "cve-2024-0001",
            "GHSA-2024-0001",
            "CVE-24-0001",
            "CVE-2024-",
            "CVE-2024-00a1",
        ] {
            assert_eq!(
                unexpected(&catalog(&[bad])),
                "a cveID is not a CVE id",
                "{bad}"
            );
        }
        assert!(fetch_served(&catalog(&["CVE-2024-123456"])).is_ok());
        assert!(
            fetch_served(&catalog(&[])).is_ok(),
            "exactly the fewest entries a catalog may have"
        );
    }
}
