//! Why a sweep could not reuse a target's last verdict, for the report's `reuse_miss` (spec,
//! "Unchanged bundles"). It only measures: it is worked out after reuse failed, from the two
//! bundles on disk, and anything it cannot read makes a figure unknown, never an error.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;
use std::path::PathBuf;

use serde::Serialize;
use serde_json::Value;

use super::AGENT_FILES;
use super::bundle_files;
use super::escape;
use crate::paths;
use crate::text::plain;
use crate::text::plural;

/// The most changed context files listed. Arbitrary: enough to see what moves.
const LISTED: usize = 20;

/// The bundle files that are the agent's instructions rather than what it judges.
const INSTRUCTIONS: [&str; 2] = ["PROMPT.md", "findings.schema.json"];

/// Why the last verdict of a target was not reused, when the target has one.
#[derive(Debug, Serialize)]
pub struct ReuseMiss {
    reason: MissReason,
    /// For [`MissReason::BundleChanged`] only.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    bundle: Option<BundleDiff>,
}

/// The first check of `Shared::reuse` that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MissReason {
    /// The last verdict has no readable `judged-by.json`, or its `sweep` dates nothing.
    NoEarlierVerdict,
    /// Another agent, model or effort level judged it.
    DifferentAgentOrModelOrEffort,
    /// The agent gave it longer than `MAX_REUSE_AGE` ago.
    TooOld,
    /// `PROMPT.md` or `findings.schema.json` differs.
    PromptChanged,
    /// Another file of the bundle differs.
    BundleChanged,
    /// The bundle is the same, but its `findings.json` could not be read, validated or copied.
    EarlierVerdictUnusable,
}

impl ReuseMiss {
    /// A miss with no bundle figures.
    pub(super) fn new(reason: MissReason) -> Self {
        Self {
            reason,
            bundle: None,
        }
    }

    /// The miss of a bundle `new` that differs from `last`: [`MissReason::PromptChanged`] when
    /// an instruction file differs, else [`MissReason::BundleChanged`] with what differs.
    pub(super) fn compare(last: &Path, new: &Path) -> Self {
        let Some((changed, lengths)) = changed_files(last, new) else {
            if INSTRUCTIONS
                .iter()
                .any(|f| instruction_differs(last, new, f))
            {
                return Self::new(MissReason::PromptChanged);
            }
            return Self::changed(None, Groups::Unknown(Unknown::Unknown));
        };
        if INSTRUCTIONS.iter().any(|f| changed.contains(Path::new(f))) {
            return Self::new(MissReason::PromptChanged);
        }
        let context: Vec<String> = changed
            .iter()
            .filter(|f| {
                !f.starts_with("records")
                    && !matches!(f.to_str(), Some("inventory.jsonl" | "advisories.jsonl"))
            })
            .map(|f| plain(&f.to_string_lossy()))
            .collect();
        let files = Files {
            context_changed: context.iter().take(LISTED).cloned().collect(),
            context_changed_count: context.len(),
            inventory_changed: changed.contains(Path::new("inventory.jsonl")),
        };
        let groups = group_counts((last, &lengths.0), (new, &lengths.1))
            .map_or(Groups::Unknown(Unknown::Unknown), Groups::Counted);
        Self::changed(Some(files), groups)
    }

    fn changed(files: Option<Files>, groups: Groups) -> Self {
        Self {
            reason: MissReason::BundleChanged,
            bundle: Some(BundleDiff { files, groups }),
        }
    }

    /// One line for `report.md`.
    pub(super) fn markdown(&self) -> String {
        let why = match self.reason {
            MissReason::NoEarlierVerdict => "no record says who judged it, or when".to_owned(),
            MissReason::DifferentAgentOrModelOrEffort => {
                "another agent, model or effort level judged it".to_owned()
            }
            MissReason::TooOld => "the agent gave it a week ago or more".to_owned(),
            MissReason::PromptChanged => "the prompt or the findings schema changed".to_owned(),
            MissReason::EarlierVerdictUnusable => {
                "its findings.json could not be read, validated or copied".to_owned()
            }
            MissReason::BundleChanged => self
                .bundle
                .as_ref()
                .map_or_else(String::new, BundleDiff::text),
        };
        format!("The last verdict was not reused: {why}.\n\n")
    }
}

/// What differs between the last bundle and the new one.
#[derive(Debug, Serialize)]
struct BundleDiff {
    /// Unknown, and left out, when either bundle could not be read.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    files: Option<Files>,
    groups: Groups,
}

impl BundleDiff {
    fn text(&self) -> String {
        let groups = match &self.groups {
            Groups::Counted(g) => format!(
                "{} of {} changed, with {} of {}",
                g.changed,
                plural(g.total, "advisory group"),
                g.advisories_changed,
                plural(g.advisories, "advisory"),
            ),
            Groups::Unknown(_) => "advisory groups unknown".to_owned(),
        };
        let Some(files) = &self.files else {
            return format!("the bundle changed; {groups}");
        };
        let inventory = if files.inventory_changed {
            "changed"
        } else {
            "unchanged"
        };
        let context = match files.context_changed_count {
            0 => "no context file changed".to_owned(),
            n => {
                let listed: Vec<String> = files.context_changed.iter().map(|f| escape(f)).collect();
                let more = n - listed.len();
                let more = if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                };
                format!(
                    "{} changed: {}{more}",
                    plural(n, "context file"),
                    listed.join(", ")
                )
            }
        };
        format!("the bundle changed; {groups}; inventory {inventory}; {context}")
    }
}

/// The non-advisory files that differ: every bundle file but the inventory, the advisories,
/// their records, the instructions and what the agent writes.
#[derive(Debug, Serialize)]
struct Files {
    /// The first [`LISTED`] of them, by path in the bundle.
    context_changed: Vec<String>,
    /// How many there are.
    context_changed_count: usize,
    /// Whether `inventory.jsonl` differs.
    inventory_changed: bool,
}

/// The advisory group figures, or `"unknown"` when a bundle could not be read or parsed.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Groups {
    Counted(GroupCounts),
    Unknown(Unknown),
}

/// Serializes as `"unknown"`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Unknown {
    Unknown,
}

/// Groups are lookups (a package in an ecosystem, or an NVD product), each with all its
/// components and every advisory that lists one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct GroupCounts {
    /// Groups in either bundle.
    total: usize,
    /// Those that differ, or are in one bundle only.
    changed: usize,
    /// The new bundle's advisories.
    advisories: usize,
    /// Those of them in a changed group.
    advisories_changed: usize,
}

/// The most bytes of an instruction file read when a bundle cannot be listed. Arbitrary: far
/// above the prompt's ~29 KB.
const INSTRUCTION_CAP: u64 = 4 << 20;

/// Whether the instruction file `name` reads differently in `last` and `new`; false when
/// either cannot be read.
fn instruction_differs(last: &Path, new: &Path, name: &str) -> bool {
    let read = |root: &Path| paths::read_capped(&root.join(name), INSTRUCTION_CAP).ok();
    matches!((read(last), read(new)), (Some(a), Some(b)) if a != b)
}

/// Each file of a bundle by path in it, with its length ([`bundle_files`]).
type Lengths = BTreeMap<PathBuf, u64>;

/// The files of `last` and `new` that are in one only or differ, without [`AGENT_FILES`],
/// and the files of each; `None` when either cannot be read.
fn changed_files(last: &Path, new: &Path) -> Option<(BTreeSet<PathBuf>, (Lengths, Lengths))> {
    let (mut last_files, mut new_files) = (bundle_files(last)?, bundle_files(new)?);
    for name in AGENT_FILES {
        last_files.remove(Path::new(name));
        new_files.remove(Path::new(name));
    }
    let mut changed = BTreeSet::new();
    for file in last_files.keys().chain(new_files.keys()) {
        if changed.contains(file) {
            continue;
        }
        let differs = match (last_files.get(file), new_files.get(file)) {
            // Lengths first: only files of one length are read.
            (Some(a), Some(b)) => {
                a != b || read(last, &last_files, file)? != read(new, &new_files, file)?
            }
            _ => true,
        };
        if differs {
            changed.insert(file.clone());
        }
    }
    Some((changed, (last_files, new_files)))
}

/// The bytes of the file `file` of the bundle `root`, a regular file not followed through a
/// link, read up to one byte past the length `lengths` lists for it, as [`super::same_bundle`]
/// does; `None` when it is not listed or cannot be read.
fn read(root: &Path, lengths: &Lengths, file: &Path) -> Option<Vec<u8>> {
    let len = lengths.get(file)?;
    paths::read_capped(&root.join(file), len + 1).ok()
}

/// An advisory by source and id.
type AdvisoryKey = (String, String);

/// One bundle's inventory and advisories by group, with component ids replaced by identities.
#[derive(Debug, Default)]
struct Side {
    /// By lookup: the sorted identities of its components, and its advisories.
    groups: BTreeMap<String, (Vec<String>, BTreeSet<AdvisoryKey>)>,
    /// Each advisory's index line, its record by path in the bundle, and its groups.
    advisories: BTreeMap<AdvisoryKey, (String, PathBuf, BTreeSet<String>)>,
}

impl Side {
    /// Reads the bundle in `dir`, whose files are `lengths`; `None` when anything is missing
    /// or malformed.
    fn read(dir: &Path, lengths: &Lengths) -> Option<Self> {
        let mut side = Self::default();
        // A component's identity is its line without the positional `id`.
        let mut by_id: BTreeMap<String, (String, String)> = BTreeMap::new();
        let inventory =
            String::from_utf8(read(dir, lengths, Path::new("inventory.jsonl"))?).ok()?;
        for line in inventory.lines() {
            let mut value: Value = serde_json::from_str(line).ok()?;
            let object = value.as_object_mut()?;
            let id = object.remove("id")?.as_str()?.to_owned();
            let lookup = object.get("lookup")?.to_string();
            let identity = value.to_string();
            let group = side.groups.entry(lookup.clone()).or_default();
            group.0.push(identity.clone());
            if by_id.insert(id, (identity, lookup)).is_some() {
                return None;
            }
        }
        for (components, _) in side.groups.values_mut() {
            components.sort();
        }
        let index = String::from_utf8(read(dir, lengths, Path::new("advisories.jsonl"))?).ok()?;
        for line in index.lines() {
            let mut value: Value = serde_json::from_str(line).ok()?;
            let key = (
                value["source"].as_str()?.to_owned(),
                value["id"].as_str()?.to_owned(),
            );
            let name = value["record"].as_str()?.strip_prefix("records/")?;
            if name.contains('/') || name.starts_with('.') {
                return None;
            }
            let record = Path::new("records").join(name);
            let mut groups = BTreeSet::new();
            let components = value.get_mut("components")?.as_array_mut()?;
            for component in components.iter_mut() {
                let component = component.as_object_mut()?;
                let (identity, lookup) = by_id.get(component.get("component")?.as_str()?)?;
                component.insert("component".to_owned(), Value::String(identity.clone()));
                groups.insert(lookup.clone());
            }
            // In identity order, so renumbering alone moves nothing.
            components.sort_by_cached_key(Value::to_string);
            for lookup in &groups {
                side.groups.get_mut(lookup)?.1.insert(key.clone());
            }
            let entry = (value.to_string(), record, groups);
            if side.advisories.insert(key, entry).is_some() {
                return None;
            }
        }
        Some(side)
    }
}

/// The advisory group figures of the bundle `new` against `last`, each with its files;
/// `None` when either cannot be read.
fn group_counts(
    (last_dir, last_files): (&Path, &Lengths),
    (new_dir, new_files): (&Path, &Lengths),
) -> Option<GroupCounts> {
    let (old, new) = (
        Side::read(last_dir, last_files)?,
        Side::read(new_dir, new_files)?,
    );
    // Whether each advisory in both is the same line and record, read once.
    let mut same: BTreeMap<&AdvisoryKey, bool> = BTreeMap::new();
    let lookups: BTreeSet<&String> = old.groups.keys().chain(new.groups.keys()).collect();
    let mut changed = BTreeSet::new();
    for &lookup in &lookups {
        let unchanged = match (old.groups.get(lookup), new.groups.get(lookup)) {
            (Some(a), Some(b)) if a == b => {
                let mut all = true;
                for key in &a.1 {
                    let equal = if let Some(&equal) = same.get(key) {
                        equal
                    } else {
                        let (a, b) = (&old.advisories[key], &new.advisories[key]);
                        let equal = a.0 == b.0
                            && read(last_dir, last_files, &a.1)? == read(new_dir, new_files, &b.1)?;
                        same.insert(key, equal);
                        equal
                    };
                    all &= equal;
                }
                all
            }
            _ => false,
        };
        if !unchanged {
            changed.insert(lookup);
        }
    }
    let advisories_changed = (new.advisories.values())
        .filter(|(_, _, groups)| groups.iter().any(|g| changed.contains(g)))
        .count();
    Some(GroupCounts {
        total: lookups.len(),
        changed: changed.len(),
        advisories: new.advisories.len(),
        advisories_changed,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde_json::json;

    use super::*;

    /// A bundle in `dir` with these inventory lines (ids added in order), index lines and
    /// records, a prompt, and `context` as `mac/settings.json`.
    fn bundle(dir: &Path, inventory: &[Value], index: &[Value], context: &str) {
        fs::create_dir_all(dir.join("records")).unwrap();
        fs::create_dir_all(dir.join("mac")).unwrap();
        let mut lines = String::new();
        for (i, line) in inventory.iter().enumerate() {
            let mut line = line.clone();
            line["id"] = json!(format!("c{}", i + 1));
            lines.push_str(&format!("{line}\n"));
        }
        fs::write(dir.join("inventory.jsonl"), lines).unwrap();
        let mut lines = String::new();
        for line in index {
            let record = format!(
                "records/{}-{}.json",
                line["source"].as_str().unwrap(),
                line["id"].as_str().unwrap()
            );
            let mut line = line.clone();
            line["record"] = json!(record);
            fs::write(dir.join(&record), "{}").unwrap();
            lines.push_str(&format!("{line}\n"));
        }
        fs::write(dir.join("advisories.jsonl"), lines).unwrap();
        fs::write(dir.join("PROMPT.md"), "p").unwrap();
        fs::write(dir.join("findings.schema.json"), "s").unwrap();
        fs::write(dir.join("mac/settings.json"), context).unwrap();
    }

    fn component(name: &str, version: &str) -> Value {
        json!({"lookup": {"package": {"ecosystem": "npm", "name": name}}, "version": version,
               "found_in": {"kind": "node"}})
    }

    fn advisory(id: &str, components: &[&str]) -> Value {
        let components: Vec<Value> = components
            .iter()
            .map(|c| json!({"component": c, "match": "affected"}))
            .collect();
        json!({"id": id, "source": "osv", "components": components})
    }

    fn counts(miss: &ReuseMiss) -> &GroupCounts {
        match &miss.bundle.as_ref().unwrap().groups {
            Groups::Counted(c) => c,
            Groups::Unknown(_) => panic!("unknown: {miss:?}"),
        }
    }

    #[test]
    fn a_file_that_grew_after_it_was_listed_reads_longer_than_listed() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("a.json"), "abcd").unwrap();
        let lengths = Lengths::from([(PathBuf::from("a.json"), 3)]);
        assert_eq!(
            read(tmp.path(), &lengths, Path::new("a.json")).unwrap(),
            b"abcd",
            "one byte past the listed length shows the file changed"
        );
        assert!(read(tmp.path(), &lengths, Path::new("b.json")).is_none());
    }

    #[test]
    fn groups_are_compared_by_identity_not_position() {
        let tmp = tempfile::tempdir().unwrap();
        let (last, new) = (tmp.path().join("last"), tmp.path().join("new"));
        let (a, b) = (component("a", "1"), component("b", "1"));
        bundle(
            &last,
            &[a.clone(), b.clone()],
            &[advisory("A-1", &["c1"]), advisory("B-1", &["c2"])],
            "x",
        );
        // `c` before both renumbers every id; `b` moved to version 2.
        let c = component("c", "1");
        let b2 = component("b", "2");
        bundle(
            &new,
            &[c, a, b2],
            &[
                advisory("A-1", &["c2"]),
                advisory("B-1", &["c3"]),
                advisory("B-2", &["c3"]),
            ],
            "y",
        );
        let miss = ReuseMiss::compare(&last, &new);
        assert_eq!(miss.reason, MissReason::BundleChanged);
        assert_eq!(
            counts(&miss),
            &GroupCounts {
                total: 3,
                changed: 2,
                advisories: 3,
                advisories_changed: 2
            }
        );
        let json = serde_json::to_value(&miss).unwrap();
        assert_eq!(
            json,
            json!({"reason": "bundle_changed", "context_changed": ["mac/settings.json"],
                   "context_changed_count": 1, "inventory_changed": true,
                   "groups": {"total": 3, "changed": 2, "advisories": 3, "advisories_changed": 2}})
        );
        assert_eq!(
            miss.markdown(),
            "The last verdict was not reused: the bundle changed; 2 of 3 advisory groups \
             changed, with 2 of 3 advisories; inventory changed; 1 context file changed: \
             mac/settings.json.\n\n"
        );
    }

    #[test]
    fn a_changed_record_changes_its_groups_only() {
        let tmp = tempfile::tempdir().unwrap();
        let (last, new) = (tmp.path().join("last"), tmp.path().join("new"));
        let inventory = [
            component("a", "1"),
            component("b", "1"),
            component("b", "2"),
        ];
        let index = [advisory("A-1", &["c1"]), advisory("B-1", &["c2", "c3"])];
        bundle(&last, &inventory, &index, "x");
        bundle(&new, &inventory, &index, "x");
        fs::write(new.join("records/osv-B-1.json"), "{ }").unwrap();
        let miss = ReuseMiss::compare(&last, &new);
        assert_eq!(
            counts(&miss),
            &GroupCounts {
                total: 2,
                changed: 1,
                advisories: 2,
                advisories_changed: 1
            }
        );
        let files = miss.bundle.as_ref().unwrap().files.as_ref().unwrap();
        assert!(!files.inventory_changed);
        assert_eq!(files.context_changed_count, 0);
        assert!(
            miss.markdown()
                .contains("inventory unchanged; no context file changed."),
            "{}",
            miss.markdown()
        );

        // The same record bytes but another line.
        fs::write(new.join("records/osv-B-1.json"), "{}").unwrap();
        let mut changed = advisory("A-1", &["c1"]);
        changed["summary"] = json!("worse");
        bundle(
            &new,
            &inventory,
            &[changed, advisory("B-1", &["c2", "c3"])],
            "x",
        );
        assert_eq!(counts(&ReuseMiss::compare(&last, &new)).changed, 1);
        // Its components listed in another order: no change.
        let reordered = [advisory("A-1", &["c1"]), advisory("B-1", &["c3", "c2"])];
        bundle(&new, &inventory, &reordered, "x");
        assert_eq!(counts(&ReuseMiss::compare(&last, &new)).changed, 0);
        // A group in the old bundle only.
        bundle(&new, &inventory[..1], &index[..1], "x");
        assert_eq!(
            *counts(&ReuseMiss::compare(&last, &new)),
            GroupCounts {
                total: 2,
                changed: 1,
                advisories: 1,
                advisories_changed: 0
            }
        );
    }

    #[test]
    fn instructions_and_unreadable_bundles_give_no_group_figures() {
        let tmp = tempfile::tempdir().unwrap();
        let (last, new) = (tmp.path().join("last"), tmp.path().join("new"));
        let inventory = [component("a", "1")];
        bundle(&last, &inventory, &[], "x");
        bundle(&new, &inventory, &[], "x");
        fs::write(new.join("findings.schema.json"), "t").unwrap();
        let miss = ReuseMiss::compare(&last, &new);
        assert_eq!(miss.reason, MissReason::PromptChanged);
        assert_eq!(
            serde_json::to_value(&miss).unwrap(),
            json!({"reason": "prompt_changed"})
        );
        fs::write(new.join("findings.schema.json"), "s").unwrap();

        // A record name that could leave the records folder, though the file is there.
        let mut hidden = advisory("A-1", &["c1"]);
        hidden["record"] = json!("records/.hidden.json");
        fs::write(new.join("records/.hidden.json"), "{}").unwrap();
        fs::write(new.join("advisories.jsonl"), format!("{hidden}\n")).unwrap();
        let json = serde_json::to_value(ReuseMiss::compare(&last, &new)).unwrap();
        assert_eq!(json["groups"], "unknown");
        fs::remove_file(new.join("records/.hidden.json")).unwrap();

        // An index naming no component of the inventory.
        fs::write(
            new.join("advisories.jsonl"),
            format!("{}\n", advisory("A-1", &["c9"])),
        )
        .unwrap();
        let miss = ReuseMiss::compare(&last, &new);
        assert_eq!(miss.reason, MissReason::BundleChanged);
        let json = serde_json::to_value(&miss).unwrap();
        assert_eq!(json["groups"], "unknown");
        assert_eq!(json["context_changed_count"], 0);

        // A link in a bundle: nothing is read.
        std::os::unix::fs::symlink(new.join("PROMPT.md"), last.join("link")).unwrap();
        let json = serde_json::to_value(ReuseMiss::compare(&last, &new)).unwrap();
        assert_eq!(
            json,
            json!({"reason": "bundle_changed", "groups": "unknown"})
        );
        assert_eq!(
            ReuseMiss::compare(&last, &new).markdown(),
            "The last verdict was not reused: the bundle changed; advisory groups unknown.\n\n"
        );
        // Instructions are still compared.
        fs::write(new.join("PROMPT.md"), "q").unwrap();
        assert_eq!(
            ReuseMiss::compare(&last, &new).reason,
            MissReason::PromptChanged
        );
    }

    #[test]
    fn at_most_twenty_context_files_are_listed() {
        let tmp = tempfile::tempdir().unwrap();
        let (last, new) = (tmp.path().join("last"), tmp.path().join("new"));
        bundle(&last, &[], &[], "x");
        bundle(&new, &[], &[], "x");
        for i in 0..23 {
            fs::write(new.join(format!("mac/f{i:02}")), "").unwrap();
        }
        // What the agent wrote is not input.
        fs::write(last.join("findings.json"), "{}").unwrap();
        let miss = ReuseMiss::compare(&last, &new);
        let files = miss.bundle.as_ref().unwrap().files.as_ref().unwrap();
        assert_eq!(files.context_changed.len(), LISTED);
        assert_eq!(files.context_changed_count, 23);
        assert_eq!(files.context_changed[0], "mac/f00");
        assert!(
            miss.markdown().ends_with("mac/f19 and 3 more.\n\n"),
            "{}",
            miss.markdown()
        );
        assert_eq!(
            counts(&miss),
            &GroupCounts {
                total: 0,
                changed: 0,
                advisories: 0,
                advisories_changed: 0
            }
        );
    }

    #[test]
    fn every_other_reason_is_one_line() {
        for (reason, text) in [
            (
                MissReason::NoEarlierVerdict,
                "no record says who judged it, or when",
            ),
            (
                MissReason::DifferentAgentOrModelOrEffort,
                "another agent, model or effort level judged it",
            ),
            (MissReason::TooOld, "the agent gave it a week ago or more"),
            (
                MissReason::EarlierVerdictUnusable,
                "its findings.json could not be read, validated or copied",
            ),
        ] {
            let miss = ReuseMiss::new(reason);
            assert_eq!(
                miss.markdown(),
                format!("The last verdict was not reused: {text}.\n\n")
            );
            assert_eq!(
                serde_json::to_value(&miss)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .len(),
                1
            );
        }
    }
}
