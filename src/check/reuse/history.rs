//! Up to two older verbose selections plus the current raw receipt.
//! Carry only validated hashes along one unbroken series of compatible runs.
use super::{eligible, evidence, method, HashSet, Path, PathBuf, Target};
use crate::check::{now, report, resume, Record, Store, TTL};
use serde::{Deserialize, Serialize};

const OLDER: usize = 2;
const MEMBERS: usize = 64; // Shared by the older sources.

#[derive(Serialize, Deserialize)]
pub(in crate::check) struct Summary {
    source: String,
    recorded: u64,
    members: Vec<String>,
    // Legacy summaries did not preserve the declaring command's spelling.
    // They remain usable only when there are no explicit watches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    watch_digest: Option<String>,
}

impl Summary {
    fn active(&self, latest: &str, timestamp: u64, at: u64, watches: Option<&str>) -> bool {
        self.source != latest
            && self.watch_digest.as_deref() == watches
            && self.recorded <= timestamp
            && self
                .recorded
                .checked_add(TTL)
                .is_some_and(|end| !resume::expired(self.recorded, end, at))
            && !self.members.is_empty()
            && self.members.len() <= MEMBERS
    }
}

fn detailed(r: &Record, bytes: &[u8]) -> Option<HashSet<String>> {
    if r.exit_code != 0 || r.truncated || r.timed_out || r.interrupted {
        return None;
    }
    method::passed(r, bytes, r.outcome.tests?).filter(|ids| !ids.is_empty())
}

fn pack(
    entries: impl Iterator<Item = Summary>,
    latest: &str,
    timestamp: u64,
    watches: Option<&str>,
) -> Vec<Summary> {
    let mut remaining = MEMBERS;
    entries
        .filter(|e| e.active(latest, timestamp, timestamp, watches))
        .take(OLDER)
        .take_while(|e| {
            let Some(left) = remaining.checked_sub(e.members.len()) else {
                return false;
            };
            remaining = left;
            true
        })
        .collect()
}

// The snapshot checks file contents, not the original spelling or repetitions.
// Sort the raw names, not Path components. The hash length-prefixes each name.
fn watch_digest(paths: &[PathBuf]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let mut names: Vec<_> = paths
        .iter()
        .map(|p| p.as_os_str().as_encoded_bytes())
        .collect();
    names.sort_unstable();
    Some(evidence::hash(&names))
}

// Called only when this writer itself moved a completed receipt into slot 2.
// The existing slot-1 writer ID check commits the bytes and summaries together.
pub(in crate::check) fn inherit(db: &Store, current: &Record, raw: &[u8]) -> Vec<Summary> {
    if detailed(current, raw).is_none() {
        return Vec::new();
    }
    let Ok((old, bytes, true)) = db.read_limited(512 * 1024) else {
        return Vec::new();
    };
    let watches = watch_digest(&current.watch);
    let original = watch_digest(&old.watch);
    if old.project != current.project
        || old.inputs != current.inputs
        || old.files != current.files
        || old.tracked != current.tracked
        || old.program != current.program
        || original != watches
        || resume::expired(old.timestamp, old.expires_at, current.timestamp)
        || !report::receipt(&old, None, true, false)["selection_id"].is_string()
    {
        return Vec::new();
    }
    let Some(confirmed) = detailed(&old, &bytes) else {
        return Vec::new();
    };
    let mut members: Vec<_> = confirmed.into_iter().collect();
    members.sort_unstable();
    let last = Summary {
        source: old.command_hash,
        recorded: old.timestamp,
        members,
        // Only the immediately preceding receipt still has its own raw inputs.
        // Never fill in missing digests for entries it inherited.
        watch_digest: original,
    };
    // Re-running a source replaces its entire set, including newly skipped cases.
    pack(
        std::iter::once(last).chain(old.older_methods_v1),
        &current.command_hash,
        current.timestamp,
        watches.as_deref(),
    )
}

// Keep each source's own exclusive deadline until every project has been read.
pub(super) fn candidates(
    r: &Record,
    dir: &Path,
    targets: &[Target],
    suites: &[Target],
) -> Vec<(String, u64)> {
    let mut methods = Vec::new();
    if r.older_methods_v1.is_empty() {
        return methods;
    }
    if let Ok(at) = now() {
        let watches = watch_digest(&r.watch);
        for e in r.older_methods_v1.iter().take(OLDER) {
            if e.active(&r.command_hash, r.timestamp, at, watches.as_deref())
                && eligible(suites, dir, &e.source)
            {
                // active() checked the addition and the source timestamp.
                let end = e.recorded + TTL;
                methods.extend(
                    e.members
                        .iter()
                        .filter(|m| eligible(targets, dir, m))
                        .map(|m| (m.clone(), end)),
                );
            }
        }
    }
    methods
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declaration_order_does_not_change_the_covered_paths() {
        let paths = ["a.csv", "b.tsv", "a.csv"].map(PathBuf::from);
        assert_eq!(
            watch_digest(&paths),
            watch_digest(&["a.csv", "a.csv", "b.tsv"].map(PathBuf::from))
        );
        for other in [
            ["a.csv", "b.tsv", "b.tsv"],
            ["b.tsv", "a.csv", "./a.csv"],
            ["A.csv", "b.tsv", "a.csv"],
        ] {
            assert_ne!(
                watch_digest(&paths),
                watch_digest(&other.map(PathBuf::from))
            );
        }
        assert_ne!(watch_digest(&paths), watch_digest(&paths[..2]));
        assert_ne!(
            watch_digest(&["ab", "c"].map(PathBuf::from)),
            watch_digest(&["a", "bc"].map(PathBuf::from))
        );
        assert_eq!(watch_digest(&[]), None);
    }

    #[test]
    fn legacy_summaries_cannot_borrow_the_latest_watch_list() {
        let old: Summary =
            serde_json::from_str(r#"{"source":"a","recorded":9,"members":["x"]}"#).unwrap();
        let watches = watch_digest(&[PathBuf::from("data/rates.csv")]).unwrap();
        assert!(old.active("b", 10, 10, None));
        assert!(!old.active("b", 10, 10, Some(&watches)));
        assert!(pack(std::iter::once(old), "b", 10, Some(&watches)).is_empty());
    }

    #[test]
    fn every_source_must_match_its_own_declarations() {
        let group = |name: &str, path: &str| Summary {
            source: name.into(),
            recorded: 9,
            members: vec!["x".into()],
            watch_digest: watch_digest(&[PathBuf::from(path)]),
        };
        let other = group("a", r"data\rates.csv");
        let current = group("b", "data/rates.csv");
        let expected = current.watch_digest.clone().unwrap();
        assert!(!other.active("c", 10, 10, Some(&expected)));
        assert!(!current.active("c", 10, 10, None));
        let kept = pack([current, other].into_iter(), "c", 10, Some(&expected));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source, "b");
        let stored = serde_json::to_vec(&kept[0]).unwrap();
        let decoded: Summary = serde_json::from_slice(&stored).unwrap();
        assert!(decoded.active("c", 10, 10, Some(&expected)));
    }

    #[test]
    fn newer_evidence_never_renews_older_members() {
        let entry = Summary {
            source: "a".into(),
            recorded: 9,
            members: vec!["x".into()],
            watch_digest: None,
        };
        let later = 9 + TTL - 1;
        assert!(entry.active("b", later, later, None));
        assert!(!entry.active("b", later, later + 1, None));
        assert!(!entry.active("b", 8, 10, None));
        assert!(!entry.active("b", later, 8, None));
        assert!(!entry.active("a", later, later, None));
    }

    #[test]
    fn never_truncate_a_group_to_fit() {
        let mut entry = Summary {
            source: "a".into(),
            recorded: 9,
            members: Vec::new(),
            watch_digest: None,
        };
        assert!(!entry.active("b", 10, 10, None));
        entry.members = (0..MEMBERS).map(|n| n.to_string()).collect();
        assert!(entry.active("b", 10, 10, None));
        entry.members.push("excess".into());
        assert!(!entry.active("b", 10, 10, None));
    }

    #[test]
    fn allocate_newest_whole_sources_under_one_limit() {
        let group = |name: &str, n: usize| Summary {
            source: name.to_owned(),
            recorded: 10,
            members: (0..n).map(|i| i.to_string()).collect(),
            watch_digest: None,
        };
        let kept = |m, n| {
            pack([group("a", m), group("b", n)].into_iter(), "c", 11, None)
                .into_iter()
                .map(|e| e.members.len())
                .collect::<Vec<_>>()
        };
        assert_eq!(kept(40, 24), [40, 24]);
        assert_eq!(kept(24, 41), [24]);
        assert_eq!(kept(65, 1), [1]);
        assert_eq!(kept(64, 1), [64]);
    }
}
