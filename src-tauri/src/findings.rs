//! Vulnerable and outdated packages, and merging of what each source reports.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::version::{Version, is_major};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    Composer,
    Npm,
    Cargo,
}

impl Ecosystem {
    pub fn name(self) -> &'static str {
        match self {
            Self::Composer => "composer",
            Self::Npm => "npm",
            Self::Cargo => "cargo",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" | "moderate" => Self::Medium,
            "low" | "info" => Self::Low,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Advisory {
    /// The GHSA ID where there is one, so sources can be matched up.
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub url: Option<String>,
    /// First version without the problem, if known.
    pub fixed: Option<String>,
}

/// One fact from one source: a package has an advisory, or has a newer version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Found {
    pub source: String,
    pub ecosystem: Ecosystem,
    /// Directory of the lock file within the repo; empty for the root.
    pub dir: String,
    pub package: String,
    pub current: Vec<String>,
    pub latest: Option<String>,
    /// Release date of `latest`, when the tool gives it.
    #[serde(default)]
    pub released: Option<String>,
    pub advisory: Option<Advisory>,
}

impl Found {
    /// The key of the finding it becomes part of.
    pub fn key(&self) -> String {
        key(self.ecosystem, &self.dir, &self.package)
    }
}

fn key(ecosystem: Ecosystem, dir: &str, package: &str) -> String {
    format!("{}:{dir}:{package}", ecosystem.name())
}

/// Everything known about one package in one lock file.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub ecosystem: Ecosystem,
    pub dir: String,
    pub package: String,
    pub current: Vec<String>,
    /// For a vulnerable package, the version that fixes every advisory, if
    /// known. Otherwise the latest version.
    pub target: Option<String>,
    pub latest: Option<String>,
    #[serde(skip)]
    pub released: Option<String>,
    pub major: bool,
    pub severity: Option<Severity>,
    pub advisories: Vec<Advisory>,
    pub sources: BTreeSet<String>,
}

impl Finding {
    /// Identifies the package and lock file within a repo.
    pub fn key(&self) -> String {
        key(self.ecosystem, &self.dir, &self.package)
    }
}

/// Merges all sources into one finding per package and lock file, worst first.
pub fn merge<'a>(found: impl IntoIterator<Item = &'a Found>) -> Vec<Finding> {
    let mut groups: BTreeMap<(Ecosystem, &str, &str), Vec<&Found>> = BTreeMap::new();
    for f in found {
        groups.entry((f.ecosystem, &f.dir, &f.package)).or_default().push(f);
    }
    let mut out: Vec<Finding> = groups.into_values().map(merge_one).collect();
    out.sort_by(|a, b| {
        b.severity.cmp(&a.severity).then_with(|| a.package.cmp(&b.package))
    });
    out
}

fn merge_one(group: Vec<&Found>) -> Finding {
    let mut advisories: Vec<Advisory> = Vec::new();
    for a in group.iter().filter_map(|f| f.advisory.as_ref()) {
        match advisories.iter_mut().find(|b| b.id == a.id) {
            Some(b) => {
                b.severity = b.severity.max(a.severity);
                b.fixed = highest([&b.fixed, &a.fixed].into_iter().flatten());
            }
            None => advisories.push(a.clone()),
        }
    }
    advisories.sort_by_key(|a| std::cmp::Reverse(a.severity));

    let current: BTreeSet<&String> = group.iter().flat_map(|f| &f.current).collect();
    let mut current: Vec<String> = current.into_iter().cloned().collect();
    current.sort_by_key(|v| Version::parse(v));

    let latest = highest(group.iter().filter_map(|f| f.latest.as_ref()));
    let target = if advisories.is_empty() {
        latest.clone()
    } else if advisories.iter().all(|a| a.fixed.is_some()) {
        highest(advisories.iter().filter_map(|a| a.fixed.as_ref()))
    } else {
        None
    };
    let major = match (current.first(), &target) {
        (Some(from), Some(to)) => is_major(from, to),
        _ => false,
    };
    Finding {
        ecosystem: group[0].ecosystem,
        dir: group[0].dir.clone(),
        package: group[0].package.clone(),
        current,
        target,
        latest,
        released: group.iter().find_map(|f| f.released.clone()),
        major,
        severity: advisories.iter().map(|a| a.severity).max(),
        advisories,
        sources: group.iter().map(|f| f.source.clone()).collect(),
    }
}

fn highest<'a>(versions: impl Iterator<Item = &'a String>) -> Option<String> {
    versions.max_by_key(|v| Version::parse(v)).cloned()
}

/// Finds a GHSA ID in a URL or ID string.
pub fn ghsa(text: &str) -> Option<String> {
    let at = text.to_ascii_uppercase().find("GHSA-")?;
    let id = text.get(at..at + 19)?;
    Some(format!("GHSA-{}", id[5..].to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(source: &str, package: &str, advisory: Option<(&str, Severity, Option<&str>)>) -> Found {
        Found {
            source: source.into(),
            ecosystem: Ecosystem::Npm,
            dir: String::new(),
            package: package.into(),
            current: vec!["1.2.0".into()],
            latest: advisory.is_none().then(|| "2.0.0".into()),
            released: None,
            advisory: advisory.map(|(id, severity, fixed)| Advisory {
                id: id.into(),
                title: String::new(),
                severity,
                url: None,
                fixed: fixed.map(Into::into),
            }),
        }
    }

    #[test]
    fn merges_sources_for_one_package() {
        let all = [
            found("a", "old", None),
            found("dependabot", "bad", Some(("GHSA-1", Severity::High, Some("1.10.0")))),
            found("npm audit", "bad", Some(("GHSA-1", Severity::High, None))),
            found("npm audit", "bad", Some(("GHSA-2", Severity::Low, Some("1.9.0")))),
            found("npm outdated", "bad", None),
        ];
        let merged = merge(&all);
        assert_eq!(merged.len(), 2);
        let bad = &merged[0];
        assert_eq!((bad.package.as_str(), bad.advisories.len()), ("bad", 2));
        // Numeric order, not text order, and the smallest step that fixes everything.
        assert_eq!(bad.target.as_deref(), Some("1.10.0"));
        assert_eq!(bad.latest.as_deref(), Some("2.0.0"));
        assert!(!bad.major);
        assert_eq!(bad.sources.len(), 3);
        assert_eq!((merged[1].severity, merged[1].major), (None, true));
    }

    #[test]
    fn no_target_when_an_advisory_has_no_known_fix() {
        let all = [
            found("x", "bad", Some(("GHSA-1", Severity::High, Some("1.3.0")))),
            found("x", "bad", Some(("GHSA-2", Severity::Low, None))),
        ];
        assert_eq!(merge(&all)[0].target, None);
    }

    #[test]
    fn finds_ghsa_ids() {
        let url = "https://github.com/advisories/GHSA-35JH-r3h4-6jhm";
        assert_eq!(ghsa(url).as_deref(), Some("GHSA-35jh-r3h4-6jhm"));
        assert_eq!(ghsa("RUSTSEC-2024-0001"), None);
        assert_eq!(ghsa("GHSA-short"), None);
    }
}
