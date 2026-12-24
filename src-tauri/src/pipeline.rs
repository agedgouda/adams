//! Takes one update through patch, validate, test and build in a throwaway
//! checkout. The result is a commit that exists only in the app's own clone;
//! pushing it is up to the caller.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{DateTime, Days, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    checks,
    error::{Error, Result},
    findings::{Ecosystem, Finding},
    git, patch, phpstan,
    repair::{self, Reply},
    scan, tools,
    version::{Version, is_major},
};

const STEP_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Raised when the pipeline changes, so that main and failed updates are tried again.
pub const CHECKS: u32 = 11;
const MAX_DIFF: usize = 200_000;
/// The stages whose failures Claude Code may fix.
pub const PATCH: &str = "Patch";
pub const TEST: &str = "Test and build";
pub const FIX: &str = "Fix";
/// Starts the reason of an update that waits for Claude Code to work again.
pub const FIXER_DOWN: &str = "Needs a fix, but Claude Code couldn't run";
/// The reason of an update whose release is still too new. It isn't shown.
pub const COOLDOWN: &str = "New release, waiting";
/// The reason of an update that may be too new: nobody could say.
pub const NO_DATE: &str = "Release date unknown";
/// The reason of an update whose package the project doesn't use any more.
pub const GONE: &str = "No longer used by this project";
const FIXER_RETRY_SECS: u64 = 6 * 3600;

pub struct Job<'a> {
    pub clone: &'a Path,
    pub tree: PathBuf,
    /// Build output kept between jobs of this repo.
    pub cache: PathBuf,
    pub branch: &'a str,
    pub author: git::Author,
    pub progress: &'a (dyn Fn(&str) + Sync),
    /// The Claude Code program, if it may fix updates that fail.
    pub fixer: Option<&'a str>,
}

/// An update on its way through the steps.
struct Change<'a> {
    finding: &'a Finding,
    target: &'a str,
    main: &'a Baseline,
    rust: bool,
    base: String,
    installed: &'a [String],
    /// Vulnerabilities before the update.
    before: Advisories,
    report_only: bool,
}

/// The final state of an update. Only the latest is kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum Outcome {
    /// Tests and build pass, but pushing is off for the repo.
    Passed { versions: Vec<String>, diff: String },
    Pushed {
        commit: String,
        versions: Vec<String>,
        diff: String,
        /// What Claude Code changed to make it work.
        #[serde(default)]
        fixed: Option<String>,
    },
    Failed { stage: String, message: String, log: String },
    /// Not tried, with the time to look again if waiting will help.
    Held { reason: String, until: Option<u64> },
}

/// Whether the repo's own checks pass without any update.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    pub commit: String,
    /// What failed, and its log.
    pub failure: Option<(String, String)>,
    /// PHPStan errors main already has.
    #[serde(default)]
    pub phpstan: BTreeSet<String>,
    #[serde(default)]
    checks: u32,
}

impl Baseline {
    pub fn new(commit: String, result: std::result::Result<BTreeSet<String>, (String, String)>) -> Self {
        let (phpstan, failure) = match result {
            Ok(errors) => (errors, None),
            Err(failure) => (BTreeSet::new(), Some(failure)),
        };
        Self { commit, failure, phpstan, checks: CHECKS }
    }

    pub fn is_for(&self, commit: &str) -> bool {
        self.commit == commit && self.checks == CHECKS
    }
}

/// An update that passed everything.
#[derive(Debug)]
pub struct Ready {
    pub base: String,
    pub commit: String,
    pub versions: Vec<String>,
    pub diff: String,
    pub phpstan: BTreeSet<String>,
    /// A major update with no tests to back it up. Must never be pushed.
    pub report_only: bool,
    /// What Claude Code changed to make it work.
    pub fixed: Option<String>,
}

pub const REPORT_ONLY: &str = "Major update in a repo without tests: report only";

/// "Update x from 1 to 2", then the advisories it fixes.
fn commit_message(finding: &Finding, from: &[String], to: &[String]) -> String {
    let mut message = format!("Update {} from {} to {}", finding.package, from.join(", "), to.join(", "));
    if !finding.advisories.is_empty() {
        let ids: Vec<&str> = finding.advisories.iter().map(|a| a.id.as_str()).collect();
        message.push_str(&format!("\n\nFixes {}", ids.join(", ")));
    }
    message
}

pub fn failed(stage: &str, error: Error) -> Outcome {
    let log = match &error {
        Error::Command { log, .. } => log.clone(),
        _ => String::new(),
    };
    Outcome::Failed { stage: stage.into(), message: error.to_string(), log }
}

impl Job<'_> {
    /// Checks main itself, so that a repo which needs more setup is reported
    /// once instead of failing every update.
    pub async fn baseline(&self) -> Result<Baseline> {
        let commit = git::add_worktree(self.clone, &self.tree, self.branch).await?;
        (self.progress)("Checking main");
        let result = self.baseline_checks().await;
        git::remove_worktree(self.clone, &self.tree).await?;
        let result = result.map_err(|e| match e {
            Error::Command { what, log } => (format!("{what} failed"), log),
            e => (e.to_string(), String::new()),
        });
        Ok(Baseline::new(commit, result))
    }

    async fn baseline_checks(&self) -> Result<BTreeSet<String>> {
        let problems = checks::toolchain_problems(&self.tree).await?;
        if !problems.is_empty() {
            return Err(Error::Tool(problems.join(". ")));
        }
        self.run_checks("main: ", true, None).await
    }

    /// `manual` skips the holds, for an update the user asked for. `family` is
    /// the findings that may have to move together with this one.
    pub async fn update(&self, finding: &Finding, target: &str, manual: bool, main: &Baseline, family: &[Finding]) -> Result<std::result::Result<Ready, Outcome>> {
        let base = git::add_worktree(self.clone, &self.tree, self.branch).await?;
        let outcome = self.update_steps(finding, target, manual, main, base, family).await;
        git::remove_worktree(self.clone, &self.tree).await?;
        Ok(outcome)
    }

    async fn update_steps(
        &self,
        finding: &Finding,
        target: &str,
        manual: bool,
        main: &Baseline,
        base: String,
        family: &[Finding],
    ) -> std::result::Result<Ready, Outcome> {
        let tree = &self.tree;
        let rust = finding.ecosystem == Ecosystem::Cargo;
        // Dependabot alone doesn't say what is installed, so look.
        let dir = tree.join(&finding.dir);
        let gone = || Outcome::Held { reason: GONE.into(), until: None };
        if !dir.join(patch::lock_file(finding.ecosystem)).exists() {
            return Err(gone());
        }
        let installed = patch::locked(finding.ecosystem, &dir, &finding.package).map_err(|e| failed("Prepare", e))?;
        if installed.is_empty() {
            return Err(gone());
        }
        let current = if finding.current.is_empty() { &installed } else { &finding.current };
        if finding.current.is_empty()
            && !installed.is_empty()
            && installed.iter().all(|v| Version::parse(v) >= Version::parse(target))
        {
            let reason = "Already updated; waiting for GitHub to close the alert".into();
            return Err(Outcome::Held { reason, until: None });
        }
        let mut report_only = false;
        if current.iter().any(|v| is_major(v, target)) {
            let plan = checks::plan(tree, &self.cache, rust).await.map_err(|e| failed("Prepare", e))?;
            report_only = !plan.has_tests(finding.ecosystem);
            if report_only && !manual {
                return Err(Outcome::Held { reason: REPORT_ONLY.into(), until: None });
            }
        }

        (self.progress)("Patching");
        let before = self.advisories(finding).await?;
        let change = Change { finding, target, main, rust, base, installed: &installed, before, report_only };
        let mut result = match self.patch(finding, target, family).await {
            Ok(()) => self.validate_and_test(&change, None).await,
            Err(outcome) => Err(outcome),
        };
        // An update nobody can push isn't worth fixing.
        let Some(claude) = self.fixer.filter(|_| !report_only) else { return result };
        for _ in 0..repair::ROUNDS {
            let Err(Outcome::Failed { stage, message, log }) = &result else { break };
            if stage != PATCH && stage != TEST {
                break;
            }
            let (stage, message, log) = (stage.clone(), message.clone(), log.clone());
            git::uncommit(tree, &change.base).await.map_err(|e| failed(FIX, e))?;
            (self.progress)("Claude Code is fixing the update");
            let prompt = repair::update_prompt(finding, target, &format!("{message}\n{log}"));
            result = match repair::ask(tree, &change.base, claude, &prompt).await {
                Ok(Reply::Fixed(summary)) => self.validate_and_test(&change, Some(summary)).await,
                Ok(Reply::Cannot(why)) => return Err(Outcome::Failed { stage, message: format!("{message}. {why}"), log }),
                // Offline or at its usage limit, say, which isn't the update's fault.
                Err(e) => {
                    let until = Utc::now().timestamp().max(0) as u64 + FIXER_RETRY_SECS;
                    return Err(Outcome::Held { reason: format!("{FIXER_DOWN} ({e}). {stage}: {message}"), until: Some(until) });
                }
            };
        }
        result
    }

    async fn advisories(&self, finding: &Finding) -> std::result::Result<Advisories, Outcome> {
        let found = scan::audit(&self.tree, finding.ecosystem, &finding.dir).await.map_err(|e| failed("Audit", e))?;
        Ok(found.into_iter().filter_map(|f| Some((f.package, f.advisory?.id))).collect())
    }

    async fn patch(&self, finding: &Finding, target: &str, family: &[Finding]) -> std::result::Result<(), Outcome> {
        let Err(alone) = patch::apply(&self.tree, finding, target).await else { return Ok(()) };
        if patch::family(finding).is_none() {
            return Err(failed(PATCH, alone));
        }
        (self.progress)("Patching together with related packages");
        git::restore(&self.tree).await.map_err(|e| failed(PATCH, e))?;
        // If that doesn't work either, the first reason is the clearer one.
        patch::apply_family(&self.tree, finding, target, family).await.map(drop).map_err(|_| failed(PATCH, alone))
    }

    /// Commits what is in the checkout, if it is the update and nothing
    /// worse, and tests it. `fixed` says what Claude Code changed.
    async fn validate_and_test(&self, change: &Change<'_>, fixed: Option<String>) -> std::result::Result<Ready, Outcome> {
        let (tree, base, finding) = (&self.tree, &change.base, change.finding);
        let versions = patch::check_reached(tree, finding, change.target, change.installed).map_err(|e| failed(PATCH, e))?;
        // Taken now, because tests and linters may change files themselves.
        let changed = git::changed_files(tree).await.map_err(|e| failed("Validate", e))?;
        if fixed.is_none() {
            patch::check_files(&changed).map_err(|e| failed("Validate", e))?;
        }
        patch::check_sources(tree, base, &changed).await.map_err(|e| failed("Validate", e))?;

        (self.progress)("Auditing");
        let after = self.advisories(finding).await?;
        check_audit(finding, &change.before, &after).map_err(|m| failed("Validate", Error::Tool(m)))?;

        // Before the tests, so nothing they do to the files can end up in it.
        let mut message = commit_message(finding, change.installed, &versions);
        if let Some(fixed) = &fixed {
            message.push_str(&format!("\n\nAlso changed for it, by Claude Code: {fixed}"));
        }
        let commit = git::commit(tree, &changed, &self.author, &message).await.map_err(|e| failed("Commit", e))?;
        if fixed.is_some() {
            let changes = git::changes(tree, base, &commit).await.map_err(|e| failed(FIX, e))?;
            repair::check_fix(&changes, false).map_err(|e| failed(FIX, e))?;
        }
        let mut diff = git::diff(tree, base, &commit).await.map_err(|e| failed("Validate", e))?;
        let checks = self.run_checks("", change.rust, Some(&change.main.phpstan)).await;
        let phpstan = checks.map_err(|e| failed(TEST, e))?;
        if diff.len() > MAX_DIFF {
            diff.truncate(diff.floor_char_boundary(MAX_DIFF));
            diff.push_str("\n… (cut short)");
        }
        Ok(Ready { base: base.clone(), commit, versions, diff, phpstan, report_only: change.report_only, fixed })
    }

    /// Returns the PHPStan errors found. With `known`, any others are a failure.
    pub async fn run_checks(
        &self,
        prefix: &str,
        rust: bool,
        known: Option<&BTreeSet<String>>,
    ) -> Result<BTreeSet<String>> {
        let mut found = BTreeSet::new();
        // PHPStan prints full paths with symlinks resolved.
        let root = self.tree.canonicalize()?;
        checks::prepare(&self.tree).await?;
        for step in checks::plan(&self.tree, &self.cache, rust).await?.steps {
            (self.progress)(&format!("{prefix}{}", step.label));
            let args: Vec<&str> = step.args.iter().map(String::as_str).collect();
            let dir = self.tree.join(&step.dir);
            let mut env = step.env;
            if step.github {
                env.extend(tools::github_env().await);
            }
            let out = tools::run(&dir, step.program, &args, &env, STEP_TIMEOUT).await?;
            let report = if step.phpstan { phpstan::errors(&out.stdout, &root) } else { None };
            if let Some(errors) = report {
                let new: Vec<String> = match known {
                    Some(known) => phpstan::new_errors(&errors, known),
                    None => vec![],
                };
                if !new.is_empty() {
                    let what = format!("{} (new errors)", step.label);
                    return Err(Error::Command { what, log: new.join("\n") });
                }
                found.extend(errors);
            } else if !out.ok {
                return Err(Error::Command { what: step.label, log: out.log() });
            }
        }
        Ok(found)
    }
}

type Advisories = BTreeSet<(String, String)>;

fn check_audit(
    finding: &Finding,
    before: &Advisories,
    after: &Advisories,
) -> std::result::Result<(), String> {
    let list = |a: Vec<&(String, String)>| {
        a.iter().map(|(p, id)| format!("{p} {id}")).collect::<Vec<_>>().join(", ")
    };
    if finding.severity.is_some() {
        let left: Vec<_> = after.iter().filter(|(p, _)| *p == finding.package).collect();
        if !left.is_empty() {
            return Err(format!("Still vulnerable after the update: {}", list(left)));
        }
    }
    let new: Vec<_> = after.difference(before).collect();
    if new.is_empty() { Ok(()) } else { Err(format!("The update adds a vulnerability: {}", list(new))) }
}

/// When a release leaves its cooldown, or `None` if it already has.
pub fn cooldown_until(released: &str, days: u32, now: DateTime<Utc>) -> Result<Option<u64>> {
    let released = DateTime::parse_from_rfc3339(released)
        .map_err(|_| Error::Tool(format!("Unexpected release date: {released}")))?;
    let until = released.to_utc() + Days::new(u64::from(days));
    Ok((until > now).then(|| until.timestamp().max(0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::merge;
    use std::{fs, sync::Mutex};

    #[test]
    fn cooldown() {
        let now = DateTime::parse_from_rfc3339("2026-12-21T12:00:00Z").unwrap().to_utc();
        assert!(cooldown_until("2026-12-20T12:00:00+00:00", 3, now).unwrap().is_some());
        assert_eq!(cooldown_until("2026-12-18T11:00:00.123Z", 3, now).unwrap(), None);
        assert_eq!(cooldown_until("2026-12-21T11:00:00Z", 0, now).unwrap(), None);
        assert!(cooldown_until("yesterday", 3, now).is_err());
    }

    fn author() -> git::Author {
        git::Author { name: "t".into(), email: "t@example.invalid".into() }
    }

    fn write(root: &Path, files: &[(&str, &str)]) {
        for (name, text) in files {
            fs::write(root.join(name), text).unwrap();
        }
    }

    /// Clones `source`, scans it, and returns what's needed to run jobs on it.
    async fn cloned(root: &Path) -> (PathBuf, Vec<Finding>) {
        let clone = root.join("clone");
        git::sync(&clone, root.join("source").to_str().unwrap(), "main", None).await.unwrap();
        let tree = root.join("scan");
        git::add_worktree(&clone, &tree, "main").await.unwrap();
        let report = scan::scan(&tree).await.unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        (clone, merge(&report.found))
    }

    /// The user may take a package out between a scan and its update.
    #[tokio::test]
    async fn a_package_that_was_removed_is_not_a_failure() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        write(&source, &[("package.json", r#"{"name":"t"}"#), ("package-lock.json", r#"{"packages":{"node_modules/a":{"version":"1.0.0"}}}"#)]);
        git::init_with_files(&source).await;
        git::commit_all(&source).await;
        let clone = root.join("clone");
        git::sync(&clone, source.to_str().unwrap(), "main", None).await.unwrap();
        // Claude Code must not be asked: this one doesn't exist.
        let job = Job { clone: &clone, tree: root.join("job"), cache: root.join("cache"), branch: "main", author: author(), progress: &|_| {}, fixer: Some("/no/claude") };
        let main = Baseline::new("x".into(), Ok(BTreeSet::new()));
        // One lock file no longer has it; the other is gone altogether.
        for ecosystem in [Ecosystem::Npm, Ecosystem::Composer] {
            let finding = Finding {
                ecosystem, dir: String::new(), package: "gone/gone".into(), current: vec!["1.0.0".into()], target: Some("2.0.0".into()),
                latest: None, released: None, major: true, severity: None, advisories: vec![], sources: Default::default(),
            };
            let outcome = job.update(&finding, "2.0.0", false, &main, &[]).await.unwrap().unwrap_err();
            assert!(matches!(&outcome, Outcome::Held { reason, until: None } if reason == GONE), "{outcome:?}");
        }
    }

    /// Needs network, npm and Composer: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn updates_npm_packages() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        // mkdirp pins minimist exactly, so fixing it needs an override.
        // The test script fails once lodash is on 4.17.21 or later.
        write(&source, &[
            ("package.json", r#"{"name":"t","version":"1.0.0","dependencies":{"mkdirp":"0.5.1","lodash":"4.17.15"},
                "scripts":{"test":"node test.js"}}"#),
            ("test.js", "const v=require('lodash').VERSION; console.log('lodash',v); process.exit(v==='4.17.15'?0:1)"),
            (".gitignore", "node_modules\n"),
        ]);
        tools::check(&source, "npm", &["install", "--package-lock-only"]).await.unwrap();
        git::init_with_files(&source).await;
        git::commit_all(&source).await;
        let (clone, findings) = cloned(root).await;

        let steps = Mutex::new(Vec::new());
        let progress = |s: &str| steps.lock().unwrap().push(s.to_string());
        let job = Job { clone: &clone, tree: root.join("job"), cache: root.join("cache"), branch: "main", author: author(), progress: &progress, fixer: None };
        let main = job.baseline().await.unwrap();
        assert_eq!(main.failure, None);

        let find = |name: &str| findings.iter().find(|f| f.package == name).unwrap();
        let mut minimist = find("minimist").clone();
        assert_eq!(minimist.current, ["0.0.8"]);
        // 0.0.8 to 0.2.4 or 1.2.6 counts as major, which an override must not do.
        let target = minimist.target.clone().unwrap();
        let outcome = job.update(&minimist, &target, true, &main, &[]).await.unwrap().unwrap_err();
        assert!(matches!(&outcome, Outcome::Failed { stage, .. } if stage == "Patch"), "{outcome:?}");

        // Pretend lodash's fix is known, to reach the test step.
        minimist.package = "lodash".into();
        minimist.current = vec!["4.17.15".into()];
        minimist.severity = None;
        let outcome = job.update(&minimist, "4.17.21", true, &main, &[]).await.unwrap().unwrap_err();
        let Outcome::Failed { stage, message, log } = outcome else { panic!("{outcome:?}") };
        assert_eq!((stage.as_str(), message.as_str()), ("Test and build", "npm test failed"));
        assert!(log.contains("lodash 4.17.21"), "{log}");

        // The same update when Claude Code can make the simple fix it needs.
        let claude = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let path = root.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path.to_str().unwrap().to_string()
        };
        let good = claude("good", "sed -i.bak 's/4.17.15/4.17.21/' test.js; rm test.js.bak; echo 'FIXED: The test expects the new lodash'");
        let fixing = |fixer| Job { clone: &clone, tree: root.join("job"), cache: root.join("cache"), branch: "main", author: author(), progress: &progress, fixer };
        let ready = fixing(Some(good.as_str())).update(&minimist, "4.17.21", true, &main, &[]).await.unwrap().unwrap();
        assert_eq!(ready.fixed.as_deref(), Some("The test expects the new lodash"));
        assert!(ready.diff.contains("test.js") && ready.diff.contains("package-lock.json"), "{}", ready.diff);
        assert_eq!(git::rev(&clone, &format!("{}~1", ready.commit)).await.unwrap(), ready.base, "one commit, so it can be undone");

        // It can't get out of the update by putting the old version back.
        let cheat = claude("cheat", "git checkout -q HEAD~1 -- package.json package-lock.json 2>/dev/null || git checkout -q HEAD -- package.json package-lock.json; echo 'FIXED: x'");
        let outcome = fixing(Some(cheat.as_str())).update(&minimist, "4.17.21", true, &main, &[]).await.unwrap().unwrap_err();
        assert!(matches!(outcome, Outcome::Failed { .. }), "{outcome:?}");

        // No Claude Code just now: look again later, and keep the real reason.
        let outcome = fixing(Some("no-such-claude")).update(&minimist, "4.17.21", true, &main, &[]).await.unwrap().unwrap_err();
        let Outcome::Held { reason, until: Some(_) } = outcome else { panic!("{outcome:?}") };
        assert!(reason.starts_with(FIXER_DOWN) && reason.contains("npm test failed"), "{reason}");
        assert!(!root.join("job").exists());
    }

    #[tokio::test]
    #[ignore]
    async fn updates_composer_packages() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        write(&source, &[
            ("composer.json", r#"{"name":"t/t","description":"t","license":"MIT","require-dev":{"psr/log":"^1.1"}}"#),
            (".gitignore", "vendor\n"),
        ]);
        tools::check(&source, "composer", &["update", "--no-install", "--no-interaction"]).await.unwrap();
        git::init_with_files(&source).await;
        git::commit_all(&source).await;
        let (clone, findings) = cloned(root).await;
        let log = findings.iter().find(|f| f.package == "psr/log").unwrap();
        assert!(log.major && log.released.is_some(), "{log:?}");
        let target = log.target.clone().unwrap();

        let job = Job { clone: &clone, tree: root.join("job"), cache: root.join("cache"), branch: "main", author: author(), progress: &|_| {}, fixer: None };
        let main = Baseline::new(String::new(), Ok(BTreeSet::new()));
        let held = job.update(log, &target, false, &main, &[]).await.unwrap().unwrap_err();
        assert!(matches!(held, Outcome::Held { .. }), "{held:?}");
        let ready = job.update(log, &target, true, &main, &[]).await.unwrap().unwrap();
        assert!(ready.report_only);
        assert_eq!(ready.base, git::head(&clone, "main").await.unwrap());
        assert_ne!(ready.commit, ready.base);
        let Ready { versions, diff, .. } = ready;
        assert_eq!(versions, std::slice::from_ref(&target));
        assert!(diff.contains(&format!("+        \"psr/log\": \"^{target}\"")) || diff.contains(&format!("^{target}")), "{diff}");
        assert!(diff.contains("composer.lock"));
    }

    #[tokio::test]
    #[ignore]
    async fn only_new_phpstan_errors_fail() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        write(&source, &[
            ("composer.json", r#"{"name":"t/t","description":"t","license":"MIT","require":{"psr/log":"^3.0"},
                "scripts":{"types":"php phpstan.php","test":["@types","@php -r 'touch(\"tests-ran\");'"]}}"#),
            // Stands in for PHPStan.
            ("phpstan.php", r#"<?php echo json_encode(["files" => [__DIR__."/a.php" =>
                ["messages" => [["message" => "Old", "line" => 1]]]], "errors" => []]); exit(1);"#),
            (".gitignore", "vendor\n"),
        ]);
        tools::check(&source, "composer", &["update", "--no-install", "--no-interaction"]).await.unwrap();
        git::init_with_files(&source).await;
        git::commit_all(&source).await;
        let clone = root.join("clone");
        git::sync(&clone, source.to_str().unwrap(), "main", None).await.unwrap();

        let job = Job { clone: &clone, tree: root.join("job"), cache: root.join("cache"), branch: "main", author: author(), progress: &|_| {}, fixer: None };
        let main = job.baseline().await.unwrap();
        assert_eq!(main.failure, None);
        assert_eq!(main.phpstan.iter().collect::<Vec<_>>(), ["a.php:1 Old"]);

        git::add_worktree(&clone, &job.tree, "main").await.unwrap();
        job.run_checks("", false, Some(&main.phpstan)).await.unwrap();
        // Unlike `composer test`, the steps after PHPStan still run.
        assert!(job.tree.join("tests-ran").exists());
        let err = job.run_checks("", false, Some(&BTreeSet::new())).await.unwrap_err();
        assert!(matches!(&err, Error::Command { log, .. } if log == "a.php:1 Old"), "{err:?}");
    }
}
