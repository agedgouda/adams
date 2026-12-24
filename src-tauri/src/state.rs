use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio::{sync::Semaphore, task::JoinSet};

use crate::{
    error::{Error, Result},
    findings::{Finding, Found, merge},
    git,
    pipeline::{Baseline, CHECKS, COOLDOWN, FIX, NO_DATE, Outcome, PATCH, TEST},
    github::{Ci, CiFailure, GitHub, Repo, sort_unique},
    secrets::Secret,
    scan::Report,
    settings::{RepoSettings, Settings, load_json, save_json},
    version::{Version, is_major},
};

pub const CHANGED: &str = "state-changed";

/// Last repo list from GitHub, kept so the app is usable offline.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct RepoCache {
    repos: Vec<Repo>,
    synced_at: Option<u64>,
}

/// Latest results for one repo. No history is kept.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoFindings {
    pub alerts: Vec<Found>,
    pub alerts_etag: Option<String>,
    pub alerts_error: Option<String>,
    pub scan: Vec<Found>,
    pub scan_errors: Vec<String>,
    pub scanned_at: Option<u64>,
    /// The pipeline version it was scanned with.
    pub scan_checks: u32,
    /// The commit the last scan was made on.
    pub scanned_head: Option<String>,
    /// The newest commit on main that Adams knows of.
    pub head: Option<String>,
    pub baseline: Option<Baseline>,
    /// Why main failed when the user was last told, so they're told once.
    pub main_told: Option<String>,
    /// Why failed Actions jobs couldn't be run again.
    pub rerun_error: Option<String>,
    /// Lock files that came into the user's folder but aren't installed yet.
    pub install: Vec<String>,
    /// Older versions to go to while the latest is in its cooldown. Keyed by
    /// `Finding::key`.
    pub settled: BTreeMap<String, Settled>,
    /// Since when a release date is being looked for in vain. Keyed by
    /// `Finding::key`.
    pub undated: BTreeMap<String, u64>,
    /// Versions the user doesn't want to see. Keyed by `Finding::key`.
    pub removed: BTreeMap<String, String>,
    /// Keyed by `Finding::key`.
    pub jobs: BTreeMap<String, JobRecord>,
    /// Newest first.
    pub pushes: Vec<Push>,
}

/// The version to use instead of `latest` until that is old enough.
#[derive(Clone, Serialize, Deserialize)]
pub struct Settled {
    pub latest: String,
    pub version: String,
    pub until: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Push {
    pub title: String,
    pub commit: String,
    pub at: u64,
    pub ci: Ci,
    /// The user has seen that Actions failed and wants to carry on.
    #[serde(default)]
    pub accepted: bool,
    #[serde(default)]
    pub failure: Option<CiFailure>,
    #[serde(default)]
    pub kind: PushKind,
    /// The failed jobs were run again once.
    #[serde(default)]
    pub reran: bool,
    /// Adams has done what it can about a failure.
    #[serde(default)]
    pub handled: bool,
    /// Steps for the user, when Adams couldn't fix a failure.
    #[serde(default)]
    pub advice: Option<String>,
    /// The finding and version an update was for.
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    /// For a fix, the commits to undo if it fails too, newest first.
    #[serde(default)]
    pub undo: Vec<String>,
}

impl Push {
    pub fn new(kind: PushKind, title: String, commit: String) -> Self {
        Self {
            title,
            commit,
            at: now(),
            ci: Ci::Pending,
            accepted: false,
            failure: None,
            kind,
            reran: false,
            handled: false,
            advice: None,
            key: None,
            target: None,
            undo: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushKind {
    #[default]
    Update,
    /// Claude Code's fix for failing GitHub Actions.
    Repair,
    /// Undoes an earlier push.
    Revert,
}

/// The last run for a package. It isn't run again until there is a different
/// target version or the user asks.
#[derive(Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub target: String,
    pub outcome: Outcome,
    pub finished_at: u64,
    /// The pipeline version it ran with.
    #[serde(default)]
    pub checks: u32,
    /// Whether Claude Code was allowed to fix it.
    #[serde(default)]
    pub fixer: bool,
}

impl JobRecord {
    /// The update itself doesn't work, and a small fix wasn't possible.
    fn unfixable(&self) -> bool {
        self.fixer && matches!(&self.outcome, Outcome::Failed { stage, .. } if is_about_the_update(stage))
    }
}

/// Stages where a failure is about the update, once Claude Code has had its go.
const UNFIXABLE: [&str; 4] = [PATCH, TEST, FIX, ACTIONS];
const ACTIONS: &str = "GitHub Actions";

pub fn is_about_the_update(stage: &str) -> bool {
    UNFIXABLE.contains(&stage)
}

pub struct RunningJob {
    pub key: String,
    pub stage: String,
}

/// Where a finding's update stands, for the list. Logs are fetched separately.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobView {
    /// "waiting", "running", "passed", "failed" or "held".
    state: &'static str,
    text: String,
    until: Option<u64>,
    /// Since when Adams has been checking whether it can be used.
    since: Option<u64>,
    details: bool,
}

#[derive(Serialize)]
pub struct FindingView {
    #[serde(flatten)]
    finding: Finding,
    key: String,
    job: Option<JobView>,
}

/// The full result of the last run.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobDetails {
    text: String,
    finished_at: Option<u64>,
}

#[derive(Clone, Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum CloneStatus {
    None,
    Working,
    Ready,
    Failed { message: String },
}

#[derive(Default)]
pub struct Inner {
    pub settings: Settings,
    cache: RepoCache,
    /// Only running and failed clones; otherwise the directory on disk decides.
    clones: HashMap<String, CloneStatus>,
    pub findings: BTreeMap<String, RepoFindings>,
    pub scan_queue: VecDeque<String>,
    pub scanning: HashSet<String>,
    /// One job at a time per repo.
    pub jobs: HashMap<String, RunningJob>,
    /// Updates the user asked for, as repo and finding key.
    pub requested: VecDeque<(String, String)>,
    /// When to try jobs again after one couldn't start.
    pub job_retry: HashMap<String, u64>,
    /// When to try again after a scan couldn't start, for example while offline.
    pub scan_retry: HashMap<String, u64>,
    pub polled_at: Option<u64>,
    /// The user's own checkouts that were found, by lower-case repo name.
    pub local: HashMap<String, PathBuf>,
    /// The problem last reported about each repo's checkout.
    pub local_told: HashMap<String, String>,
    /// When to try again after installing packages in a checkout failed.
    pub install_retry: HashMap<String, u64>,
    has_github: bool,
    has_slack: bool,
    syncing: bool,
    error: Option<String>,
}

impl Inner {
    pub fn has_slack(&self) -> bool {
        self.has_slack
    }
}

pub struct AppState {
    inner: Mutex<Inner>,
    pub worktrees_dir: PathBuf,
    pub cache_dir: PathBuf,
    config_dir: PathBuf,
    clones_dir: PathBuf,
    pub github: GitHub,
    clone_slots: Semaphore,
    clone_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoView {
    full_name: String,
    default_branch: String,
    private: bool,
    blocked: Option<&'static str>,
    enabled: bool,
    paused: bool,
    push: bool,
    pushes: Vec<Push>,
    clone: CloneStatus,
    findings: Vec<FindingView>,
    /// The user's own checkout Adams works from, if any.
    folder: Option<String>,
    /// The user chose the folder, rather than it being found.
    folder_set: bool,
    /// What the running job is doing.
    stage: Option<String>,
    /// Why main itself fails its checks, which blocks all updates.
    main_failure: Option<String>,
    /// How many updates the user has taken off the list.
    removed: usize,
    /// "queued" or "running".
    scan: Option<&'static str>,
    scanned_at: Option<u64>,
    problems: Vec<String>,
}

/// Everything the UI shows. Secrets are reported only as present or absent.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    paused: bool,
    start_at_login: bool,
    search_folders: Vec<String>,
    defaults: crate::settings::Defaults,
    repos: Vec<RepoView>,
    synced_at: Option<u64>,
    polled_at: Option<u64>,
    syncing: bool,
    has_github: bool,
    has_slack: bool,
    clones_dir: PathBuf,
    error: Option<String>,
}

impl AppState {
    pub fn load(config_dir: PathBuf, data_dir: PathBuf) -> Result<Self> {
        let clones_dir = data_dir.join("clones");
        fs::create_dir_all(&config_dir)?;
        fs::create_dir_all(&clones_dir)?;
        let inner = Inner {
            settings: load_json(&config_dir.join("settings.json"))?,
            cache: load_json(&config_dir.join("repos.json"))?,
            findings: load_json(&config_dir.join("findings.json"))?,
            ..Default::default()
        };
        Ok(Self {
            inner: Mutex::new(inner),
            config_dir,
            clones_dir,
            worktrees_dir: data_dir.join("worktrees"),
            cache_dir: data_dir.join("cache"),
            github: GitHub::new()?,
            clone_slots: Semaphore::new(2),
            clone_locks: Mutex::default(),
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Clones or fetches a repo. Only one of these runs per repo at a time, so a
    /// scan and a sync can't both be writing the same clone. Returns its path.
    pub async fn sync_clone(&self, repo: &Repo) -> Result<PathBuf> {
        let lock = {
            let mut locks = self.clone_locks.lock().unwrap_or_else(|e| e.into_inner());
            locks.entry(repo.full_name.clone()).or_default().clone()
        };
        let _only = lock.lock().await;
        let token = Secret::GitHubToken.get().await?.ok_or(Error::NoToken)?;
        let url = git::remote_url(&repo.full_name);
        if let Some(dir) = self.local_dir(&repo.full_name) {
            git::fetch_into(&dir, &url, &repo.default_branch, Some(&token)).await?;
            return Ok(dir);
        }
        let path = git::clone_path(&self.clones_dir, &repo.full_name)?;
        git::sync(&path, &url, &repo.default_branch, Some(&token)).await?;
        Ok(path)
    }

    /// The user's own checkout of a repo: the one they set, or else one found.
    pub fn local_dir(&self, full_name: &str) -> Option<PathBuf> {
        let inner = self.lock();
        local_dir_in(&inner, full_name)
    }

    /// A temporary checkout for `kind` of work. Its folder is named like the
    /// user's own checkout (or the repo), because npm writes the folder name
    /// into package-lock.json.
    pub fn tree_dir(&self, full_name: &str, kind: &str) -> Result<PathBuf> {
        let leaf = self
            .local_dir(full_name)
            .and_then(|d| d.file_name().map(|f| f.to_string_lossy().into_owned()))
            .unwrap_or_else(|| full_name.rsplit('/').next().unwrap_or(full_name).to_string());
        Ok(git::clone_path(&self.worktrees_dir, full_name)?.join(kind).join(leaf))
    }

    /// Looks for the user's checkouts again.
    pub async fn find_local(&self) {
        let folders = self.lock().settings.search_folders.clone();
        let found = crate::local::find(&folders).await;
        self.lock().local = found;
    }

    /// A folder outside every repo.
    pub fn data_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn start_at_login(&self) -> bool {
        self.lock().settings.start_at_login
    }

    pub fn paused(&self) -> bool {
        self.lock().settings.paused
    }

    /// Changes the settings, keeping the old ones if they can't be saved.
    pub fn update_settings(&self, change: impl FnOnce(&mut Settings)) -> Result<()> {
        let mut inner = self.lock();
        let mut next = inner.settings.clone();
        change(&mut next);
        save_json(&self.config_dir.join("settings.json"), &next)?;
        inner.settings = next;
        Ok(())
    }

    pub fn set_present(&self, secret: Secret, present: bool) {
        let mut inner = self.lock();
        match secret {
            Secret::GitHubToken => inner.has_github = present,
            Secret::SlackWebhook => inner.has_slack = present,
        }
    }

    pub fn set_error(&self, error: Option<String>) {
        self.lock().error = error;
    }

    pub fn repo(&self, full_name: &str) -> Result<Repo> {
        self.lock()
            .cache
            .repos
            .iter()
            .find(|r| r.full_name == full_name)
            .cloned()
            .ok_or_else(|| Error::Invalid(format!("Unknown repo: {full_name}")))
    }

    pub fn has_clone(&self, full_name: &str) -> bool {
        self.local_dir(full_name).is_some() || git::clone_path(&self.clones_dir, full_name).is_ok_and(|p| p.exists())
    }

    pub fn snapshot(&self) -> Snapshot {
        let inner = self.lock();
        let repos = inner
            .cache
            .repos
            .iter()
            .map(|r| {
                let RepoSettings { enabled, paused, push, .. } =
                    inner.settings.repos.get(&r.full_name).cloned().unwrap_or_default();
                let clone = inner.clones.get(&r.full_name).cloned().unwrap_or_else(|| {
                    // `inner` is held, so nothing here may lock the state again.
                    let ready = local_dir_in(&inner, &r.full_name).is_some()
                        || git::clone_path(&self.clones_dir, &r.full_name).is_ok_and(|p| p.exists());
                    if ready { CloneStatus::Ready } else { CloneStatus::None }
                });
                // Findings of repos that are no longer managed are kept but not shown.
                let results = inner.findings.get(&r.full_name).filter(|_| enabled);
                let scan = if inner.scanning.contains(&r.full_name) {
                    Some("running")
                } else if inner.scan_queue.contains(&r.full_name) {
                    Some("queued")
                } else {
                    None
                };
                RepoView {
                    full_name: r.full_name.clone(),
                    default_branch: r.default_branch.clone(),
                    private: r.private,
                    blocked: r.blocked_reason(),
                    enabled,
                    paused,
                    push,
                    pushes: results.map_or_else(Vec::new, |f| f.pushes.clone()),
                    clone,
                    findings: results.map_or_else(Vec::new, |f| {
                        let why = waiting_reason(&inner, &r.full_name);
                        let mut place = 0;
                        let mut views = Vec::new();
                        // Without a fixed version there is nothing to do yet.
                        for finding in f.findings().into_iter().filter(|f| f.target.is_some()) {
                            let mut view = finding_view(&inner, &r.full_name, f, finding);
                            // Nothing happens to it for days, so it would only be in the way.
                            if view.job.as_ref().is_some_and(|j| j.state == "held" && j.text == COOLDOWN) {
                                continue;
                            }
                            if let Some(job) = view.job.as_mut().filter(|j| j.text == QUEUED) {
                                place += 1;
                                job.text = format!("Queued (#{place}). {why}");
                            }
                            views.push(view);
                        }
                        views
                    }),
                    folder: local_dir_in(&inner, &r.full_name).map(|d| crate::local::display(&d)),
                    folder_set: inner.settings.repos.get(&r.full_name).is_some_and(|s| s.folder.is_some()),
                    stage: inner.jobs.get(&r.full_name).map(|j| j.stage.clone()),
                    main_failure: results.and_then(|f| f.main_failure()).map(|(why, _)| why.clone()),
                    removed: results.map_or(0, |f| f.removed_count()),
                    scan,
                    scanned_at: results.and_then(|f| f.scanned_at),
                    problems: results.map_or_else(Vec::new, |f| {
                        f.problems().cloned().collect()
                    }),
                }
            })
            .collect();
        Snapshot {
            paused: inner.settings.paused,
            start_at_login: inner.settings.start_at_login,
            search_folders: inner.settings.search_folders.clone(),
            defaults: inner.settings.defaults.clone(),
            repos,
            synced_at: inner.cache.synced_at,
            polled_at: inner.polled_at,
            syncing: inner.syncing,
            has_github: inner.has_github,
            has_slack: inner.has_slack,
            clones_dir: self.clones_dir.clone(),
            error: inner.error.clone(),
        }
    }

    fn store_repos(&self, repos: Vec<Repo>) -> Result<()> {
        let synced_at = Some(now());
        let mut inner = self.lock();
        inner.cache = RepoCache { repos, synced_at };
        save_json(&self.config_dir.join("repos.json"), &inner.cache)
    }

    /// Adds one repo to the list. Its settings entry makes later syncs look it up by name.
    pub fn add_repo(&self, repo: Repo) -> Result<()> {
        self.update_settings(|s| {
            s.repos.entry(repo.full_name.clone()).or_default();
        })?;
        let mut inner = self.lock();
        inner.cache.repos.retain(|r| r.full_name != repo.full_name);
        inner.cache.repos.push(repo);
        sort_unique(&mut inner.cache.repos);
        save_json(&self.config_dir.join("repos.json"), &inner.cache)
    }

    /// The log and diff of a finding's last run, or of the check of main when
    /// `key` is `None`.
    pub fn job_details(&self, repo: &str, key: Option<&str>) -> Option<JobDetails> {
        let inner = self.lock();
        let results = inner.findings.get(repo)?;
        let Some(key) = key else {
            let (why, log) = results.main_failure()?;
            return Some(JobDetails { text: format!("{why}\n\n{log}"), finished_at: None });
        };
        let record = results.jobs.get(key)?;
        let text = match &record.outcome {
            Outcome::Passed { versions, diff } => {
                format!("Passed. Now on {}. Nothing was pushed.\n\n{diff}", versions.join(", "))
            }
            Outcome::Pushed { commit, versions, diff, fixed } => {
                let fixed = fixed.as_ref().map_or(String::new(), |f| format!(" Claude Code also changed: {f}."));
                format!("Pushed as {commit}. Now on {}.{fixed}\n\n{diff}", versions.join(", "))
            }
            Outcome::Failed { stage, message, log } => format!("{stage}: {message}\n\n{log}"),
            Outcome::Held { reason, .. } => reason.clone(),
        };
        Some(JobDetails { text, finished_at: Some(record.finished_at) })
    }

    /// Changes one repo's results and saves them.
    pub fn update_findings(&self, full_name: &str, change: impl FnOnce(&mut RepoFindings)) -> Result<()> {
        let mut inner = self.lock();
        change(inner.findings.entry(full_name.to_string()).or_default());
        save_json(&self.config_dir.join("findings.json"), &inner.findings)
    }

    /// Repos to keep cloned: enabled, still visible to the token, and pushable.
    pub fn active_repos(&self) -> Vec<Repo> {
        let inner = self.lock();
        let enabled = |r: &&Repo| {
            r.blocked_reason().is_none()
                && inner.settings.repos.get(&r.full_name).is_some_and(|s| s.enabled)
        };
        inner.cache.repos.iter().filter(enabled).cloned().collect()
    }
}

impl RepoFindings {
    /// What there is to do, without the updates that Adams has given up on or
    /// the user has removed.
    pub fn findings(&self) -> Vec<Finding> {
        let mut all = self.all_findings();
        all.retain(|f| !self.gave_up(f) && !self.is_removed(f));
        all
    }

    fn all_findings(&self) -> Vec<Finding> {
        let mut all = merge(self.alerts.iter().chain(&self.scan));
        for f in all.iter_mut().filter(|f| f.severity.is_none()) {
            let Some(s) = self.settled.get(&f.key()) else { continue };
            let version = Version::parse(&s.version);
            // Not once it is installed, or there is another latest version.
            if f.latest.as_ref() == Some(&s.latest) && now() < s.until && f.current.iter().all(|v| Version::parse(v) < version) {
                f.major = f.current.first().is_some_and(|from| is_major(from, &s.version));
                f.target = Some(s.version.clone());
            }
        }
        all
    }

    /// Whether an update failed in a way that Claude Code couldn't fix either.
    /// It stays off the list until there is another version to try. For an
    /// ordinary major update that is the next major version, since the
    /// project's other packages aren't ready for this one.
    fn gave_up(&self, finding: &Finding) -> bool {
        self.jobs.get(&finding.key()).is_some_and(|j| j.unfixable() && j.checks >= CHECKS && still_same(finding, &j.target))
    }

    /// Takes in the result of an update.
    pub fn finish(&mut self, key: String, record: JobRecord) {
        if matches!(&record.outcome, Outcome::Held { reason, .. } if reason == NO_DATE) {
            self.undated.entry(key.clone()).or_insert(record.finished_at);
        } else {
            self.undated.remove(&key);
        }
        self.jobs.insert(key, record);
    }

    fn is_removed(&self, finding: &Finding) -> bool {
        self.removed.get(&finding.key()).is_some_and(|target| still_same(finding, target))
    }

    /// Takes an update off the list until there is another version to try.
    pub fn remove(&mut self, key: &str) {
        if let Some(target) = self.all_findings().into_iter().find(|f| f.key() == key).and_then(|f| f.target) {
            self.removed.insert(key.into(), target);
        }
    }

    pub fn removed_count(&self) -> usize {
        self.all_findings().iter().filter(|f| self.is_removed(f)).count()
    }

    /// Whether to leave this out of messages to the user.
    pub fn is_hidden(&self, key: &str) -> bool {
        self.all_findings().iter().any(|f| f.key() == key && (self.gave_up(f) || self.is_removed(f)))
    }

    /// Which of the open alerts to dismiss on GitHub, by number, and why.
    pub fn to_dismiss(&self, open: &[Found], numbers: &[u64]) -> Vec<(u64, String)> {
        let given_up: Vec<Finding> = merge(open.iter().chain(&self.scan)).into_iter().filter(|f| self.gave_up(f)).collect();
        let comment = |a: &Found| {
            let f = given_up.iter().find(|f| f.key() == a.key())?;
            // GitHub takes up to 280 characters.
            let text = format!("Adams tried to update {} to {}. That failed, and a small fix wasn't possible.", f.package, f.target.as_ref()?);
            Some(text.chars().take(280).collect())
        };
        open.iter().zip(numbers).filter_map(|(a, n)| Some((*n, comment(a)?))).collect()
    }

    /// Whether the result of a job is about an update Adams has given up on.
    pub fn gave_up_on(&self, key: &str) -> bool {
        self.all_findings().iter().any(|f| f.key() == key && self.gave_up(f))
    }

    /// The check of main, if it is still about the current commit.
    fn current_baseline(&self) -> Option<&Baseline> {
        self.baseline.as_ref().filter(|b| self.head.as_ref().is_some_and(|h| b.is_for(h)))
    }

    /// Why main fails its own checks, if it did on the current commit.
    pub fn main_failure(&self) -> Option<&(String, String)> {
        self.current_baseline()?.failure.as_ref()
    }

    /// Everything that kept Adams from getting the full picture of a repo.
    pub fn problems(&self) -> impl Iterator<Item = &String> {
        self.alerts_error.iter().chain(&self.rerun_error).chain(&self.scan_errors)
    }

    /// Takes in a scan of the commit `head`.
    pub fn apply_scan(&mut self, mut report: Report, head: String) {
        report.keep_failed(&self.scan);
        self.scan = report.found;
        self.scan_errors = report.errors;
        self.scanned_at = Some(now());
        self.scan_checks = CHECKS;
        self.scanned_head = Some(head.clone());
        self.head = Some(head);
        // It may only have failed for want of a network, say, so look again.
        if self.main_failure().is_some() {
            self.baseline = None;
        }
        // Drop results of packages that no longer need anything.
        let keys: Vec<String> = self.all_findings().iter().map(Finding::key).collect();
        self.jobs.retain(|k, _| keys.contains(k));
        self.settled.retain(|k, _| keys.contains(k));
        self.removed.retain(|k, _| keys.contains(k));
        self.undated.retain(|k, _| keys.contains(k));
    }

    /// Whether main has commits that weren't there at the last scan.
    pub fn main_moved(&self, head: &str) -> bool {
        self.scanned_head.as_deref() != Some(head)
    }

    /// Notes that an update was undone, so the same version isn't pushed again.
    pub fn remember_undone(&mut self, push: &Push, failure: &CiFailure) {
        let (Some(key), Some(target)) = (&push.key, &push.target) else { return };
        let message = format!("Undone, because GitHub Actions failed after it: {}", failure.summary);
        let outcome = Outcome::Failed { stage: ACTIONS.into(), message, log: failure.log.clone() };
        // A newer Adams must not try it again either: it would break main again.
        let record = JobRecord { target: target.clone(), outcome, finished_at: now(), checks: u32::MAX, fixer: true };
        self.jobs.insert(key.clone(), record);
    }

    /// Holds back all updates while GitHub Actions runs on the last push, so a
    /// failure always belongs to one push, and after it failed, until it is
    /// fixed or the user says to carry on.
    pub fn waits_for_ci(&self) -> bool {
        self.pushes.first().is_some_and(|p| match p.ci {
            Ci::Pending => true,
            Ci::Failed => !p.accepted,
            _ => false,
        })
    }

    pub fn ci_running(&self) -> bool {
        self.pushes.first().is_some_and(|p| p.ci == Ci::Pending)
    }

    /// Whether a finding should be run without being asked for. With `push`,
    /// that includes updates which so far only passed a dry run.
    pub fn is_due(&self, finding: &Finding, now: u64, push: bool) -> bool {
        let Some(target) = &finding.target else { return false };
        match self.jobs.get(&finding.key()).filter(|j| &j.target == target) {
            None => true,
            Some(JobRecord { outcome: Outcome::Held { until: Some(until), .. }, .. }) => now >= *until,
            // The app has been changed since, which may have cured it.
            // So has being allowed to have Claude Code fix it.
            Some(JobRecord { outcome: Outcome::Failed { .. }, checks, fixer, .. }) => *checks < CHECKS || (push && !fixer),
            Some(JobRecord { outcome: Outcome::Held { until: None, .. }, checks, .. }) => *checks != CHECKS,
            Some(JobRecord { outcome: Outcome::Passed { .. }, .. }) => push,
            Some(_) => false,
        }
    }
}

/// Whether an update is still the one that was for `target`: the same version
/// or, for an ordinary major update, any of the same major version.
fn still_same(finding: &Finding, target: &str) -> bool {
    finding.target.as_ref().is_some_and(|now| {
        now == target || finding.severity.is_none() && finding.major && !is_major(target, now)
    })
}

fn local_dir_in(inner: &Inner, full_name: &str) -> Option<PathBuf> {
    let set = inner.settings.repos.get(full_name).and_then(|r| r.folder.as_deref());
    match set {
        Some(folder) => Some(crate::local::expand(folder)).filter(|d| d.join(".git").exists()),
        None => inner.local.get(&full_name.to_lowercase()).filter(|d| d.join(".git").exists()).cloned(),
    }
}

const QUEUED: &str = "queued";

/// Why the updates of a repo that are due aren't running yet.
pub(crate) fn waiting_reason(inner: &Inner, repo: &str) -> String {
    let other_work = || {
        let mut names: Vec<&str> = inner.jobs.keys().chain(&inner.scanning).map(String::as_str).collect();
        names.sort();
        names.dedup();
        names.join(", ")
    };
    if inner.settings.paused {
        "Pause all is on.".into()
    } else if inner.settings.repos.get(repo).is_some_and(|r| r.paused) {
        "This repo is paused.".into()
    } else if let Some(job) = inner.jobs.get(repo) {
        let package = job.key.rsplit(':').next().unwrap_or_default();
        if package.is_empty() {
            format!("Waiting for Adams to finish: {}.", job.stage)
        } else {
            format!("Waiting for {package}, which Adams is updating now.")
        }
    } else if inner.scanning.contains(repo) {
        "Adams is scanning this repo first.".into()
    } else if let Some(at) = inner.scan_queue.iter().position(|r| r == repo) {
        format!("This repo gets scanned first, after {} other repo(s).", at)
    } else if let Some(t) = inner.job_retry.get(repo).filter(|t| **t > now()) {
        let at = chrono::DateTime::from_timestamp(*t as i64, 0).map(|d| d.with_timezone(&chrono::Local).format("%H:%M").to_string());
        format!("The last try couldn't start. Trying again at {}.", at.unwrap_or_default())
    } else if inner.scanning.len() + inner.jobs.len() >= inner.settings.defaults.max_jobs as usize {
        format!(
            "Adams works on {} repos at once and is busy with {}.",
            inner.settings.defaults.max_jobs,
            other_work()
        )
    } else {
        "Starting in under a minute.".into()
    }
}

fn finding_view(inner: &Inner, repo: &str, results: &RepoFindings, finding: Finding) -> FindingView {
    let key = finding.key();
    let view = |state, text: &str| JobView { state, text: text.into(), until: None, since: None, details: false };
    let push = inner.settings.repos.get(repo).is_some_and(|r| r.push);
    let requested = inner.requested.iter().any(|(r, k)| r == repo && *k == key);
    let record = results.jobs.get(&key).filter(|j| Some(&j.target) == finding.target.as_ref());
    let job = if inner.jobs.get(repo).is_some_and(|j| j.key == key) {
        Some(view("running", "Running"))
    } else if requested {
        Some(view("waiting", if results.ci_running() { "Waiting for GitHub Actions" } else { "Starting soon" }))
    } else if let Some(record) = record.filter(|_| !results.is_due(&finding, now(), push)) {
        Some(match &record.outcome {
            Outcome::Pushed { commit, .. } => {
                JobView { details: true, ..view("passed", &format!("Pushed {}", &commit[..commit.len().min(7)])) }
            }
            Outcome::Passed { .. } => JobView { details: true, ..view("passed", "Passed") },
            Outcome::Failed { stage, message, .. } => {
                JobView { details: true, ..view("failed", &format!("{stage}: {message}")) }
            }
            Outcome::Held { reason, until } => {
                let since = results.undated.get(&key).copied().filter(|_| reason == NO_DATE);
                JobView { until: *until, since, ..view("held", reason) }
            }
        })
    } else {
        let text = if results.waits_for_ci() { "Waiting for GitHub Actions" } else { QUEUED };
        results.main_failure().is_none().then(|| view("waiting", text))
    };
    FindingView { finding, key, job }
}

/// Seconds since 1970. Unlike a monotonic clock, it keeps counting while the Mac sleeps.
pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub fn changed(app: &AppHandle) {
    // Fails only when the app is shutting down.
    let _ = app.emit(CHANGED, ());
}

/// Refreshes the repo list, then clones or fetches every enabled repo.
/// Does nothing if a sync is already running.
pub async fn sync(app: &AppHandle) {
    let state = app.state::<AppState>();
    {
        let mut inner = state.lock();
        if inner.syncing {
            return;
        }
        inner.syncing = true;
        inner.error = None;
    }
    changed(app);
    let result = sync_inner(app).await;
    {
        let mut inner = state.lock();
        inner.syncing = false;
        inner.error = result.err().map(|e| e.to_string());
    }
    changed(app);
}

async fn sync_inner(app: &AppHandle) -> Result<()> {
    let state = app.state::<AppState>();
    let token = Secret::GitHubToken.get().await?.ok_or(Error::NoToken)?;
    let known: Vec<String> = state.lock().settings.repos.keys().cloned().collect();
    let repos = state.github.repos(&token, &known).await?;
    state.store_repos(repos)?;
    changed(app);

    let mut jobs = JoinSet::new();
    for repo in state.active_repos() {
        let app = app.clone();
        jobs.spawn(async move { sync_clone(&app, repo).await });
    }
    jobs.join_all().await;
    Ok(())
}

/// Clones or fetches one repo. Failures are shown on that repo's row.
pub async fn sync_clone(app: &AppHandle, repo: Repo) {
    let state = app.state::<AppState>();
    {
        let mut inner = state.lock();
        if matches!(inner.clones.get(&repo.full_name), Some(CloneStatus::Working)) {
            return;
        }
        inner.clones.insert(repo.full_name.clone(), CloneStatus::Working);
    }
    changed(app);

    let result = async {
        let _slot = state.clone_slots.acquire().await;
        state.sync_clone(&repo).await
    }
    .await;

    {
        let mut inner = state.lock();
        match result {
            Ok(_) => inner.clones.remove(&repo.full_name),
            Err(e) => inner
                .clones
                .insert(repo.full_name.clone(), CloneStatus::Failed { message: e.to_string() }),
        };
    }
    changed(app);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_release_is_listed_only_once_it_can_be_tried() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::load(dir.path().join("config"), dir.path().join("data")).unwrap();
        let found = |package: &str| -> Found {
            serde_json::from_value(serde_json::json!({
                "source": "t", "ecosystem": "npm", "dir": "", "package": package, "current": ["1.0.0"], "latest": "1.1.0", "advisory": null
            }))
            .unwrap()
        };
        let listed = |reason: &str, until: u64, requested: bool| {
            let mut inner = state.lock();
            inner.cache.repos = serde_json::from_value(serde_json::json!([{
                "full_name": "me/a", "default_branch": "main", "private": false,
                "permissions": {"push": true}, "archived": false
            }]))
            .unwrap();
            inner.settings.repos.insert("me/a".into(), RepoSettings { enabled: true, ..Default::default() });
            // One with a security problem that has no fix yet is never listed.
            let mut unfixed = found("unfixed");
            unfixed.latest = None;
            unfixed.advisory = serde_json::from_value(serde_json::json!({"id": "GHSA-1", "title": "", "severity": "high", "url": null, "fixed": null})).unwrap();
            let mut f = RepoFindings { scan: vec![found("new"), found("old"), unfixed], ..Default::default() };
            let outcome = Outcome::Held { reason: reason.into(), until: Some(until) };
            let record = JobRecord { target: "1.1.0".into(), outcome, finished_at: 0, checks: CHECKS, fixer: true };
            f.jobs.insert("npm::new".into(), record);
            inner.findings.insert("me/a".into(), f);
            inner.requested = requested.then(|| ("me/a".to_string(), "npm::new".to_string())).into_iter().collect();
            drop(inner);
            let shown = serde_json::to_value(state.snapshot()).unwrap()["repos"][0]["findings"].clone();
            shown.as_array().unwrap().iter().map(|f| f["package"].as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        let later = now() + 3600;
        assert_eq!(listed(crate::pipeline::COOLDOWN, later, false), ["old"]);
        assert_eq!(listed(crate::pipeline::COOLDOWN, now() - 1, false), ["new", "old"]);
        assert_eq!(listed(crate::pipeline::COOLDOWN, later, true), ["new", "old"]);
        assert_eq!(listed("Something else", later, false), ["new", "old"]);
    }

    #[test]
    fn uses_an_older_version_until_the_latest_is_old_enough() {
        let found: Found = serde_json::from_value(serde_json::json!({
            "source": "t", "ecosystem": "npm", "dir": "", "package": "a", "current": ["1.0.0"], "latest": "2.0.0", "advisory": null
        }))
        .unwrap();
        let mut f = RepoFindings { scan: vec![found], ..Default::default() };
        let settle = |until| Settled { latest: "2.0.0".into(), version: "1.5.0".into(), until };
        let target = |f: &RepoFindings| (f.findings()[0].target.clone().unwrap(), f.findings()[0].major);
        assert_eq!(target(&f), ("2.0.0".into(), true));
        // The wait for the latest doesn't hold back the older one.
        let outcome = Outcome::Held { reason: COOLDOWN.into(), until: Some(now() + 3600) };
        f.jobs.insert("npm::a".into(), JobRecord { target: "2.0.0".into(), outcome, finished_at: 0, checks: CHECKS, fixer: true });
        f.settled.insert("npm::a".into(), settle(now() + 3600));
        assert_eq!(target(&f), ("1.5.0".into(), false));
        assert!(f.is_due(&f.findings()[0], now(), true));
        // Then the latest gets its turn.
        f.settled.insert("npm::a".into(), settle(now() - 1));
        assert_eq!(target(&f), ("2.0.0".into(), true));
        f.settled.insert("npm::a".into(), settle(now() + 3600));
        f.scan[0].current = vec!["1.5.0".into()];
        assert_eq!(target(&f).0, "2.0.0", "already installed");
        f.scan[0].current = vec!["1.0.0".into()];
        f.scan[0].latest = Some("2.0.1".into());
        assert_eq!(target(&f).0, "2.0.1", "a newer release starts afresh");
    }

    #[test]
    fn the_user_can_take_an_update_off_the_list_and_put_it_back() {
        let found = |latest: &str| -> Found {
            serde_json::from_value(serde_json::json!({
                "source": "t", "ecosystem": "npm", "dir": "", "package": "a", "current": ["1.0.0"], "latest": latest, "advisory": null
            }))
            .unwrap()
        };
        let report = |latest: &str| Report { found: vec![found(latest)], ..Default::default() };
        let mut f = RepoFindings::default();
        f.apply_scan(report("1.1.0"), "one".into());
        f.remove("npm::a");
        assert!(f.findings().is_empty());
        assert_eq!(f.removed_count(), 1);
        assert!(!f.gave_up_on("npm::a"), "its alerts on GitHub are left alone");
        f.apply_scan(report("1.1.0"), "two".into());
        assert!(f.findings().is_empty(), "a scan doesn't bring it back");
        f.removed.clear();
        assert_eq!(f.findings().len(), 1);
        // Another version is a new update.
        f.remove("npm::a");
        f.apply_scan(report("1.2.0"), "three".into());
        assert_eq!((f.findings().len(), f.removed_count()), (1, 0));
        // For a major update that means the next major version.
        f.apply_scan(report("2.0.0"), "four".into());
        f.remove("npm::a");
        f.apply_scan(report("2.1.0"), "five".into());
        assert!(f.findings().is_empty());
        f.apply_scan(report("3.0.0"), "six".into());
        assert_eq!(f.findings().len(), 1);
    }

    #[test]
    fn remembers_since_when_a_release_date_is_missing() {
        let mut f = RepoFindings::default();
        let mut finish = |reason: &str, target: &str, at| {
            let outcome = Outcome::Held { reason: reason.into(), until: None };
            f.finish("npm::a".into(), JobRecord { target: target.into(), outcome, finished_at: at, checks: CHECKS, fixer: true });
            f.undated.get("npm::a").copied()
        };
        assert_eq!(finish(NO_DATE, "1.1.0", 100), Some(100));
        assert_eq!(finish(NO_DATE, "1.1.0", 200), Some(100));
        assert_eq!(finish(NO_DATE, "1.2.0", 300), Some(100), "still looking, whatever the version");
        assert_eq!(finish(COOLDOWN, "1.2.0", 400), None);
        assert_eq!(finish(NO_DATE, "1.3.0", 500), Some(500));
    }

    /// Locking the state twice on one thread hangs the app.
    #[test]
    fn snapshot_of_a_managed_repo_does_not_hang() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::load(dir.path().join("config"), dir.path().join("data")).unwrap();
        {
            let mut inner = state.lock();
            inner.cache.repos = serde_json::from_value(serde_json::json!([{
                "full_name": "me/a", "default_branch": "main", "private": false,
                "permissions": {"push": true}, "archived": false
            }]))
            .unwrap();
            inner.settings.repos.insert("me/a".into(), RepoSettings { enabled: true, ..Default::default() });
        }
        let (done, wait) = std::sync::mpsc::channel();
        let state = std::sync::Arc::new(state);
        let s = state.clone();
        std::thread::spawn(move || {
            let _ = s.snapshot();
            done.send(()).unwrap();
        });
        assert!(wait.recv_timeout(std::time::Duration::from_secs(5)).is_ok(), "snapshot hung");
    }
}
