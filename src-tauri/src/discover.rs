//! Decides when to look for vulnerable and outdated packages and when to try
//! their updates, and does it.
//!
//! Dependabot alerts are polled every few minutes. The slower audit tools run
//! once a night per repo, straight away for a newly managed repo, and on demand.

use std::{collections::BTreeMap, path::Path, time::Duration};

use chrono::{DateTime, Days, Local, NaiveTime, TimeZone, Utc};
use tauri::{AppHandle, Manager};

use crate::{
    error::{Error, Result},
    findings::Finding,
    git,
    github::{Ci, CiFailure, Repo},
    pipeline::{self, Baseline, Job, Outcome, Ready},
    local::{self, CatchUp},
    notify, patch, release, repair::{self, Attempt}, scan,
    secrets::Secret,
    state::{AppState, Inner, JobRecord, Push, PushKind, RepoFindings, RunningJob, Settled, changed, is_about_the_update, now},
    tools,
};

const TICK: Duration = Duration::from_secs(30);
const RETRY_SECS: u64 = 15 * 60;
/// How long to look for Actions runs before deciding the repo has none.
const CI_START_SECS: u64 = 5 * 60;
const CI_MAX_SECS: u64 = 2 * 3600;
const KEEP_PUSHES: usize = 10;

/// Runs for the life of the app.
pub async fn run(app: AppHandle) {
    app.state::<AppState>().find_local().await;
    changed(&app);
    tauri::async_runtime::spawn(keep_folders_current(app.clone()));
    loop {
        watch_actions(&app).await;
        daily_summary(&app);
        if !app.state::<AppState>().paused() {
            tick(&app).await;
        }
        tokio::time::sleep(TICK).await;
    }
}

async fn tick(app: &AppHandle) {
    let state = app.state::<AppState>();
    let repos = unpaused_repos(&state);
    if repos.is_empty() {
        return;
    }
    let (poll_due, scans) = {
        let inner = state.lock();
        let defaults = &inner.settings.defaults;
        let every = u64::from(defaults.poll_minutes) * 60;
        // A clock set backwards must not stop polling.
        let poll_due = inner.polled_at.is_none_or(|t| now() >= t + every || now() < t);
        let since = last_nightly(Local::now(), defaults.nightly_hour);
        let due = |r: &&Repo| {
            // Also after Adams has changed, since old errors may be cured.
            inner
                .findings
                .get(&r.full_name)
                .is_none_or(|f| f.scan_checks != pipeline::CHECKS || f.scanned_at.is_none_or(|t| t < since))
                && inner.scan_retry.get(&r.full_name).is_none_or(|t| now() >= *t)
        };
        (poll_due, repos.iter().filter(due).map(|r| r.full_name.clone()).collect::<Vec<_>>())
    };
    if poll_due {
        state.find_local().await;
    }
    fix_lock_names(app).await;
    if poll_due {
        let result = poll(app, &repos, false).await;
        state.set_error(result.err().map(|e| e.to_string()));
        changed(app);
    }
    queue(app, scans);
}

/// Follows the GitHub Actions runs of pushed commits, even while paused.
async fn watch_actions(app: &AppHandle) {
    look_into_failures(app).await;
    let state = app.state::<AppState>();
    let pending: Vec<(String, Push)> = {
        let inner = state.lock();
        let all = inner.findings.iter().flat_map(|(name, f)| f.pushes.iter().map(move |p| (name, p)));
        all.filter(|(_, p)| p.ci == Ci::Pending).map(|(n, p)| (n.clone(), p.clone())).collect()
    };
    if pending.is_empty() {
        return;
    }
    let Ok(Some(token)) = Secret::GitHubToken.get().await else { return };
    for (name, push) in pending {
        let age = now().saturating_sub(push.at);
        let ci = match state.github.ci(&name, &push.commit, &token).await {
            Ok((Ci::Pending, 0)) if age > CI_START_SECS => Ci::Unknown,
            Ok((Ci::Pending, _)) if age > CI_MAX_SECS => Ci::Unknown,
            Ok((ci, _)) => ci,
            Err(Error::NoAccess(_)) => Ci::Unknown,
            Err(_) => continue, // Offline, say. Look again next time.
        };
        if ci != Ci::Pending {
            if let Some(text) = ci_text(&push, ci) {
                notify::send(app, &name, text, false);
            }
            let saved = state.update_findings(&name, |f| {
                f.pushes.iter_mut().filter(|p| p.commit == push.commit).for_each(|p| p.ci = ci);
            });
            state.set_error(saved.err().map(|e| e.to_string()));
            changed(app);
        }
    }
}

/// Keeps the user's own checkouts up to date. Separate from everything else,
/// because installing packages can take minutes, and because the next update
/// of a repo often starts as soon as one is done.
async fn keep_folders_current(app: AppHandle) {
    loop {
        catch_up_local(&app).await;
        tokio::time::sleep(TICK).await;
    }
}

/// Repos whose checkouts may be brought up to date. A running job doesn't
/// matter: it works in its own temporary checkout.
fn folders_due(inner: &Inner, active: &[Repo]) -> Vec<Repo> {
    if inner.settings.paused {
        return vec![];
    }
    let unpaused = |r: &&Repo| inner.settings.repos.get(&r.full_name).is_some_and(|s| !s.paused);
    active.iter().filter(unpaused).cloned().collect()
}

/// Brings what Adams pushed into the user's own checkouts, where that can't
/// touch their work, and installs packages again if a lock file changed.
/// Keeps trying by itself when it can't, and says so once if that is an error.
async fn catch_up_local(app: &AppHandle) {
    let state = app.state::<AppState>();
    let active = state.active_repos();
    let due = folders_due(&state.lock(), &active);
    for repo in due {
        let name = &repo.full_name;
        let Some(dir) = state.local_dir(name) else { continue };
        if git::rev(&dir, &format!("refs/remotes/origin/{}", repo.default_branch)).await.is_err() {
            continue; // Not fetched yet.
        }
        match catch_up_folder(&state, name, &dir, &repo.default_branch).await {
            None => drop(state.lock().local_told.remove(name)),
            Some(Problem { text, error }) => {
                let told = state.lock().local_told.insert(name.clone(), text.clone());
                if error && told.as_ref() != Some(&text) {
                    notify::send(app, name, text, false);
                }
            }
        }
    }
}

/// Why a checkout isn't up to date. Work in progress there is no `error`.
struct Problem {
    text: String,
    error: bool,
}

impl Problem {
    fn error(text: String) -> Self {
        Self { text, error: true }
    }
}

fn in_the_way(result: &CatchUp, folder: &str, branch: &str) -> Option<Problem> {
    match result {
        CatchUp::Current | CatchUp::Updated(_) | CatchUp::Rebased(_) => None,
        CatchUp::Changes => Some(Problem {
            text: format!(
                "{folder} has changes that aren't committed, so Adams hasn't brought in its updates yet. \
                 Commit or stash them and Adams brings them in by itself."
            ),
            error: false,
        }),
        CatchUp::Branch(b) => Some(Problem {
            text: format!(
                "{folder} is on {b}, so Adams hasn't brought in its updates yet. It will once you're back on {branch}."
            ),
            error: false,
        }),
        CatchUp::Ahead => Some(Problem::error(format!(
            "Your unpushed commits in {folder} conflict with Adams' updates, so Adams left the folder alone. \
             Run `git pull --rebase` there and settle the conflict."
        ))),
    }
}

/// Returns what is in the way, if anything.
async fn catch_up_folder(state: &AppState, name: &str, dir: &Path, branch: &str) -> Option<Problem> {
    let folder = local::display(dir);
    let result = match local::catch_up(dir, branch).await {
        Ok(result) => result,
        Err(e) => return Some(Problem::error(format!("Adams couldn't bring its updates into {folder}: {e}"))),
    };
    if let Some(problem) = in_the_way(&result, &folder, branch) {
        return Some(problem);
    }
    match result {
        CatchUp::Updated(files) | CatchUp::Rebased(files) => {
            let locks: Vec<String> = files.into_iter().filter(|f| local::is_lock(f)).collect();
            if !locks.is_empty() {
                // Saved first, so that it still happens if Adams quits or the install fails.
                let saved = state.update_findings(name, |f| {
                    f.install.extend(locks);
                    f.install.sort();
                    f.install.dedup();
                });
                state.lock().install_retry.remove(name);
                if let Err(e) = saved {
                    return Some(Problem::error(format!("Adams couldn't save its results: {e}")));
                }
            }
        }
        _ => {}
    }
    let (files, waiting) = {
        let inner = state.lock();
        let files = inner.findings.get(name).map(|f| f.install.clone()).unwrap_or_default();
        let waiting = inner.install_retry.get(name).is_some_and(|t| now() < *t);
        (files, waiting.then(|| inner.local_told.get(name).cloned()).flatten())
    };
    if files.is_empty() || waiting.is_some() {
        return waiting.map(Problem::error);
    }
    match local::reinstall(dir, &files).await {
        Ok(()) => {
            state.lock().install_retry.remove(name);
            state.update_findings(name, |f| f.install.clear()).err().map(|e| Problem::error(e.to_string()))
        }
        Err(e) => {
            state.lock().install_retry.insert(name.into(), now() + RETRY_SECS);
            Some(Problem::error(format!(
                "Adams brought its updates into {folder}, but installing packages there failed: {e}. It keeps trying."
            )))
        }
    }
}

/// Puts back the project names in package-lock.json files that an earlier
/// version of Adams overwrote with the name of its temporary folder. Once
/// per repo per launch, and only where Adams may push.
async fn fix_lock_names(app: &AppHandle) {
    static DONE: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
    let state = app.state::<AppState>();
    for repo in state.active_repos() {
        let name = repo.full_name.clone();
        if DONE.lock().unwrap_or_else(|e| e.into_inner()).contains(&name) {
            continue;
        }
        {
            let mut inner = state.lock();
            let settings = inner.settings.repos.get(&name);
            if inner.settings.paused || settings.is_none_or(|r| r.paused || !r.push) {
                continue;
            }
            let waits = inner.findings.get(&name).is_some_and(RepoFindings::waits_for_ci);
            if waits || inner.jobs.contains_key(&name) || inner.scanning.contains(&name) {
                continue;
            }
            let job = RunningJob { key: String::new(), stage: "Fixing package-lock.json".into() };
            inner.jobs.insert(name.clone(), job);
        }
        changed(app);
        let result = fix_lock_names_in(&state, &repo).await;
        state.lock().jobs.remove(&name);
        if let Err(e) = result {
            state.set_error(Some(format!("{name}: couldn't fix package-lock.json: {e}")));
        }
        DONE.lock().unwrap_or_else(|e| e.into_inner()).insert(name);
        changed(app);
    }
}

async fn fix_lock_names_in(state: &AppState, repo: &Repo) -> Result<()> {
    let token = Secret::GitHubToken.get().await?.ok_or(Error::NoToken)?;
    let clone = state.sync_clone(repo).await?;
    let tree = state.tree_dir(&repo.full_name, "job")?;
    let leaf = tree.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    let base = git::add_worktree(&clone, &tree, &repo.default_branch).await?;
    let made = async {
        let files = local::fix_lock_names(&tree, &leaf).await?;
        if files.is_empty() {
            return Ok(None);
        }
        let author = state.github.author(&token).await?;
        let message = "Fix the project name in package-lock.json\n\nAn earlier Adams wrote the name of its temporary folder there.";
        git::commit(&tree, &files, &author, message).await.map(Some)
    }
    .await;
    git::remove_worktree(&clone, &tree).await?;
    let Some(commit) = made? else { return Ok(()) };
    if push_commit(state, repo, &commit, &base, &token).await? {
        record_push(state, &repo.full_name, Push::new(PushKind::Update, "package-lock.json name fix".into(), commit))?;
    }
    Ok(())
}

/// The package in a finding's key.
fn package_of(key: &str) -> &str {
    key.splitn(3, ':').nth(2).unwrap_or(key)
}

/// What to tell the user about a GitHub Actions result: only a first failure.
/// How a repeated one ends, undone or needing the user, is told by itself.
fn ci_text(push: &Push, ci: Ci) -> Option<String> {
    if ci != Ci::Failed || push.reran {
        return None;
    }
    let what = match push.kind {
        PushKind::Update => format!("updating {}", push.title),
        PushKind::Repair => format!("the fix \"{}\"", push.title),
        PushKind::Revert => format!("the {}", push.title),
    };
    Some(format!(":x: GitHub Actions failed after {what}. Adams is looking into it, and only sends another message if it can't fix it."))
}

/// Once a day, at the summary hour, tells Slack what is wrong, if anything.
fn daily_summary(app: &AppHandle) {
    let state = app.state::<AppState>();
    let names: Vec<String> = unpaused_repos(&state).into_iter().map(|r| r.full_name).collect();
    let text = {
        let inner = state.lock();
        if !inner.has_slack() {
            return;
        }
        let due = last_nightly(Local::now(), inner.settings.defaults.summary_hour);
        if inner.settings.last_summary.is_some_and(|t| t >= due) {
            return;
        }
        summary_text(&names, &inner.findings, now().saturating_sub(24 * 3600))
    };
    if let Err(e) = state.update_settings(|s| s.last_summary = Some(now())) {
        state.set_error(Some(e.to_string()));
        return;
    }
    if let Some(text) = text {
        notify::slack_only(app, text);
    }
}

fn summary_text(names: &[String], findings: &BTreeMap<String, RepoFindings>, since: u64) -> Option<String> {
    let esc = |t: &str| t.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let mut needs = Vec::new();
    for name in names {
        let Some(f) = findings.get(name) else { continue };
        if let Some((why, _)) = f.main_failure() {
            needs.push(format!("• *{name}*: no updates, because the main branch fails. {}", esc(why)));
        }
        if let Some(advice) = f.pushes.first().and_then(|p| p.advice.as_ref()) {
            needs.push(format!("• *{name}*: GitHub Actions fails. {}", esc(advice)));
        }
        for (key, record) in f.jobs.iter().filter(|(k, j)| j.finished_at >= since && !f.is_hidden(k)) {
            let what = format!("• *{name}*: couldn't update {} to {}.", esc(package_of(key)), esc(&record.target));
            match &record.outcome {
                Outcome::Failed { stage, message, .. } => needs.push(format!("{what} {stage}: {}", esc(message))),
                Outcome::Held { reason, .. } if reason.starts_with(pipeline::FIXER_DOWN) => {
                    needs.push(format!("{what} {}", esc(reason)));
                }
                _ => {}
            }
        }
        needs.extend(f.problems().map(|p| format!("• *{name}*: {}", esc(p))));
    }
    (!needs.is_empty()).then(|| format!(":warning: *Adams: these need you*\n{}", needs.join("\n")))
}

/// Whether Adams may push to a repo by itself right now.
fn may_push(inner: &Inner, name: &str) -> bool {
    !inner.settings.paused && inner.settings.repos.get(name).is_some_and(|r| r.enabled && r.push && !r.paused)
}

/// Finds out why GitHub Actions failed after the last push of a repo, and runs
/// the failed jobs again once. If they fail again, `next_work` starts a repair.
async fn look_into_failures(app: &AppHandle) {
    let state = app.state::<AppState>();
    let todo: Vec<(String, Push)> = {
        let inner = state.lock();
        let last = inner.findings.iter().filter_map(|(name, f)| Some((name.clone(), f.pushes.first()?.clone())));
        let unknown = |p: &Push| p.ci == Ci::Failed && !p.handled && (p.failure.is_none() || !p.reran);
        last.filter(|(name, p)| unknown(p) && may_push(&inner, name)).collect()
    };
    if todo.is_empty() {
        return;
    }
    let Ok(Some(token)) = Secret::GitHubToken.get().await else { return };
    for (name, push) in todo {
        let failure = match state.github.ci_failure(&name, &push.commit, &token).await {
            Ok(failure) => failure,
            Err(Error::NoAccess(why)) => CiFailure { summary: format!("unknown step ({why})"), ..Default::default() },
            Err(_) => continue, // Offline, say.
        };
        let rerun = if push.reran || push.kind == PushKind::Revert || failure.run_id == 0 {
            None
        } else {
            match state.github.rerun_failed(&name, failure.run_id, &token).await {
                Err(Error::Network(_)) => continue,
                result => Some(result),
            }
        };
        let again = matches!(rerun, Some(Ok(())));
        let saved = state.update_findings(&name, |f| {
            for p in f.pushes.iter_mut().filter(|p| p.commit == push.commit) {
                p.reran = true;
                // The second run may fail elsewhere, so it is read again.
                p.failure = (!again).then(|| failure.clone());
                if again {
                    p.ci = Ci::Pending;
                }
            }
            match rerun {
                Some(Ok(())) => f.rerun_error = None,
                Some(Err(e)) => f.rerun_error = Some(format!("Couldn't run failed GitHub Actions jobs again: {e}")),
                None => {}
            }
        });
        state.set_error(saved.err().map(|e| e.to_string()));
    }
    start_work(app);
}

/// Records that a failure has been dealt with. With `advice` the user must
/// act, so they are told, and updates wait until they have.
fn finish_failure(app: &AppHandle, name: &str, push: &Push, advice: Option<String>) -> Result<()> {
    if let Some(advice) = &advice {
        notify::send(app, name, format!("GitHub Actions is failing and Adams couldn't fix it.\n{advice}"), true);
    }
    app.state::<AppState>().update_findings(name, |f| {
        for p in f.pushes.iter_mut().filter(|p| p.commit == push.commit) {
            p.handled = true;
            p.accepted = advice.is_none();
            p.advice = advice.clone();
        }
    })
}

/// What became of a repair.
enum Repaired {
    Done,
    /// Try again at this time.
    Later(u64),
}

async fn run_repair(app: &AppHandle, repo: Repo, push: Push) {
    let state = app.state::<AppState>();
    let name = &repo.full_name;
    let result = repair_repo(app, &repo, &push).await;
    let retry = match result {
        Ok(Repaired::Done) => None,
        Ok(Repaired::Later(at)) => Some(at),
        // It couldn't get going, for example while offline.
        Err(e) => {
            state.set_error(Some(format!("{name}: {e}")));
            Some(now() + RETRY_SECS)
        }
    };
    let mut inner = state.lock();
    inner.jobs.remove(name);
    // What is installed may be different now.
    if inner.findings.get(name).is_some_and(|f| f.pushes.first().is_some_and(|p| p.commit != push.commit))
        && !inner.scan_queue.contains(name)
    {
        inner.scan_queue.push_back(name.clone());
    }
    match retry {
        Some(at) => inner.job_retry.insert(name.clone(), at),
        None => inner.job_retry.remove(name),
    };
}

/// Has Claude Code fix what a push broke, or else undoes it. See `repair::plan`.
async fn repair_repo(app: &AppHandle, repo: &Repo, push: &Push) -> Result<Repaired> {
    let state = app.state::<AppState>();
    let name = &repo.full_name;
    let failure = push.failure.clone().unwrap_or_default();
    let progress = |stage: &str| {
        if let Some(job) = state.lock().jobs.get_mut(name) {
            job.stage = stage.to_string();
        }
        changed(app);
    };
    let allowed = || may_push(&state.lock(), name);
    let token = Secret::GitHubToken.get().await?.ok_or(Error::NoToken)?;
    let author = state.github.author(&token).await?;
    let clone = state.sync_clone(repo).await?;
    let head = git::head(&clone, &repo.default_branch).await?;
    if head != push.commit {
        // Someone else pushed since, and may have fixed it.
        match state.github.ci(name, &head, &token).await? {
            (Ci::Passed, _) => {
                finish_failure(app, name, push, None)?;
                return Ok(Repaired::Done);
            }
            (Ci::Pending, runs) if runs > 0 => return Ok(Repaired::Later(now() + 2 * 60)),
            _ => {}
        }
    }
    let was_failing = push.kind == PushKind::Update && state.github.failed_before(name, &push.commit, &token).await?;
    if was_failing {
        // The same failure as before, which the user said to carry on with.
        let before = state.lock().findings.get(name).and_then(|f| f.pushes.get(1).cloned());
        if before.is_some_and(|p| p.ci == Ci::Failed && p.accepted && p.advice.is_some()) {
            finish_failure(app, name, push, None)?;
            return Ok(Repaired::Done);
        }
    }
    let plan = repair::plan(push, was_failing);
    let job = Job {
        clone: &clone,
        tree: state.tree_dir(name, "repair")?,
        cache: git::clone_path(&state.cache_dir, name)?,
        branch: &repo.default_branch,
        author,
        progress: &progress,
        fixer: None,
    };
    let mut advice = repair::generic_advice(&failure, "it fails without Adams' changes too");
    if plan.ask_claude {
        let known = state.lock().findings.get(name).and_then(|f| f.baseline.clone()).map(|b| b.phpstan).unwrap_or_default();
        let context = format!("The last commit, made by Adams, updated {}.", push.title);
        match repair::attempt(&job, &failure, &context, &known, &tools::claude().await).await {
            Ok(Attempt::Fixed { commit, base, summary }) => {
                if !allowed() {
                    return Ok(Repaired::Done); // Carries on once it is allowed again.
                }
                progress("Pushing the fix");
                match push_commit(&state, repo, &commit, &base, &token).await {
                    Ok(true) => {
                        record_push(&state, name, push.repaired(summary, commit, &plan))?;
                        finish_failure(app, name, push, None)?;
                        return Ok(Repaired::Done);
                    }
                    Ok(false) => return Ok(Repaired::Later(now())), // Main moved on.
                    // GitHub refuses changes to workflows without permission, say.
                    Err(e) => advice = repair::generic_advice(&failure, &e.to_string()),
                }
            }
            Ok(Attempt::Cannot { advice: a }) => advice = a,
            Err(e) => advice = repair::generic_advice(&failure, &e.to_string()),
        }
    }
    if !plan.undo.is_empty() {
        progress("Undoing the change");
        let message = format!("Undo \"{}\"\n\nGitHub Actions failed after it: {}", push.title, failure.summary);
        // Again if main moves meanwhile.
        for _ in 0..3 {
            state.sync_clone(repo).await?;
            let (commit, base) = match repair::make_undo(&job, &plan.undo, &message).await {
                Ok(made) => made,
                Err(e) => {
                    advice = format!("{advice} Adams couldn't undo {} either: {e}", push.title);
                    break;
                }
            };
            if !allowed() {
                return Ok(Repaired::Done);
            }
            let pushed = match push_commit(&state, repo, &commit, &base, &token).await {
                Ok(pushed) => pushed,
                // Not worth another round of Claude Code; the user has to know.
                Err(e) => {
                    advice = format!("{advice} Adams couldn't undo {} either: {e}", push.title);
                    break;
                }
            };
            if pushed {
                record_push(&state, name, push.undone(commit))?;
                state.update_findings(name, |f| f.remember_undone(push, &failure))?;
                notify::send(app, name, format!(":leftwards_arrow_with_hook: Undid {}, because GitHub Actions failed after it", push.title), false);
                // If it still fails now, that is reported for the undo.
                finish_failure(app, name, push, None)?;
                return Ok(Repaired::Done);
            }
        }
    }
    finish_failure(app, name, push, Some(advice))?;
    Ok(Repaired::Done)
}

fn record_push(state: &AppState, name: &str, push: Push) -> Result<()> {
    state.update_findings(name, |f| {
        f.head = Some(push.commit.clone());
        // Code may have changed, so main is checked again before the next update.
        f.baseline = None;
        f.pushes.insert(0, push);
        f.pushes.truncate(KEEP_PUSHES);
    })
}

pub fn accept_failure(app: &AppHandle, repo: &str) -> Result<()> {
    app.state::<AppState>().update_findings(repo, |f| f.pushes.iter_mut().for_each(|p| p.accepted = true))?;
    start_work(app);
    Ok(())
}

fn unpaused_repos(state: &AppState) -> Vec<Repo> {
    let repos = state.active_repos();
    let inner = state.lock();
    repos.into_iter().filter(|r| !inner.settings.repos[&r.full_name].paused).collect()
}

/// The most recent time the nightly scan was due. Comparing against it, rather
/// than waiting for the hour, means a scan missed during sleep runs on wake.
fn last_nightly<Tz: TimeZone>(now: DateTime<Tz>, hour: u32) -> u64 {
    let time = NaiveTime::from_hms_opt(hour.min(23), 0, 0).unwrap_or_default();
    (0..3)
        .filter_map(|back| now.date_naive().checked_sub_days(Days::new(back)))
        // `None` when the clocks go forward over this time; the day before is close enough.
        .filter_map(|day| now.timezone().from_local_datetime(&day.and_time(time)).earliest())
        .find(|due| *due <= now)
        .map_or(0, |due| due.timestamp().max(0) as u64)
}

/// Checks Dependabot alerts. `full` ignores the saved tags and reads everything.
async fn poll(app: &AppHandle, repos: &[Repo], full: bool) -> Result<()> {
    let state = app.state::<AppState>();
    // Set first, so a failure waits for the next interval instead of repeating every tick.
    state.lock().polled_at = Some(now());
    let token = Secret::GitHubToken.get().await?.ok_or(Error::NoToken)?;
    for repo in repos {
        let name = &repo.full_name;
        let etag = {
            let inner = state.lock();
            inner.findings.get(name).filter(|_| !full).and_then(|f| f.alerts_etag.clone())
        };
        match state.github.alerts(name, etag.as_deref(), &token).await {
            Ok(None) => {}
            Ok(Some(alerts)) => state.update_findings(name, |f| {
                f.alerts = alerts.found;
                f.alerts_etag = alerts.etag;
                f.alerts_error = None;
            })?,
            // Alerts are turned off for this repo, or the token can't read them.
            Err(Error::NoAccess(why)) => state.update_findings(name, |f| {
                f.alerts.clear();
                f.alerts_etag = None;
                f.alerts_error = Some(format!("Dependabot alerts: {why}"));
            })?,
            Err(e) => return Err(e),
        }
        dismiss_unfixable(&state, name, &token).await?;
        check_main(app, repo, &token).await?;
    }
    changed(app);
    Ok(())
}

/// Dismisses the Dependabot alerts of updates Adams has given up on, so they
/// don't stay open on GitHub either.
async fn dismiss_unfixable(state: &AppState, name: &str, token: &str) -> Result<()> {
    let due = {
        let inner = state.lock();
        inner.settings.repos.get(name).is_some_and(|r| r.push)
            && inner.findings.get(name).is_some_and(|f| f.alerts.iter().any(|a| f.gave_up_on(&a.key())))
    };
    if !due {
        return Ok(());
    }
    // Read again for their numbers, and in case someone has changed them.
    let Some(alerts) = state.github.alerts(name, None, token).await? else { return Ok(()) };
    let unfixable = {
        let inner = state.lock();
        inner.findings.get(name).map(|f| f.to_dismiss(&alerts.found, &alerts.numbers)).unwrap_or_default()
    };
    let mut error = None;
    for (number, comment) in unfixable {
        match state.github.dismiss_alert(name, number, &comment, token).await {
            Ok(()) => {}
            Err(Error::NoAccess(why)) => {
                error = Some(format!("Dependabot alerts can't be dismissed: {why}"));
                break;
            }
            Err(e) => return Err(e),
        }
    }
    state.update_findings(name, |f| {
        if error.is_none() {
            let keys: Vec<String> = f.alerts.iter().map(|a| a.key()).filter(|k| f.gave_up_on(k)).collect();
            f.alerts.retain(|a| !keys.contains(&a.key()));
        }
        f.alerts_error = error;
        // So the next poll reads what GitHub has now.
        f.alerts_etag = None;
    })
}

/// Looks for commits on main that Adams hasn't seen. They may cure what was
/// holding updates back, and change what is installed.
async fn check_main(app: &AppHandle, repo: &Repo, token: &str) -> Result<()> {
    let state = app.state::<AppState>();
    let name = &repo.full_name;
    let head = match state.github.head(name, &repo.default_branch, token).await {
        Ok(head) => head,
        Err(Error::NoAccess(_)) => return Ok(()), // An empty repo, or gone. The scan says so.
        Err(e) => return Err(e),
    };
    let (moved, held) = {
        let inner = state.lock();
        let Some(f) = inner.findings.get(name) else { return Ok(()) };
        let retry = inner.scan_retry.get(name).is_some_and(|t| now() < *t);
        let held = f.pushes.first().is_some_and(|p| p.ci == Ci::Failed && p.handled && !p.accepted && p.commit != head);
        (f.main_moved(&head) && !retry, held)
    };
    if held && state.github.ci(name, &head, token).await?.0 == Ci::Passed {
        state.update_findings(name, |f| {
            if let Some(p) = f.pushes.first_mut() {
                (p.accepted, p.advice) = (true, None);
            }
        })?;
    }
    if moved {
        queue(app, vec![name.clone()]);
    }
    Ok(())
}

pub async fn scan_now(app: &AppHandle, full_name: Option<String>) -> Result<()> {
    let state = app.state::<AppState>();
    let mut repos = state.active_repos();
    if let Some(name) = full_name {
        repos.retain(|r| r.full_name == name);
    }
    if repos.is_empty() {
        return Err(Error::Invalid("Tick Manage for a repo first".into()));
    }
    queue(app, repos.iter().map(|r| r.full_name.clone()).collect());
    state.set_error(None);
    poll(app, &repos, true).await
}

/// Adds repos to the scan queue, skipping any already waiting or running.
fn queue(app: &AppHandle, names: Vec<String>) {
    {
        let state = app.state::<AppState>();
        let mut inner = state.lock();
        for name in names {
            if !inner.scanning.contains(&name) && !inner.scan_queue.contains(&name) {
                inner.scan_queue.push_back(name);
            }
        }
    }
    start_work(app);
}

pub fn try_update(app: &AppHandle, repo: String, key: String) -> Result<()> {
    let state = app.state::<AppState>();
    if !state.active_repos().iter().any(|r| r.full_name == repo) {
        return Err(Error::Invalid(format!("{repo} is not managed")));
    }
    {
        let mut inner = state.lock();
        let request = (repo, key);
        if !inner.requested.contains(&request) {
            inner.requested.push_back(request);
        }
    }
    start_work(app);
    Ok(())
}

pub fn recheck_main(app: &AppHandle, repo: &str) -> Result<()> {
    app.state::<AppState>().update_findings(repo, |f| f.baseline = None)?;
    start_work(app);
    Ok(())
}

/// Takes an update off the list, for example because it looks stuck.
pub fn remove_update(app: &AppHandle, repo: &str, key: &str) -> Result<()> {
    let state = app.state::<AppState>();
    {
        let mut inner = state.lock();
        if inner.jobs.get(repo).is_some_and(|j| j.key == key) {
            return Err(Error::Invalid("Adams is working on this update now".into()));
        }
        inner.requested.retain(|(r, k)| r != repo || k != key);
    }
    state.update_findings(repo, |f| f.remove(key))?;
    changed(app);
    Ok(())
}

/// Puts back everything the user took off a repo's list.
pub fn restore_updates(app: &AppHandle, repo: &str) -> Result<()> {
    app.state::<AppState>().update_findings(repo, |f| f.removed.clear())?;
    changed(app);
    start_work(app);
    Ok(())
}

enum Work {
    Scan(String),
    Repair { repo: Repo, push: Box<Push> },
    Update { repo: Repo, finding: Box<Finding>, manual: bool },
}

/// Starts work up to the "jobs at once" limit. Everything it starts calls this again when done.
fn start_work(app: &AppHandle) {
    let state = app.state::<AppState>();
    let active = state.active_repos();
    loop {
        let work = {
            let mut inner = state.lock();
            if inner.scanning.len() + inner.jobs.len() >= inner.settings.defaults.max_jobs as usize {
                break;
            }
            let Some(work) = next_work(&mut inner, &active, now()) else { break };
            match &work {
                Work::Scan(name) => {
                    inner.scanning.insert(name.clone());
                }
                Work::Repair { repo, .. } => {
                    let job = RunningJob { key: String::new(), stage: "Fixing GitHub Actions".into() };
                    inner.jobs.insert(repo.full_name.clone(), job);
                }
                Work::Update { repo, finding, .. } => {
                    let job = RunningJob { key: finding.key(), stage: "Starting".into() };
                    inner.jobs.insert(repo.full_name.clone(), job);
                }
            }
            work
        };
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            match work {
                Work::Scan(name) => run_scan(&app, name).await,
                Work::Repair { repo, push } => run_repair(&app, repo, *push).await,
                Work::Update { repo, finding, manual } => run_update(&app, repo, *finding, manual).await,
            }
            start_work(&app);
        });
    }
    changed(app);
}

/// Picks what to do next: repairs of what Adams pushed, then updates the user
/// asked for, then scans, then the worst vulnerability, then other updates. Each repo does one thing at a time.
fn next_work(inner: &mut Inner, active: &[Repo], now: u64) -> Option<Work> {
    let busy = |inner: &Inner, name: &str| inner.scanning.contains(name) || inner.jobs.contains_key(name);

    for repo in active {
        let name = &repo.full_name;
        let waiting = busy(inner, name) || !may_push(inner, name) || inner.job_retry.get(name).is_some_and(|t| now < *t);
        let last = inner.findings.get(name).and_then(|f| f.pushes.first()).filter(|_| !waiting);
        if let Some(push) = last.filter(|p| p.ci == Ci::Failed && p.reran && p.failure.is_some() && !p.handled) {
            return Some(Work::Repair { repo: repo.clone(), push: Box::new(push.clone()) });
        }
    }
    // One push at a time, so a failure on GitHub always belongs to one update.
    let ci_running = |inner: &Inner, name: &str| inner.findings.get(name).is_some_and(RepoFindings::ci_running);
    while let Some(at) = inner.requested.iter().position(|(name, _)| !busy(inner, name) && !ci_running(inner, name)) {
        let (name, key) = inner.requested.remove(at)?;
        let finding = inner.findings.get(&name).and_then(|f| f.findings().into_iter().find(|f| f.key() == key));
        let repo = active.iter().find(|r| r.full_name == name);
        // It may have been fixed or unmanaged since it was asked for.
        if let (Some(finding), Some(repo)) = (finding.filter(|f| f.target.is_some()), repo) {
            return Some(Work::Update { repo: repo.clone(), finding: finding.into(), manual: true });
        }
    }
    if let Some(at) = inner.scan_queue.iter().position(|name| !busy(inner, name)) {
        return inner.scan_queue.remove(at).map(Work::Scan);
    }
    if inner.settings.paused {
        return None;
    }
    let mut best: Option<(&Repo, Finding)> = None;
    for repo in active {
        let name = &repo.full_name;
        let waiting = busy(inner, name)
            || inner.settings.repos.get(name).is_none_or(|r| r.paused)
            || inner.job_retry.get(name).is_some_and(|t| now < *t);
        let push = inner.settings.repos.get(name).is_some_and(|r| r.push);
        let ready = |f: &&RepoFindings| !waiting && f.main_failure().is_none() && !f.waits_for_ci();
        let Some(results) = inner.findings.get(name).filter(ready) else {
            continue;
        };
        // Sorted worst first, so the first one due is this repo's best.
        if let Some(f) = results.findings().into_iter().find(|f| results.is_due(f, now, push))
            && best.as_ref().is_none_or(|(_, b)| f.severity > b.severity)
        {
            best = Some((repo, f));
        }
    }
    best.map(|(repo, finding)| Work::Update { repo: repo.clone(), finding: finding.into(), manual: false })
}

async fn run_scan(app: &AppHandle, name: String) {
    let result = scan_repo(app, &name).await;
    let state = app.state::<AppState>();
    let retry = result.is_err().then(|| now() + RETRY_SECS);
    let saved = state.update_findings(&name, |f| match result {
        Ok((report, head)) => f.apply_scan(report, head),
        // Keep the last results; the scan never got going.
        Err(e) => f.scan_errors = vec![format!("Scan failed: {e}")],
    });
    if let Err(e) = saved {
        state.set_error(Some(e.to_string()));
    }
    let mut inner = state.lock();
    inner.scanning.remove(&name);
    match retry {
        Some(at) => inner.scan_retry.insert(name, at),
        None => inner.scan_retry.remove(&name),
    };
}

/// What to tell the user about an update that failed. Nothing if it was an
/// ordinary one that Adams has taken off the list: there is nothing to do.
fn failed_text(finding: &Finding, target: &str, stage: &str, message: &str, fixer: bool) -> Option<String> {
    let dropped = match (fixer && is_about_the_update(stage), finding.severity) {
        (true, None) => return None,
        (false, _) => "",
        (true, Some(_)) => " Adams takes it off the list and dismisses its alerts on GitHub. The version you have still has the security problem.",
    };
    Some(format!(":x: Can't update {} to {target}. {stage}: {message}{dropped}", finding.package))
}

async fn run_update(app: &AppHandle, repo: Repo, finding: Finding, manual: bool) {
    let state = app.state::<AppState>();
    let name = &repo.full_name;
    // Claude Code only works on updates that will be pushed.
    let fixer = state.lock().settings.repos.get(name).is_some_and(|r| r.push);
    let result = update_repo(app, &repo, &finding, manual, fixer).await;
    let (outcome, retry) = match result {
        Ok(outcome) => (outcome, None),
        // It never got going, for example while offline, so it isn't the update's fault.
        Err(e) => {
            state.set_error(Some(format!("{name}: {e}")));
            (None, Some(now() + RETRY_SECS))
        }
    };
    let pushed = matches!(outcome, Some(Outcome::Pushed { .. }));
    let gone = matches!(&outcome, Some(Outcome::Held { reason, .. }) if reason == pipeline::GONE);
    if let (Some(outcome), Some(target)) = (outcome, finding.target.clone()) {
        let push = state.lock().settings.repos.get(name).is_some_and(|r| r.push);
        match &outcome {
            Outcome::Held { reason, .. } if reason.starts_with(pipeline::FIXER_DOWN) => {
                let before = state.lock().findings.get(name).and_then(|f| f.jobs.get(&finding.key()).cloned());
                let told = |r: JobRecord| matches!(&r.outcome, Outcome::Held { reason, .. } if reason.starts_with(pipeline::FIXER_DOWN));
                if !before.is_some_and(told) {
                    notify::send(app, name, format!("{} {target}: {reason}. Adams tries again by itself.", finding.package), true);
                }
            }
            Outcome::Failed { stage, message, .. } if push => {
                if let Some(text) = failed_text(&finding, &target, stage, message, fixer) {
                    notify::send(app, name, text, true);
                }
            }
            _ => {}
        }
        let record = JobRecord { target, outcome, finished_at: now(), checks: pipeline::CHECKS, fixer };
        if let Err(e) = state.update_findings(name, |f| f.finish(finding.key(), record)) {
            state.set_error(Some(e.to_string()));
        }
    }
    let mut inner = state.lock();
    inner.jobs.remove(name);
    // Its lock file is different now, so the other findings may be too.
    if (pushed || gone) && !inner.scan_queue.contains(name) {
        inner.scan_queue.push_back(name.clone());
    }
    match retry {
        Some(at) => inner.job_retry.insert(name.clone(), at),
        None => inner.job_retry.remove(name),
    };
}

/// Returns `None` if main fails its own checks, which says nothing about the update.
async fn update_repo(app: &AppHandle, repo: &Repo, finding: &Finding, manual: bool, fixer: bool) -> Result<Option<Outcome>> {
    let state = app.state::<AppState>();
    let name = &repo.full_name;
    let Some(target) = &finding.target else { return Ok(None) };
    let progress = |stage: &str| {
        if let Some(job) = state.lock().jobs.get_mut(name) {
            job.stage = stage.to_string();
        }
        changed(app);
    };
    // An older version than the latest was chosen because it is out of its cooldown.
    let is_settled = finding.latest.as_ref().is_some_and(|l| l != target);
    if finding.severity.is_none() && !manual && !is_settled {
        progress("Checking the release date");
        let days = state.lock().settings.defaults.cooldown_days;
        // The repo's own npm settings aren't needed to look up a date.
        let held = match release::date(&state.github.http, state.data_dir(), finding, target).await {
            Ok(date) => pipeline::cooldown_until(&date, days, Utc::now())?
                .map(|until| Outcome::Held { reason: pipeline::COOLDOWN.into(), until: Some(until) }),
            Err(_) => Some(Outcome::Held { reason: pipeline::NO_DATE.into(), until: Some(now() + 24 * 3600) }),
        };
        if let Some(Outcome::Held { reason, until: Some(until) }) = &held
            && reason == pipeline::COOLDOWN
            // Without a list, for a private package say, it just waits.
            && let Ok(Some(version)) = release::settled(&state.github.http, state.data_dir(), finding, target, days).await
        {
            let settled = Settled { latest: target.clone(), version, until: *until };
            state.update_findings(name, |f| drop(f.settled.insert(finding.key(), settled)))?;
            // Its turn comes next, with that version.
            return Ok(None);
        }
        if held.is_some() {
            return Ok(held);
        }
    }

    let token = Secret::GitHubToken.get().await?.ok_or(Error::NoToken)?;
    let author = state.github.author(&token).await?;
    let family: Vec<Finding> = {
        let inner = state.lock();
        let all = inner.findings.get(name).map(|f| f.findings()).unwrap_or_default();
        let same = |f: &Finding| f.ecosystem == finding.ecosystem && f.dir == finding.dir && f.package != finding.package;
        all.into_iter().filter(|f| same(f) && !f.major && patch::family(f) == patch::family(finding)).collect()
    };
    let claude = if fixer { Some(tools::claude().await) } else { None };
    // Again if main moves meanwhile, up to twice.
    for _ in 0..3 {
        progress("Fetching");
        let clone = state.sync_clone(repo).await?;
        let job = Job {
            clone: &clone,
            tree: state.tree_dir(name, "job")?,
            cache: git::clone_path(&state.cache_dir, name)?,
            branch: &repo.default_branch,
            author: author.clone(),
            progress: &progress,
            fixer: claude.as_deref(),
        };
        let head = git::head(&clone, &repo.default_branch).await?;
        let known = state.lock().findings.get(name).and_then(|f| f.baseline.clone());
        let baseline = match known.filter(|b| b.is_for(&head)) {
            Some(baseline) => baseline,
            None => {
                let new = job.baseline().await?;
                let why = new.failure.as_ref().map(|(why, _)| why.clone());
                let told = state.lock().findings.get(name).and_then(|f| f.main_told.clone());
                if let Some(why) = why.as_ref().filter(|w| told.as_ref() != Some(w)) {
                    notify::send(app, name, format!("No updates: {} itself fails. {why}", repo.default_branch), true);
                }
                state.update_findings(name, |f| f.main_told = why)?;
                new
            }
        };
        let ok = baseline.failure.is_none();
        state.update_findings(name, |f| {
            f.head = Some(head);
            f.baseline = Some(baseline.clone());
        })?;
        if !ok {
            return Ok(None);
        }
        let ready = match job.update(finding, target, manual, &baseline, &family).await? {
            Ok(ready) => ready,
            Err(outcome) => return Ok(Some(outcome)),
        };
        // Looked up now, since the user may have changed it during the job.
        let (push, paused) = {
            let inner = state.lock();
            let repo = inner.settings.repos.get(name).cloned().unwrap_or_default();
            (repo.enabled && repo.push, inner.settings.paused || repo.paused)
        };
        if !push || (paused && !manual) {
            return Ok(Some(Outcome::Passed { versions: ready.versions, diff: ready.diff }));
        }
        if ready.report_only {
            return Ok(Some(Outcome::Held { reason: pipeline::REPORT_ONLY.into(), until: None }));
        }
        progress("Pushing");
        if let Some(outcome) = push_update(&state, repo, finding, ready, &token).await? {
            return Ok(Some(outcome));
        }
    }
    let message = format!("{} kept changing while this was being tested", repo.default_branch);
    Ok(Some(Outcome::Failed { stage: "Push".into(), message, log: String::new() }))
}

/// Pushes a commit made on `base`, never forced. Returns false if main has
/// moved since, so the commit has to be made again.
async fn push_commit(state: &AppState, repo: &Repo, commit: &str, base: &str, token: &str) -> Result<bool> {
    let (name, branch) = (&repo.full_name, &repo.default_branch);
    let clone = state.sync_clone(repo).await?;
    if git::head(&clone, branch).await? != base {
        return Ok(false);
    }
    match git::push(&clone, &git::remote_url(name), commit, branch, Some(token)).await {
        Ok(pushed) => {
            // If this fails, the next fetch does it. The push itself counts.
            let synced = state.sync_clone(repo).await;
            if pushed { Ok(true) } else { synced.map(|_| false) }
        }
        // If the connection dropped, it may have got there all the same.
        Err(e) => {
            state.sync_clone(repo).await?;
            let pushed = git::head(&clone, branch).await? == commit;
            if pushed { Ok(true) } else { Err(e) }
        }
    }
}

/// Pushes a tested update. Returns `None` if main has moved, so it must be redone.
async fn push_update(
    state: &AppState,
    repo: &Repo,
    finding: &Finding,
    ready: Ready,
    token: &str,
) -> Result<Option<Outcome>> {
    let name = &repo.full_name;
    match push_commit(state, repo, &ready.commit, &ready.base, token).await {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => return Ok(Some(pipeline::failed("Push", e))),
    }
    let Ready { commit, versions, diff, phpstan, fixed, .. } = ready;
    let title = format!("{} {}", finding.package, versions.join(", "));
    let push = Push { key: Some(finding.key()), target: finding.target.clone(), ..Push::new(PushKind::Update, title, commit.clone()) };
    record_push(state, name, push)?;
    state.update_findings(name, |f| {
        // This commit has just passed every check, so main needn't be checked again.
        f.baseline = Some(Baseline::new(commit.clone(), Ok(phpstan)));
    })?;
    Ok(Some(Outcome::Pushed { commit, versions, diff, fixed }))
}

async fn scan_repo(app: &AppHandle, name: &str) -> Result<(scan::Report, String)> {
    let state = app.state::<AppState>();
    let repo = state.repo(name)?;
    let tree = state.tree_dir(name, "scan")?;
    let clone = state.sync_clone(&repo).await?;
    let head = git::add_worktree(&clone, &tree, &repo.default_branch).await?;
    let report = scan::scan(&tree).await;
    git::remove_worktree(&clone, &tree).await?;
    Ok((report?, head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        findings::{Advisory, Ecosystem, Found, Severity},
        settings::RepoSettings,
    };
    use chrono::FixedOffset;

    fn found(package: &str, severity: Option<Severity>) -> Found {
        Found {
            source: "t".into(),
            ecosystem: Ecosystem::Npm,
            dir: String::new(),
            package: package.into(),
            current: vec!["1.0.0".into()],
            latest: severity.is_none().then(|| "1.1.0".into()),
            released: None,
            advisory: severity.map(|severity| Advisory {
                id: "GHSA-1".into(),
                title: String::new(),
                severity,
                url: None,
                fixed: Some("1.0.1".into()),
            }),
        }
    }

    fn setup() -> (Inner, Vec<Repo>) {
        let mut inner = Inner::default();
        let mut repos = Vec::new();
        for (name, scan) in [
            ("me/a", vec![found("old", None), found("bad", Some(Severity::Low))]),
            ("me/b", vec![found("worse", Some(Severity::Critical))]),
        ] {
            inner.settings.repos.insert(name.into(), RepoSettings { enabled: true, ..Default::default() });
            inner.findings.insert(name.into(), RepoFindings { scan, ..Default::default() });
            let json = format!(r#"{{"full_name":"{name}","default_branch":"main","private":true,"archived":false}}"#);
            repos.push(serde_json::from_str(&json).unwrap());
        }
        (inner, repos)
    }

    fn next(inner: &mut Inner, repos: &[Repo]) -> Option<String> {
        Some(match next_work(inner, repos, 100)? {
            Work::Scan(name) => format!("scan {name}"),
            Work::Repair { repo, .. } => format!("repair {}", repo.full_name),
            Work::Update { repo, finding, manual } => {
                let job = RunningJob { key: finding.key(), stage: String::new() };
                inner.jobs.insert(repo.full_name.clone(), job);
                format!("{} {}{}", repo.full_name, finding.package, if manual { " manual" } else { "" })
            }
        })
    }

    #[test]
    fn worst_first_and_one_job_per_repo() {
        let (mut inner, repos) = setup();
        assert_eq!(next(&mut inner, &repos).as_deref(), Some("me/b worse"));
        assert_eq!(next(&mut inner, &repos).as_deref(), Some("me/a bad"));
        assert_eq!(next(&mut inner, &repos), None);
    }

    #[test]
    fn finished_updates_wait_for_a_new_version() {
        let (mut inner, repos) = setup();
        let record = |target: &str, until| JobRecord {
            target: target.into(),
            outcome: Outcome::Held { reason: String::new(), until },
            finished_at: 0,
            checks: pipeline::CHECKS,
            fixer: true,
        };
        let jobs = &mut inner.findings.get_mut("me/b").unwrap().jobs;
        jobs.insert("npm::worse".into(), record("1.0.1", None));
        assert_eq!(next(&mut inner, &repos).as_deref(), Some("me/a bad"));
        inner.jobs.clear();
        for (target, until, due) in [("1.0.0", None, true), ("1.0.1", Some(101), false), ("1.0.1", Some(100), true)] {
            let results = inner.findings.get_mut("me/b").unwrap();
            results.jobs.insert("npm::worse".into(), record(target, until));
            assert_eq!(results.is_due(&results.findings()[0], 100, false), due, "{target} {until:?}");
        }
    }

    #[test]
    fn pushing_picks_up_dry_runs_and_waits_for_actions() {
        let (mut inner, repos) = setup();
        let results = inner.findings.get_mut("me/b").unwrap();
        let outcome = Outcome::Passed { versions: vec![], diff: String::new() };
        results.jobs.insert("npm::worse".into(), JobRecord { target: "1.0.1".into(), outcome, finished_at: 0, checks: 0, fixer: false });
        assert!(!results.is_due(&results.findings()[0], 100, false));
        inner.settings.repos.get_mut("me/b").unwrap().push = true;
        assert_eq!(next(&mut inner, &repos).as_deref(), Some("me/b worse"));

        for (ci, accepted, go) in
            [(Ci::Pending, false, false), (Ci::Failed, false, false), (Ci::Failed, true, true), (Ci::Passed, false, true)]
        {
            inner.jobs.clear();
            let push = Push { ci, accepted, ..Push::new(PushKind::Update, String::new(), "c".into()) };
            inner.findings.get_mut("me/b").unwrap().pushes = vec![push];
            let expected = if go { "me/b worse" } else { "me/a bad" };
            assert_eq!(next(&mut inner, &repos).as_deref(), Some(expected), "{ci:?} {accepted}");
        }
    }

    #[test]
    fn pause_and_a_failing_main_stop_all_but_requests() {
        let (mut inner, repos) = setup();
        let b = inner.findings.get_mut("me/b").unwrap();
        b.head = Some("abc".into());
        b.baseline = Some(Baseline::new("abc".into(), Err(("tests".into(), String::new()))));
        assert_eq!(next(&mut inner, &repos).as_deref(), Some("me/a bad"));
        inner.jobs.clear();

        inner.settings.paused = true;
        assert_eq!(next(&mut inner, &repos), None);
        inner.requested.push_back(("me/b".into(), "npm::gone".into()));
        inner.requested.push_back(("me/a".into(), "npm::old".into()));
        inner.scan_queue.push_back("me/b".into());
        assert_eq!(next(&mut inner, &repos).as_deref(), Some("me/a old manual"));
        assert_eq!(next(&mut inner, &repos).as_deref(), Some("scan me/b"));
    }

    fn failed_push() -> Push {
        Push { ci: Ci::Failed, reran: true, failure: Some(CiFailure::default()), ..Push::new(PushKind::Update, "worse 1.0.1".into(), "c".into()) }
    }

    #[test]
    fn repairs_only_where_adams_may_push() {
        let (mut inner, repos) = setup();
        inner.findings.get_mut("me/b").unwrap().pushes = vec![failed_push()];
        let mut check = |change: &dyn Fn(&mut Inner), expected: bool| {
            inner.jobs.clear();
            inner.settings.paused = false;
            inner.settings.repos.insert("me/b".into(), RepoSettings { enabled: true, push: true, ..Default::default() });
            change(&mut inner);
            let active: Vec<Repo> = repos.iter().filter(|r| inner.settings.repos[&r.full_name].enabled).cloned().collect();
            assert_eq!(next(&mut inner, &active).as_deref() == Some("repair me/b"), expected);
        };
        check(&|_| {}, true);
        check(&|i| i.settings.paused = true, false);
        check(&|i| i.settings.repos.get_mut("me/b").unwrap().paused = true, false);
        check(&|i| i.settings.repos.get_mut("me/b").unwrap().push = false, false);
        check(&|i| i.settings.repos.get_mut("me/b").unwrap().enabled = false, false);
        check(&|i| i.findings.get_mut("me/b").unwrap().pushes[0].handled = true, false);
    }

    #[test]
    fn an_undone_update_is_not_pushed_again() {
        let mut f = RepoFindings::default();
        let report = |found| scan::Report { found, ..Default::default() };
        f.apply_scan(report(vec![found("bad", None)]), "one".into());
        let finding = f.findings().remove(0);
        let mut push = failed_push();
        (push.key, push.target) = (Some(finding.key()), finding.target.clone());
        // The scan after the push no longer lists the package, and forgets it.
        f.apply_scan(report(vec![]), "two".into());
        f.remember_undone(&push, &CiFailure { summary: "CI: test".into(), ..Default::default() });
        f.apply_scan(report(vec![found("bad", None)]), "three".into());
        assert!(!f.is_due(&finding, 100, true));
        let newer = Finding { target: Some("1.2.0".into()), ..finding };
        assert!(f.is_due(&newer, 100, true), "a newer version gets its own chance");
    }

    #[test]
    fn a_failure_is_tried_again_once_claude_may_fix_it() {
        let mut f = RepoFindings::default();
        f.apply_scan(scan::Report { found: vec![found("bad", None)], ..Default::default() }, "one".into());
        let finding = f.findings().remove(0);
        let outcome = Outcome::Failed { stage: "Test and build".into(), message: String::new(), log: String::new() };
        let record = |fixer| JobRecord { target: "1.1.0".into(), outcome: outcome.clone(), finished_at: 0, checks: pipeline::CHECKS, fixer };
        f.jobs.insert(finding.key(), record(false));
        assert!(f.is_due(&finding, 100, true) && !f.is_due(&finding, 100, false));
        f.jobs.insert(finding.key(), record(true));
        assert!(!f.is_due(&finding, 100, true));
    }

    #[test]
    fn an_ordinary_update_that_cannot_be_fixed_leaves_the_list() {
        let scan_of = |latest: &str, severity| {
            let mut item = found("bad", severity);
            if severity.is_none() {
                item.latest = Some(latest.into());
            }
            scan::Report { found: vec![item], ..Default::default() }
        };
        let after_failing = |target: &str, stage: &str, fixer| {
            let mut f = RepoFindings::default();
            f.apply_scan(scan_of(target, None), "one".into());
            let key = f.findings()[0].key();
            let outcome = Outcome::Failed { stage: stage.into(), message: "no".into(), log: String::new() };
            f.jobs.insert(key, JobRecord { target: target.into(), outcome, finished_at: 100, checks: pipeline::CHECKS, fixer });
            f
        };
        let listed = |f: &mut RepoFindings, latest: &str, severity| {
            f.apply_scan(scan_of(latest, severity), "two".into());
            !f.findings().is_empty()
        };
        let mut f = after_failing("7.1.2", "Test and build", true);
        assert!(f.findings().is_empty());
        assert_eq!(summary_text(&["a/b".to_string()], &BTreeMap::from([("a/b".to_string(), f.clone())]), 50), None);
        assert!(!listed(&mut f, "7.1.2", None), "a scan doesn't bring it back");
        assert!(!listed(&mut f, "7.2.0", None), "nor does another release of that major version");
        assert!(listed(&mut f, "8.0.0", None));
        assert!(listed(&mut f, "7.1.2", Some(Severity::High)), "a security problem does");
        // A small update may well work in its next release.
        let mut f = after_failing("1.1.0", "Test and build", true);
        assert!(!listed(&mut f, "1.1.0", None) && listed(&mut f, "1.1.1", None));
        // Nobody has tried to fix these, or it wasn't the update's fault.
        assert!(!after_failing("7.1.2", "Test and build", false).findings().is_empty());
        assert!(!after_failing("7.1.2", "Audit", true).findings().is_empty());
    }

    #[test]
    fn only_alerts_of_unfixable_updates_are_dismissed() {
        let alert = |package: &str| found(package, Some(Severity::High));
        let mut f = RepoFindings { alerts: vec![alert("bad"), alert("fine")], ..Default::default() };
        let numbers = [7, 8];
        assert!(f.to_dismiss(&f.alerts, &numbers).is_empty(), "nothing was tried yet");
        let record = |stage: &str, fixer| JobRecord {
            target: "1.0.1".into(),
            outcome: Outcome::Failed { stage: stage.into(), message: "no".into(), log: String::new() },
            finished_at: 0,
            checks: pipeline::CHECKS,
            fixer,
        };
        let key = f.alerts[0].key();
        for (stage, fixer) in [("Test and build", false), ("Audit", true)] {
            f.jobs.insert(key.clone(), record(stage, fixer));
            assert!(f.to_dismiss(&f.alerts, &numbers).is_empty(), "{stage}");
            assert_eq!(f.findings().len(), 2);
        }
        f.jobs.insert(key.clone(), record("Test and build", true));
        let dismissed = f.to_dismiss(&f.alerts, &numbers);
        assert_eq!(dismissed.iter().map(|d| d.0).collect::<Vec<_>>(), [7]);
        assert!(dismissed[0].1.contains("1.0.1") && dismissed[0].1.chars().count() <= 280);
        assert_eq!(f.findings().len(), 1);
        // A new fixed version gets its own chance.
        f.alerts[0].advisory.as_mut().unwrap().fixed = Some("1.0.2".into());
        assert!(f.to_dismiss(&f.alerts, &numbers).is_empty());
        assert_eq!(f.findings().len(), 2);
    }

    #[test]
    fn a_scan_gives_a_failing_main_another_chance() {
        let mut f = RepoFindings { head: Some("one".into()), ..Default::default() };
        f.baseline = Some(Baseline::new("one".into(), Err(("offline".into(), String::new()))));
        assert!(f.main_failure().is_some());
        f.apply_scan(scan::Report::default(), "one".into());
        assert!(f.main_failure().is_none());
        assert!(!f.main_moved("one") && f.main_moved("two"));
    }

    #[test]
    fn folders_catch_up_even_while_their_repo_is_busy() {
        let (mut inner, repos) = setup();
        inner.jobs.insert("me/a".into(), RunningJob { key: "npm::bad".into(), stage: String::new() });
        let names = |inner: &Inner| folders_due(inner, &repos).into_iter().map(|r| r.full_name).collect::<Vec<_>>();
        assert_eq!(names(&inner), ["me/a", "me/b"]);
        inner.settings.repos.get_mut("me/b").unwrap().paused = true;
        assert_eq!(names(&inner), ["me/a"]);
        inner.settings.paused = true;
        assert!(names(&inner).is_empty());
    }

    #[test]
    fn summary_reports_scans_that_failed() {
        let f = RepoFindings { scan_errors: vec!["npm audit: offline".into()], ..Default::default() };
        let text = summary_text(&["a/b".to_string()], &BTreeMap::from([("a/b".to_string(), f)]), 50).unwrap();
        assert!(text.contains("need you") && text.contains("npm audit: offline"), "{text}");
    }

    #[test]
    fn summary_is_only_sent_when_something_is_wrong() {
        let names = vec!["a/b".to_string()];
        let mut f = RepoFindings::default();
        f.pushes.push(Push { at: 100, ci: Ci::Passed, ..Push::new(PushKind::Update, "guzzle 7.9".into(), "c".into()) });
        let text = |f: &RepoFindings| summary_text(&names, &BTreeMap::from([("a/b".to_string(), f.clone())]), 50);
        assert_eq!(text(&f), None);
        f.pushes[0].advice = Some("1. Add the <KEY> secret".into());
        let text = text(&f).unwrap();
        assert!(text.contains("need you") && text.contains("&lt;KEY&gt;"), "{text}");
        assert!(!text.contains("Pushed"), "{text}");
    }

    #[test]
    fn only_failed_github_actions_are_reported_and_only_once() {
        let mut push = Push::new(PushKind::Update, "guzzle 7.9".into(), "c".into());
        assert_eq!(ci_text(&push, Ci::Passed), None);
        assert_eq!(ci_text(&push, Ci::Unknown), None);
        assert!(ci_text(&push, Ci::Failed).unwrap().contains("failed after updating guzzle 7.9"));
        // What Adams does about it is reported after this.
        push.reran = true;
        assert_eq!(ci_text(&push, Ci::Failed), None);
    }

    #[test]
    fn an_ordinary_update_taken_off_the_list_is_not_reported() {
        let text = |severity, stage, fixer| {
            let mut f = RepoFindings::default();
            let mut item = found("bad", severity);
            if severity.is_none() {
                item.latest = Some("1.1.0".into());
            }
            f.apply_scan(scan::Report { found: vec![item], ..Default::default() }, "one".into());
            failed_text(&f.findings()[0], "1.1.0", stage, "no", fixer)
        };
        assert_eq!(text(None, "Test and build", true), None);
        // The security problem is still there.
        assert!(text(Some(Severity::High), "Test and build", true).unwrap().contains("still has the security problem"));
        // These stay on the list.
        assert!(text(None, "Audit", true).is_some());
        assert!(text(None, "Test and build", false).is_some());
    }

    #[test]
    fn work_in_progress_in_a_checkout_is_not_an_error() {
        let error = |c| in_the_way(&c, "~/Herd/a", "main").map(|p| p.error);
        assert_eq!(error(CatchUp::Current), None);
        assert_eq!(error(CatchUp::Updated(vec![])), None);
        assert_eq!(error(CatchUp::Changes), Some(false));
        assert_eq!(error(CatchUp::Branch("feature".into())), Some(false));
        assert_eq!(error(CatchUp::Ahead), Some(true));
    }

    #[test]
    fn says_why_updates_are_in_line() {
        let (mut inner, _) = setup();
        inner.settings.defaults.max_jobs = 1;
        assert_eq!(crate::state::waiting_reason(&inner, "me/b"), "Starting in under a minute.");
        inner.jobs.insert("me/a".into(), RunningJob { key: "npm::left-pad".into(), stage: "Testing".into() });
        assert!(crate::state::waiting_reason(&inner, "me/a").contains("left-pad, which Adams is updating now"));
        assert!(crate::state::waiting_reason(&inner, "me/b").contains("busy with me/a"));
        inner.settings.paused = true;
        assert_eq!(crate::state::waiting_reason(&inner, "me/b"), "Pause all is on.");
    }

    #[test]
    fn nightly_time_is_the_last_one_passed() {
        let zone = FixedOffset::west_opt(5 * 3600).unwrap();
        let at = |d, h, m| zone.with_ymd_and_hms(2026, 12, d, h, m, 0).unwrap();
        let expect = |d| at(d, 2, 0).timestamp() as u64;
        assert_eq!(last_nightly(at(21, 14, 0), 2), expect(21));
        assert_eq!(last_nightly(at(21, 2, 0), 2), expect(21));
        assert_eq!(last_nightly(at(21, 1, 59), 2), expect(20));
    }
}
