//! Simple fixes by Claude Code: for an update that fails its tests, and for a
//! repo whose GitHub Actions fail after a push. What it changes is tested like
//! any update before it can be pushed, and one failure leads to at most one
//! pushed fix and one undo.

use std::{collections::BTreeSet, path::Path, time::Duration};

use crate::{
    error::{Error, Result},
    findings::Finding,
    git,
    github::CiFailure,
    patch,
    pipeline::Job,
    state::{Push, PushKind},
    tools,
};

const CLAUDE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Goes at a fix before giving up. The second one sees why the first failed.
pub const ROUNDS: usize = 2;
/// A bigger change than this isn't a simple fix, so a person should look at it.
const MAX_FILES: usize = 10;
const MAX_LINES: u64 = 200;

/// What to do about GitHub Actions failing after a push.
#[derive(Debug)]
pub struct Plan {
    pub ask_claude: bool,
    /// Commits to undo if there is no fix, newest first.
    pub undo: Vec<String>,
}

/// `was_failing` says whether Actions already failed before an update.
pub fn plan(push: &Push, was_failing: bool) -> Plan {
    let own = || vec![push.commit.clone()];
    match push.kind {
        // Undoing an update can't cure what was failing without it.
        PushKind::Update => Plan { ask_claude: true, undo: if was_failing { vec![] } else { own() } },
        // One go only. The update it was for has to go with it.
        PushKind::Repair => Plan { ask_claude: false, undo: if push.undo.is_empty() { own() } else { push.undo.clone() } },
        PushKind::Revert => Plan { ask_claude: false, undo: vec![] },
    }
}

impl Push {
    /// The push of a fix for this one.
    pub fn repaired(&self, summary: String, commit: String, plan: &Plan) -> Push {
        let undo = std::iter::once(commit.clone()).chain(plan.undo.iter().cloned()).collect();
        Push { undo, key: self.key.clone(), target: self.target.clone(), ..Push::new(PushKind::Repair, summary, commit) }
    }

    /// The push that undoes this one.
    pub fn undone(&self, commit: String) -> Push {
        Push::new(PushKind::Revert, format!("undo {}", self.title), commit)
    }
}

/// Makes a commit that undoes others, given newest first. Returns it and the
/// commit it was made on.
pub async fn make_undo(job: &Job<'_>, commits: &[String], message: &str) -> Result<(String, String)> {
    let base = git::add_worktree(job.clone, &job.tree, job.branch).await?;
    let made = async {
        git::revert(&job.tree, commits).await?;
        let changed = git::changed_files(&job.tree).await?;
        // `git add` can't find files whose removal is already staged.
        git::keep_changes_since(&job.tree, &base).await?;
        git::commit(&job.tree, &changed, &job.author, message).await
    }
    .await;
    git::remove_worktree(job.clone, &job.tree).await?;
    Ok((made?, base))
}

#[derive(Debug)]
pub enum Attempt {
    /// A tested commit, made on `base`.
    Fixed { commit: String, base: String, summary: String },
    /// Plain steps for the owner.
    Cannot { advice: String },
}

/// What to tell the owner when nothing more specific is known.
pub fn generic_advice(failure: &CiFailure, why: &str) -> String {
    format!(
        "GitHub Actions fails at \"{}\" and Adams couldn't fix it ({why}). Ask whoever maintains the \
         workflow to look at that step.",
        failure.summary
    )
}

/// Tries to fix failing GitHub Actions. `claude` is the program to run, so
/// tests can stand in for it.
pub async fn attempt(job: &Job<'_>, failure: &CiFailure, context: &str, known: &BTreeSet<String>, claude: &str) -> Result<Attempt> {
    let base = git::add_worktree(job.clone, &job.tree, job.branch).await?;
    let result = attempt_in(job, failure, context, known, claude, base).await;
    git::remove_worktree(job.clone, &job.tree).await?;
    result
}

async fn attempt_in(
    job: &Job<'_>,
    failure: &CiFailure,
    context: &str,
    known: &BTreeSet<String>,
    claude: &str,
    base: String,
) -> Result<Attempt> {
    let tree = &job.tree;
    let mut problem: Option<String> = None;
    for round in 0..ROUNDS {
        if round > 0 {
            // Keep Claude's edits for the next round, but not the commit or what the checks made.
            git::uncommit(tree, &base).await?;
        }
        (job.progress)("Claude Code is fixing GitHub Actions");
        let summary = match ask(tree, &base, claude, &actions_prompt(job.branch, failure, context, problem.as_deref())).await? {
            Reply::Fixed(summary) => summary,
            Reply::Cannot(advice) => return Ok(Attempt::Cannot { advice }),
        };
        let changed = git::changed_files(tree).await?;
        if changed.is_empty() {
            return Ok(Attempt::Cannot { advice: generic_advice(failure, "Claude Code changed nothing") });
        }
        let message = format!("Fix GitHub Actions: {}\n\n{summary}", failure.summary);
        // Before the checks, so nothing they make ends up in it.
        let commit = git::commit(tree, &changed, &job.author, &message).await?;
        let allowed = check_fix(&git::changes(tree, &base, &commit).await?, true);
        if let Err(e) = allowed.and(patch::check_sources(tree, &base, &changed).await) {
            return Ok(Attempt::Cannot { advice: generic_advice(failure, &e.to_string()) });
        }
        (job.progress)("Testing Claude Code's fix");
        match job.run_checks("", true, Some(known)).await {
            Ok(_) => return Ok(Attempt::Fixed { commit, base, summary }),
            Err(Error::Command { what, log }) => problem = Some(format!("{what}\n{log}")),
            Err(e) => problem = Some(e.to_string()),
        }
    }
    let advice = generic_advice(failure, "Claude Code's changes didn't pass the tests");
    Ok(Attempt::Cannot { advice })
}

/// Fails if a change is too big to be a simple fix, or gets a check to pass by
/// taking it away. Manifests and lock files are checked in other ways.
pub fn check_fix(changes: &[git::Change], workflows: bool) -> Result<()> {
    let code: Vec<&git::Change> = changes.iter().filter(|c| !patch::is_manifest(&c.path)).collect();
    let lines: u64 = code.iter().map(|c| c.lines).sum();
    if code.len() > MAX_FILES || lines > MAX_LINES {
        return Err(Error::Tool(format!("the fix changes {lines} lines in {} files, too much to push unseen", code.len())));
    }
    let is_test = |path: &str| ["test", "spec"].iter().any(|t| path.to_lowercase().contains(t));
    if let Some(c) = code.iter().find(|c| c.deleted && is_test(&c.path)) {
        return Err(Error::Tool(format!("the fix deletes a test, {}", c.path)));
    }
    if let Some(c) = code.iter().find(|c| !workflows && c.path.starts_with(".github/")) {
        return Err(Error::Tool(format!("the fix changes {}", c.path)));
    }
    Ok(())
}

#[derive(Debug)]
pub enum Reply {
    /// What was changed. The changes are in the checkout, uncommitted.
    Fixed(String),
    /// Why not, or what the owner has to do.
    Cannot(String),
}

/// Has Claude Code work in a checkout. An error means it couldn't run.
pub async fn ask(tree: &Path, base: &str, claude: &str, prompt: &str) -> Result<Reply> {
    let settings = access(tree).to_string();
    let args = ["-p", prompt, "--output-format", "text", "--permission-mode", "bypassPermissions", "--settings", &settings];
    let out = tools::run(tree, claude, &args, &[], CLAUDE_TIMEOUT).await?;
    if !out.ok {
        return Err(Error::Tool(format!("Claude Code failed: {}", out.reason())));
    }
    // In case it committed all the same.
    git::keep_changes_since(tree, base).await?;
    let reply = out.stdout.trim();
    Ok(match after(reply, "CANNOT:") {
        Some(why) => Reply::Cannot(why),
        None => Reply::Fixed(after(reply, "FIXED:").unwrap_or_else(|| "Changes by Claude Code".into())),
    })
}

/// Settings for this one run of Claude Code. If the user has its sandbox on,
/// that may hide their home folder, and with it the checkout to fix. These are
/// added to the user's own lists; nothing here turns the sandbox on or off.
/// Keep them narrow: an entry can reopen something the user has hidden.
fn access(tree: &Path) -> serde_json::Value {
    let tree = tree.to_string_lossy();
    let caches = ["~/.npm", "~/Library/Caches/composer"];
    // Herd's PHP, Composer and Node, but not its certificates.
    let herd = ["bin", "config/php", "config/nvm"].map(|d| format!("~/Library/Application Support/Herd/{d}"));
    let write: Vec<&str> = [&*tree].into_iter().chain(caches).collect();
    let read: Vec<&str> = write.iter().copied().chain(herd.iter().map(String::as_str)).collect();
    serde_json::json!({ "sandbox": {
        "filesystem": { "allowRead": read, "allowWrite": write },
        "network": { "allowedDomains": ["registry.npmjs.org", "repo.packagist.org", "api.github.com", "codeload.github.com"] },
    } })
}

const RULES: &str = "Make the smallest change that fixes the cause. You may read any file and run commands, such as \
    the tests. Don't commit, push or change git settings: Adams tests your changes and pushes them. Don't make a \
    check pass by skipping, deleting or weakening it.\n\n\
    When you are done, reply with one line that starts with \"FIXED:\" and says what you changed, in plain words. ";

/// Asks for the code change an update needs. The update is in the checkout.
pub fn update_prompt(finding: &Finding, target: &str, problem: &str) -> String {
    format!(
        "This checkout updates the {} package {} from {} to {target}. That fails:\n```\n{problem}\n```\n\n\
         Make the update work. The package must end up on {target} or later: don't go back to the old version, and \
         don't ignore platform or peer requirements. If you change a manifest, update its lock file with the package \
         manager. Don't change anything in .github. {RULES}\
         If it needs more than a small change, or can't be done yet because another package doesn't support the new \
         version, change nothing and reply with \"CANNOT:\" and the reason in one or two plain sentences.",
        finding.ecosystem.name(),
        finding.package,
        finding.current.join(", "),
    )
}

fn actions_prompt(branch: &str, failure: &CiFailure, context: &str, problem: Option<&str>) -> String {
    let again = problem.map_or(String::new(), |p| format!("Your last change failed this check, so fix that too:\n```\n{p}\n```\n\n"));
    format!(
        "GitHub Actions fails on the {branch} branch of this repository, at: {}.\n\n\
         The end of its log:\n```\n{}\n```\n\n{context}\n\n{again}Fix the cause in this checkout. {RULES}\
         If it can't be fixed by changing files, for example because a secret or a \
         setting on GitHub is missing, change nothing and reply with \"CANNOT:\" followed by up to \
         three short numbered steps the owner can follow, written for someone who isn't a developer.",
        failure.summary, failure.log
    )
}

/// The text after a marker such as "FIXED:", wherever it starts a line.
fn after(reply: &str, marker: &str) -> Option<String> {
    let at = reply.lines().position(|l| l.trim_start().starts_with(marker))?;
    let rest: Vec<&str> = reply.lines().skip(at).collect();
    let text = rest.join("\n");
    Some(text.trim_start().trim_start_matches(marker).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn claude_gets_only_the_access_a_fix_needs() {
        let access = access(Path::new("/data/worktrees/me/app/job/app"));
        let sandbox = access["sandbox"].as_object().unwrap();
        // Whether the sandbox is on stays up to the user.
        assert_eq!(sandbox.keys().collect::<Vec<_>>(), ["filesystem", "network"]);
        let write = &sandbox["filesystem"]["allowWrite"];
        assert_eq!(*write, serde_json::json!(["/data/worktrees/me/app/job/app", "~/.npm", "~/Library/Caches/composer"]));
        for path in sandbox["filesystem"]["allowRead"].as_array().unwrap() {
            let path = path.as_str().unwrap();
            assert!(!["~", "~/", "/", "~/Library", "~/Library/Application Support/Herd"].contains(&path), "{path}");
        }
    }

    /// Runs the real Claude Code with the user's own settings, where Adams
    /// works: `cargo test real_claude -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn real_claude_can_work_in_a_worktree() {
        let worktrees = std::env::home_dir().unwrap().join("Library/Application Support/com.jeffkaufman.adams/worktrees");
        fs::create_dir_all(&worktrees).unwrap();
        let dir = tempfile::Builder::new().prefix("claude-test-").tempdir_in(worktrees).unwrap();
        let (source, clone, tree) = (dir.path().join("source"), dir.path().join("clone"), dir.path().join("tree"));
        fs::create_dir(&source).unwrap();
        fs::write(source.join("package.json"), r#"{"name":"t","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}"#).unwrap();
        fs::write(source.join(".gitignore"), "node_modules\n").unwrap();
        git::init_with_files(&source).await;
        git::commit_all(&source).await;
        git::sync(&clone, source.to_str().unwrap(), "main", None).await.unwrap();
        let base = git::add_worktree(&clone, &tree, "main").await.unwrap();
        let prompt = "Run `npm install` in this folder with the Bash tool, once, and change nothing else. If it worked, reply \
            with one line that starts with \"FIXED:\". If not, reply with \"CANNOT:\" and the exact error.";
        let reply = ask(&tree, &base, &tools::claude().await, prompt).await.unwrap();
        println!("{reply:?}");
        assert!(matches!(reply, Reply::Fixed(_)), "{reply:?}");
        assert!(tree.join("package-lock.json").is_file());
    }

    #[test]
    fn reads_replies() {
        let reply = "Looked around.\nFIXED: Pinned the Node version\n";
        assert_eq!(after(reply, "FIXED:").as_deref(), Some("Pinned the Node version"));
        let reply = "CANNOT:\n1. Add the API_KEY secret\n2. Re-run";
        assert_eq!(after(reply, "CANNOT:").as_deref(), Some("1. Add the API_KEY secret\n2. Re-run"));
        assert_eq!(after("nothing", "FIXED:"), None);
    }

    fn push(kind: PushKind, commit: &str) -> Push {
        Push::new(kind, "x 1.1".into(), commit.into())
    }

    /// Follows a failure through while GitHub Actions never passes again.
    fn pushes_until_done(was_failing: bool, claude_fixes: bool) -> Vec<PushKind> {
        let mut last = push(PushKind::Update, "u");
        let mut kinds = vec![last.kind];
        for n in 0..20 {
            let plan = plan(&last, was_failing);
            last = if plan.ask_claude && claude_fixes {
                last.repaired("fix".into(), format!("r{n}"), &plan)
            } else if !plan.undo.is_empty() {
                last.undone(format!("v{n}"))
            } else {
                return kinds;
            };
            kinds.push(last.kind);
        }
        panic!("never stops: {} pushes", kinds.len());
    }

    #[test]
    fn a_failure_that_stays_ends_after_one_fix_and_one_undo() {
        use PushKind::*;
        assert!(pushes_until_done(false, true) == [Update, Repair, Revert]);
        assert!(pushes_until_done(false, false) == [Update, Revert]);
        assert!(pushes_until_done(true, true) == [Update, Repair, Revert]);
        assert!(pushes_until_done(true, false) == [Update]);
    }

    #[test]
    fn undoing_a_fix_also_undoes_the_update_that_broke_things() {
        let update = push(PushKind::Update, "u");
        let fix = update.repaired("fix".into(), "r".into(), &plan(&update, false));
        assert_eq!(plan(&fix, false).undo, ["r", "u"], "newest first");
        // Main was failing before the update, so the update isn't to blame.
        let fix = update.repaired("fix".into(), "r".into(), &plan(&update, true));
        assert_eq!(plan(&fix, true).undo, ["r"]);
    }

    #[test]
    fn only_small_honest_fixes_are_pushed() {
        let change = |path: &str, lines, deleted| git::Change { path: path.into(), lines, deleted };
        assert!(check_fix(&[change("src/a.php", 12, false), change("composer.lock", 5000, false)], false).is_ok());
        assert!(check_fix(&[change("src/a.php", 900, false)], false).is_err());
        let many: Vec<_> = (0..30).map(|n| change(&format!("src/{n}.php"), 1, false)).collect();
        assert!(check_fix(&many, false).is_err());
        assert!(check_fix(&[change("tests/Feature/LoginTest.php", 5, true)], false).is_err());
        assert!(check_fix(&[change("src/Old.php", 5, true)], false).is_ok());
        let workflow = [change(".github/workflows/ci.yml", 1, false)];
        assert!(check_fix(&workflow, false).is_err() && check_fix(&workflow, true).is_ok());
    }

    /// Main ends up exactly as it was before the update, whatever came between.
    #[tokio::test]
    async fn undoes_an_update_and_its_failed_fix_together() {
        let dir = tempfile::tempdir().unwrap();
        let (source, clone) = (dir.path().join("source"), dir.path().join("clone"));
        fs::create_dir(&source).unwrap();
        fs::write(source.join("package.json"), "v1").unwrap();
        git::init_with_files(&source).await;
        git::commit_all(&source).await;
        let author = git::Author { name: "t".into(), email: "t@example.invalid".into() };
        let mut undo = Vec::new();
        for (file, text) in [("package.json", "v2"), ("fix.js", "fix")] {
            fs::write(source.join(file), text).unwrap();
            undo.insert(0, git::commit(&source, &[file.into()], &author, "x").await.unwrap());
        }
        git::sync(&clone, source.to_str().unwrap(), "main", None).await.unwrap();
        let job = Job { clone: &clone, tree: dir.path().join("t"), cache: dir.path().join("c"), branch: "main", author, progress: &|_| {}, fixer: None };
        let (commit, base) = make_undo(&job, &undo, "Undo").await.unwrap();
        assert_eq!(base, undo[0]);
        let changed = git::changed_between(&clone, &format!("{}~1", undo[1]), &commit).await.unwrap();
        assert!(changed.is_empty(), "{changed:?}");
    }

    fn script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Needs npm: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn fixes_only_what_passes_the_checks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let source = root.join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("package.json"), r#"{"name":"t","version":"1.0.0","scripts":{"test":"node test.js"}}"#).unwrap();
        fs::write(source.join("test.js"), "process.exit(require('fs').readFileSync('state.txt','utf8')==='ok'?0:1)").unwrap();
        fs::write(source.join("state.txt"), "broken").unwrap();
        tools::check(&source, "npm", &["install", "--package-lock-only"]).await.unwrap();
        git::init_with_files(&source).await;
        git::commit_all(&source).await;
        let clone = root.join("clone");
        git::sync(&clone, source.to_str().unwrap(), "main", None).await.unwrap();

        let author = git::Author { name: "t".into(), email: "t@example.invalid".into() };
        let job = Job { clone: &clone, tree: root.join("repair"), cache: root.join("cache"), branch: "main", author, progress: &|_| {}, fixer: None };
        let failure = CiFailure { summary: "CI / test: npm test".into(), ..Default::default() };
        let known = BTreeSet::new();

        let good = root.join("good-claude");
        script(&good, "printf ok > state.txt\necho 'FIXED: Set the state to ok'");
        let Attempt::Fixed { commit, base, summary } = attempt(&job, &failure, "", &known, good.to_str().unwrap()).await.unwrap() else {
            panic!("not fixed")
        };
        assert_eq!(summary, "Set the state to ok");
        assert_eq!(base, git::head(&clone, "main").await.unwrap());
        assert_ne!(commit, base);

        // A change that doesn't pass is tried twice, then given up.
        let bad = root.join("bad-claude");
        script(&bad, "echo $(( $(cat ../count 2>/dev/null || echo 0) + 1 )) > ../count\nprintf worse > state.txt\necho 'FIXED: x'");
        let result = attempt(&job, &failure, "", &known, bad.to_str().unwrap()).await.unwrap();
        assert!(matches!(result, Attempt::Cannot { .. }), "{result:?}");
        assert_eq!(fs::read_to_string(root.join("count")).unwrap().trim(), "2");

        let cannot = root.join("cannot-claude");
        script(&cannot, "echo 'CANNOT: 1. Add the secret'");
        let result = attempt(&job, &failure, "", &known, cannot.to_str().unwrap()).await.unwrap();
        assert!(matches!(result, Attempt::Cannot { advice } if advice == "1. Add the secret"));
        assert!(!job.tree.exists());
    }
}
