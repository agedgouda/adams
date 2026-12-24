//! All git commands: on the user's own checkouts, on app-owned clones of repos
//! that have none, and on the throwaway checkouts jobs run in.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::process::Command;

use crate::error::{Error, Result};

const TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Where the clone of "owner/name" lives. Rejects names that could leave `root`.
pub fn clone_path(root: &Path, full_name: &str) -> Result<PathBuf> {
    let valid = |s: &str| {
        !s.is_empty()
            && !s.starts_with(['.', '-'])
            && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    // GitHub does allow names such as ".github", so the repo part may start with a dot.
    let valid_repo = |s: &str| valid(s.strip_prefix('.').unwrap_or(s));
    match full_name.split_once('/') {
        Some((owner, name)) if valid(owner) && valid_repo(name) => {
            Ok(root.join(owner).join(name))
        }
        _ => Err(Error::Invalid(format!("Unexpected repo name: {full_name}"))),
    }
}

pub fn remote_url(full_name: &str) -> String {
    format!("https://github.com/{full_name}.git")
}

/// Clones the repo, or fetches if the clone exists, then checks that
/// `origin/<branch>` is there. No files are checked out: each job gets its own worktree.
pub async fn sync(path: &Path, url: &str, branch: &str, token: Option<&str>) -> Result<()> {
    if path.exists() {
        run(git(token).arg("-C").arg(path).args(["fetch", "--prune", "origin"])).await?;
    } else {
        let parent = path.parent().ok_or_else(|| Error::Invalid("Bad clone path".into()))?;
        fs::create_dir_all(parent)?;
        // Clone beside the target, then rename, so an interrupted clone never looks complete.
        let mut partial = path.as_os_str().to_owned();
        partial.push("~partial");
        let partial = PathBuf::from(partial);
        if partial.exists() {
            fs::remove_dir_all(&partial)?;
        }
        run(git(token).args(["clone", "--no-checkout", "--", url]).arg(&partial)).await?;
        fs::rename(&partial, path)?;
    }
    let reference = format!("refs/remotes/origin/{branch}");
    run(git(None).arg("-C").arg(path).args(["rev-parse", "--verify", "--quiet", &reference]))
        .await
        .map_err(|_| Error::Git(format!("branch {branch} not found (is the repo empty?)")))
}

/// Fetches a repo's branches from GitHub by address into a checkout's
/// `origin/*` refs, so the checkout's own remote settings (often SSH, which
/// Adams can't use) don't matter. Used for the user's own checkouts.
pub async fn fetch_into(path: &Path, url: &str, branch: &str, token: Option<&str>) -> Result<()> {
    run(git(token).arg("-C").arg(path).args(["fetch", "--quiet", "--no-tags", url, "+refs/heads/*:refs/remotes/origin/*"])).await?;
    let reference = format!("refs/remotes/origin/{branch}");
    run(git(None).arg("-C").arg(path).args(["rev-parse", "--verify", "--quiet", &reference]))
        .await
        .map_err(|_| Error::Git(format!("branch {branch} not found (is the repo empty?)")))
}

/// The name and address of each remote.
pub async fn remotes(dir: &Path) -> Result<Vec<(String, String)>> {
    let out = output(git(None).arg("-C").arg(dir).args(["remote", "-v"])).await?;
    let remote = |l: &str| {
        let mut words = l.split_whitespace();
        Some((words.next()?.to_string(), words.next()?.to_string()))
    };
    Ok(out.lines().filter_map(remote).collect())
}

pub async fn current_branch(dir: &Path) -> Option<String> {
    let out = output(git(None).arg("-C").arg(dir).args(["symbolic-ref", "--short", "-q", "HEAD"])).await.ok()?;
    Some(out.trim().to_string()).filter(|b| !b.is_empty())
}

pub async fn rev(dir: &Path, name: &str) -> Result<String> {
    Ok(output(git(None).arg("-C").arg(dir).args(["rev-parse", "--verify", name])).await?.trim().to_string())
}

pub async fn is_ancestor(dir: &Path, older: &str, newer: &str) -> bool {
    run(git(None).arg("-C").arg(dir).args(["merge-base", "--is-ancestor", older, newer])).await.is_ok()
}

/// Uncommitted changes to tracked files.
pub async fn has_changes(dir: &Path) -> Result<bool> {
    let out = output(git(None).arg("-C").arg(dir).args(["status", "--porcelain", "--untracked-files=no"])).await?;
    Ok(!out.trim().is_empty())
}

/// Tracked files with uncommitted changes.
pub async fn uncommitted(dir: &Path) -> Result<Vec<String>> {
    let out = output(git(None).arg("-C").arg(dir).args(["diff", "--name-only", "HEAD"])).await?;
    Ok(out.lines().map(String::from).collect())
}

/// A file as it is at a commit, as bytes. `None` if it isn't there.
pub async fn show_bytes(dir: &Path, commit: &str, path: &str) -> Option<Vec<u8>> {
    let out = git(None).arg("-C").arg(dir).args(["show", &format!("{commit}:{path}")]).output().await.ok()?;
    out.status.success().then_some(out.stdout)
}

/// Puts files back as they are in the last commit.
pub async fn restore_paths(dir: &Path, paths: &[String]) -> Result<()> {
    run(git(None).arg("-C").arg(dir).args(["checkout", "--"]).args(paths)).await
}

/// Files changed between two commits.
pub async fn changed_between(dir: &Path, from: &str, to: &str) -> Result<Vec<String>> {
    let out = output(git(None).arg("-C").arg(dir).args(["diff", "--name-only", from, to])).await?;
    Ok(out.lines().map(String::from).collect())
}

pub async fn merge_base(dir: &Path, a: &str, b: &str) -> Result<String> {
    Ok(output(git(None).arg("-C").arg(dir).args(["merge-base", a, b])).await?.trim().to_string())
}

/// Replays the checked-out branch's own commits on top of `onto`, keeping
/// whoever committed them as committer. Undone if it stops part way.
pub async fn rebase(dir: &Path, onto: &str) -> Result<()> {
    let who = output(git(None).arg("-C").arg(dir).args(["log", "-1", "--format=%cn%x00%ce", "HEAD"])).await?;
    let (name, email) = who.trim().split_once('\0').unwrap_or(("Adams", "adams@localhost"));
    let mut cmd = git(None);
    cmd.env("GIT_COMMITTER_NAME", name).env("GIT_COMMITTER_EMAIL", email);
    let result = run(cmd.arg("-C").arg(dir).args(["rebase", "--quiet", "--no-autostash", onto])).await;
    if result.is_err() {
        let _ = run(git(None).arg("-C").arg(dir).args(["rebase", "--abort"])).await;
    }
    result
}

/// Fast-forwards the checked-out branch. Returns the files that changed.
pub async fn fast_forward(dir: &Path, to: &str) -> Result<Vec<String>> {
    let before = rev(dir, "HEAD").await?;
    run(git(None).arg("-C").arg(dir).args(["merge", "--ff-only", "--quiet", to])).await?;
    let out = output(git(None).arg("-C").arg(dir).args(["diff", "--name-only", &before, "HEAD"])).await?;
    Ok(out.lines().map(String::from).collect())
}

/// Makes a throwaway checkout of `origin/<branch>` at `dir`, replacing any left
/// over from an interrupted run. Returns the commit it is on.
pub async fn add_worktree(clone: &Path, dir: &Path, branch: &str) -> Result<String> {
    remove_worktree(clone, dir).await?;
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let start = format!("refs/remotes/origin/{branch}");
    run(git(None).arg("-C").arg(clone).args(["worktree", "add", "--detach"]).arg(dir).arg(start)).await?;
    head(clone, branch).await
}

/// The commit `origin/<branch>` was on at the last fetch.
pub async fn head(clone: &Path, branch: &str) -> Result<String> {
    let reference = format!("refs/remotes/origin/{branch}");
    let out = output(git(None).arg("-C").arg(clone).args(["rev-parse", &reference])).await?;
    Ok(out.trim().to_string())
}

pub async fn remove_worktree(clone: &Path, dir: &Path) -> Result<()> {
    if dir.exists() {
        // node_modules can take seconds to delete.
        let dir = dir.to_path_buf();
        tauri::async_runtime::spawn_blocking(move || fs::remove_dir_all(dir)).await??;
    }
    run(git(None).arg("-C").arg(clone).args(["worktree", "prune"])).await
}

/// Files changed or added since the checkout, leaving out ignored ones.
pub async fn changed_files(dir: &Path) -> Result<Vec<String>> {
    let args = ["status", "--porcelain", "-z", "--no-renames", "--untracked-files=all"];
    let out = output(git(None).arg("-C").arg(dir).args(args)).await?;
    // Each entry is a two-letter status, a space and the path.
    Ok(out.split('\0').filter_map(|e| e.get(3..)).filter(|p| !p.is_empty()).map(Into::into).collect())
}

/// Undoes the changes of commits, given newest first, without committing.
pub async fn revert(dir: &Path, commits: &[String]) -> Result<()> {
    run(git(None).arg("-C").arg(dir).args(["revert", "--no-commit"]).args(commits)).await
}

/// Turns the commits made since `base` back into uncommitted changes, without
/// anything that tests changed or left behind after them.
pub async fn uncommit(dir: &Path, base: &str) -> Result<()> {
    restore(dir).await?;
    run(git(None).arg("-C").arg(dir).args(["clean", "-fdq"])).await?;
    keep_changes_since(dir, base).await
}

/// Goes back to `base`, leaving the files as they are.
pub async fn keep_changes_since(dir: &Path, base: &str) -> Result<()> {
    run(git(None).arg("-C").arg(dir).args(["reset", "--quiet", base])).await
}

/// One file of a commit.
#[derive(Debug)]
pub struct Change {
    pub path: String,
    /// Lines added and removed.
    pub lines: u64,
    pub deleted: bool,
}

pub async fn changes(dir: &Path, from: &str, to: &str) -> Result<Vec<Change>> {
    let diff = |args: [&'static str; 3]| {
        let mut cmd = git(None);
        cmd.arg("-C").arg(dir).args(["diff", "--no-renames", "-z"]).args(args).args([from, to]);
        async move { output(&mut cmd).await }
    };
    let gone = diff(["--name-only", "--diff-filter=D", "--no-ext-diff"]).await?;
    let gone: Vec<&str> = gone.split('\0').collect();
    let sizes = diff(["--numstat", "--no-ext-diff", "--no-color"]).await?;
    // "added<tab>removed<tab>path"; binary files have "-" for both.
    let change = |l: &str| {
        let mut parts = l.splitn(3, '\t');
        let lines = parts.next()?.parse().unwrap_or(0) + parts.next()?.parse().unwrap_or(0);
        let path = parts.next()?.to_string();
        Some(Change { deleted: gone.contains(&path.as_str()), path, lines })
    };
    Ok(sizes.split('\0').filter_map(change).collect())
}

/// Undoes all changes to tracked files.
pub async fn restore(dir: &Path) -> Result<()> {
    run(git(None).arg("-C").arg(dir).args(["checkout", "--quiet", "--", "."])).await
}

pub async fn diff(dir: &Path, from: &str, to: &str) -> Result<String> {
    output(git(None).arg("-C").arg(dir).args(["diff", "--no-ext-diff", from, to])).await
}

pub async fn is_ignored(dir: &Path, file: &str) -> bool {
    run(git(None).arg("-C").arg(dir).args(["check-ignore", "--quiet", file])).await.is_ok()
}

/// Paths of all files in git, relative to `dir`.
pub async fn tracked_files(dir: &Path) -> Result<Vec<String>> {
    let out = output(git(None).arg("-C").arg(dir).args(["ls-files", "-z"])).await?;
    Ok(out.split('\0').filter(|p| !p.is_empty()).map(str::to_string).collect())
}

/// Commits `files` in a throwaway checkout and returns the commit.
pub async fn commit(dir: &Path, files: &[String], author: &Author, message: &str) -> Result<String> {
    run(git(None).arg("-C").arg(dir).args(["add", "--"]).args(files)).await?;
    let name = format!("user.name={}", author.name);
    let email = format!("user.email={}", author.email);
    let args = ["-c", &name, "-c", &email, "commit", "--quiet", "-m", message];
    run(git(None).arg("-C").arg(dir).args(args)).await?;
    let out = output(git(None).arg("-C").arg(dir).args(["rev-parse", "HEAD"])).await?;
    Ok(out.trim().to_string())
}

#[derive(Debug, Clone)]
pub struct Author {
    pub name: String,
    pub email: String,
}

/// Pushes one commit to `branch`, never forced. Returns false if the branch
/// has moved on, so that the update has to be redone.
pub async fn push(clone: &Path, url: &str, commit: &str, branch: &str, token: Option<&str>) -> Result<bool> {
    let target = format!("{commit}:refs/heads/{branch}");
    let mut cmd = git(token);
    cmd.arg("-C").arg(clone).args(["push", "--porcelain", url, &target]);
    let out = tokio::time::timeout(TIMEOUT, cmd.output())
        .await
        .map_err(|_| Error::Git("push timed out".into()))??;
    if out.status.success() {
        return Ok(true);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let refused = stdout.lines().find(|l| l.starts_with('!'));
    // "[remote rejected]" means a rule such as branch protection.
    if refused.is_some_and(|l| l.contains("[rejected]")) {
        return Ok(false);
    }
    let mut why: Vec<&str> = stderr.lines().filter_map(|l| l.strip_prefix("remote: error: ")).collect();
    why.extend(refused.and_then(|l| l.rsplit('\t').next()));
    if why.is_empty() {
        why.extend(stderr.lines().find_map(|l| l.strip_prefix("fatal: ")));
    }
    Err(Error::Git(format!("push refused: {}", why.join(" "))))
}

/// A git command that ignores the user's git config, so their URL rewrites,
/// hooks and credential helpers can't affect it. The token is passed in the
/// environment, which keeps it out of the arguments and the clone's config.
fn git(token: Option<&str>) -> Command {
    let mut cmd = Command::new("git");
    for var in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    // Installing a repo's packages can add git hooks to the clone (Husky does).
    // They must not run here, least of all with the token at hand.
    cmd.env("GIT_CONFIG_COUNT", if token.is_some() { "2" } else { "1" })
        .env("GIT_CONFIG_KEY_0", "core.hooksPath")
        .env("GIT_CONFIG_VALUE_0", "/dev/null");
    if let Some(token) = token {
        let basic = STANDARD.encode(format!("x-access-token:{token}"));
        cmd.env("GIT_CONFIG_KEY_1", "http.https://github.com/.extraHeader")
            .env("GIT_CONFIG_VALUE_1", format!("Authorization: Basic {basic}"));
    }
    cmd
}

async fn run(cmd: &mut Command) -> Result<()> {
    output(cmd).await.map(drop)
}

async fn output(cmd: &mut Command) -> Result<String> {
    let out = tokio::time::timeout(TIMEOUT, cmd.output())
        .await
        .map_err(|_| Error::Git("timed out".into()))??;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let message = stderr
        .lines()
        .rev()
        .find(|l| l.starts_with("fatal:") || l.starts_with("error:"))
        .or_else(|| stderr.lines().last())
        .unwrap_or("command failed");
    Err(Error::Git(message.trim_start_matches("fatal: ").to_string()))
}

#[cfg(test)]
pub async fn init_with_files(dir: &Path) {
    run(git(None).args(["init", "-b", "main"]).arg(dir)).await.unwrap();
    run(git(None).arg("-C").arg(dir).args(["add", "-A"])).await.unwrap();
}

#[cfg(test)]
pub async fn commit_all(dir: &Path) {
    let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
    run(git(None).arg("-C").arg(dir).args(who).args(["commit", "-m", "x"])).await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_paths_stay_inside_root() {
        let root = Path::new("/r");
        assert_eq!(clone_path(root, "me/app.js").unwrap(), Path::new("/r/me/app.js"));
        assert_eq!(clone_path(root, "me/.github").unwrap(), Path::new("/r/me/.github"));
        for bad in ["", "me", "me/", "../x", "me/..", "me/.", "me/a/b", "-o/x", "me/-x", "/etc/x"] {
            assert!(clone_path(root, bad).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn token_is_not_in_arguments() {
        let token = format!("test-{}", std::process::id());
        let cmd = git(Some(&token));
        assert!(cmd.as_std().get_args().next().is_none());
    }

    async fn commit(repo: &Path, message: &str) {
        run(git(None).arg("-C").arg(repo).args([
            "-c", "user.name=t", "-c", "user.email=t@example.invalid",
            "commit", "--allow-empty", "-m", message,
        ]))
        .await
        .unwrap();
    }

    async fn rev(repo: &Path, rev: &str) -> String {
        let out = git(None).arg("-C").arg(repo).args(["rev-parse", rev]).output().await.unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    #[tokio::test]
    async fn clones_then_fetches() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        run(git(None).args(["init", "-b", "main"]).arg(&source)).await.unwrap();
        commit(&source, "one").await;

        let url = source.to_str().unwrap();
        let clone = dir.path().join("clones/me/app");
        // Left over from an interrupted clone; must not get in the way.
        fs::create_dir_all(dir.path().join("clones/me/app~partial/junk")).unwrap();

        sync(&clone, url, "main", None).await.unwrap();
        assert_eq!(rev(&clone, "origin/main").await, rev(&source, "main").await);
        assert!(!dir.path().join("clones/me/app~partial").exists());

        // A scan's checkout, made twice as if the first run was interrupted.
        let tree = dir.path().join("worktrees/me/app");
        for _ in 0..2 {
            add_worktree(&clone, &tree, "main").await.unwrap();
            fs::write(tree.join("junk"), "x").unwrap();
        }
        assert_eq!(rev(&tree, "HEAD").await, rev(&source, "main").await);
        assert!(tracked_files(&tree).await.unwrap().is_empty());
        remove_worktree(&clone, &tree).await.unwrap();
        assert!(!tree.exists());

        commit(&source, "two").await;
        sync(&clone, url, "main", None).await.unwrap();
        assert_eq!(rev(&clone, "origin/main").await, rev(&source, "main").await);

        let err = sync(&clone, url, "gone", None).await.unwrap_err().to_string();
        assert!(err.contains("branch gone not found"), "{err}");
    }

    #[tokio::test]
    async fn pushes_only_fast_forwards_and_ignores_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let (source, remote) = (dir.path().join("source"), dir.path().join("remote.git"));
        run(git(None).args(["init", "-b", "main"]).arg(&source)).await.unwrap();
        commit(&source, "one").await;
        run(git(None).args(["clone", "--bare"]).arg(&source).arg(&remote)).await.unwrap();
        let url = remote.to_str().unwrap();
        let clone = dir.path().join("clone");
        sync(&clone, url, "main", None).await.unwrap();
        // What Husky does, with hooks that would stop everything.
        let hooks = dir.path().join("hooks");
        fs::create_dir(&hooks).unwrap();
        for hook in ["pre-commit", "pre-push"] {
            use std::os::unix::fs::PermissionsExt;
            fs::write(hooks.join(hook), "#!/bin/sh\nexit 1\n").unwrap();
            fs::set_permissions(hooks.join(hook), fs::Permissions::from_mode(0o755)).unwrap();
        }
        run(git(None).arg("-C").arg(&clone).args(["config", "core.hooksPath"]).arg(&hooks)).await.unwrap();

        let author = Author { name: "t".into(), email: "t@example.invalid".into() };
        let mut commits = Vec::new();
        for name in ["a", "b"] {
            let tree = dir.path().join(name);
            add_worktree(&clone, &tree, "main").await.unwrap();
            fs::write(tree.join("package.json"), name).unwrap();
            fs::write(tree.join("other"), name).unwrap();
            let files = ["package.json".to_string()];
            commits.push(super::commit(&tree, &files, &author, "Update").await.unwrap());
            assert_eq!(changed_files(&tree).await.unwrap(), ["other"]);
        }
        assert!(push(&clone, url, &commits[0], "main", None).await.unwrap());
        assert_eq!(rev(&remote, "main").await.trim(), commits[0]);
        // The second was made from the old main.
        assert!(!push(&clone, url, &commits[1], "main", None).await.unwrap());
        assert_eq!(rev(&remote, "main").await.trim(), commits[0]);

        assert!(push(&clone, "/nonexistent", &commits[0], "main", None).await.is_err());
    }

    #[tokio::test]
    async fn uncommitting_drops_what_the_tests_changed() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        fs::write(repo.join("lock"), "old").unwrap();
        fs::write(repo.join("snapshot"), "old").unwrap();
        init_with_files(repo).await;
        commit_all(repo).await;
        let author = Author { name: "t".into(), email: "t@example.invalid".into() };
        fs::write(repo.join("lock"), "new").unwrap();
        super::commit(repo, &["lock".into()], &author, "Update").await.unwrap();
        fs::write(repo.join("snapshot"), "rewritten by a test").unwrap();
        fs::write(repo.join("junk"), "").unwrap();
        uncommit(repo, "HEAD~1").await.unwrap();
        assert_eq!(changed_files(repo).await.unwrap(), ["lock"]);
        assert_eq!(fs::read_to_string(repo.join("lock")).unwrap(), "new");
    }

    #[tokio::test]
    async fn failed_clone_leaves_nothing_at_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let clone = dir.path().join("me/app");
        let missing = dir.path().join("missing");
        assert!(sync(&clone, missing.to_str().unwrap(), "main", None).await.is_err());
        assert!(!clone.exists());
    }
}
