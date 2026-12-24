//! The user's own checkouts of their repos. Adams works from these, so what
//! it pushes lands in the folders they work in.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::{error::Result, git, tools};

/// Where people usually keep their code. Editable in Settings.
pub fn default_folders() -> Vec<String> {
    ["~/Herd", "~/sites", "~/Sites", "~/Code", "~/code", "~/Projects", "~/projects", "~/Developer", "~/dev", "~/src", "~/repos", "~/GitHub", "~/Documents/GitHub"]
        .map(String::from)
        .to_vec()
}

pub fn expand(path: &str) -> PathBuf {
    let path = path.trim();
    match (path.strip_prefix("~/"), std::env::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ if path == "~" => std::env::home_dir().unwrap_or_default(),
        _ => PathBuf::from(path),
    }
}

/// Shows a path with "~" for the home folder.
pub fn display(path: &Path) -> String {
    match std::env::home_dir().and_then(|home| path.strip_prefix(&home).ok().map(Path::to_path_buf)) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// "owner/name", lower case, from any GitHub remote address.
pub fn github_name(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = ["git@github.com:", "ssh://git@github.com/", "https://github.com/", "http://github.com/", "git://github.com/"]
        .iter()
        .find_map(|p| url.strip_prefix(p))
        .or_else(|| url.split_once("@github.com/").map(|(_, r)| r))?;
    let rest = rest.trim_end_matches('/').trim_end_matches(".git");
    let (owner, name) = rest.split_once('/')?;
    (!owner.is_empty() && !name.is_empty() && !name.contains('/')).then(|| format!("{owner}/{name}").to_lowercase())
}

/// The GitHub repos a checkout is for: the one its `origin` points at. What
/// Adams fetches goes into `origin/*`, so in a fork's checkout, whose
/// original is another remote, it would mix the two up. Other remotes only
/// count when there is no `origin`.
async fn repos_of(dir: &Path) -> Vec<String> {
    let remotes = git::remotes(dir).await.unwrap_or_default();
    let has_origin = remotes.iter().any(|(name, _)| name == "origin");
    let ours = remotes.iter().filter(|(name, _)| !has_origin || name == "origin");
    ours.filter_map(|(_, url)| github_name(url)).collect()
}

/// Git checkouts in `folders`, up to two levels down, by GitHub repo.
pub async fn find(folders: &[String]) -> HashMap<String, PathBuf> {
    let roots: Vec<PathBuf> = folders.iter().map(|f| expand(f)).collect();
    let dirs = tauri::async_runtime::spawn_blocking(move || {
        let mut found = Vec::new();
        for root in roots {
            walk(&root, 0, &mut found);
        }
        found
    })
    .await
    .unwrap_or_default();
    let mut map: HashMap<String, PathBuf> = HashMap::new();
    for dir in dirs {
        for name in repos_of(&dir).await {
            // A folder named like the repo wins over, say, a second copy.
            let named = |d: &Path| d.file_name().is_some_and(|f| name.ends_with(&format!("/{}", f.to_string_lossy().to_lowercase())));
            let better = map.get(&name).is_none_or(|old| !named(old) && named(&dir));
            if better {
                map.insert(name, dir.clone());
            }
        }
    }
    map
}

fn walk(dir: &Path, depth: usize, found: &mut Vec<PathBuf>) {
    if dir.join(".git").exists() {
        found.push(dir.to_path_buf());
        return;
    }
    if depth >= 2 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let skip = name.starts_with('.') || ["node_modules", "vendor", "target", "Library"].contains(&name.as_str());
        if !skip && entry.file_type().is_ok_and(|t| t.is_dir()) {
            walk(&entry.path(), depth + 1, found);
        }
    }
}

/// Whether `dir` is a checkout of `full_name`.
pub async fn is_checkout_of(dir: &Path, full_name: &str) -> bool {
    repos_of(dir).await.contains(&full_name.to_lowercase())
}

#[derive(Debug, PartialEq)]
pub enum CatchUp {
    /// Moved forward; the files that changed.
    Updated(Vec<String>),
    Current,
    /// Changes that aren't committed.
    Changes,
    /// On another branch.
    Branch(String),
    /// The user's own unpushed commits were put on top of the new ones;
    /// the files the new ones changed.
    Rebased(Vec<String>),
    /// Has commits GitHub doesn't that conflict with the new ones.
    Ahead,
}

/// Moves the user's checkout forward to the newest fetched commit of
/// `branch`, only if that can't touch their own work.
pub async fn catch_up(dir: &Path, branch: &str) -> Result<CatchUp> {
    let target = format!("refs/remotes/origin/{branch}");
    match git::current_branch(dir).await {
        Some(b) if b == branch => {}
        Some(b) => return Ok(CatchUp::Branch(b)),
        None => return Ok(CatchUp::Branch("a detached commit".into())),
    }
    let head = git::rev(dir, "HEAD").await?;
    if head == git::rev(dir, &target).await? || git::is_ancestor(dir, &target, "HEAD").await {
        return Ok(CatchUp::Current);
    }
    if git::has_changes(dir).await? {
        // Uncommitted changes that are exactly what's coming lose nothing.
        let files = git::uncommitted(dir).await?;
        for file in &files {
            let now = std::fs::read(dir.join(file)).ok();
            if now.is_none() || now != git::show_bytes(dir, &target, file).await {
                return Ok(CatchUp::Changes);
            }
        }
        git::restore_paths(dir, &files).await?;
    }
    if git::is_ancestor(dir, "HEAD", &target).await {
        return Ok(CatchUp::Updated(git::fast_forward(dir, &target).await?));
    }
    // Their commits aren't pushed yet, so do what `git pull --rebase` does.
    // Undone if their commits and the new ones conflict.
    let base = git::merge_base(dir, "HEAD", &target).await?;
    let new = git::changed_between(dir, &base, &target).await?;
    if git::rebase(dir, &target).await.is_err() {
        return Ok(CatchUp::Ahead);
    }
    Ok(CatchUp::Rebased(new))
}

/// Names Adams' temporary folders used to have, which npm wrote into lock files.
const TEMP_NAMES: [&str; 3] = ["job", "scan", "repair"];

/// The lock file with a temporary folder's name, if it has one, replaced by `name`.
pub fn fix_lock_name(text: &str, name: &str) -> Option<String> {
    let lock: serde_json::Value = serde_json::from_str(text).ok()?;
    let bad = lock["name"].as_str().filter(|n| TEMP_NAMES.contains(n))?;
    // Only the project's own entries, which come before any package.
    let end = text.find("\"node_modules/").unwrap_or(text.len());
    let (head, rest) = text.split_at(end);
    let fixed = head.replace(&format!("\"name\": \"{bad}\""), &format!("\"name\": {}", serde_json::to_string(name).ok()?));
    (fixed != head).then(|| fixed + rest)
}

/// Fixes the lock files in a checkout whose folder is named `name`. Returns
/// the files changed.
pub async fn fix_lock_names(tree: &Path, name: &str) -> Result<Vec<String>> {
    let mut changed = Vec::new();
    for file in git::tracked_files(tree).await? {
        // Lock files in subfolders are named after those, which never changed.
        if file != "package-lock.json" {
            continue;
        }
        let text = std::fs::read_to_string(tree.join(&file))?;
        if let Some(fixed) = fix_lock_name(&text, name) {
            std::fs::write(tree.join(&file), fixed)?;
            changed.push(file);
        }
    }
    Ok(changed)
}

/// Installs packages again after a lock file changed, where they had been
/// installed before. Private packages are fetched with the token first; the
/// install itself runs the project's scripts, so it goes without.
pub async fn reinstall(dir: &Path, changed: &[String]) -> Result<()> {
    // An install may rewrite lock files, and the ones from GitHub are the ones
    // to keep. Those the user was already changing are left alone.
    let theirs = git::uncommitted(dir).await?;
    let locks: Vec<String> = changed.iter().filter(|f| is_lock(f) && !theirs.contains(f)).cloned().collect();
    let result = reinstall_all(dir, changed).await;
    if !locks.is_empty() {
        git::restore_paths(dir, &locks).await?;
    }
    result
}

/// Whether packages must be installed again after this file changed.
pub fn is_lock(file: &str) -> bool {
    matches!(file.rsplit('/').next(), Some("package-lock.json" | "composer.lock"))
}

async fn reinstall_all(dir: &Path, changed: &[String]) -> Result<()> {
    let timeout = std::time::Duration::from_secs(20 * 60);
    for file in changed {
        let (sub, name) = file.rsplit_once('/').unwrap_or(("", file));
        let at = dir.join(sub);
        let out = match name {
            "composer.lock" if at.join("vendor").exists() => {
                let fetch = ["install", "--download-only", "--no-plugins", "--no-scripts", "--no-interaction", "--no-progress"];
                tools::run(&at, "composer", &fetch, &tools::github_env().await, timeout).await?;
                tools::run(&at, "composer", &["install", "--no-interaction", "--no-progress"], &[], timeout).await?
            }
            "package-lock.json" if at.join("node_modules").exists() => {
                tools::run(&at, "npm", &["install", "--no-audit", "--no-fund"], &[], timeout).await?
            }
            _ => continue,
        };
        if !out.ok {
            return Err(crate::error::Error::Command { what: format!("{} in {}", name, display(&at)), log: out.log() });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn puts_back_project_names() {
        let lock = "{\n    \"name\": \"job\",\n    \"packages\": {\n        \"\": {\n            \"name\": \"job\",\n            \"dependencies\": {}\n        },\n        \"node_modules/job\": {\n            \"name\": \"job\"\n        }\n    }\n}\n";
        let fixed = fix_lock_name(lock, "artsoc").unwrap();
        assert_eq!(fixed.matches("\"name\": \"artsoc\"").count(), 2);
        assert!(fixed.contains("\"node_modules/job\": {\n            \"name\": \"job\""), "packages keep their names");
        assert_eq!(fix_lock_name(&fixed, "artsoc"), None);
    }

    #[test]
    fn reads_github_addresses() {
        for url in [
            "git@github.com:AgedGouda/projectly.git",
            "https://github.com/agedgouda/projectly",
            "https://x-access-token@github.com/agedgouda/projectly.git",
            "ssh://git@github.com/agedgouda/projectly.git/",
        ] {
            assert_eq!(github_name(url).as_deref(), Some("agedgouda/projectly"), "{url}");
        }
        assert_eq!(github_name("git@gitlab.com:a/b.git"), None);
    }

    async fn git_in(dir: &Path, args: &[&str]) {
        let out = tokio::process::Command::new("git").arg("-C").arg(dir).args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_AUTHOR_NAME", "t").env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t").env("GIT_COMMITTER_EMAIL", "t@t").output().await.unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[tokio::test]
    async fn a_forks_folder_is_not_used_for_the_original_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let fork = tmp.path().join("app");
        fs::create_dir(&fork).unwrap();
        fs::write(fork.join("a"), "").unwrap();
        git::init_with_files(&fork).await;
        git_in(&fork, &["remote", "add", "origin", "git@github.com:me/app.git"]).await;
        git_in(&fork, &["remote", "add", "upstream", "git@github.com:them/app.git"]).await;
        // Adams keeps what it fetches in `origin/*`, which here is the fork.
        let found = find(&[tmp.path().to_string_lossy().into_owned()]).await;
        assert_eq!(found.get("me/app"), Some(&fork));
        assert_eq!(found.get("them/app"), None);
        assert!(!is_checkout_of(&fork, "them/app").await);
    }

    #[tokio::test]
    async fn reinstalling_keeps_uncommitted_lock_file_work() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("composer.lock"), "{}").unwrap();
        git::init_with_files(dir).await;
        git::commit_all(dir).await;
        fs::write(dir.join("composer.lock"), "{\"mine\":1}").unwrap();
        reinstall(dir, &["composer.lock".into()]).await.unwrap();
        assert_eq!(fs::read_to_string(dir.join("composer.lock")).unwrap(), "{\"mine\":1}");
    }

    #[tokio::test]
    async fn finds_checkouts_and_catches_them_up() {
        let tmp = tempfile::tempdir().unwrap();
        let github = tmp.path().join("github");
        fs::create_dir(&github).unwrap();
        fs::write(github.join("composer.lock"), "{}").unwrap();
        git::init_with_files(&github).await;
        git::commit_all(&github).await;
        let branch = git::current_branch(&github).await.unwrap();

        let code = tmp.path().join("code");
        let mine = code.join("clients").join("projectly");
        fs::create_dir_all(&mine).unwrap();
        git_in(&mine, &["clone", "-q", github.to_str().unwrap(), "."]).await;
        git_in(&mine, &["remote", "set-url", "origin", "git@github.com:me/projectly.git"]).await;
        let found = find(&[code.to_string_lossy().into_owned()]).await;
        assert_eq!(found.get("me/projectly"), Some(&mine));
        assert!(is_checkout_of(&mine, "Me/Projectly").await);

        let url = github.to_str().unwrap();
        git::fetch_into(&mine, url, &branch, None).await.unwrap();
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Current);

        // Adams pushes an update.
        fs::write(github.join("composer.lock"), "{\"new\":1}").unwrap();
        git_in(&github, &["commit", "-qam", "update"]).await;

        // Uncommitted work is never touched.
        fs::write(mine.join("composer.lock"), "{\"mine\":1}").unwrap();
        git::fetch_into(&mine, url, &branch, None).await.unwrap();
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Changes);
        assert_eq!(fs::read_to_string(mine.join("composer.lock")).unwrap(), "{\"mine\":1}");
        git_in(&mine, &["checkout", "-q", "--", "composer.lock"]).await;

        // Unless it is exactly what's coming.
        fs::write(mine.join("composer.lock"), "{\"new\":1}").unwrap();
        let probe = catch_up(&mine, &branch).await.unwrap();
        assert_eq!(probe, CatchUp::Updated(vec!["composer.lock".into()]));
        assert_eq!(fs::read_to_string(mine.join("composer.lock")).unwrap(), "{\"new\":1}");
        git_in(&mine, &["reset", "-q", "--hard", "HEAD~1"]).await;

        git_in(&mine, &["checkout", "-qb", "feature"]).await;
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Branch("feature".into()));
        git_in(&mine, &["checkout", "-q", &branch]).await;

        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Updated(vec!["composer.lock".into()]));
        assert_eq!(fs::read_to_string(mine.join("composer.lock")).unwrap(), "{\"new\":1}");
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Current);

        // Their own unpushed commit goes on top of the new update.
        fs::write(mine.join("notes.txt"), "x").unwrap();
        git_in(&mine, &["add", "notes.txt"]).await;
        git_in(&mine, &["commit", "-qm", "mine"]).await;
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Current);
        fs::write(github.join("composer.lock"), "{\"newer\":1}").unwrap();
        git_in(&github, &["commit", "-qam", "update 2"]).await;
        git::fetch_into(&mine, url, &branch, None).await.unwrap();
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Rebased(vec!["composer.lock".into()]));
        assert_eq!(fs::read_to_string(mine.join("composer.lock")).unwrap(), "{\"newer\":1}");
        assert_eq!(fs::read_to_string(mine.join("notes.txt")).unwrap(), "x");
        let target = format!("refs/remotes/origin/{branch}");
        assert!(git::is_ancestor(&mine, &target, "HEAD").await, "their commit is on top");
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Current);

        // If both change the same file, it's left to them.
        fs::write(mine.join("composer.lock"), "{\"mine\":2}").unwrap();
        git_in(&mine, &["commit", "-qam", "mine 2"]).await;
        fs::write(github.join("composer.lock"), "{\"newest\":1}").unwrap();
        git_in(&github, &["commit", "-qam", "update 3"]).await;
        git::fetch_into(&mine, url, &branch, None).await.unwrap();
        let head = git::rev(&mine, "HEAD").await.unwrap();
        assert_eq!(catch_up(&mine, &branch).await.unwrap(), CatchUp::Ahead);
        assert_eq!(git::rev(&mine, "HEAD").await.unwrap(), head, "nothing of theirs changed");
    }
}
