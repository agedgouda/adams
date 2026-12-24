//! The whole loop on copies of the user's real repos, with a local stand-in
//! for GitHub: fix lock names, update an npm and a Composer package, push,
//! bring the pushes into the user's folder under their own unpushed commit,
//! reinstall, and check the folder is left clean.
//!
//! Run before every release: `ADAMS_E2E=~/Herd cargo test e2e -- --ignored --nocapture`.
//! Copies only; the real folders are only read.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::{
    findings::{Ecosystem, Finding},
    git, local, patch, tools,
};

const REPOS: [&str; 7] = ["artsoc", "chasecenters", "kaufmaninternational", "projectly", "projector", "reuse", "triviya"];

async fn sh(dir: &Path, program: &str, args: &[&str]) -> String {
    let out = tools::run(dir, program, args, &[("GIT_CONFIG_GLOBAL".into(), "/dev/null".into())], Duration::from_secs(900)).await.unwrap();
    assert!(out.ok, "{program} {args:?} in {}: {}", dir.display(), out.log());
    out.stdout
}

fn author() -> git::Author {
    git::Author { name: "Adams test".into(), email: "adams@example.invalid".into() }
}

fn lock_name(dir: &Path) -> Option<String> {
    let text = fs::read_to_string(dir.join("package-lock.json")).ok()?;
    serde_json::from_str::<serde_json::Value>(&text).ok()?["name"].as_str().map(String::from)
}

/// One update the way Adams makes it: in a temporary checkout named like
/// the user's folder, then pushed to the stand-in for GitHub.
async fn update(user: &Path, github: &str, branch: &str, work: &Path, ecosystem: Ecosystem) -> String {
    let leaf = user.file_name().unwrap();
    let tree = work.join("job").join(leaf);
    git::fetch_into(user, github, branch, None).await.unwrap();
    let base = git::add_worktree(user, &tree, branch).await.unwrap();
    let pick = match ecosystem {
        Ecosystem::Npm if tree.join("package-lock.json").exists() => {
            let out = tools::run(&tree, "npm", &["outdated", "--json"], &[], Duration::from_secs(300)).await.unwrap();
            let report: serde_json::Value = serde_json::from_str(&out.stdout).unwrap_or_default();
            let manifest: serde_json::Value = serde_json::from_str(&fs::read_to_string(tree.join("package.json")).unwrap()).unwrap();
            let lock: serde_json::Value = serde_json::from_str(&fs::read_to_string(tree.join("package-lock.json")).unwrap()).unwrap();
            let direct = |n: &str| ["dependencies", "devDependencies"].iter().any(|k| manifest[k][n].is_string());
            report.as_object().and_then(|o| {
                o.iter().find_map(|(name, p)| {
                    let p = if p.is_array() { &p[0] } else { p };
                    let current = lock["packages"][format!("node_modules/{name}")]["version"].as_str()?;
                    let latest = p["latest"].as_str()?;
                    let same_major = current.split('.').next() == latest.split('.').next();
                    (direct(name) && same_major && current != latest && !name.contains("rollup-")).then(|| (name.clone(), current.to_string(), latest.to_string()))
                })
            })
        }
        Ecosystem::Composer if tree.join("composer.lock").exists() => {
            let args = ["outdated", "--direct", "--locked", "--minor-only", "--format=json", "--no-interaction", "--no-plugins", "--no-scripts"];
            let out = tools::run(&tree, "composer", &args, &[], Duration::from_secs(300)).await.unwrap();
            let report: serde_json::Value = serde_json::from_str(&out.stdout).unwrap_or_default();
            report["locked"].as_array().and_then(|l| {
                l.iter().find_map(|p| {
                    let (name, current, latest) = (p["name"].as_str()?, p["version"].as_str()?, p["latest"].as_str()?);
                    (current != latest).then(|| (name.to_string(), current.to_string(), latest.to_string()))
                })
            })
        }
        _ => None,
    };
    let Some((package, current, latest)) = pick else {
        git::remove_worktree(user, &tree).await.unwrap();
        return format!("{ecosystem:?}: nothing to update");
    };
    let finding = Finding {
        ecosystem, dir: String::new(), package: package.clone(), current: vec![current.clone()], target: Some(latest.clone()),
        latest: Some(latest.clone()), released: None, major: false, severity: None, advisories: vec![], sources: Default::default(),
    };
    let name_before = lock_name(&tree);
    let result = async {
        patch::apply(&tree, &finding, &latest).await?;
        let changed = git::changed_files(&tree).await?;
        patch::check_files(&changed)?;
        patch::check_sources(&tree, &base, &changed).await?;
        git::commit(&tree, &changed, &author(), &format!("Update {package} from {current} to {latest}")).await
    }
    .await;
    let name_after = lock_name(&tree);
    git::remove_worktree(user, &tree).await.unwrap();
    match result {
        Ok(commit) => {
            assert_eq!(name_before, name_after, "{}: the update changed the project name in package-lock.json", leaf.display());
            assert!(git::push(user, github, &commit, branch, None).await.unwrap(), "push refused");
            format!("{ecosystem:?}: pushed {package} {current} -> {latest}")
        }
        Err(e) => format!("{ecosystem:?}: {package} {current} -> {latest} FAILED: {e}"),
    }
}

/// Whether `npm install` rewrites the lock file of GitHub's current state.
async fn drifts(at: &Path, github: &str, branch: &str, name: &str) -> bool {
    let copy = at.join("pristine").join(name);
    fs::create_dir_all(copy.parent().unwrap()).unwrap();
    sh(at, "git", &["clone", "--quiet", "--branch", branch, github, copy.to_str().unwrap()]).await;
    if !copy.join("package-lock.json").exists() {
        return false;
    }
    sh(&copy, "npm", &["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]).await;
    let dirty = sh(&copy, "git", &["status", "--porcelain", "--untracked-files=no"]).await;
    // A name written by an earlier Adams is fixed by Adams itself, so it doesn't count.
    let diff = sh(&copy, "git", &["diff", "-U0"]).await;
    let only_name = diff.lines().filter(|l| (l.starts_with('+') || l.starts_with('-')) && !l.starts_with("+++") && !l.starts_with("---")).all(|l| l.contains("\"name\":"));
    !dirty.trim().is_empty() && !only_name
}

async fn one_repo(herd: PathBuf, name: &'static str, root: PathBuf) -> Vec<String> {
    let real = herd.join(name);
    let mut report = vec![];
    let branch = git::current_branch(&real).await.expect("real folder is on a branch");
    let at = root.join(name);
    fs::create_dir_all(&at).unwrap();

    // GitHub as it is now, according to the real folder's last fetch.
    let github = at.join("github.git");
    sh(&at, "git", &["clone", "--quiet", "--bare", "--no-hardlinks", real.to_str().unwrap(), github.to_str().unwrap()]).await;
    let remote = git::rev(&real, &format!("refs/remotes/origin/{branch}")).await.unwrap();
    sh(&github, "git", &["update-ref", &format!("refs/heads/{branch}"), &remote]).await;
    let github = github.to_str().unwrap().to_string();

    // The user's folder: GitHub plus a commit of their own not pushed yet.
    let user = at.join("home").join(name);
    fs::create_dir_all(user.parent().unwrap()).unwrap();
    sh(&at, "git", &["clone", "--quiet", "--branch", &branch, &github, user.to_str().unwrap()]).await;
    fs::write(user.join("adams-e2e-notes.txt"), "the user's own work\n").unwrap();
    sh(&user, "git", &["add", "adams-e2e-notes.txt"]).await;
    sh(&user, "git", &["-c", "user.name=Me", "-c", "user.email=me@example.invalid", "commit", "--quiet", "-m", "my own work"]).await;
    let mine = git::rev(&user, "HEAD").await.unwrap();
    let drifted_before = drifts(&at, &github, &branch, name).await;
    if drifted_before {
        report.push("note: GitHub's package-lock.json was already out of step with package.json".into());
    }

    // The one-time lock name fix, as Adams runs it.
    let work = at.join("work");
    let tree = work.join("job").join(name);
    git::fetch_into(&user, &github, &branch, None).await.unwrap();
    let base = git::add_worktree(&user, &tree, &branch).await.unwrap();
    let fixed = local::fix_lock_names(&tree, name).await.unwrap();
    if !fixed.is_empty() {
        let commit = git::commit(&tree, &fixed, &author(), "Fix the project name in package-lock.json").await.unwrap();
        git::remove_worktree(&user, &tree).await.unwrap();
        assert!(git::push(&user, &github, &commit, &branch, None).await.unwrap());
        report.push("fixed the name in package-lock.json".into());
    } else {
        git::remove_worktree(&user, &tree).await.unwrap();
    }
    let _ = base;

    report.push(update(&user, &github, &branch, &work, Ecosystem::Npm).await);
    report.push(update(&user, &github, &branch, &work, Ecosystem::Composer).await);

    // Uncommitted work blocks the catch-up and is left exactly as it was.
    git::fetch_into(&user, &github, &branch, None).await.unwrap();
    let tracked = git::tracked_files(&user).await.unwrap();
    let probe = tracked.iter().find(|f| f.ends_with("README.md")).cloned().unwrap_or_else(|| tracked[0].clone());
    let original = fs::read(user.join(&probe)).unwrap();
    fs::write(user.join(&probe), b"in progress\n").unwrap();
    let behind = !git::is_ancestor(&user, &format!("refs/remotes/origin/{branch}"), "HEAD").await;
    let expected = if behind { local::CatchUp::Changes } else { local::CatchUp::Current };
    assert_eq!(local::catch_up(&user, &branch).await.unwrap(), expected, "{name}");
    assert_eq!(fs::read(user.join(&probe)).unwrap(), b"in progress\n");
    fs::write(user.join(&probe), original).unwrap();

    // Then Adams brings everything in, under the user's own commit.
    let outcome = local::catch_up(&user, &branch).await.unwrap();
    let files = match &outcome {
        local::CatchUp::Rebased(files) => files.clone(),
        local::CatchUp::Current => vec![],
        other => panic!("{name}: expected the pushes to come in under the user's commit, got {other:?}"),
    };
    report.push(format!("caught up: {} files changed", files.len()));
    let target = format!("refs/remotes/origin/{branch}");
    assert!(git::is_ancestor(&user, &target, "HEAD").await, "{name}: not on top of GitHub");
    let top = sh(&user, "git", &["log", "-1", "--format=%s"]).await;
    assert_eq!(top.trim(), "my own work", "{name}: the user's commit isn't on top");
    if behind {
        assert_ne!(git::rev(&user, "HEAD").await.unwrap(), mine, "{name}: the user's commit wasn't moved on top");
    } else {
        assert_eq!(git::rev(&user, "HEAD").await.unwrap(), mine, "{name}: nothing came in, so nothing should change");
    }
    assert!(user.join("adams-e2e-notes.txt").exists());

    // Reinstall where packages had been installed, as in the real folder.
    if real.join("node_modules").exists() && user.join("package-lock.json").exists() {
        fs::create_dir_all(user.join("node_modules")).unwrap();
        let all = vec!["package-lock.json".to_string()];
        local::reinstall(&user, &all).await.unwrap_or_else(|e| panic!("{name}: npm install failed: {e}"));
        report.push("npm install ran".into());
    }
    // What the user's own `npm install` would do to the lock file, unless the
    // repo was already like that before Adams touched it.
    if user.join("package-lock.json").exists() && !drifted_before {
        sh(&user, "npm", &["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]).await;
    }
    let dirty = sh(&user, "git", &["status", "--porcelain", "--untracked-files=no"]).await;
    assert!(dirty.trim().is_empty(), "{name}: the folder was left with changes:\n{dirty}{}", sh(&user, "git", &["diff"]).await.chars().take(1500).collect::<String>());
    report.push("folder clean".into());
    report
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn e2e_on_copies_of_real_repos() {
    let Ok(herd) = std::env::var("ADAMS_E2E") else {
        println!("skipped: set ADAMS_E2E to the folder holding the repos");
        return;
    };
    let herd = local::expand(&herd);
    let root = tempfile::tempdir().unwrap();
    tools::set_composer_home(root.path().join("composer-home")).unwrap();
    let mut jobs = tokio::task::JoinSet::new();
    for name in REPOS.iter().filter(|n| herd.join(n).join(".git").exists()) {
        let (herd, root) = (herd.clone(), root.path().to_path_buf());
        jobs.spawn(async move { (name, one_repo(herd, name, root).await) });
    }
    let mut failed = vec![];
    while let Some(result) = jobs.join_next().await {
        match result {
            Ok((name, lines)) => println!("E2E {name}:\n  {}", lines.join("\n  ")),
            Err(e) => failed.push(e.to_string()),
        }
    }
    assert!(failed.is_empty(), "E2E FAILURES:\n{}", failed.join("\n\n"));
}
