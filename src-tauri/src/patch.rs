//! Updates one package by changing only lock files and version constraints.

use std::{fs, path::Path};

use serde_json::Value;
use toml_edit::{DocumentMut, Item, TableLike};

use crate::{
    error::{Error, Result},
    findings::{Ecosystem, Finding},
    git, tools,
    version::{Version, is_major},
};

/// The only files an update may change, in any directory.
const ALLOWED: [&str; 6] =
    ["composer.json", "composer.lock", "package.json", "package-lock.json", "Cargo.toml", "Cargo.lock"];

const COMPOSER: [&str; 6] =
    ["--no-interaction", "--no-plugins", "--no-scripts", "--no-install", "--no-progress", "--minimal-changes"];
const NPM: [&str; 4] = ["--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"];

/// Makes the update in `root` and returns the versions now in the lock file.
pub async fn apply(root: &Path, finding: &Finding, target: &str) -> Result<Vec<String>> {
    let dir = root.join(&finding.dir);
    let package = &finding.package;
    let before = locked(finding.ecosystem, &dir, package)?;
    if before.is_empty() {
        return Err(fail(format!("{package} is not in the lock file any more")));
    }
    let bad = bad_versions(finding, &before);
    let done = |now: &[String]| is_done(&dir, finding, target, &before, now);
    let now = || locked(finding.ecosystem, &dir, package);

    match finding.ecosystem {
        Ecosystem::Composer => {
            let limit = composer_limit(finding, target);
            let limit: Vec<&str> = limit.iter().map(String::as_str).collect();
            let update = [&["update", package, "--with-dependencies"], &limit[..], &COMPOSER[..]].concat();
            // A conflict here may be cured by widening the constraint below.
            let first = tools::check(&dir, "composer", &update).await;
            if !done(&now()?) {
                let manifest = read_json(&dir.join("composer.json"))?;
                let dev = has(&manifest["require-dev"], package);
                if !dev && !has(&manifest["require"], package) {
                    first?;
                    return Err(held_back(package, target));
                }
                let wanted = format!("{package}:^{}", target.trim_start_matches('v'));
                let mut args = vec!["require", &wanted];
                args.extend(dev.then_some("--dev"));
                let result = if limit.is_empty() {
                    args.push("--with-all-dependencies");
                    args.extend(COMPOSER);
                    tools::check(&dir, "composer", &args).await
                } else {
                    // `require` can't be limited, so only let it change the constraint.
                    args.extend(["--no-update", "--no-interaction", "--no-plugins", "--no-scripts"]);
                    tools::check(&dir, "composer", &args).await?;
                    let update = [&["update", package, "--with-all-dependencies"], &limit[..], &COMPOSER[..]].concat();
                    tools::check(&dir, "composer", &update).await
                };
                if let Err(e) = result {
                    require_with_blockers(&dir, package, &wanted, dev, &limit, e).await?;
                }
            }
        }
        Ecosystem::Npm => {
            let manifest = read_json(&dir.join("package.json"))?;
            let old_lock = read_json(&dir.join("package-lock.json"))?;
            let spec = ["dependencies", "devDependencies", "optionalDependencies"]
                .iter()
                .find_map(|k| manifest[k][package].as_str());
            if let Some(spec) = spec {
                let wanted = format!("{package}@{target}");
                let mut args = vec!["install", &wanted];
                args.extend(NPM);
                // Keep an exact pin exact.
                args.extend(spec.starts_with(|c: char| c.is_ascii_digit()).then_some("--save-exact"));
                tools::check(&dir, "npm", &args).await?;
            }
            if !done(&now()?) {
                tools::check(&dir, "npm", &[&["update", package], &NPM[..]].concat()).await?;
            }
            if spec.is_none() && !done(&now()?) {
                // One override applies to every copy, so it can't serve several major versions.
                if before.iter().any(|v| is_major(v, target)) {
                    return Err(fail(format!(
                        "{package} is pinned by other packages, and {target} is a major update for \
                         at least one of them ({} installed)",
                        before.join(", ")
                    )));
                }
                let set = format!("overrides[{package}]=^{target}");
                tools::check(&dir, "npm", &["pkg", "set", &set]).await?;
                tools::check(&dir, "npm", &[&["install"], &NPM[..]].concat()).await?;
            }
            let pins = matching_pins(&manifest, &old_lock, &read_json(&dir.join("package-lock.json"))?, package);
            if !pins.is_empty() {
                let mut args = vec!["pkg", "set"];
                args.extend(pins.iter().map(String::as_str));
                tools::check(&dir, "npm", &args).await?;
                tools::check(&dir, "npm", &[&["install"], &NPM[..]].concat()).await?;
            }
        }
        Ecosystem::Cargo => {
            for old in bad.iter().filter(|v| before.contains(v)) {
                let precise = |from: &str| {
                    let spec = format!("{package}@{from}");
                    let dir = dir.clone();
                    async move {
                        tools::check(&dir, "cargo", &["update", "-p", &spec, "--precise", target]).await
                    }
                };
                let first = precise(old).await;
                if first.is_ok() {
                    continue;
                }
                if !widen_cargo(&dir, package, target).await? {
                    first?;
                }
                // Resolves the new constraint while keeping everything else where it is.
                tools::check(&dir, "cargo", &["update", "--workspace"]).await?;
                for resolved in now()?.iter().filter(|v| Version::parse(v) > Version::parse(target)) {
                    if !before.contains(resolved) {
                        precise(resolved).await?;
                    }
                }
            }
        }
    }
    check_reached(root, finding, target, &before)
}

/// An exact version, also behind an alias such as "npm:@x/core@1.2.3".
fn exact(spec: &str) -> Option<&str> {
    let version = spec.strip_prefix("npm:").map_or(Some(spec), |s| s.rsplit_once('@').map(|(_, v)| v))?;
    let version = version.trim_start_matches('=');
    let is_exact = version.starts_with(|c: char| c.is_ascii_digit())
        && version.split(['-', '+']).next().is_some_and(|v| v.split('.').count() == 3 && v.split('.').all(|n| n.parse::<u64>().is_ok()))
        && !version.contains(char::is_whitespace);
    is_exact.then_some(version)
}

/// Pins in package.json that were the exact version `package` itself asked
/// for, and have to follow now that it asks for another: vite-plus only works
/// with the one vite it names. Returns arguments for `npm pkg set`.
fn matching_pins(manifest: &Value, old_lock: &Value, new_lock: &Value, package: &str) -> Vec<String> {
    let needs = |lock: &Value| lock["packages"][format!("node_modules/{package}")]["dependencies"].clone();
    let (old, new) = (needs(old_lock), needs(new_lock));
    let mut pins = Vec::new();
    for (name, wanted) in new.as_object().into_iter().flatten() {
        let (Some(wanted), Some(had)) = (wanted.as_str(), old[name].as_str()) else { continue };
        if wanted == had || exact(wanted).is_none() || exact(had).is_none() {
            continue;
        }
        let bare = |spec: &str| spec.trim_start_matches('=').to_string();
        for section in ["dependencies", "devDependencies", "optionalDependencies", "overrides"] {
            if manifest[section][name].as_str().is_some_and(|pin| bare(pin) == bare(had)) {
                pins.push(format!("{section}[{name}]={}", bare(wanted)));
            }
        }
    }
    pins
}

/// Composer goes to the newest version it may, so hold it to the target when
/// that isn't the latest because the latest is too new.
fn composer_limit(finding: &Finding, target: &str) -> Vec<String> {
    let older = finding.severity.is_none() && finding.latest.as_deref().is_some_and(|l| l != target);
    if older { vec!["--with".into(), format!("{}:{target}", finding.package)] } else { vec![] }
}

/// Versions that must go. Dependabot doesn't say which ones are installed.
fn bad_versions(finding: &Finding, before: &[String]) -> Vec<String> {
    if finding.current.is_empty() { before.to_vec() } else { finding.current.clone() }
}

/// A plain update only has to move the project's own dependency: other
/// packages may keep their own older copies. A security fix must replace
/// every vulnerable copy.
fn only_direct(finding: &Finding) -> bool {
    finding.ecosystem == Ecosystem::Npm && finding.severity.is_none() && finding.advisories.is_empty()
}

fn is_done(dir: &Path, finding: &Finding, target: &str, before: &[String], now: &[String]) -> bool {
    let target = Version::parse(target);
    if only_direct(finding) {
        return npm_direct(dir, &finding.package).is_some_and(|v| Version::parse(&v) >= target);
    }
    let bad = bad_versions(finding, before);
    now != before && now.iter().all(|v| Version::parse(v) >= target || !bad.contains(v))
}

/// The versions now in the lock file, or an error if the update isn't in it.
/// `before` is what was locked at first.
pub fn check_reached(root: &Path, finding: &Finding, target: &str, before: &[String]) -> Result<Vec<String>> {
    let dir = root.join(&finding.dir);
    let now = locked(finding.ecosystem, &dir, &finding.package)?;
    if !is_done(&dir, finding, target, before, &now) {
        return Err(held_back(&finding.package, target));
    }
    match npm_direct(&dir, &finding.package).filter(|_| only_direct(finding)) {
        Some(version) => Ok(vec![version]),
        None => Ok(now),
    }
}

/// The vendor or scope that a package shares with others, such as "symfony/".
/// Cargo has no such thing.
pub fn family(finding: &Finding) -> Option<&str> {
    let package = &finding.package;
    let family = &package[..=package.find('/')?];
    match finding.ecosystem {
        Ecosystem::Composer => Some(family),
        Ecosystem::Npm => family.starts_with('@').then_some(family),
        Ecosystem::Cargo => None,
    }
}

/// Packages Composer kept at their locked version although the update needs
/// them to move, read from its error, with the version they must reach when
/// Composer says so ("conflict with statamic/eloquent-driver <5.14.0").
fn blockers(log: &str) -> Vec<(String, Option<String>)> {
    let mut found: Vec<(String, Option<String>)> = Vec::new();
    for line in log.lines().filter(|l| l.contains("is locked to version") && l.contains("not requested")) {
        let Some(name) = line.trim().trim_start_matches('-').split_whitespace().next() else { continue };
        let name = name.to_lowercase();
        let marker = format!("conflict with {name} <");
        let min = log.lines().find_map(|l| {
            let rest = &l[l.to_lowercase().find(&marker)? + marker.len()..];
            Some(rest.trim().trim_end_matches('.').trim_start_matches('v').to_string())
        });
        if !found.iter().any(|(n, _)| *n == name) {
            found.push((name, min));
        }
    }
    found
}

/// Retries a `composer require` that failed because other locked packages
/// had to move with it, as `composer require statamic/cms:^6.44.3
/// statamic/eloquent-driver:^5.14 --with-all-dependencies` would.
async fn require_with_blockers(dir: &Path, package: &str, wanted: &str, dev: bool, limit: &[&str], error: Error) -> Result<()> {
    let mut error = error;
    let mut also: Vec<(String, Option<String>)> = Vec::new();
    for _ in 0..3 {
        let Error::Command { log, .. } = &error else { return Err(error) };
        let new: Vec<_> = blockers(log).into_iter().filter(|(b, _)| b != package && !also.iter().any(|(a, _)| a == b)).collect();
        if new.is_empty() {
            return Err(error);
        }
        also.extend(new);
        let manifest = read_json(&dir.join("composer.json"))?;
        let mut requires = vec![(wanted.to_string(), dev)];
        for (name, min) in &also {
            if let Some(min) = min {
                requires.push((format!("{name}:^{min}"), has(&manifest["require-dev"], name)));
            }
        }
        for (spec, dev) in &requires {
            let mut args = vec!["require", spec.as_str(), "--no-update", "--no-interaction", "--no-plugins", "--no-scripts"];
            args.extend(dev.then_some("--dev"));
            tools::check(dir, "composer", &args).await?;
        }
        let mut update = vec!["update", package];
        update.extend(also.iter().map(|(n, _)| n.as_str()));
        update.push("--with-all-dependencies");
        update.extend(limit);
        update.extend(COMPOSER);
        match tools::check(dir, "composer", &update).await {
            Ok(_) => return Ok(()),
            Err(e) => error = e,
        }
    }
    Err(error)
}

/// Updates a package together with the rest of its family, for those that
/// only accept each other's matching versions. `others` are the family's
/// other findings. Returns the versions of `finding`'s package.
pub async fn apply_family(root: &Path, finding: &Finding, target: &str, others: &[Finding]) -> Result<Vec<String>> {
    let family = family(finding).ok_or_else(|| held_back(&finding.package, target))?;
    let dir = root.join(&finding.dir);
    match finding.ecosystem {
        Ecosystem::Composer => {
            let all = format!("{family}*");
            let limit = composer_limit(finding, target);
            let limit: Vec<&str> = limit.iter().map(String::as_str).collect();
            let args = [&["update", &all, "--with-all-dependencies"], &limit[..], &COMPOSER[..]].concat();
            tools::check(&dir, "composer", &args).await?;
        }
        Ecosystem::Npm => {
            let manifest = read_json(&dir.join("package.json"))?;
            let mut specs = Vec::new();
            let targets = others.iter().filter_map(|f| Some((&f.package, f.target.as_deref()?)));
            for (package, target) in targets.chain([(&finding.package, target)]) {
                for section in ["dependencies", "devDependencies", "optionalDependencies"] {
                    if let Some(spec) = manifest[section][package].as_str() {
                        let exact = spec.starts_with(|c: char| c.is_ascii_digit());
                        specs.push(format!("{section}[{package}]={}{target}", if exact { "" } else { "^" }));
                    }
                }
            }
            if !specs.is_empty() {
                let mut args = vec!["pkg", "set"];
                args.extend(specs.iter().map(String::as_str));
                tools::check(&dir, "npm", &args).await?;
            }
            // npm won't move locked packages that hold each other in place, so
            // it has to choose this family's versions afresh.
            let path = dir.join("package-lock.json");
            let mut lock = read_json(&path)?;
            if let Some(packages) = lock["packages"].as_object_mut() {
                packages.retain(|k, _| !k.rsplit("node_modules/").next().is_some_and(|n| n.starts_with(family)) || k.is_empty());
            }
            fs::write(&path, serde_json::to_vec_pretty(&lock)?)?;
            tools::check(&dir, "npm", &[&["install"], &NPM[..]].concat()).await?;
        }
        Ecosystem::Cargo => {}
    }
    let after = locked(finding.ecosystem, &dir, &finding.package)?;
    let wanted = Version::parse(target);
    let done = after.iter().all(|v| Version::parse(v) >= wanted || (!finding.current.is_empty() && !finding.current.contains(v)));
    if done && !after.is_empty() { Ok(after) } else { Err(held_back(&finding.package, target)) }
}

fn fail(message: String) -> Error {
    Error::Tool(message)
}

fn held_back(package: &str, target: &str) -> Error {
    fail(format!("{package} can't reach {target}: another package holds it back"))
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// Composer names ignore case.
fn has(section: &Value, package: &str) -> bool {
    section.as_object().is_some_and(|o| o.keys().any(|k| k.eq_ignore_ascii_case(package)))
}

/// The version of the project's own copy of an npm package.
fn npm_direct(dir: &Path, package: &str) -> Option<String> {
    let lock = read_json(&dir.join("package-lock.json")).ok()?;
    lock["packages"][format!("node_modules/{package}")]["version"].as_str().map(String::from)
}

pub fn lock_file(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Composer => "composer.lock",
        Ecosystem::Npm => "package-lock.json",
        Ecosystem::Cargo => "Cargo.lock",
    }
}

/// Every version of a package in the lock file, lowest first.
pub fn locked(ecosystem: Ecosystem, dir: &Path, package: &str) -> Result<Vec<String>> {
    let mut found: Vec<String> = match ecosystem {
        Ecosystem::Composer => {
            let lock = read_json(&dir.join("composer.lock"))?;
            ["packages", "packages-dev"]
                .iter()
                .filter_map(|k| lock[k].as_array())
                .flatten()
                .filter(|p| p["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(package)))
                .filter_map(|p| p["version"].as_str().map(Into::into))
                .collect()
        }
        Ecosystem::Npm => {
            let lock = read_json(&dir.join("package-lock.json"))?;
            let suffix = format!("node_modules/{package}");
            let ours = |k: &str| k == suffix || k.ends_with(&format!("/{suffix}"));
            let packages = lock["packages"].as_object().into_iter().flatten();
            packages
                .filter(|(k, _)| ours(k))
                .filter_map(|(_, p)| p["version"].as_str().map(Into::into))
                .collect()
        }
        Ecosystem::Cargo => {
            let lock = read_toml(&dir.join("Cargo.lock"))?;
            let packages = lock.get("package").and_then(Item::as_array_of_tables).into_iter().flatten();
            packages
                .filter(|p| p.get("name").and_then(Item::as_str) == Some(package))
                .filter_map(|p| p.get("version")?.as_str().map(Into::into))
                .collect()
        }
    };
    found.sort_by_key(|v| Version::parse(v));
    found.dedup();
    Ok(found)
}

fn read_toml(path: &Path) -> Result<DocumentMut> {
    let text = fs::read_to_string(path)?;
    text.parse().map_err(|e| fail(format!("{}: {e}", path.display())))
}

/// Raises the version of a dependency in every manifest under `dir`. Returns
/// whether any of them listed it.
async fn widen_cargo(dir: &Path, package: &str, target: &str) -> Result<bool> {
    let mut any = false;
    for file in git::tracked_files(dir).await? {
        if file != "Cargo.toml" && !file.ends_with("/Cargo.toml") {
            continue;
        }
        let path = dir.join(file);
        let mut doc = read_toml(&path)?;
        if widen(&mut doc, package, target) {
            fs::write(&path, doc.to_string())?;
            any = true;
        }
    }
    Ok(any)
}

fn widen(doc: &mut DocumentMut, package: &str, target: &str) -> bool {
    let mut any = widen_sections(doc.as_table_mut(), package, target);
    if let Some(workspace) = doc.get_mut("workspace").and_then(Item::as_table_like_mut) {
        any |= widen_sections(workspace, package, target);
    }
    if let Some(targets) = doc.get_mut("target").and_then(Item::as_table_like_mut) {
        for (_, item) in targets.iter_mut() {
            if let Some(table) = item.as_table_like_mut() {
                any |= widen_sections(table, package, target);
            }
        }
    }
    any
}

fn widen_sections(table: &mut dyn TableLike, package: &str, target: &str) -> bool {
    let mut any = false;
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(deps) = table.get_mut(section).and_then(Item::as_table_like_mut) else { continue };
        for (key, item) in deps.iter_mut() {
            let name = item.get("package").and_then(Item::as_str).unwrap_or(key.get());
            if name != package {
                continue;
            }
            let version = if item.is_str() { Some(item) } else { item.get_mut("version") };
            // No version means it comes from the workspace, a path or git.
            let Some(value) = version.and_then(Item::as_value_mut) else { continue };
            let decor = value.decor().clone();
            let exact = if value.as_str().is_some_and(|v| v.starts_with('=')) { "=" } else { "" };
            *value = format!("{exact}{target}").into();
            *value.decor_mut() = decor;
            any = true;
        }
    }
    any
}

/// The sites an npm lock file downloads packages from.
fn download_hosts(lock: &str) -> std::collections::BTreeSet<String> {
    lock.lines()
        .filter_map(|l| l.trim().strip_prefix("\"resolved\": \""))
        .map(|url| {
            let url = url.trim_end_matches([',', '"']);
            match url.split_once("://") {
                Some((scheme, rest)) => format!("{scheme}://{}", rest.split('/').next().unwrap_or_default()),
                None => url.split(':').next().unwrap_or(url).to_string(),
            }
        })
        .collect()
}

/// Fails if an npm lock file now downloads from a site it didn't use before,
/// such as a tarball URL, which npm is otherwise told to allow.
pub async fn check_sources(root: &Path, base: &str, changed: &[String]) -> Result<()> {
    for file in changed.iter().filter(|f| f.rsplit('/').next() == Some("package-lock.json")) {
        let before = download_hosts(&String::from_utf8_lossy(&git::show_bytes(root, base, file).await.unwrap_or_default()));
        // A fix may have deleted it.
        let after = download_hosts(&fs::read_to_string(root.join(file)).unwrap_or_default());
        let new: Vec<String> = after.difference(&before).cloned().collect();
        if !new.is_empty() {
            return Err(fail(format!("The update would download packages from somewhere new: {}", new.join(", "))));
        }
    }
    Ok(())
}

/// Whether a file is a manifest or a lock file.
pub fn is_manifest(path: &str) -> bool {
    ALLOWED.contains(&path.rsplit('/').next().unwrap_or(path))
}

/// Fails if the update touched anything but manifests and lock files.
pub fn check_files(changed: &[String]) -> Result<()> {
    if changed.is_empty() {
        return Err(fail("The update changed nothing".into()));
    }
    let bad: Vec<&str> = changed.iter().map(String::as_str).filter(|p| !is_manifest(p)).collect();
    if bad.is_empty() {
        return Ok(());
    }
    Err(fail(format!("The update changed other files: {}", bad.join(", "))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_new_download_sites() {
        let lock = r#"
            "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
            "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz",
            "resolved": "git+ssh://git@github.com/me/c.git#abc","#;
        let hosts: Vec<String> = download_hosts(lock).into_iter().collect();
        assert_eq!(hosts, ["git+ssh://git@github.com", "https://registry.npmjs.org"]);
    }

    #[test]
    fn reads_packages_composer_held_back() {
        let log = "  Problem 1
    - Root composer.json requires statamic/cms ^6.44.3 -> satisfiable by statamic/cms[v6.44.3, v6.45.0].
    - statamic/eloquent-driver is locked to version v5.13.0 and an update of this package was not requested.
    - statamic/cms[v6.44.3, ..., v6.45.0] conflict with statamic/eloquent-driver <5.14.0.";
        assert_eq!(blockers(log), [("statamic/eloquent-driver".to_string(), Some("5.14.0".to_string()))]);
        assert!(blockers("nothing").is_empty());
    }

    #[test]
    fn widens_only_the_right_dependency() {
        let toml = r#"[package]
name = "a" # keep me

[dependencies]
rand = "0.8"
other = { version = "1", features = ["x"] }
renamed = { package = "rand", version = "0.8", default-features = false }
local = { path = "../local" }

[target.'cfg(unix)'.dev-dependencies]
rand = "=0.8.1" # pinned

[workspace.dependencies]
rand = { version = "0.8" }
"#;
        let mut doc: DocumentMut = toml.parse().unwrap();
        assert!(widen(&mut doc, "rand", "0.9.2"));
        let expected = toml
            .replace("\"0.8\"", "\"0.9.2\"")
            .replace("\"=0.8.1\" # pinned", "\"=0.9.2\" # pinned");
        assert_eq!(doc.to_string(), expected);
        assert!(!widen(&mut doc, "local", "2.0.0"));
        assert!(!widen(&mut doc, "missing", "2.0.0"));
    }

    /// Needs crates.io, or these versions in cargo's cache: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn updates_cargo_packages() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("src")).unwrap();
        fs::write(root.join("src/lib.rs"), "").unwrap();
        let manifest = "[package]\nname = \"t\"\nedition = \"2024\"\n\n[dependencies]\nbase64 = \"0.21\"\nthiserror = \"2.0.18\"\n";
        fs::write(root.join("Cargo.toml"), manifest).unwrap();
        fs::write(root.join(".gitignore"), "target\n").unwrap();
        tools::check(root, "cargo", &["generate-lockfile"]).await.unwrap();
        tools::check(root, "cargo", &["update", "-p", "thiserror", "--precise", "2.0.18"]).await.unwrap();
        git::init_with_files(root).await;
        git::commit_all(root).await;

        let finding = |package: &str, current: &str| Finding {
            ecosystem: Ecosystem::Cargo,
            dir: String::new(),
            package: package.into(),
            current: vec![current.into()],
            target: None,
            latest: None,
            released: None,
            major: false,
            severity: None,
            advisories: vec![],
            sources: Default::default(),
        };
        // Within the constraint: only the lock file changes.
        let now = apply(root, &finding("thiserror", "2.0.18"), "2.0.21").await.unwrap();
        assert_eq!(now, ["2.0.21"]);
        assert_eq!(git::changed_files(root).await.unwrap(), ["Cargo.lock"]);
        // Outside it: the constraint is raised too.
        let now = apply(root, &finding("base64", "0.21.7"), "0.22.1").await.unwrap();
        assert_eq!(now, ["0.22.1"]);
        assert_eq!(git::changed_files(root).await.unwrap(), ["Cargo.lock", "Cargo.toml"]);
        assert!(fs::read_to_string(root.join("Cargo.toml")).unwrap().contains("base64 = \"0.22.1\""));
    }

    /// Needs network and npm: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn updates_packages_that_need_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let names = ["@tiptap/core", "@tiptap/pm", "@tiptap/markdown", "@tiptap/starter-kit", "@tiptap/vue-3"];
        let deps = names.map(|n| format!("\"{n}\":\"3.35.2\"")).join(",");
        fs::write(root.join("package.json"), format!(r#"{{"name":"t","version":"1.0.0","dependencies":{{{deps}}}}}"#)).unwrap();
        tools::check(root, "npm", &[&["install"], &NPM[..]].concat()).await.unwrap();
        let widened = fs::read_to_string(root.join("package.json")).unwrap().replace("\"3.35.2\"", "\"^3.35.2\"");
        let widened = widened.replace("\"@tiptap/core\":\"^3.35.2\",", "");
        assert!(!widened.contains("core"));
        fs::write(root.join("package.json"), widened).unwrap();
        tools::check(root, "npm", &[&["install"], &NPM[..]].concat()).await.unwrap();
        git::init_with_files(root).await;
        git::commit_all(root).await;

        let finding = |package: &str| Finding {
            ecosystem: Ecosystem::Npm,
            dir: String::new(),
            package: package.into(),
            current: vec!["3.35.2".into()],
            target: Some("3.35.3".into()),
            latest: None,
            released: None,
            major: false,
            severity: None,
            advisories: vec![],
            sources: Default::default(),
        };
        let markdown = finding("@tiptap/markdown");
        assert!(apply(root, &markdown, "3.35.3").await.is_err());
        git::restore(root).await.unwrap();
        let others = ["@tiptap/pm", "@tiptap/starter-kit", "@tiptap/vue-3"].map(finding);
        let now = apply_family(root, &markdown, "3.35.3", &others).await.unwrap();
        assert!(Version::parse(&now[0]) >= Version::parse("3.35.3"), "{now:?}");
        assert_eq!(git::changed_files(root).await.unwrap(), ["package-lock.json", "package.json"]);
    }

    /// An older version is chosen when the latest is too new, so it mustn't
    /// end up on the latest. Needs network, npm and Composer.
    #[tokio::test]
    #[ignore]
    async fn goes_no_further_than_the_chosen_version() {
        let composer = |spec: &str| format!(r#"{{"name":"t/t","require":{{"psr/log":"{spec}"}}}}"#);
        for (ecosystem, package, spec, from, to, latest) in [
            (Ecosystem::Composer, "psr/log", "^3.0", "3.0.0", "3.0.1", "3.0.2"),
            (Ecosystem::Composer, "psr/log", "3.0.0", "3.0.0", "3.0.1", "3.0.2"),
            (Ecosystem::Npm, "lodash", "^4.17.15", "4.17.15", "4.17.20", "4.17.21"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            if ecosystem == Ecosystem::Composer {
                fs::write(root.join("composer.json"), composer("3.0.0")).unwrap();
                tools::check(root, "composer", &["update", "--no-install", "--no-interaction"]).await.unwrap();
                fs::write(root.join("composer.json"), composer(spec)).unwrap();
                tools::check(root, "composer", &["update", "--lock", "--no-install", "--no-interaction"]).await.unwrap();
            } else {
                let manifest = |spec: &str| format!(r#"{{"name":"t","version":"1.0.0","dependencies":{{"lodash":"{spec}"}}}}"#);
                for spec in [from, spec] {
                    fs::write(root.join("package.json"), manifest(spec)).unwrap();
                    tools::check(root, "npm", &[&["install"], &NPM[..]].concat()).await.unwrap();
                }
            }
            assert_eq!(locked(ecosystem, root, package).unwrap().iter().map(|v| v.trim_start_matches('v')).collect::<Vec<_>>(), [from]);
            let finding = Finding {
                ecosystem, dir: String::new(), package: package.into(), current: vec![from.into()], target: Some(to.into()),
                latest: Some(latest.into()), released: None, major: false, severity: None, advisories: vec![], sources: Default::default(),
            };
            let now = apply(root, &finding, to).await.unwrap();
            assert_eq!(now.iter().map(|v| v.trim_start_matches('v')).collect::<Vec<_>>(), [to], "{package} {spec}");
        }
    }

    /// Needs network and npm: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn moves_the_pins_a_package_needs_along_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let manifest = r#"{"name":"t","version":"1.0.0","devDependencies":{"vite":"npm:@voidzero-dev/vite-plus-core@8.4.2000",
            "vite-plus":"1.10.0"},"overrides":{"vite":"npm:@voidzero-dev/vite-plus-core@8.4.2000"}}"#;
        fs::write(root.join("package.json"), manifest).unwrap();
        tools::check(root, "npm", &[&["install"], &NPM[..]].concat()).await.unwrap();
        git::init_with_files(root).await;
        git::commit_all(root).await;
        let finding = Finding {
            ecosystem: Ecosystem::Npm,
            dir: String::new(),
            package: "vite-plus".into(),
            current: vec!["1.10.0".into()],
            target: None,
            latest: None,
            released: None,
            major: false,
            severity: None,
            advisories: vec![],
            sources: Default::default(),
        };
        assert_eq!(apply(root, &finding, "1.11.1").await.unwrap(), ["1.11.1"]);
        let manifest = read_json(&root.join("package.json")).unwrap();
        let wanted = "npm:@voidzero-dev/vite-plus-core@8.4.4001";
        assert_eq!(manifest["devDependencies"]["vite"], wanted);
        assert_eq!(manifest["overrides"]["vite"], wanted);
        assert_eq!(npm_direct(root, "vite").as_deref(), Some("8.4.4001"));
        assert_eq!(git::changed_files(root).await.unwrap(), ["package-lock.json", "package.json"]);
    }

    #[test]
    fn only_pins_that_matched_the_package_follow_it() {
        let lock = |vite: &str, lint: &str, range: &str| {
            serde_json::json!({"packages": {"node_modules/kit": {"dependencies": {"vite": vite, "lint": lint, "loose": range}}}})
        };
        let old = lock("npm:@x/core@1.0.0", "=2.0.0", "^3.0.0");
        let new = lock("npm:@x/core@1.1.0", "=2.1.0", "^3.1.0");
        let manifest = serde_json::json!({
            "devDependencies": {"vite": "npm:@x/core@1.0.0", "lint": "2.0.0", "loose": "^3.0.0"},
            "overrides": {"vite": "npm:@x/core@1.0.0", "lint": "1.9.0"},
        });
        let mut pins = matching_pins(&manifest, &old, &new, "kit");
        pins.sort();
        assert_eq!(pins, ["devDependencies[lint]=2.1.0", "devDependencies[vite]=npm:@x/core@1.1.0", "overrides[vite]=npm:@x/core@1.1.0"]);
        assert!(matching_pins(&manifest, &old, &old, "kit").is_empty());
        assert_eq!(exact("1.x"), None);
        assert_eq!(exact("1.0.0 - 2.0.0"), None);
        assert_eq!(exact("1.0.0-rc.1"), Some("1.0.0-rc.1"));
    }

    #[test]
    fn allows_only_manifests_and_lock_files() {
        let check = |files: &[&str]| check_files(&files.iter().map(|f| f.to_string()).collect::<Vec<_>>());
        assert!(check(&["package.json", "web/package-lock.json", "a/b/Cargo.lock"]).is_ok());
        assert!(check(&[]).is_err());
        let err = check(&["package.json", "src/index.js", "xpackage.json"]).unwrap_err().to_string();
        assert!(err.ends_with("src/index.js, xpackage.json"), "{err}");
    }

    #[test]
    fn reads_locked_versions() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("package-lock.json"),
            r#"{"packages":{"node_modules/a":{"version":"1.10.0"},"node_modules/b/node_modules/a":{"version":"1.9.0"},
               "node_modules/@x/a":{"version":"3.0.0"},"node_modules/b":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        assert_eq!(locked(Ecosystem::Npm, dir.path(), "a").unwrap(), ["1.9.0", "1.10.0"]);
        assert_eq!(locked(Ecosystem::Npm, dir.path(), "@x/a").unwrap(), ["3.0.0"]);
        assert_eq!(locked(Ecosystem::Cargo, dir.path(), "a").unwrap(), ["0.2.0"]);
    }
}
