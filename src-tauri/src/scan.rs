//! Runs the audit and outdated tools on each lock file in a checkout.

use std::{collections::BTreeSet, fs, path::Path};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::{
    error::{Error, Result},
    findings::{Advisory, Ecosystem, Found, Severity, ghsa},
    git, tools,
    version::{fix_from_affected, fix_from_patched},
};

/// Plugins and scripts are code from the repo's packages; a scan needs neither.
const COMPOSER: [&str; 5] =
    ["--locked", "--format=json", "--no-interaction", "--no-plugins", "--no-scripts"];

#[derive(Default)]
pub struct Report {
    pub found: Vec<Found>,
    /// Tools that failed. The others still count.
    pub errors: Vec<String>,
    /// The source and directory of each tool that failed.
    pub failed: Vec<(String, String)>,
}

impl Report {
    /// Fills in what the tools that failed said last time, so that a problem
    /// doesn't seem to have gone away.
    pub fn keep_failed(&mut self, old: &[Found]) {
        let missed = |f: &&Found| self.failed.iter().any(|(source, dir)| *source == f.source && *dir == f.dir);
        let kept: Vec<Found> = old.iter().filter(missed).cloned().collect();
        self.found.extend(kept);
    }
}

/// Scans a disposable checkout. It may be modified, so never pass a real one.
pub async fn scan(root: &Path) -> Result<Report> {
    let mut report = Report::default();
    for file in git::tracked_files(root).await? {
        let Some((ecosystem, dir)) = lock_file(&file) else { continue };
        let at = root.join(dir);
        let results = match ecosystem {
            Ecosystem::Composer => {
                let args = [&["outdated", "--direct"], &COMPOSER[..]].concat();
                let (a, o) = tokio::join!(
                    audit(root, ecosystem, dir),
                    tools::json(&at, "composer", &args),
                );
                vec![a, o.and_then(|t| composer_outdated(&t, dir))]
            }
            Ecosystem::Npm => {
                // First, because the next line changes the manifest.
                let audit = audit(root, ecosystem, dir).await;
                let lock = read_json(&at.join("package-lock.json"));
                let outdated = match merge_dev_dependencies(&at.join("package.json")) {
                    Ok(()) => tools::json(&at, "npm", &["outdated", "--json"]).await,
                    Err(e) => Err(e),
                };
                vec![audit, outdated.and_then(|t| npm_outdated(&t, dir, &lock?))]
            }
            Ecosystem::Cargo => {
                let (a, o) = tokio::join!(
                    audit(root, ecosystem, dir),
                    tools::json(&at, "cargo", &["outdated", "--format", "json", "--root-deps-only"]),
                );
                vec![a, o.and_then(|t| cargo_outdated(&t, dir))]
            }
        };
        for (kind, result) in ["audit", "outdated"].into_iter().zip(results) {
            match result {
                Ok(found) => report.found.extend(found),
                Err(e) => {
                    report.errors.push(if dir.is_empty() { e.to_string() } else { format!("{dir}: {e}") });
                    report.failed.push((format!("{} {kind}", ecosystem.name()), dir.to_string()));
                }
            }
        }
    }
    Ok(report)
}

/// Known vulnerabilities in one lock file.
pub async fn audit(root: &Path, ecosystem: Ecosystem, dir: &str) -> Result<Vec<Found>> {
    let at = root.join(dir);
    match ecosystem {
        Ecosystem::Composer => {
            let json = tools::json(&at, "composer", &[&["audit"], &COMPOSER[..]].concat()).await?;
            composer_audit(&json, dir, &read_json(&at.join("composer.lock"))?)
        }
        Ecosystem::Npm => {
            let json = tools::json(&at, "npm", &["audit", "--json", "--package-lock-only"]).await?;
            npm_audit(&json, dir, &read_json(&at.join("package-lock.json"))?)
        }
        Ecosystem::Cargo => cargo_audit(&tools::json(&at, "cargo", &["audit", "--json"]).await?, dir),
    }
}

/// The ecosystem and directory of a lock file, or `None` for any other file.
pub fn lock_file(path: &str) -> Option<(Ecosystem, &str)> {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    if dir.split('/').any(|d| d == "node_modules" || d == "vendor") {
        return None;
    }
    let ecosystem = match name {
        "composer.lock" => Ecosystem::Composer,
        "package-lock.json" => Ecosystem::Npm,
        "Cargo.lock" => Ecosystem::Cargo,
        _ => return None,
    };
    Some((ecosystem, dir))
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// With nothing installed, `npm outdated` skips dev dependencies. Listing
/// them as normal ones in the throwaway checkout makes it report them.
fn merge_dev_dependencies(path: &Path) -> Result<()> {
    let mut manifest = read_json(path)?;
    let Some(root) = manifest.as_object_mut() else { return Ok(()) };
    let mut all = Map::new();
    for key in ["devDependencies", "optionalDependencies", "dependencies"] {
        if let Some(Value::Object(deps)) = root.remove(key) {
            all.extend(deps);
        }
    }
    root.insert("dependencies".into(), Value::Object(all));
    fs::write(path, serde_json::to_vec(&manifest)?)?;
    Ok(())
}

fn text(v: &Value, key: &str) -> Option<String> {
    v[key].as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

/// PHP writes an empty map as `[]`, and a list with gaps as an object.
fn values(v: &Value) -> Vec<&Value> {
    match v {
        Value::Array(a) => a.iter().collect(),
        Value::Object(o) => o.values().collect(),
        _ => vec![],
    }
}

fn parse<T: for<'a> Deserialize<'a>>(tool: &str, json: &str) -> Result<T> {
    serde_json::from_str(json).map_err(|e| Error::Tool(format!("{tool}: unexpected output ({e})")))
}

fn composer_audit(json: &str, dir: &str, lock: &Value) -> Result<Vec<Found>> {
    let report: Value = parse("composer audit", json)?;
    if report.get("advisories").is_none() {
        return Err(Error::Tool("composer audit: no advisories section in the output".into()));
    }
    let version = |name: &str| {
        ["packages", "packages-dev"]
            .iter()
            .flat_map(|k| values(&lock[k]))
            .find(|p| p["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(name)))
            .and_then(|p| text(p, "version"))
    };
    let mut out = Vec::new();
    for a in values(&report["advisories"]).into_iter().flat_map(values) {
        let Some(package) = text(a, "packageName") else { continue };
        let current = version(&package);
        let url = text(a, "link");
        let id = url
            .as_deref()
            .and_then(ghsa)
            .or_else(|| values(&a["sources"]).iter().find_map(|s| ghsa(s["remoteId"].as_str()?)))
            .or_else(|| text(a, "cve"))
            .or_else(|| text(a, "advisoryId"));
        let fixed = current.as_ref().and_then(|c| fix_from_affected(a["affectedVersions"].as_str()?, c));
        out.push(Found {
            source: "composer audit".into(),
            ecosystem: Ecosystem::Composer,
            dir: dir.into(),
            package,
            current: current.into_iter().collect(),
            latest: None,
            released: None,
            advisory: Some(Advisory {
                id: id.unwrap_or_default(),
                title: text(a, "title").unwrap_or_default(),
                severity: Severity::parse(a["severity"].as_str().unwrap_or_default()),
                url,
                fixed,
            }),
        });
    }
    Ok(out)
}

fn composer_outdated(json: &str, dir: &str) -> Result<Vec<Found>> {
    let report: Value = parse("composer outdated", json)?;
    let packages = values(&report["locked"]).into_iter();
    Ok(packages
        .filter(|p| p["latest-status"] != "up-to-date")
        .filter_map(|p| {
            let (name, version, latest) = (text(p, "name")?, text(p, "version")?, text(p, "latest")?);
            let mut found = outdated("composer", Ecosystem::Composer, dir, name, version, latest)?;
            found.released = text(p, "latest-release-date");
            Some(found)
        })
        .collect())
}

/// npm reports its own failures as JSON too.
fn npm_report(tool: &str, json: &str) -> Result<Value> {
    let report: Value = if json.is_empty() { Value::Null } else { parse(tool, json)? };
    match report.get("error") {
        // A package called "error" would have a "latest" field.
        Some(e) if e.get("latest").is_none() => {
            let why = text(e, "summary").or_else(|| text(e, "code")).or_else(|| text(&report, "message"));
            Err(Error::Tool(format!("{tool}: {}", why.unwrap_or_else(|| "failed".into()))))
        }
        _ => Ok(report),
    }
}

fn npm_audit(json: &str, dir: &str, lock: &Value) -> Result<Vec<Found>> {
    let report = npm_report("npm audit", json)?;
    let mut out = Vec::new();
    for v in values(&report["vulnerabilities"]) {
        let Some(package) = text(v, "name") else { continue };
        let current: BTreeSet<String> = values(&v["nodes"])
            .into_iter()
            .filter_map(|n| text(&lock["packages"][n.as_str()?], "version"))
            .collect();
        // Entries in `via` that are plain names mean "vulnerable through that
        // package", which has its own entry.
        for a in values(&v["via"]).into_iter().filter(|a| a.is_object()) {
            let url = text(a, "url");
            let range = a["range"].as_str().unwrap_or_default();
            let fixes = current.iter().filter_map(|c| fix_from_affected(range, c));
            out.push(Found {
                source: "npm audit".into(),
                ecosystem: Ecosystem::Npm,
                dir: dir.into(),
                package: package.clone(),
                current: current.iter().cloned().collect(),
                latest: None,
                released: None,
                advisory: Some(Advisory {
                    id: url.as_deref().and_then(ghsa).unwrap_or_else(|| format!("npm-{}", a["source"])),
                    title: text(a, "title").unwrap_or_default(),
                    severity: Severity::parse(a["severity"].as_str().unwrap_or_default()),
                    url,
                    fixed: fixes.max_by_key(|f| crate::version::Version::parse(f)),
                }),
            });
        }
    }
    Ok(out)
}

fn npm_outdated(json: &str, dir: &str, lock: &Value) -> Result<Vec<Found>> {
    let report = npm_report("npm outdated", json)?;
    let Some(packages) = report.as_object() else { return Ok(vec![]) };
    Ok(packages
        .iter()
        .filter_map(|(name, p)| {
            // With several dependents the value is a list; the latest version is the same in each.
            let latest = text(p, "latest").or_else(|| text(&p[0], "latest"))?;
            let version = |name: &str| text(&lock["packages"][format!("node_modules/{name}")], "version");
            let current = version(name)?;
            // A platform build must stay on the version of the package it belongs to.
            let latest = match native_parent(name) {
                Some(parent) => version(parent)?,
                None => latest,
            };
            outdated("npm", Ecosystem::Npm, dir, name.clone(), current, latest)
        })
        .collect())
}

/// The package a platform-specific build, such as rollup's Linux one, is part of.
fn native_parent(name: &str) -> Option<&'static str> {
    const PARENTS: [(&str, &str); 5] = [
        ("@rollup/rollup-", "rollup"),
        ("@esbuild/", "esbuild"),
        ("@tailwindcss/oxide-", "@tailwindcss/oxide"),
        ("lightningcss-", "lightningcss"),
        ("@swc/core-", "@swc/core"),
    ];
    PARENTS.iter().find(|(prefix, _)| name.starts_with(prefix)).map(|(_, parent)| *parent)
}

fn cargo_audit(json: &str, dir: &str) -> Result<Vec<Found>> {
    let report: Value = parse("cargo audit", json)?;
    let Some(list) = report["vulnerabilities"]["list"].as_array() else {
        return Err(Error::Tool("cargo audit: no vulnerabilities section in the output".into()));
    };
    let mut out = Vec::new();
    for v in list {
        let (a, p) = (&v["advisory"], &v["package"]);
        let (Some(package), Some(current), Some(id)) = (text(p, "name"), text(p, "version"), text(a, "id")) else {
            continue;
        };
        let patched: Vec<String> =
            values(&v["versions"]["patched"]).iter().filter_map(|r| r.as_str().map(Into::into)).collect();
        out.push(Found {
            source: "cargo audit".into(),
            ecosystem: Ecosystem::Cargo,
            dir: dir.into(),
            package,
            advisory: Some(Advisory {
                url: Some(format!("https://rustsec.org/advisories/{id}")),
                id: values(&a["aliases"]).iter().find_map(|x| ghsa(x.as_str()?)).unwrap_or(id),
                title: text(a, "title").unwrap_or_default(),
                // RustSec gives a CVSS vector, not a level. Dependabot fills this in when it matches.
                severity: Severity::Unknown,
                fixed: fix_from_patched(&patched, &current),
            }),
            current: vec![current],
            latest: None,
            released: None,
        });
    }
    Ok(out)
}

/// One JSON object per workspace member, one after another.
fn cargo_outdated(json: &str, dir: &str) -> Result<Vec<Found>> {
    let mut out = Vec::new();
    for member in serde_json::Deserializer::from_str(json).into_iter::<Value>() {
        let member = member.map_err(|e| Error::Tool(format!("cargo outdated: unexpected output ({e})")))?;
        for p in values(&member["dependencies"]) {
            // "---" and "Removed" stand in for a version.
            let version = |k| text(p, k).filter(|v| v.starts_with(|c: char| c.is_ascii_digit()));
            if let (Some(name), Some(current), Some(latest)) = (text(p, "name"), version("project"), version("latest")) {
                out.extend(outdated("cargo", Ecosystem::Cargo, dir, name, current, latest));
            }
        }
    }
    Ok(out)
}

fn outdated(tool: &str, ecosystem: Ecosystem, dir: &str, package: String, current: String, latest: String) -> Option<Found> {
    use crate::version::Version;
    (Version::parse(&latest) > Version::parse(&current)).then(|| Found {
        source: format!("{tool} outdated"),
        ecosystem,
        dir: dir.into(),
        package,
        current: vec![current],
        latest: Some(latest),
        released: None,
        advisory: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::merge;
    use serde_json::json;

    // The npm and Composer files are real output from the tools.
    const NPM_AUDIT: &str = include_str!("../tests/fixtures/npm-audit.json");
    const COMPOSER_AUDIT: &str = include_str!("../tests/fixtures/composer-audit.json");
    const COMPOSER_OUTDATED: &str = include_str!("../tests/fixtures/composer-outdated.json");

    #[test]
    fn a_tool_that_failed_keeps_its_last_results() {
        let old = [
            outdated("npm", Ecosystem::Npm, "web", "a".into(), "1.0.0".into(), "1.1.0".into()).unwrap(),
            outdated("npm", Ecosystem::Npm, "", "b".into(), "1.0.0".into(), "1.1.0".into()).unwrap(),
        ];
        let mut report = Report { failed: vec![("npm outdated".into(), "web".into())], ..Default::default() };
        report.keep_failed(&old);
        assert_eq!(report.found.iter().map(|f| f.package.as_str()).collect::<Vec<_>>(), ["a"]);
    }

    #[test]
    fn finds_lock_files() {
        assert_eq!(lock_file("package-lock.json"), Some((Ecosystem::Npm, "")));
        assert_eq!(lock_file("src-tauri/Cargo.lock"), Some((Ecosystem::Cargo, "src-tauri")));
        assert_eq!(lock_file("web/vendor/x/composer.lock"), None);
        assert_eq!(lock_file("node_modules/x/package-lock.json"), None);
        assert_eq!(lock_file("package.json"), None);
    }

    #[test]
    fn reads_npm_audit() {
        let lock = json!({"packages": {"node_modules/lodash": {"version": "4.17.15"}}});
        let found = npm_audit(NPM_AUDIT, "web", &lock).unwrap();
        let first = found.iter().find(|f| f.package == "lodash").unwrap();
        let a = first.advisory.as_ref().unwrap();
        assert_eq!((a.id.as_str(), a.severity), ("GHSA-35jh-r3h4-6jhm", Severity::High));
        assert_eq!(a.fixed.as_deref(), Some("4.17.21"));
        assert_eq!((first.dir.as_str(), first.current.as_slice()), ("web", &["4.17.15".to_string()][..]));
        // mkdirp is only vulnerable through minimist, which has its own entry.
        assert!(found.iter().any(|f| f.package == "minimist"));
        assert!(!found.iter().any(|f| f.package == "mkdirp"));
    }

    #[test]
    fn reads_npm_outdated() {
        let lock = json!({"packages": {
            "node_modules/vue": {"version": "3.5.47"},
            "node_modules/same": {"version": "1.0.0"},
        }});
        let out = r#"{"vue":{"wanted":"3.5.48","latest":"3.5.48"},
            "same":[{"wanted":"1.0.0","latest":"1.0.0"}],"unlocked":{"latest":"2.0.0"}}"#;
        let found = npm_outdated(out, "", &lock).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].package.as_str(), found[0].latest.as_deref()), ("vue", Some("3.5.48")));
        assert!(npm_outdated("{}", "", &lock).unwrap().is_empty());
        let lock = json!({"packages": {
            "node_modules/rollup": {"version": "4.60.0"},
            "node_modules/@rollup/rollup-linux-x64-gnu": {"version": "4.9.5"},
            "node_modules/@esbuild/linux-x64": {"version": "0.25.0"},
        }});
        let out = r#"{"@rollup/rollup-linux-x64-gnu":{"latest":"5.2.0"},"@esbuild/linux-x64":{"latest":"0.27.0"}}"#;
        let found = npm_outdated(out, "", &lock).unwrap();
        assert_eq!(found.len(), 1, "esbuild isn't locked, so its build is left alone");
        assert_eq!(found[0].latest.as_deref(), Some("4.60.0"));
        assert!(npm_outdated("", "", &lock).unwrap().is_empty());
        let err = npm_audit(r#"{"error":{"code":"ENOLOCK","summary":"needs a lockfile"}}"#, "", &lock);
        assert!(err.unwrap_err().to_string().contains("needs a lockfile"));
    }

    #[test]
    fn reads_composer() {
        let lock = json!({"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.0"}]});
        let mut found = composer_audit(COMPOSER_AUDIT, "", &lock).unwrap();
        let first = found[0].advisory.as_ref().unwrap();
        assert_eq!((first.id.as_str(), first.severity), ("GHSA-jxpx-53gf-mvvw", Severity::High));
        assert_eq!(first.fixed.as_deref(), Some("7.19.1"));

        found.extend(composer_outdated(COMPOSER_OUTDATED, "").unwrap());
        let merged = merge(&found);
        let guzzle = merged.iter().find(|f| f.package == "guzzlehttp/guzzle").unwrap();
        assert_eq!((guzzle.latest.as_deref(), guzzle.major), (Some("8.8.1"), false));

        assert!(composer_audit(r#"{"advisories":[],"abandoned":[]}"#, "", &lock).unwrap().is_empty());
        assert!(composer_audit("{}", "", &lock).is_err());
        assert!(composer_outdated(r#"{"locked":[]}"#, "").unwrap().is_empty());
    }

    // Written from the cargo-audit 0.22 and cargo-outdated 0.20 sources, not captured output.
    #[test]
    fn reads_cargo() {
        let audit = json!({"vulnerabilities": {"found": true, "count": 1, "list": [{
            "advisory": {"id": "RUSTSEC-2020-0071", "title": "Segfault in time",
                         "aliases": ["CVE-2020-26235", "GHSA-wcg3-cvx6-7396"]},
            "versions": {"patched": [">=0.2.23"], "unaffected": ["=0.2.0"]},
            "package": {"name": "time", "version": "0.1.43"}
        }]}});
        let found = cargo_audit(&audit.to_string(), "").unwrap();
        let a = found[0].advisory.as_ref().unwrap();
        assert_eq!((a.id.as_str(), a.fixed.as_deref()), ("GHSA-wcg3-cvx6-7396", Some("0.2.23")));
        assert!(cargo_audit("{}", "").is_err());

        let outdated = r#"{"crate_name":"a","dependencies":[
            {"name":"base64","project":"0.22.1","compat":"---","latest":"0.23.1","kind":"Normal","platform":null},
            {"name":"gone","project":"1.0.0","compat":"Removed","latest":"Removed","kind":null,"platform":null}]}
            {"crate_name":"b","dependencies":[]}"#;
        let found = cargo_outdated(outdated, "").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].package.as_str(), found[0].latest.as_deref()), ("base64", Some("0.23.1")));
    }

    /// Needs network, npm and Composer: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn scans_a_real_checkout() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("web")).unwrap();
        fs::write(
            root.join("web/package.json"),
            r#"{"name":"t","version":"1.0.0","devDependencies":{"lodash":"4.17.15"}}"#,
        )
        .unwrap();
        fs::write(
            root.join("web/package-lock.json"),
            r#"{"name":"t","version":"1.0.0","lockfileVersion":3,"packages":{
                "":{"name":"t","version":"1.0.0","devDependencies":{"lodash":"4.17.15"}},
                "node_modules/lodash":{"version":"4.17.15","dev":true}}}"#,
        )
        .unwrap();
        git::init_with_files(root).await;
        let report = scan(root).await.unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let merged = merge(&report.found);
        assert_eq!(merged.len(), 1, "{merged:#?}");
        assert!(!merged[0].advisories.is_empty());
        assert!(merged[0].sources.contains("npm outdated"), "{:?}", merged[0].sources);
    }
}
