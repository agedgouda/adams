//! When a version was published, for the cooldown.

use std::path::Path;

use serde_json::Value;

use crate::{
    error::{Error, Result},
    findings::{Ecosystem, Finding},
    pipeline, tools,
    version::Version,
};

pub async fn date(http: &reqwest::Client, dir: &Path, finding: &Finding, version: &str) -> Result<String> {
    let package = &finding.package;
    let found = match finding.ecosystem {
        // The scan usually has it.
        Ecosystem::Composer => match &finding.released {
            Some(date) => Some(date.clone()),
            None => date_of(packagist(http, package).await?, version),
        },
        Ecosystem::Npm => {
            npm_date(&tools::json(dir, "npm", &["view", package, "time", "--json"]).await?, version)
        }
        Ecosystem::Cargo => {
            let url = format!("https://crates.io/api/v1/crates/{package}/{version}");
            let reply: Value = http.get(url).send().await?.error_for_status()?.json().await?;
            reply["version"]["created_at"].as_str().map(Into::into)
        }
    };
    found.ok_or_else(|| Error::Tool(format!("No release date found for {package} {version}")))
}

/// The newest version that is out of its cooldown, for when the latest isn't.
/// Never one that isn't newer than what is installed.
pub async fn settled(http: &reqwest::Client, dir: &Path, finding: &Finding, latest: &str, days: u32) -> Result<Option<String>> {
    let package = &finding.package;
    let all = match finding.ecosystem {
        Ecosystem::Composer => packagist(http, package).await?,
        Ecosystem::Npm => npm_versions(&tools::json(dir, "npm", &["view", package, "time", "versions", "--json"]).await?),
        Ecosystem::Cargo => cargo_versions(&get(http, format!("https://crates.io/api/v1/crates/{package}")).await?),
    };
    Ok(pick(all, &finding.current, latest, days, chrono::Utc::now()))
}

async fn get(http: &reqwest::Client, url: String) -> Result<Value> {
    Ok(http.get(url).send().await?.error_for_status()?.json().await?)
}

async fn packagist(http: &reqwest::Client, package: &str) -> Result<Vec<(String, String)>> {
    let name = package.to_lowercase();
    Ok(composer_versions(&get(http, format!("https://repo.packagist.org/p2/{name}.json")).await?, &name))
}

/// Composer writes the same version with or without a "v".
fn date_of(all: Vec<(String, String)>, version: &str) -> Option<String> {
    let bare = |v: &str| v.trim_start_matches('v').to_string();
    all.into_iter().find(|(v, _)| bare(v) == bare(version)).map(|(_, date)| date)
}

fn pick(all: Vec<(String, String)>, current: &[String], latest: &str, days: u32, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
    let current = current.iter().map(|v| Version::parse(v)).max()?;
    let latest = Version::parse(latest);
    let fits = |v: &str| {
        let is_plain = !v.contains('-') && v.trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit());
        let v = Version::parse(v);
        is_plain && v > current && v < latest
    };
    all.into_iter()
        .filter(|(v, date)| fits(v) && matches!(pipeline::cooldown_until(date, days, now), Ok(None)))
        .map(|(v, _)| v)
        .max_by_key(|v| Version::parse(v))
}

/// Every version still available, with its date.
fn npm_versions(json: &str) -> Vec<(String, String)> {
    let Ok(all) = serde_json::from_str::<Value>(json) else { return vec![] };
    let all = if all.is_array() { &all[0] } else { &all };
    // "time" also has the versions that were taken down.
    let versions = all["versions"].as_array().into_iter().flatten();
    versions.filter_map(|v| Some((v.as_str()?.to_string(), all["time"][v.as_str()?].as_str()?.to_string()))).collect()
}

fn composer_versions(reply: &Value, name: &str) -> Vec<(String, String)> {
    let mut time = None;
    let versions = reply["packages"][name].as_array().into_iter().flatten();
    versions
        .filter_map(|v| {
            // Packagist leaves out what is the same as in the entry before.
            time = v["time"].as_str().or(time);
            Some((v["version"].as_str()?.to_string(), time?.to_string()))
        })
        .collect()
}

fn cargo_versions(reply: &Value) -> Vec<(String, String)> {
    let versions = reply["versions"].as_array().into_iter().flatten().filter(|v| v["yanked"] != true);
    versions.filter_map(|v| Some((v["num"].as_str()?.to_string(), v["created_at"].as_str()?.to_string()))).collect()
}

fn npm_date(json: &str, version: &str) -> Option<String> {
    let times: Value = serde_json::from_str(json).ok()?;
    // Some npm versions wrap the result in a list.
    let times = if times.is_array() { &times[0] } else { &times };
    times[version].as_str().map(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_the_newest_version_that_is_old_enough() {
        let now = "2026-12-22T12:00:00Z".parse().unwrap();
        let all = [
            ("1.0.0", "2026-12-01T00:00:00Z"),
            ("1.2.0", "2026-12-10T00:00:00Z"),
            ("1.10.0", "2026-12-18T00:00:00Z"),
            ("1.11.0", "2026-12-21T00:00:00Z"),
            ("2.0.0-rc.1", "2026-12-02T00:00:00Z"),
            ("3.0.0", "2026-12-02T00:00:00Z"),
            ("1.10.5", "not a date"),
        ];
        let pick = |current: &str| pick(all.map(|(v, d)| (v.to_string(), d.to_string())).to_vec(), &[current.into()], "2.0.0", 3, now);
        assert_eq!(pick("1.0.0").as_deref(), Some("1.10.0"));
        assert_eq!(pick("1.10.0"), None, "nothing newer that is old enough");
        assert_eq!(super::pick(vec![("1.5.0".into(), "2020-01-01T00:00:00Z".into())], &[], "2.0.0", 3, now), None);
    }

    #[test]
    fn reads_the_versions_of_each_registry() {
        let pair = |v: &str, d: &str| (v.to_string(), d.to_string());
        let npm = r#"{"time":{"created":"x","1.0.0":"a","1.1.0":"b"},"versions":["1.0.0"]}"#;
        assert_eq!(npm_versions(npm), [pair("1.0.0", "a")], "1.1.0 was taken down");
        let composer = serde_json::json!({"packages": {"a/b": [{"version": "v1.1", "time": "b"}, {"version": "v1.0"}]}});
        assert_eq!(composer_versions(&composer, "a/b"), [pair("v1.1", "b"), pair("v1.0", "b")]);
        let cargo = serde_json::json!({"versions": [{"num": "1.1.0", "created_at": "b", "yanked": true}, {"num": "1.0.0", "created_at": "a", "yanked": false}]});
        assert_eq!(cargo_versions(&cargo), [pair("1.0.0", "a")]);
    }

    /// Needs network and npm: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn finds_settled_versions_online() {
        let http = reqwest::Client::builder().user_agent("adams-test").build().unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (ecosystem, package, current, latest, expect) in [
            (Ecosystem::Npm, "lodash", "4.17.15", "4.17.21", "4.17.20"),
            (Ecosystem::Composer, "psr/log", "3.0.0", "3.0.2", "3.0.1"),
            (Ecosystem::Cargo, "base64", "0.21.7", "0.22.1", "0.22.0"),
        ] {
            let finding = Finding {
                ecosystem, dir: String::new(), package: package.into(), current: vec![current.into()], target: None,
                latest: None, released: None, major: false, severity: None, advisories: vec![], sources: Default::default(),
            };
            let found = settled(&http, dir.path(), &finding, latest, 3).await;
            assert_eq!(found.unwrap().as_deref(), Some(expect), "{package}");
            // Also for Composer, whose scan didn't give a date here.
            let date = date(&http, dir.path(), &finding, latest).await.unwrap();
            assert!(pipeline::cooldown_until(&date, 3, chrono::Utc::now()).unwrap().is_none(), "{package} {date}");
        }
    }

    #[test]
    fn finds_a_date_whichever_way_the_version_is_written() {
        let all = || vec![("v8.10.0".to_string(), "b".to_string()), ("8.9.0".to_string(), "a".to_string())];
        assert_eq!(date_of(all(), "8.10.0").as_deref(), Some("b"));
        assert_eq!(date_of(all(), "v8.9.0").as_deref(), Some("a"));
        assert_eq!(date_of(all(), "v8.1.0"), None);
    }

    #[test]
    fn reads_npm_dates() {
        let plain = r#"{"created":"2020-01-01T00:00:00Z","1.0.0":"2021-01-01T00:00:00.000Z"}"#;
        for json in [plain.to_string(), format!("[{plain}]")] {
            assert_eq!(npm_date(&json, "1.0.0").as_deref(), Some("2021-01-01T00:00:00.000Z"));
            assert_eq!(npm_date(&json, "2.0.0"), None);
        }
    }
}
