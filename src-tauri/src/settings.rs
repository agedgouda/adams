use std::{collections::BTreeMap, fs, io::ErrorKind, path::Path};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::error::{Error, Result};

/// Global defaults, editable in the app. Never holds secrets: those go in the Keychain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Defaults {
    /// Minutes between Dependabot alert polls.
    pub poll_minutes: u32,
    /// Local hour (0-23) of the nightly scan.
    pub nightly_hour: u32,
    /// Days a non-security release must age before it is applied.
    pub cooldown_days: u32,
    /// Jobs running at once across all repos.
    pub max_jobs: u32,
    /// Local hour (0-23) of the daily Slack message, sent only if something is wrong.
    pub summary_hour: u32,
}

impl Default for Defaults {
    fn default() -> Self {
        Self { poll_minutes: 5, nightly_hour: 2, cooldown_days: 3, max_jobs: 2, summary_hour: 8 }
    }
}

impl Defaults {
    pub fn validate(&self) -> Result<()> {
        let check = |ok: bool, msg: &str| if ok { Ok(()) } else { Err(Error::Invalid(msg.into())) };
        check((1..=1440).contains(&self.poll_minutes), "Poll interval must be 1 to 1440 minutes")?;
        check(self.nightly_hour <= 23, "Nightly scan hour must be 0 to 23")?;
        check(self.cooldown_days <= 90, "Cooldown must be 0 to 90 days")?;
        check((1..=8).contains(&self.max_jobs), "Jobs at once must be 1 to 8")?;
        check(self.summary_hour <= 23, "Summary hour must be 0 to 23")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RepoSettings {
    pub enabled: bool,
    pub paused: bool,
    /// Push updates that pass to the default branch. Off means dry run.
    pub push: bool,
    /// The user's own checkout, when they set one. Otherwise it is looked for.
    pub folder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// Only takes effect for the installed app.
    pub start_at_login: bool,
    /// Global pause switch, also in the menu-bar menu.
    pub paused: bool,
    pub defaults: Defaults,
    /// Keyed by "owner/name".
    pub repos: BTreeMap<String, RepoSettings>,
    /// Where to look for the user's checkouts.
    pub search_folders: Vec<String>,
    /// When Adams last checked whether to send the daily Slack message.
    pub last_summary: Option<u64>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { start_at_login: true, paused: false, defaults: Defaults::default(), repos: BTreeMap::new(), search_folders: crate::local::default_folders(), last_summary: None }
    }
}

/// Reads a JSON file. A missing file gives the default; an unreadable one is
/// moved aside to `<name>.bad` rather than being overwritten by the next save.
pub fn load_json<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e.into()),
    };
    match serde_json::from_str(&text) {
        Ok(v) => Ok(v),
        Err(e) => {
            eprintln!("{} is not valid ({e}); moved aside", path.display());
            fs::rename(path, path.with_extension("json.bad"))?;
            Ok(T::default())
        }
    }
}

/// Writes through a temporary file so a crash can't leave half a file behind.
pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_fills_missing_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        assert_eq!(load_json::<Settings>(&path).unwrap(), Settings::default());

        let mut s = Settings { paused: true, ..Default::default() };
        s.repos.insert("a/b".into(), RepoSettings { enabled: true, ..Default::default() });
        save_json(&path, &s).unwrap();
        assert_eq!(load_json::<Settings>(&path).unwrap(), s);

        fs::write(&path, r#"{"defaults":{"maxJobs":4}}"#).unwrap();
        let s: Settings = load_json(&path).unwrap();
        assert_eq!((s.defaults.max_jobs, s.defaults.cooldown_days), (4, 3));
    }

    #[test]
    fn corrupt_file_is_kept_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, "{nope").unwrap();
        assert_eq!(load_json::<Settings>(&path).unwrap(), Settings::default());
        assert_eq!(fs::read_to_string(dir.path().join("settings.json.bad")).unwrap(), "{nope");
    }

    #[test]
    fn rejects_out_of_range_defaults() {
        assert!(Defaults::default().validate().is_ok());
        assert!(Defaults { nightly_hour: 24, ..Default::default() }.validate().is_err());
        assert!(Defaults { max_jobs: 0, ..Default::default() }.validate().is_err());
        assert!(Defaults { poll_minutes: 0, ..Default::default() }.validate().is_err());
    }
}
