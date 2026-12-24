//! Runs the package managers and each repo's own tests and builds.

use std::{
    collections::HashSet,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Mutex, MutexGuard, OnceLock},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::{process::Command, sync::OnceCell};

use crate::{
    error::{Error, Result},
    secrets::Secret,
};

const TIMEOUT: Duration = Duration::from_secs(10 * 60);
const LOG_LINES: usize = 200;

/// Process groups now running, so they can be stopped when the app quits.
static GROUPS: Mutex<Option<HashSet<u32>>> = Mutex::new(None);

fn groups() -> MutexGuard<'static, Option<HashSet<u32>>> {
    GROUPS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Stops a process group on drop, including anything it started that is still running.
struct Group(u32);

impl Group {
    fn new(id: u32) -> Self {
        groups().get_or_insert_default().insert(id);
        Self(id)
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        if groups().as_mut().is_some_and(|g| g.remove(&self.0)) {
            kill(self.0);
        }
    }
}

fn kill(group: u32) {
    let _ = std::process::Command::new("/bin/kill")
        .args(["-KILL", "--", &format!("-{group}")])
        .stderr(Stdio::null())
        .status();
}

pub fn kill_all() {
    for group in groups().take().unwrap_or_default() {
        kill(group);
    }
}

/// Apps started from Finder get a bare PATH, so ask the login shell for the
/// one the user has in a terminal. Falls back to our own.
async fn path() -> &'static str {
    static PATH: OnceCell<String> = OnceCell::const_new();
    PATH.get_or_init(|| async {
        // Tests are always run from a terminal.
        if cfg!(test) {
            return std::env::var("PATH").unwrap_or_default();
        }
        const MARK: &str = "__PATH__";
        let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/zsh".into());
        let output = Command::new(shell)
            .args(["-ilc", &format!("printf '\\n{MARK}%s\\n' \"$PATH\"")])
            // Start bare, so `npm run tauri dev` doesn't add this project's own tools.
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let from_shell = match tokio::time::timeout(Duration::from_secs(15), output).await {
            Ok(Ok(out)) => String::from_utf8_lossy(&out.stdout)
                .lines()
                .find_map(|l| l.strip_prefix(MARK).map(str::to_string))
                .filter(|p| !p.is_empty()),
            _ => None,
        };
        from_shell.or_else(|| std::env::var("PATH").ok()).unwrap_or_default()
    })
    .await
}

/// Variables set by `npm run tauri dev` that would change how a repo's own tools behave.
fn leaks(name: &str) -> bool {
    ["npm_", "TAURI_", "VITE_", "DYLD_", "CARGO_", "RUSTUP_TOOLCHAIN", "RUSTC", "NODE_ENV", "INIT_CWD"]
        .iter()
        .any(|p| name.starts_with(p))
        && name != "CARGO_HOME"
}

pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// The end of the output, where tools say what went wrong.
    pub fn log(&self) -> String {
        let all = format!("{}\n{}", self.stdout.trim_end(), self.stderr.trim_end());
        let lines: Vec<&str> = all.trim().lines().collect();
        lines[lines.len().saturating_sub(LOG_LINES)..].join("\n")
    }

    /// The line most likely to explain a failure.
    pub fn reason(&self) -> String {
        let lines = || self.stderr.lines().chain(self.stdout.lines()).map(str::trim);
        lines()
            .find(|l| l.starts_with("error") || l.starts_with("npm error") && !l.starts_with("npm error code"))
            .or_else(|| lines().find(|l| !l.is_empty()))
            .unwrap_or("failed with no message")
            .to_string()
    }
}

/// An empty Composer home. The user's own can list repositories that Composer
/// then loads for every project, so one it can't reach breaks all of them.
static COMPOSER_HOME: OnceLock<PathBuf> = OnceLock::new();

pub fn set_composer_home(dir: PathBuf) -> Result<()> {
    std::fs::create_dir_all(&dir)?;
    COMPOSER_HOME.get_or_init(|| dir);
    Ok(())
}

fn composer_env() -> Vec<(&'static str, PathBuf)> {
    let Some(home) = COMPOSER_HOME.get() else { return vec![] };
    let mut env = vec![("COMPOSER_HOME", home.clone())];
    // Composer would otherwise move its cache along with its home.
    if std::env::var_os("COMPOSER_CACHE_DIR").is_none()
        && cfg!(target_os = "macos")
        && let Some(user) = std::env::home_dir()
    {
        env.push(("COMPOSER_CACHE_DIR", user.join("Library/Caches/composer")));
    }
    env
}

/// The logins the user has saved for Composer, such as for paid packages.
fn composer_logins() -> serde_json::Value {
    let user = std::env::home_dir().unwrap_or_default();
    let set = std::env::var_os("COMPOSER_HOME").map(PathBuf::from);
    set.into_iter()
        .chain([user.join(".composer"), user.join(".config/composer")])
        .find_map(|dir| serde_json::from_str(&std::fs::read_to_string(dir.join("auth.json")).ok()?).ok())
        .unwrap_or_default()
}

/// Lets Composer, npm and git fetch the user's private GitHub repos with the
/// app's token instead of an SSH key.
///
/// Only for commands that run no code from a repo or its packages: anything
/// that does could read the token.
pub async fn github_env() -> Vec<(String, String)> {
    // Tests must not touch the real Keychain.
    if cfg!(test) {
        return vec![];
    }
    match Secret::GitHubToken.get().await {
        Ok(Some(token)) => github_env_for(&token, composer_logins()),
        _ => vec![],
    }
}

fn github_env_for(token: &str, mut logins: serde_json::Value) -> Vec<(String, String)> {
    let basic = STANDARD.encode(format!("x-access-token:{token}"));
    let https = "url.https://github.com/.insteadOf";
    let git = [
        ("http.https://github.com/.extraHeader", format!("Authorization: Basic {basic}")),
        (https, "git@github.com:".into()),
        (https, "ssh://git@github.com/".into()),
    ];
    if !logins.is_object() {
        logins = serde_json::json!({});
    }
    logins["github-oauth"] = serde_json::json!({ "github.com": token });
    let mut env = vec![
        ("COMPOSER_AUTH".to_string(), logins.to_string()),
        ("GIT_TERMINAL_PROMPT".into(), "0".into()),
        ("GIT_CONFIG_COUNT".into(), git.len().to_string()),
    ];
    for (i, (key, value)) in git.into_iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{i}"), key.into()));
        env.push((format!("GIT_CONFIG_VALUE_{i}"), value));
    }
    env
}

/// The Claude Code program. Its installer's folder is often on the PATH only
/// through an alias, which other programs don't see.
pub async fn claude() -> String {
    let home = std::env::home_dir().unwrap_or_default();
    let on_path = std::env::split_paths(path().await).map(|d| d.join("claude"));
    let usual = [home.join(".local/bin/claude"), home.join(".claude/local/claude")];
    let found = on_path.chain(usual).find(|p| p.is_file());
    found.map_or_else(|| "claude".into(), |p| p.to_string_lossy().into_owned())
}

pub async fn run(
    dir: &Path,
    program: &str,
    args: &[&str],
    env: &[(String, String)],
    timeout: Duration,
) -> Result<Output> {
    let name = || format!("{program} {}", args.first().unwrap_or(&""));
    let mut cmd = Command::new(program);
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(leaks) {
            cmd.env_remove(key);
        }
    }
    let mut path = path().await.to_string();
    if program == "npm" {
        // npm 12 refuses some packages from the npm registry itself (those
        // with bundled dependencies) unless remote fetches are allowed. Lock
        // files are checked for new download sites instead: see
        // `patch::check_sources`.
        cmd.env("npm_config_allow_remote", "all");
    }
    if program == "sh" {
        // Composer scripts expect the repo's own tools to be on the PATH.
        path = format!("{}:{path}", dir.join("vendor/bin").display());
    }
    cmd.args(args)
        .current_dir(dir)
        .env("PATH", path)
        .env("CI", "1")
        .env("NO_COLOR", "1")
        .env("COMPOSER_PROCESS_TIMEOUT", "0")
        .envs(composer_env())
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let child = cmd.spawn().map_err(|e| match e.kind() {
        ErrorKind::NotFound => Error::Tool(format!("{program} is not installed")),
        _ => Error::Tool(format!("{}: {e}", name())),
    })?;
    let _group = child.id().map(Group::new);
    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| Error::Tool(format!("{} timed out after {} minutes", name(), timeout.as_secs() / 60)))??;
    Ok(Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Runs a tool that prints JSON. These exit with an error code when they find
/// something, so the exit code is only used when there is no output.
/// Has access to private repos, so it must not run code from a repo.
pub async fn json(dir: &Path, program: &str, args: &[&str]) -> Result<String> {
    let out = run(dir, program, args, &github_env().await, TIMEOUT).await?;
    let stdout = out.stdout.trim();
    if !stdout.is_empty() || out.ok {
        return Ok(stdout.to_string());
    }
    Err(Error::Tool(format!("{program} {}: {}", args[0], out.reason())))
}

/// Runs a command that must succeed. Has access to private repos, so it must
/// not run code from a repo.
pub async fn check(dir: &Path, program: &str, args: &[&str]) -> Result<Output> {
    let out = run(dir, program, args, &github_env().await, TIMEOUT).await?;
    if out.ok { Ok(out) } else { Err(Error::Command { what: format!("{program} {}", args[0]), log: out.log() }) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn timeouts_stop_the_whole_group() {
        let dir = tempfile::tempdir().unwrap();
        let script = "(sleep 2; touch late) & sleep 30";
        let result = run(dir.path(), "sh", &["-c", script], &[], Duration::from_millis(500)).await;
        assert!(result.err().unwrap().to_string().contains("timed out"));
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(!dir.path().join("late").exists());
    }

    #[tokio::test]
    async fn sends_ssh_addresses_over_https() {
        let dir = tempfile::tempdir().unwrap();
        let token = format!("test-{}", std::process::id());
        let env = github_env_for(&token, serde_json::json!({"http-basic": {"repo.example": {}}, "github-oauth": {"github.com": "old"}}));
        for from in ["git@github.com:me/private.git", "ssh://git@github.com/me/private.git"] {
            let out = run(dir.path(), "git", &["ls-remote", "--get-url", from], &env, TIMEOUT).await.unwrap();
            assert_eq!(out.stdout.trim(), "https://github.com/me/private.git");
        }
        let auth: serde_json::Value = serde_json::from_str(&env[0].1).unwrap();
        assert_eq!(auth["github-oauth"]["github.com"], token.as_str());
        assert!(auth["http-basic"]["repo.example"].is_object());
    }

    #[test]
    fn hides_dev_server_variables() {
        assert!(leaks("npm_config_x") && leaks("RUSTUP_TOOLCHAIN") && leaks("CARGO_MANIFEST_DIR"));
        assert!(!leaks("CARGO_HOME") && !leaks("HOME") && !leaks("RUSTUP_HOME"));
    }
}
