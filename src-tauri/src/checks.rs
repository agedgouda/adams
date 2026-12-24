//! Works out which installs, tests and builds a repo has.

use std::{fs, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;

use crate::{
    error::{Error, Result},
    findings::Ecosystem,
    git, phpstan, scan, tools,
};

#[derive(Debug, PartialEq)]
pub struct Step {
    pub label: String,
    pub dir: String,
    pub program: &'static str,
    pub args: Vec<String>,
    /// Extra variables, such as a throwaway Laravel key. Never written to disk.
    pub env: Vec<(String, String)>,
    /// Prints a PHPStan report to compare with main's.
    pub phpstan: bool,
    /// Gets access to private repos. Never for steps that run a repo's code.
    pub github: bool,
}

pub struct Plan {
    pub steps: Vec<Step>,
    /// Ecosystems whose code has tests.
    tested: Vec<Ecosystem>,
}

impl Plan {
    /// Whether the repo has tests. Front-end code is rarely tested on its own:
    /// the build checks its types, and the app's tests catch the rest.
    pub fn has_tests(&self, _ecosystem: Ecosystem) -> bool {
        !self.tested.is_empty()
    }
}

/// Plans the checks for a checkout. Builds of Rust code are slow and only a
/// Cargo update can affect them, so `rust` says whether to include them.
pub async fn plan(root: &Path, cache: &Path, rust: bool) -> Result<Plan> {
    let files = git::tracked_files(root).await?;
    let dirs = |wanted| files.iter().filter_map(|f| scan::lock_file(f)).filter(move |l| l.0 == wanted).map(|l| l.1);
    let exists = |dir: &str, name: &str| root.join(dir).join(name).exists();

    let mut tested = Vec::new();
    let (mut install, mut build, mut test) = (Vec::new(), Vec::new(), Vec::new());
    let step = |dir: &str, program: &'static str, args: &[&str], env: &[(String, String)]| Step {
        label: format!("{program} {}{}", args.join(" "), if dir.is_empty() { String::new() } else { format!(" ({dir})") }),
        dir: dir.into(),
        program,
        args: args.iter().map(|a| a.to_string()).collect(),
        env: env.to_vec(),
        phpstan: false,
        github: false,
    };
    let shell = |dir: &str, command: &str, env: &[(String, String)]| {
        let is_phpstan = phpstan::is_phpstan(command);
        let run = if is_phpstan { format!("{command} --error-format=json --no-progress") } else { command.into() };
        Step { label: command.into(), phpstan: is_phpstan, ..step(dir, "sh", &["-c", &run], env) }
    };

    // Building a Laravel app's assets can start PHP, so npm steps get its variables too.
    let mut env = Vec::new();
    for dir in dirs(Ecosystem::Composer) {
        if exists(dir, "artisan") {
            env = vec![("APP_KEY".to_string(), laravel_key()?)];
        }
    }
    for dir in dirs(Ecosystem::Composer) {
        let manifest = read_json(&root.join(dir).join("composer.json"))?;
        // Fetches packages into Composer's cache first, private ones included.
        // The real install runs scripts, so it has to manage without the logins.
        let args = ["install", "--download-only", "--no-plugins", "--no-scripts", "--no-interaction", "--no-progress"];
        install.push(Step { github: true, ..step(dir, "composer", &args, &[]) });
        install.push(step(dir, "composer", &["install", "--no-interaction", "--no-progress"], &env));
        let dev = |name: &str| manifest["require-dev"].get(name).is_some();
        let config = |name: &str| exists(dir, name) || exists(dir, &format!("{name}.dist"));
        if manifest["scripts"].get("test").is_some() {
            match phpstan::split_script(&manifest["scripts"], "test") {
                Some(commands) => test.extend(commands.iter().map(|c| shell(dir, c, &env))),
                None => test.push(step(dir, "composer", &["test"], &env)),
            }
            tested.push(Ecosystem::Composer);
        } else if dev("pestphp/pest") {
            test.push(step(dir, "php", &["vendor/bin/pest"], &env));
            tested.push(Ecosystem::Composer);
        } else if dev("phpunit/phpunit") && config("phpunit.xml") {
            test.push(step(dir, "php", &["vendor/bin/phpunit"], &env));
            tested.push(Ecosystem::Composer);
        }
        if !test.iter().any(|s| s.phpstan && s.dir == dir)
            && ["phpstan/phpstan", "larastan/larastan", "nunomaduro/larastan"].iter().any(|p| dev(p))
            && (config("phpstan.neon"))
        {
            test.push(shell(dir, "phpstan analyse --memory-limit=1G", &env));
        }
    }
    for dir in dirs(Ecosystem::Npm) {
        install.push(step(dir, "npm", &["ci", "--no-audit", "--no-fund"], &env));
        let manifest = read_json(&root.join(dir).join("package.json"))?;
        let script = |name: &str| manifest["scripts"][name].as_str();
        if script("build").is_some() {
            build.push(step(dir, "npm", &["run", "build"], &env));
        }
        if script("lint").is_some() {
            test.push(step(dir, "npm", &["run", "lint"], &env));
        }
        // `npm init` writes a test script that always fails.
        if script("test").is_some_and(|s| !s.contains("no test specified")) {
            test.push(step(dir, "npm", &["test"], &env));
            tested.push(Ecosystem::Npm);
        }
    }
    // Last, because a Tauri app's Rust side needs its web build.
    for dir in dirs(Ecosystem::Cargo) {
        if !rust {
            break;
        }
        // Kept between jobs so dependencies aren't rebuilt every time.
        let target = cache.join(format!("cargo-{}", dir.replace('/', "_")));
        let env = [("CARGO_TARGET_DIR".to_string(), target.to_string_lossy().into_owned())];
        test.push(step(dir, "cargo", &["test", "--locked"], &env));
        test.push(step(dir, "cargo", &["build", "--release", "--locked"], &env));
        let is_test = |f: &&String| {
            f.ends_with(".rs") && Path::new(f).starts_with(dir)
                && fs::read_to_string(root.join(f)).is_ok_and(|s| s.contains("#[test]") || s.contains("::test]"))
        };
        if files.iter().any(|f| is_test(&f)) {
            tested.push(Ecosystem::Cargo);
        }
    }
    install.extend(build);
    install.extend(test);
    Ok(Plan { steps: install, tested })
}

fn read_json(path: &Path) -> Result<Value> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

fn laravel_key() -> Result<String> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| Error::Tool(format!("No random numbers: {e}")))?;
    Ok(format!("base64:{}", STANDARD.encode(key)))
}

/// Does what a CI job does before a Laravel app can start: copies
/// `.env.example` to `.env`, if git ignores `.env`.
pub async fn prepare(root: &Path) -> Result<()> {
    for file in git::tracked_files(root).await? {
        let Some((Ecosystem::Composer, dir)) = scan::lock_file(&file) else { continue };
        let at = root.join(dir);
        if at.join("artisan").exists()
            && at.join(".env.example").exists()
            && !at.join(".env").exists()
            && git::is_ignored(&at, ".env").await
        {
            fs::copy(at.join(".env.example"), at.join(".env"))?;
        }
    }
    Ok(())
}

/// Compares the versions a repo asks for with the ones on this Mac. Returns
/// what doesn't match.
pub async fn toolchain_problems(root: &Path) -> Result<Vec<String>> {
    let mut problems = Vec::new();
    for file in git::tracked_files(root).await? {
        let (dir, name) = file.rsplit_once('/').unwrap_or(("", &file));
        let at = root.join(dir);
        let (tool, wanted, args): (_, _, &[&str]) = match name {
            ".nvmrc" => ("node", fs::read_to_string(root.join(&file))?, &["--version"]),
            "rust-toolchain.toml" | "rust-toolchain" => {
                ("rustc", rust_channel(&fs::read_to_string(root.join(&file))?), &["--version"])
            }
            "composer.json" if scan::lock_file(&format!("{dir}/composer.lock")).is_some() => {
                let manifest = read_json(&root.join(&file))?;
                let php = manifest["config"]["platform"]["php"].as_str().unwrap_or_default();
                // Patch releases of PHP are interchangeable.
                let minor: Vec<&str> = php.split('.').take(2).collect();
                ("php", minor.join("."), &["-r", "echo PHP_VERSION;"])
            }
            _ => continue,
        };
        let wanted = wanted.trim().trim_start_matches('v');
        // Names such as "lts/*" and "stable" can't be compared.
        if !wanted.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let out = tools::check(&at, tool, args).await?;
        let have = out.stdout.split_whitespace().find_map(|w| {
            let w = w.trim_start_matches('v');
            w.starts_with(|c: char| c.is_ascii_digit()).then_some(w)
        });
        let have = have.unwrap_or("unknown");
        // Composer's platform PHP is the oldest PHP the packages must support,
        // so a newer PHP 8 runs them too.
        let fits = if tool == "php" { at_least_same_major(have, wanted) } else { matches_version(have, wanted) };
        if !fits {
            problems.push(format!("{file} asks for {tool} {wanted}, but this Mac has {have}"));
        }
    }
    Ok(problems)
}

fn rust_channel(text: &str) -> String {
    match text.parse::<toml_edit::DocumentMut>() {
        Ok(doc) => {
            let channel = doc.get("toolchain").and_then(|t| t.get("channel"));
            channel.and_then(|c| c.as_str()).unwrap_or_default().to_string()
        }
        // The older file is just the channel name.
        Err(_) => text.trim().to_string(),
    }
}

/// "8.4" accepts 8.4.x, 8.5.x and so on, but not 7.x or 9.x.
fn at_least_same_major(have: &str, wanted: &str) -> bool {
    let parts = |v: &str| v.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    let (have, wanted) = (parts(have), parts(wanted));
    have.first() == wanted.first() && have >= wanted
}

/// "20" matches any 20.x; "20.1" matches any 20.1.x.
fn matches_version(have: &str, wanted: &str) -> bool {
    let mut have = have.split('.');
    wanted.split('.').all(|w| w == "x" || w == "*" || have.next() == Some(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_php_fits_an_older_platform() {
        assert!(at_least_same_major("8.5.13", "8.4"));
        assert!(at_least_same_major("8.4.2", "8.4"));
        assert!(!at_least_same_major("8.3.9", "8.4"));
        assert!(!at_least_same_major("9.0.0", "8.4"));
    }

    async fn repo(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        git::init_with_files(dir.path()).await;
        dir
    }

    fn labels(plan: &Plan) -> Vec<&str> {
        plan.steps.iter().map(|s| s.label.as_str()).collect()
    }

    #[tokio::test]
    async fn plans_a_laravel_app() {
        let dir = repo(&[
            ("artisan", ""),
            (".gitignore", ".env\n"),
            (".env.example", "APP_NAME=x\n"),
            ("composer.lock", "{}"),
            ("composer.json", r#"{"require-dev":{"pestphp/pest":"^3","larastan/larastan":"^3"}}"#),
            ("phpstan.neon", ""),
            ("package-lock.json", "{}"),
            ("package.json", r#"{"scripts":{"build":"vite build","test":"echo \"Error: no test specified\" && exit 1"}}"#),
        ])
        .await;
        let plan = plan(dir.path(), Path::new("/cache"), false).await.unwrap();
        assert_eq!(
            labels(&plan),
            [
                "composer install --download-only --no-plugins --no-scripts --no-interaction --no-progress",
                "composer install --no-interaction --no-progress",
                "npm ci --no-audit --no-fund",
                "npm run build",
                "php vendor/bin/pest",
                "phpstan analyse --memory-limit=1G",
            ]
        );
        assert!(plan.steps[5].phpstan);
        assert!(plan.has_tests(Ecosystem::Composer) && plan.has_tests(Ecosystem::Npm));
        assert!(plan.steps[1..].iter().all(|s| s.env.iter().any(|(k, _)| k == "APP_KEY")));

        prepare(dir.path()).await.unwrap();
        // The key is passed in the environment and must not land in a file.
        assert_eq!(fs::read_to_string(dir.path().join(".env")).unwrap(), "APP_NAME=x\n");
    }

    #[tokio::test]
    async fn only_the_download_step_can_read_private_repos() {
        let dir = repo(&[
            ("composer.lock", "{}"),
            ("composer.json", r#"{"repositories":[{"type":"vcs","url":"git@github.com:a/b.git"}],"scripts":{"test":"pest"}}"#),
        ])
        .await;
        let plan = plan(dir.path(), Path::new("/cache"), false).await.unwrap();
        assert_eq!(plan.steps.iter().map(|s| s.github).collect::<Vec<_>>(), [true, false, false]);
        assert!(plan.steps[0].args.contains(&"--no-scripts".to_string()));
    }

    #[tokio::test]
    async fn plans_a_tauri_app() {
        let dir = repo(&[
            ("package-lock.json", "{}"),
            ("package.json", r#"{"scripts":{"build":"vite build","lint":"eslint ."}}"#),
            ("src-tauri/Cargo.lock", ""),
            ("src-tauri/src/lib.rs", "#[test]\nfn t() {}"),
        ])
        .await;
        let without = plan(dir.path(), Path::new("/cache"), false).await.unwrap();
        assert_eq!(labels(&without), ["npm ci --no-audit --no-fund", "npm run build", "npm run lint"]);
        let with = plan(dir.path(), Path::new("/cache"), true).await.unwrap();
        assert_eq!(labels(&with)[3..], ["cargo test --locked (src-tauri)", "cargo build --release --locked (src-tauri)"]);
        assert!(with.has_tests(Ecosystem::Cargo));
        assert_eq!(with.steps[3].env[0].1, "/cache/cargo-src-tauri");
    }

    #[test]
    fn compares_tool_versions() {
        assert!(matches_version("20.11.1", "20"));
        assert!(matches_version("8.3.4", "8.3"));
        assert!(!matches_version("8.30.4", "8.3"));
        assert!(!matches_version("22.1.0", "20.x"));
        assert_eq!(rust_channel("[toolchain]\nchannel = \"1.90\"\n"), "1.90");
        assert_eq!(rust_channel("1.90.0\n"), "1.90.0");
    }
}
