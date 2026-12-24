use std::{collections::BTreeSet, time::Duration};

use reqwest::{Client, StatusCode, Response, header::HeaderMap};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    error::{Error, Result},
    findings::{Advisory, Ecosystem, Found, Severity},
    git::Author,
};

const API: &str = "https://api.github.com";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Repo {
    pub full_name: String,
    pub default_branch: String,
    pub private: bool,
    pub archived: bool,
    #[serde(default)]
    pub permissions: Permissions,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Permissions {
    #[serde(default)]
    pub push: bool,
}

impl Repo {
    /// Updates end in a push to the default branch, so these can't be managed.
    pub fn blocked_reason(&self) -> Option<&'static str> {
        if self.archived {
            Some("Archived")
        } else if !self.permissions.push {
            Some("No push access")
        } else {
            None
        }
    }
}

#[derive(Deserialize)]
struct User {
    login: String,
    id: u64,
}

#[derive(Deserialize)]
struct Runs {
    workflow_runs: Vec<Run>,
}

#[derive(Deserialize)]
struct Run {
    #[serde(default)]
    id: u64,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    html_url: String,
    status: String,
    conclusion: Option<String>,
}

impl Run {
    fn failed(&self) -> bool {
        failed(self.conclusion.as_deref())
    }
}

fn failed(conclusion: Option<&str>) -> bool {
    matches!(conclusion, Some("failure" | "timed_out" | "startup_failure" | "action_required"))
}

#[derive(Deserialize)]
struct Jobs {
    jobs: Vec<ActionsJob>,
}

#[derive(Deserialize)]
struct ActionsJob {
    id: u64,
    name: String,
    conclusion: Option<String>,
    #[serde(default)]
    steps: Vec<ActionsStep>,
}

#[derive(Deserialize)]
struct ActionsStep {
    name: String,
    conclusion: Option<String>,
}

#[derive(Deserialize)]
struct Commit {
    sha: String,
    #[serde(default)]
    parents: Vec<Parent>,
}

#[derive(Deserialize)]
struct Parent {
    sha: String,
}

/// Why GitHub Actions failed on a commit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CiFailure {
    #[serde(default)]
    pub run_id: u64,
    pub summary: String,
    pub url: Option<String>,
    pub log: String,
}

/// The part of an Actions log that leads up to its last error.
fn log_excerpt(log: &str) -> String {
    // Each line starts with a timestamp such as 2026-12-21T10:00:00.0000000Z.
    let clean = |l: &str| match l.split_once(' ') {
        Some((time, rest)) if time.ends_with('Z') && time.contains('T') => rest.to_string(),
        _ => l.to_string(),
    };
    let lines: Vec<String> = log.lines().map(clean).collect();
    let end = lines.iter().rposition(|l| l.contains("##[error]")).map_or(lines.len(), |i| i + 1);
    lines[end.saturating_sub(80)..end].join("\n")
}

/// Where the GitHub Actions runs for a commit stand.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ci {
    Pending,
    Passed,
    Failed,
    /// No runs turned up, they were cancelled, or they couldn't be read.
    Unknown,
}

impl Runs {
    fn result(&self) -> Ci {
        if self.workflow_runs.iter().any(Run::failed) {
            Ci::Failed
        } else if self.workflow_runs.is_empty() || self.workflow_runs.iter().any(|r| r.status != "completed") {
            Ci::Pending
        } else if self.workflow_runs.iter().all(|r| matches!(r.conclusion.as_deref(), Some("success" | "skipped" | "neutral"))) {
            Ci::Passed
        } else {
            // Cancelled, say, which proves nothing.
            Ci::Unknown
        }
    }
}

#[derive(Deserialize)]
struct Alert {
    number: u64,
    dependency: Dependency,
    security_advisory: SecurityAdvisory,
    security_vulnerability: SecurityVulnerability,
    html_url: String,
}

#[derive(Deserialize)]
struct Dependency {
    package: Package,
    manifest_path: String,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct SecurityAdvisory {
    ghsa_id: String,
    summary: String,
}

#[derive(Deserialize)]
struct SecurityVulnerability {
    severity: String,
    first_patched_version: Option<PatchedVersion>,
}

#[derive(Deserialize)]
struct PatchedVersion {
    identifier: String,
}

impl Alert {
    /// `None` for ecosystems the app doesn't handle.
    fn into_found(self) -> Option<Found> {
        let ecosystem = match self.dependency.package.ecosystem.as_str() {
            "composer" => Ecosystem::Composer,
            "npm" => Ecosystem::Npm,
            "rust" => Ecosystem::Cargo,
            _ => return None,
        };
        let dir = self.dependency.manifest_path.rsplit_once('/').map_or("", |(d, _)| d);
        Some(Found {
            source: "Dependabot".into(),
            ecosystem,
            dir: dir.trim_start_matches('/').into(),
            package: self.dependency.package.name,
            current: vec![],
            latest: None,
            released: None,
            advisory: Some(Advisory {
                id: self.security_advisory.ghsa_id,
                title: self.security_advisory.summary,
                severity: Severity::parse(&self.security_vulnerability.severity),
                url: Some(self.html_url),
                fixed: self.security_vulnerability.first_patched_version.map(|v| v.identifier),
            }),
        })
    }
}

/// Open alerts and the tag that lets the next poll ask "anything new?".
pub struct Alerts {
    pub found: Vec<Found>,
    /// The number of each alert in `found`.
    pub numbers: Vec<u64>,
    pub etag: Option<String>,
}

#[derive(Deserialize)]
struct Org {
    login: String,
}

#[derive(Deserialize)]
struct ApiMessage {
    message: String,
}

pub struct GitHub {
    pub http: Client,
}

impl GitHub {
    pub fn new() -> Result<Self> {
        let http = Client::builder()
            .user_agent("patch-manager")
            .https_only(true)
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self { http })
    }

    /// The account a token belongs to. Used to check a token before storing it.
    pub async fn login(&self, token: &str) -> Result<String> {
        Ok(self.get::<User>("/user", token).await?.login)
    }

    /// Commits are made in the name of the token's owner, with the address
    /// GitHub provides so the real one stays private.
    pub async fn author(&self, token: &str) -> Result<Author> {
        let User { login, id } = self.get("/user", token).await?;
        Ok(Author { email: format!("{id}+{login}@users.noreply.github.com"), name: login })
    }

    /// Also returns the number of runs, since they take a moment to appear.
    pub async fn ci(&self, repo: &str, commit: &str, token: &str) -> Result<(Ci, usize)> {
        let path = format!("/repos/{repo}/actions/runs?head_sha={commit}&per_page=100");
        let runs: Runs = self.get(&path, token).await?;
        Ok((runs.result(), runs.workflow_runs.len()))
    }

    /// Runs a workflow run's failed jobs again. Needs write access to Actions.
    pub async fn rerun_failed(&self, repo: &str, run: u64, token: &str) -> Result<()> {
        let res = self
            .http
            .post(format!("{API}/repos/{repo}/actions/runs/{run}/rerun-failed-jobs"))
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await?;
        if res.status().is_success() {
            Ok(())
        } else if res.status() == StatusCode::FORBIDDEN && !rate_limited(res.status(), res.headers()) {
            Err(Error::NoAccess("the token needs \"Actions: Read and write\"".into()))
        } else {
            Err(Error::GitHub(format!("re-run refused ({})", res.status())))
        }
    }

    /// Closes a Dependabot alert that Adams can't fix.
    pub async fn dismiss_alert(&self, repo: &str, number: u64, comment: &str, token: &str) -> Result<()> {
        let body = serde_json::json!({
            "state": "dismissed", "dismissed_reason": "no_bandwidth", "dismissed_comment": comment,
        });
        let res = self
            .http
            .patch(format!("{API}/repos/{repo}/dependabot/alerts/{number}"))
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .await?;
        if res.status().is_success() {
            Ok(())
        } else if res.status() == StatusCode::FORBIDDEN && !rate_limited(res.status(), res.headers()) {
            Err(Error::NoAccess("the token needs \"Dependabot alerts: Read and write\"".into()))
        } else {
            Err(Error::GitHub(format!("dismissing an alert refused ({})", res.status())))
        }
    }

    /// The newest commit on a branch.
    pub async fn head(&self, repo: &str, branch: &str, token: &str) -> Result<String> {
        Ok(self.get::<Commit>(&format!("/repos/{repo}/commits/{branch}"), token).await?.sha)
    }

    /// Whether Actions was already failing on the commit before this one.
    pub async fn failed_before(&self, repo: &str, commit: &str, token: &str) -> Result<bool> {
        let commit: Commit = self.get(&format!("/repos/{repo}/commits/{commit}"), token).await?;
        match commit.parents.first() {
            Some(parent) => Ok(self.ci(repo, &parent.sha, token).await?.0 == Ci::Failed),
            None => Ok(false),
        }
    }

    pub async fn ci_failure(&self, repo: &str, commit: &str, token: &str) -> Result<CiFailure> {
        let path = format!("/repos/{repo}/actions/runs?head_sha={commit}&per_page=100");
        let runs: Runs = self.get(&path, token).await?;
        let Some(run) = runs.workflow_runs.into_iter().find(Run::failed) else {
            return Ok(CiFailure { summary: "GitHub no longer lists the failed run".into(), ..Default::default() });
        };
        let jobs: Jobs = self.get(&format!("/repos/{repo}/actions/runs/{}/jobs?per_page=100", run.id), token).await?;
        let mut summary = run.name.unwrap_or_else(|| "Workflow".into());
        let mut log = String::new();
        if let Some(job) = jobs.jobs.iter().find(|j| failed(j.conclusion.as_deref())) {
            summary.push_str(&format!(" / {}", job.name));
            if let Some(step) = job.steps.iter().find(|s| failed(s.conclusion.as_deref())) {
                summary.push_str(&format!(": {}", step.name));
            }
            // Logs expire, and the rest is still useful without one.
            if let Ok(Some(res)) = self.send(&format!("/repos/{repo}/actions/jobs/{}/logs", job.id), token, None).await {
                log = log_excerpt(&res.text().await.unwrap_or_default());
            }
        }
        Ok(CiFailure { run_id: run.id, summary, url: Some(run.html_url), log })
    }

    pub async fn repo(&self, full_name: &str, token: &str) -> Result<Repo> {
        self.get(&format!("/repos/{full_name}"), token).await
    }

    /// Every repo the token can see, plus those in `known` that GitHub's lists
    /// leave out, sorted by name.
    ///
    /// `/user/repos` can omit an organization's private repos for fine-grained
    /// tokens, so each organization is asked as well.
    pub async fn repos(&self, token: &str, known: &[String]) -> Result<Vec<Repo>> {
        let me = self.login(token).await?;
        let mut all: Vec<Repo> = self.list("/user/repos?sort=full_name&per_page=100", token).await?;

        let orgs: Vec<Org> = visible(self.list("/user/orgs?per_page=100", token).await)?.unwrap_or_default();
        let owners: BTreeSet<String> = orgs
            .into_iter()
            .map(|o| o.login)
            .chain(all.iter().filter_map(|r| Some(r.full_name.split_once('/')?.0.to_string())))
            .filter(|o| !o.eq_ignore_ascii_case(&me))
            .collect();
        for owner in owners {
            // Also not found when the owner is a person who shared a repo.
            let path = format!("/orgs/{owner}/repos?type=all&per_page=100");
            all.extend(visible(self.list(&path, token).await)?.unwrap_or_default());
        }
        for name in known {
            if !all.iter().any(|r| r.full_name.eq_ignore_ascii_case(name)) {
                all.extend(visible(self.repo(name, token).await)?);
            }
        }
        sort_unique(&mut all);
        Ok(all)
    }

    /// Open Dependabot alerts, or `None` if nothing changed since `etag`.
    /// Unchanged replies don't count against the rate limit.
    pub async fn alerts(&self, repo: &str, etag: Option<&str>, token: &str) -> Result<Option<Alerts>> {
        // Newest changes first, so any change shows up on the page the tag covers.
        let path = format!(
            "/repos/{repo}/dependabot/alerts?state=open&sort=updated&direction=desc&per_page=100"
        );
        let Some(first) = self.send(&path, token, etag).await? else { return Ok(None) };
        let etag = first.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
        let alerts: Vec<Alert> = self.pages(first, token).await?;
        let (numbers, found) = alerts.into_iter().filter_map(|a| Some((a.number, a.into_found()?))).unzip();
        Ok(Some(Alerts { found, numbers, etag }))
    }

    async fn list<T: DeserializeOwned>(&self, path: &str, token: &str) -> Result<Vec<T>> {
        match self.send(path, token, None).await? {
            Some(first) => self.pages(first, token).await,
            None => Ok(vec![]),
        }
    }

    /// Reads a page and all that follow it. A short page is not a sign of the
    /// end: results the token can't see may be left out of it.
    async fn pages<T: DeserializeOwned>(&self, first: Response, token: &str) -> Result<Vec<T>> {
        let mut all = Vec::new();
        let mut page = Some(first);
        while let Some(res) = page {
            let next = next_page(res.headers());
            all.extend(res.json::<Vec<T>>().await?);
            page = match next {
                Some(path) => self.send(&path, token, None).await?,
                None => None,
            };
        }
        Ok(all)
    }

    async fn get<T: DeserializeOwned>(&self, path: &str, token: &str) -> Result<T> {
        match self.send(path, token, None).await? {
            Some(res) => Ok(res.json().await?),
            None => Err(Error::GitHub("unexpected empty reply".into())),
        }
    }

    /// Returns `None` when the content still matches `etag`.
    async fn send(&self, path: &str, token: &str, etag: Option<&str>) -> Result<Option<Response>> {
        let mut req = self
            .http
            .get(format!("{API}{path}"))
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(etag) = etag {
            req = req.header("If-None-Match", etag);
        }
        let res = req.send().await?;
        let status = res.status();
        if status == StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        if status.is_success() {
            return Ok(Some(res));
        }
        let limited = rate_limited(status, res.headers());
        let detail = res.json::<ApiMessage>().await.map(|m| m.message).unwrap_or_default();
        let message = describe(status, limited, &detail);
        Err(match status {
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND if !limited => Error::NoAccess(message),
            _ => Error::GitHub(message),
        })
    }
}

/// Turns "the token can't see this" into `None`, keeping real failures.
fn visible<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(Error::NoAccess(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Sorts by name and drops repeats. Where lists disagree, push access wins.
pub fn sort_unique(repos: &mut Vec<Repo>) {
    repos.sort_by_key(|r| (r.full_name.to_lowercase(), !r.permissions.push));
    repos.dedup_by(|a, b| a.full_name == b.full_name);
}

/// The path of the next page from the Link header. Links to any other host
/// are ignored, since the token is sent along.
fn next_page(headers: &HeaderMap) -> Option<String> {
    let links = headers.get("link")?.to_str().ok()?;
    links.split(',').find_map(|link| {
        let (url, rel) = link.split_once(';')?;
        let url = url.trim().strip_prefix('<')?.strip_suffix('>')?;
        let path = url.strip_prefix(API).filter(|p| p.starts_with('/'))?;
        rel.contains("rel=\"next\"").then(|| path.to_string())
    })
}

fn rate_limited(status: StatusCode, headers: &HeaderMap) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || (status == StatusCode::FORBIDDEN
            && (headers.contains_key("retry-after")
                || headers.get("x-ratelimit-remaining").is_some_and(|v| v == "0")))
}

fn describe(status: StatusCode, limited: bool, detail: &str) -> String {
    if limited {
        return "rate limit reached, try again later".into();
    }
    match status {
        StatusCode::UNAUTHORIZED => "the token is invalid or has expired".into(),
        _ if detail.is_empty() => format!("request failed ({status})"),
        _ => format!("{detail} ({status})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_api_repos() {
        let json = r#"[
            {"full_name":"a/ok","default_branch":"main","private":true,"archived":false,
             "permissions":{"admin":true,"push":true},"stargazers_count":3},
            {"full_name":"a/old","default_branch":"master","private":false,"archived":true,
             "permissions":{"push":true}},
            {"full_name":"b/ro","default_branch":"main","private":false,"archived":false}
        ]"#;
        let repos: Vec<Repo> = serde_json::from_str(json).unwrap();
        let reasons: Vec<_> = repos.iter().map(Repo::blocked_reason).collect();
        assert_eq!(reasons, [None, Some("Archived"), Some("No push access")]);
    }

    #[test]
    fn follows_the_link_header() {
        let next = |link: &str| {
            let mut h = HeaderMap::new();
            h.insert("link", link.parse().unwrap());
            next_page(&h)
        };
        assert_eq!(next_page(&HeaderMap::new()), None);
        assert_eq!(
            next(r#"<https://api.github.com/x?page=1>; rel="prev", <https://api.github.com/x?after=Y%3D>; rel="next""#),
            Some("/x?after=Y%3D".into())
        );
        assert_eq!(next(r#"<https://api.github.com/x?page=1>; rel="prev""#), None);
        assert_eq!(next(r#"<https://api.github.com.evil.test/x>; rel="next""#), None);
    }

    #[test]
    fn cuts_logs_at_the_last_error() {
        let log = "2026-12-21T10:00:00.1234567Z Run npm test\n2026-12-21T10:00:01.1234567Z ##[error]Process completed\n\
                   2026-12-21T10:00:02.1234567Z Post job cleanup";
        assert_eq!(log_excerpt(log), "Run npm test\n##[error]Process completed");
        assert_eq!(log_excerpt("plain text"), "plain text");
    }

    #[test]
    fn sums_up_actions_runs() {
        let result = |runs: &str| {
            serde_json::from_str::<Runs>(&format!(r#"{{"workflow_runs":[{runs}]}}"#)).unwrap().result()
        };
        let ok = r#"{"status":"completed","conclusion":"success"}"#;
        let busy = r#"{"status":"in_progress","conclusion":null}"#;
        let bad = r#"{"status":"completed","conclusion":"failure"}"#;
        assert_eq!(result(""), Ci::Pending);
        assert_eq!(result(ok), Ci::Passed);
        assert_eq!(result(&format!("{ok},{busy}")), Ci::Pending);
        assert_eq!(result(&format!("{busy},{bad}")), Ci::Failed);
    }

    #[test]
    fn a_cancelled_run_is_not_a_pass() {
        let result = |conclusions: &[&str]| {
            let runs: Vec<String> =
                conclusions.iter().map(|c| format!(r#"{{"status":"completed","conclusion":"{c}"}}"#)).collect();
            serde_json::from_str::<Runs>(&format!(r#"{{"workflow_runs":[{}]}}"#, runs.join(","))).unwrap().result()
        };
        assert_eq!(result(&["cancelled"]), Ci::Unknown);
        assert_eq!(result(&["success", "cancelled"]), Ci::Unknown);
        assert_eq!(result(&["cancelled", "failure"]), Ci::Failed);
        assert_eq!(result(&["success", "skipped", "neutral"]), Ci::Passed);
    }

    #[test]
    fn reads_alerts() {
        let alert = |ecosystem: &str, path: &str, patched: &str| {
            format!(
                r#"{{"number":1,"state":"open","html_url":"https://github.com/a/b/security/dependabot/1",
                "dependency":{{"package":{{"ecosystem":"{ecosystem}","name":"p"}},"manifest_path":"{path}","scope":"runtime"}},
                "security_advisory":{{"ghsa_id":"GHSA-35jh-r3h4-6jhm","cve_id":null,"summary":"Bad","severity":"high"}},
                "security_vulnerability":{{"severity":"high","vulnerable_version_range":"< 2","first_patched_version":{patched}}}}}"#
            )
        };
        let json = format!(
            "[{},{},{}]",
            alert("npm", "web/package-lock.json", r#"{"identifier":"2.0.0"}"#),
            alert("rust", "Cargo.lock", "null"),
            alert("pip", "requirements.txt", "null"),
        );
        let alerts: Vec<Alert> = serde_json::from_str(&json).unwrap();
        let found: Vec<Found> = alerts.into_iter().filter_map(Alert::into_found).collect();
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].ecosystem, found[0].dir.as_str()), (Ecosystem::Npm, "web"));
        assert_eq!(found[0].advisory.as_ref().unwrap().fixed.as_deref(), Some("2.0.0"));
        assert_eq!((found[1].ecosystem, found[1].dir.as_str()), (Ecosystem::Cargo, ""));
    }

    #[test]
    fn merges_lists_and_tolerates_hidden_ones() {
        let repo = |name: &str, push| Repo {
            full_name: name.into(),
            default_branch: "main".into(),
            private: true,
            archived: false,
            permissions: Permissions { push },
        };
        let mut all = vec![repo("b/x", false), repo("A/y", true), repo("b/x", true)];
        sort_unique(&mut all);
        assert_eq!(all, [repo("A/y", true), repo("b/x", true)]);

        assert!(matches!(visible::<()>(Err(Error::NoAccess("".into()))), Ok(None)));
        assert!(visible::<()>(Err(Error::GitHub("".into()))).is_err());
    }

    #[test]
    fn explains_failures() {
        let mut h = HeaderMap::new();
        assert!(!rate_limited(StatusCode::FORBIDDEN, &h));
        h.insert("x-ratelimit-remaining", "0".parse().unwrap());
        assert!(rate_limited(StatusCode::FORBIDDEN, &h));
        assert!(!rate_limited(StatusCode::NOT_FOUND, &h));
        assert!(describe(StatusCode::UNAUTHORIZED, false, "Bad credentials").contains("expired"));
        assert!(describe(StatusCode::NOT_FOUND, false, "Not Found").contains("Not Found"));
    }
}
