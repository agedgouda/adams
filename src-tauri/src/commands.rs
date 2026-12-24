use tauri::{AppHandle, State};

use crate::{
    discover,
    error::{Error, Result},
    git,
    secrets::Secret,
    settings::Defaults,
    state::{self, AppState, JobDetails, Snapshot, changed},
    tray,
};

#[tauri::command]
pub fn get_state(state: State<'_, AppState>) -> Snapshot {
    state.snapshot()
}

#[tauri::command]
pub async fn sync(app: AppHandle) {
    state::sync(&app).await;
}

#[tauri::command]
pub fn set_paused(app: AppHandle, paused: bool) -> Result<()> {
    tray::set_paused(&app, paused)
}

#[tauri::command]
pub fn set_defaults(app: AppHandle, state: State<'_, AppState>, defaults: Defaults) -> Result<()> {
    defaults.validate()?;
    state.update_settings(|s| s.defaults = defaults)?;
    changed(&app);
    Ok(())
}

#[tauri::command]
pub fn set_start_at_login(app: AppHandle, state: State<'_, AppState>, enabled: bool) -> Result<()> {
    crate::login::sync(enabled)?;
    state.update_settings(|s| s.start_at_login = enabled)?;
    changed(&app);
    Ok(())
}

#[tauri::command]
pub async fn set_repo(
    app: AppHandle,
    state: State<'_, AppState>,
    full_name: String,
    enabled: bool,
    paused: bool,
    push: bool,
) -> Result<()> {
    let repo = state.repo(&full_name)?;
    if let (true, Some(reason)) = (enabled, repo.blocked_reason()) {
        return Err(Error::Invalid(format!("{full_name} can't be enabled: {reason}")));
    }
    state.update_settings(|s| {
        let entry = s.repos.entry(full_name.clone()).or_default();
        entry.enabled = enabled;
        entry.paused = paused;
        entry.push = push;
    })?;
    changed(&app);
    if enabled && !state.has_clone(&full_name) {
        tauri::async_runtime::spawn(async move { state::sync_clone(&app, repo).await });
    }
    Ok(())
}

/// Checks the managed repos now, even when paused. `None` means all of them.
#[tauri::command]
pub async fn scan_now(app: AppHandle, full_name: Option<String>) -> Result<()> {
    discover::scan_now(&app, full_name).await
}

/// Runs one update now, even when paused or in its cooldown.
#[tauri::command]
pub fn try_update(app: AppHandle, full_name: String, key: String) -> Result<()> {
    discover::try_update(&app, full_name, key)
}

/// Forgets that main failed its checks, so updates are tried again.
#[tauri::command]
pub fn recheck_main(app: AppHandle, full_name: String) -> Result<()> {
    discover::recheck_main(&app, &full_name)
}

/// Lets a repo's updates continue after GitHub Actions failed on the last one.
#[tauri::command]
pub fn accept_failure(app: AppHandle, full_name: String) -> Result<()> {
    discover::accept_failure(&app, &full_name)
}

#[tauri::command]
pub fn remove_update(app: AppHandle, full_name: String, key: String) -> Result<()> {
    discover::remove_update(&app, &full_name, &key)
}

#[tauri::command]
pub fn restore_updates(app: AppHandle, full_name: String) -> Result<()> {
    discover::restore_updates(&app, &full_name)
}

#[tauri::command]
pub fn job_details(
    state: State<'_, AppState>,
    full_name: String,
    key: Option<String>,
) -> Option<JobDetails> {
    state.job_details(&full_name, key.as_deref())
}

/// Looks up one repo by name, for any that GitHub leaves out of its lists.
#[tauri::command]
pub async fn add_repo(app: AppHandle, state: State<'_, AppState>, full_name: String) -> Result<()> {
    let name = full_name.trim();
    git::clone_path("".as_ref(), name)?; // checks the name's form
    let token = Secret::GitHubToken.get().await?.ok_or(Error::NoToken)?;
    let repo = state.github.repo(name, &token).await.map_err(|e| match e {
        Error::NoAccess(why) => Error::Invalid(format!(
            "GitHub won't show {name} to this token: {why}. Check the token's resource owner \
             and repository access."
        )),
        e => e,
    })?;
    state.add_repo(repo)?;
    changed(&app);
    Ok(())
}

/// Checks the token with GitHub, stores it, then loads the repo list.
/// Returns the account name.
#[tauri::command]
pub async fn save_github_token(
    app: AppHandle,
    state: State<'_, AppState>,
    token: String,
) -> Result<String> {
    let token = token.trim().to_string();
    if token.is_empty() || !token.chars().all(|c| c.is_ascii_graphic()) {
        return Err(Error::Invalid("That doesn't look like a GitHub token".into()));
    }
    let login = state.github.login(&token).await?;
    Secret::GitHubToken.set(token).await?;
    state.set_present(Secret::GitHubToken, true);
    changed(&app);
    tauri::async_runtime::spawn(async move { state::sync(&app).await });
    Ok(login)
}

#[tauri::command]
pub async fn save_slack_webhook(
    app: AppHandle,
    state: State<'_, AppState>,
    url: String,
) -> Result<()> {
    let url = url.trim().to_string();
    if !url.starts_with("https://hooks.slack.com/") {
        return Err(Error::Invalid("The URL must start with https://hooks.slack.com/".into()));
    }
    // Only kept if a message gets through.
    let text = "Adams is connected. You'll only get a message when something goes wrong.";
    crate::notify::post(&state.github.http, &url, text).await?;
    Secret::SlackWebhook.set(url).await?;
    state.set_present(Secret::SlackWebhook, true);
    changed(&app);
    Ok(())
}

async fn remove(app: &AppHandle, state: &AppState, secret: Secret) -> Result<()> {
    secret.delete().await?;
    state.set_present(secret, false);
    changed(app);
    Ok(())
}

#[tauri::command]
pub async fn remove_github_token(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    remove(&app, &state, Secret::GitHubToken).await
}

/// Sets the user's own checkout of a repo. `None` goes back to looking for one.
#[tauri::command]
pub async fn set_folder(app: AppHandle, state: State<'_, AppState>, full_name: String, folder: Option<String>) -> Result<()> {
    let folder = folder.map(|f| f.trim().to_string()).filter(|f| !f.is_empty());
    if let Some(folder) = &folder {
        let dir = crate::local::expand(folder);
        if !dir.join(".git").exists() {
            return Err(Error::Invalid(format!("{folder} isn't a git checkout")));
        }
        if !crate::local::is_checkout_of(&dir, &full_name).await {
            return Err(Error::Invalid(format!("{folder} isn't a checkout of {full_name}: its origin is another repo")));
        }
    }
    state.update_settings(|s| s.repos.entry(full_name.clone()).or_default().folder = folder)?;
    changed(&app);
    Ok(())
}

#[tauri::command]
pub async fn set_search_folders(app: AppHandle, state: State<'_, AppState>, folders: Vec<String>) -> Result<()> {
    let folders: Vec<String> = folders.into_iter().map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect();
    state.update_settings(|s| s.search_folders = folders)?;
    state.find_local().await;
    changed(&app);
    Ok(())
}

#[tauri::command]
pub async fn test_slack(state: State<'_, AppState>) -> Result<()> {
    let url = Secret::SlackWebhook.get().await?.ok_or(Error::Invalid("No Slack webhook saved".into()))?;
    crate::notify::post(&state.github.http, &url, "Test message from Adams. Slack is working.").await
}

#[tauri::command]
pub async fn remove_slack_webhook(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    remove(&app, &state, Secret::SlackWebhook).await
}
