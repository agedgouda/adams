//! Tells the user what went wrong, on Slack and, if it needs them, as macOS
//! notifications. A message that can't be sent never stops the work itself.

use serde_json::json;
use tauri::{AppHandle, Manager};

use crate::{error::Result, secrets::Secret, state::AppState};

/// Posts to a Slack webhook.
pub async fn post(http: &reqwest::Client, url: &str, text: &str) -> Result<()> {
    let sent = http.post(url).json(&json!({ "text": text })).send().await;
    // The URL is a secret, so keep it out of errors.
    sent.and_then(|r| r.error_for_status()).map_err(|e| crate::error::Error::Network(e.without_url()))?;
    Ok(())
}

/// Sends text that is already formatted for Slack, only to Slack.
pub fn slack_only(app: &AppHandle, text: String) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let Ok(Some(url)) = Secret::SlackWebhook.get().await else { return };
        let state = app.state::<AppState>();
        if let Err(e) = post(&state.github.http, &url, &text).await {
            state.set_error(Some(format!("Slack message not sent: {e}")));
        }
    });
}

/// `needs_me` also shows a macOS notification.
pub fn send(app: &AppHandle, repo: &str, text: String, needs_me: bool) {
    let (app, repo) = (app.clone(), repo.to_string());
    tauri::async_runtime::spawn(async move {
        if needs_me {
            mac(&repo, &text).await;
        }
        let Ok(Some(url)) = Secret::SlackWebhook.get().await else { return };
        let mut text = slack_text(&repo, &text);
        if needs_me {
            text = format!(":warning: Needs you: {text}");
        }
        let state = app.state::<AppState>();
        if let Err(e) = post(&state.github.http, &url, &text).await {
            state.set_error(Some(format!("Slack message not sent: {e}")));
        }
    });
}

async fn mac(title: &str, text: &str) {
    if cfg!(not(target_os = "macos")) {
        return;
    }
    // Passed as arguments, so the text can't be run as script.
    let script = ["-e", "on run argv", "-e", "display notification (item 1 of argv) with title (item 2 of argv)", "-e", "end run"];
    let _ = tokio::process::Command::new("/usr/bin/osascript")
        .args(script)
        .args([text, title])
        .kill_on_drop(true)
        .output()
        .await;
}

pub fn slack_text(repo: &str, text: &str) -> String {
    let text = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!("*{repo}*: {text}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn escapes_slack_text() {
        assert_eq!(super::slack_text("a/b", "<!channel> & x"), "*a/b*: &lt;!channel&gt; &amp; x");
    }
}
