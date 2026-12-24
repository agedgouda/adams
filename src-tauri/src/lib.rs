mod checks;
mod commands;
mod discover;
mod error;
mod findings;
mod git;
mod github;
#[cfg(test)]
mod e2e;
mod local;
mod login;
mod notify;
mod patch;
mod phpstan;
mod pipeline;
mod release;
mod repair;
mod scan;
mod secrets;
mod settings;
mod state;
mod tools;
mod tray;
mod version;

use std::fs::{self, File, TryLockError};

use tauri::{AppHandle, Manager, WindowEvent};

use secrets::Secret;
use state::AppState;

/// Held for the life of the process so only one copy works on the clones.
struct InstanceLock(#[allow(dead_code)] File);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            commands::get_state,
            commands::sync,
            commands::set_paused,
            commands::set_defaults,
            commands::set_start_at_login,
            commands::test_slack,
            commands::set_folder,
            commands::set_search_folders,
            commands::set_repo,
            commands::add_repo,
            commands::scan_now,
            commands::try_update,
            commands::recheck_main,
            commands::accept_failure,
            commands::remove_update,
            commands::restore_updates,
            commands::job_details,
            commands::save_github_token,
            commands::remove_github_token,
            commands::save_slack_webhook,
            commands::remove_slack_webhook,
        ])
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            let data_dir = app.path().app_local_data_dir()?;
            fs::create_dir_all(&data_dir)?;
            let lock = File::create(data_dir.join("app.lock"))?;
            match lock.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    eprintln!("Adams is already running (see the menu bar)");
                    std::process::exit(0);
                }
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
            app.manage(InstanceLock(lock));
            tools::set_composer_home(data_dir.join("composer"))?;

            app.manage(AppState::load(app.path().app_config_dir()?, data_dir)?);
            tray::build(app.handle())?;
            if let Err(e) = login::sync(app.state::<AppState>().start_at_login()) {
                eprintln!("Couldn't set Adams to start at login: {e}");
            }
            // Before the Keychain check, which can wait on a system prompt.
            tray::show_window(app.handle());
            tauri::async_runtime::spawn(check_secrets(app.handle().clone()));
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing the window leaves the app running in the menu bar.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|_app, _event| {
            // Tests and builds must not carry on after the app has quit.
            if let tauri::RunEvent::Exit = _event {
                tools::kill_all();
            }
            // Opening the app again while it is running brings the window back.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _event {
                tray::show_window(_app);
            }
        });
}

/// Finds out which secrets are stored, so the UI can say so.
async fn check_secrets(app: AppHandle) {
    let state = app.state::<AppState>();
    for secret in [Secret::GitHubToken, Secret::SlackWebhook] {
        match secret.get().await {
            Ok(value) => state.set_present(secret, value.is_some()),
            Err(e) => state.set_error(Some(e.to_string())),
        }
    }
    state::changed(&app);
    discover::run(app).await;
}
