use tauri::{
    AppHandle, Manager, Wry,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::TrayIconBuilder,
};

use crate::{
    error::Result,
    state::{self, AppState, changed},
};

struct PauseItem(CheckMenuItem<Wry>);

pub fn build(app: &AppHandle) -> Result<()> {
    let paused = app.state::<AppState>().paused();
    let open = MenuItem::with_id(app, "open", "Open Adams", true, None::<&str>)?;
    let sync = MenuItem::with_id(app, "sync", "Sync repos now", true, None::<&str>)?;
    let pause = CheckMenuItem::with_id(app, "pause", "Pause all", true, paused, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let line = PredefinedMenuItem::separator(app)?;
    let line2 = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &line, &sync, &pause, &line2, &quit])?;

    TrayIconBuilder::with_id("main")
        .icon_templated(tauri::include_image!("icons/tray.png"))
        .tooltip("Adams")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_window(app),
            "sync" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move { state::sync(&app).await });
            }
            "pause" => {
                let state = app.state::<AppState>();
                if let Err(e) = set_paused(app, !state.paused()) {
                    state.set_error(Some(e.to_string()));
                    changed(app);
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;
    app.manage(PauseItem(pause));
    Ok(())
}

/// The one place the global pause changes, so the menu and the window stay in step.
pub fn set_paused(app: &AppHandle, paused: bool) -> Result<()> {
    let state = app.state::<AppState>();
    let saved = state.update_settings(|s| s.paused = paused);
    // Clicking the item flips its tick, so reset it even when saving failed.
    app.state::<PauseItem>().0.set_checked(state.paused())?;
    saved?;
    changed(app);
    Ok(())
}

pub fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}
