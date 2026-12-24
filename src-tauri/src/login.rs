//! Starts Adams when the user logs in, using a launch agent.

use std::{fs, path::PathBuf};

use crate::error::Result;

const LABEL: &str = "com.jeffkaufman.adams";

/// Adds or removes the launch agent. Does nothing for development builds,
/// which aren't in an app bundle.
pub fn sync(enabled: bool) -> Result<()> {
    if !cfg!(target_os = "macos") {
        return Ok(());
    }
    let exe = std::env::current_exe()?;
    if !exe.to_string_lossy().contains(".app/Contents/MacOS/") {
        return Ok(());
    }
    let Some(home) = std::env::home_dir() else { return Ok(()) };
    let path: PathBuf = home.join("Library/LaunchAgents").join(format!("{LABEL}.plist"));
    if enabled {
        fs::create_dir_all(path.parent().unwrap_or(&home))?;
        fs::write(&path, plist(&exe.to_string_lossy()))?;
    } else if path.exists() {
        fs::remove_file(&path)?;
    }
    Ok(())
}

fn plist(exe: &str) -> String {
    let exe = exe.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn escapes_the_path() {
        let plist = super::plist("/Applications/A & B.app/Contents/MacOS/adams");
        assert!(plist.contains("<string>/Applications/A &amp; B.app/Contents/MacOS/adams</string>"));
    }
}
