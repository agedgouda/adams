use serde::{Serialize, Serializer};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("Add a GitHub token in Settings first")]
    NoToken,
    #[error("GitHub: {0}")]
    GitHub(String),
    /// 403 or 404: GitHub hides what a token can't see behind either.
    #[error("GitHub: {0}")]
    NoAccess(String),
    #[error("Could not reach GitHub: {0}")]
    Network(#[from] reqwest::Error),
    #[error("git: {0}")]
    Git(String),
    #[error("{0}")]
    Tool(String),
    /// A command that ran and failed, with the end of its output.
    #[error("{what} failed")]
    Command { what: String, log: String },
    #[error("Keychain: {0}")]
    Keychain(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Tauri(#[from] tauri::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// The UI only needs the message.
impl Serialize for Error {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}
