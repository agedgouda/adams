//! Secrets live only in the OS credential store. They are never written to
//! disk by the app and never sent to the UI.

use std::future::Future;

use tokio::sync::Mutex;

use crate::error::{Error, Result};

const SERVICE: &str = "com.jeffkaufman.adams";

#[derive(Debug, Clone, Copy)]
pub enum Secret {
    GitHubToken,
    SlackWebhook,
}

impl Secret {
    fn account(self) -> &'static str {
        match self {
            Secret::GitHubToken => "github-token",
            Secret::SlackWebhook => "slack-webhook",
        }
    }

    fn cache(self) -> &'static Cache {
        static GITHUB: Cache = Cache::const_new(None);
        static SLACK: Cache = Cache::const_new(None);
        match self {
            Secret::GitHubToken => &GITHUB,
            Secret::SlackWebhook => &SLACK,
        }
    }

    // Keychain calls can block on a system prompt, so they stay off the async threads.
    pub async fn get(self) -> Result<Option<String>> {
        read_once(self.cache(), || blocking(move || store::get(SERVICE, self.account()))).await
    }

    pub async fn set(self, value: String) -> Result<()> {
        let mut cache = self.cache().lock().await;
        let stored = value.clone();
        blocking(move || store::set(SERVICE, self.account(), &stored)).await?;
        *cache = Some(Some(value));
        Ok(())
    }

    pub async fn delete(self) -> Result<()> {
        let mut cache = self.cache().lock().await;
        blocking(move || store::delete(SERVICE, self.account())).await?;
        *cache = Some(None);
        Ok(())
    }
}

/// The outer `None` means not read yet; the inner one means nothing is stored.
type Cache = Mutex<Option<Option<String>>>;

/// Reads the Keychain once per launch, since each read can show a prompt.
/// Others wait on the lock meanwhile instead of prompting too.
async fn read_once<F: Future<Output = Result<Option<String>>>>(
    cache: &Cache,
    read: impl FnOnce() -> F,
) -> Result<Option<String>> {
    let mut cache = cache.lock().await;
    if let Some(value) = &*cache {
        return Ok(value.clone());
    }
    let value = read().await?;
    *cache = Some(value.clone());
    Ok(value)
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tauri::async_runtime::spawn_blocking(f).await?
}

#[cfg(target_os = "macos")]
mod store {
    use super::{Error, Result};
    use security_framework::{base::Error as SecError, passwords};

    const NOT_FOUND: i32 = -25300; // errSecItemNotFound

    fn fail(e: SecError) -> Error {
        Error::Keychain(e.to_string())
    }

    pub fn get(service: &str, account: &str) -> Result<Option<String>> {
        match passwords::get_generic_password(service, account) {
            Ok(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| Error::Keychain(format!("{account} is not valid text"))),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(fail(e)),
        }
    }

    pub fn set(service: &str, account: &str, value: &str) -> Result<()> {
        passwords::set_generic_password(service, account, value.as_bytes()).map_err(fail)
    }

    pub fn delete(service: &str, account: &str) -> Result<()> {
        match passwords::delete_generic_password(service, account) {
            Err(e) if e.code() != NOT_FOUND => Err(fail(e)),
            _ => Ok(()),
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod store {
    use super::{Error, Result};

    fn unsupported<T>() -> Result<T> {
        Err(Error::Keychain("secret storage is only implemented on macOS".into()))
    }
    pub fn get(_: &str, _: &str) -> Result<Option<String>> {
        unsupported()
    }
    pub fn set(_: &str, _: &str, _: &str) -> Result<()> {
        unsupported()
    }
    pub fn delete(_: &str, _: &str) -> Result<()> {
        unsupported()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

    #[tokio::test]
    async fn reads_once_even_when_asked_at_the_same_time() {
        let reads = AtomicU32::new(0);
        let read = |result: Result<Option<String>>| {
            reads.fetch_add(1, SeqCst);
            async {
                tokio::task::yield_now().await;
                result
            }
        };
        let cache = Cache::const_new(None);
        // A refusal isn't remembered, so the next read can ask again.
        assert!(read_once(&cache, || read(Err(Error::Keychain("denied".into())))).await.is_err());
        let value = || Ok(Some("value".to_string()));
        let (a, b) = tokio::join!(
            read_once(&cache, || read(value())),
            read_once(&cache, || read(value())),
        );
        assert_eq!((a.unwrap(), b.unwrap()), (value().unwrap(), value().unwrap()));
        assert_eq!(reads.load(SeqCst), 2);
    }
}
