//! Sign-in through Google's own `gcloud` program, for users without an OAuth client file.
//! gcloud keeps the login. igd only asks it for short-lived access tokens and never stores them.
use crate::auth::{self, SavedLogin, Store, TokenProvider};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use serde_json::Value;
use std::{ffi::OsString, io::ErrorKind, process::Stdio, time::Duration};
use tokio::{process::Command, sync::Mutex, time::timeout};

const INSTALL: &str = "https://cloud.google.com/sdk/docs/install";
/// Tokens that end sooner than this are refreshed.
const MARGIN: chrono::TimeDelta = chrono::TimeDelta::minutes(5);

fn program() -> OsString {
    // On Windows gcloud is a .cmd file, which is only found with its full name.
    if cfg!(windows) { "gcloud.cmd" } else { "gcloud" }.into()
}

fn start_error(e: std::io::Error) -> anyhow::Error {
    if e.kind() == ErrorKind::NotFound {
        return anyhow!("gcloud is not installed or not in PATH. Install it from {INSTALL}, or sign in with your own client file (see README.md)");
    }
    anyhow::Error::new(e).context("cannot start gcloud")
}

/// Sign in with gcloud and remember that this account uses it.
pub async fn login(store: &Store, email: &str, open_browser: bool) -> Result<()> {
    login_with(store, email, open_browser, program(), auth::ABOUT).await
}

async fn login_with(store: &Store, email: &str, open_browser: bool, program: OsString, about: &str) -> Result<()> {
    let email = auth::normalize_email(email)?;
    let mut cmd = Command::new(&program);
    // --force: a login that gcloud already has may lack Drive access.
    // --no-activate: do not change which account the user's own gcloud commands use.
    cmd.args(["auth", "login", &email, "--enable-gdrive-access", "--force", "--no-activate", "--brief"]);
    if !open_browser {
        cmd.arg("--no-launch-browser");
    }
    if auth::is_wsl() && std::env::var_os("BROWSER").is_none() {
        // gcloud finds no browser inside WSL. This opens the one in Windows.
        cmd.env("BROWSER", "/mnt/c/Windows/System32/rundll32.exe url.dll,FileProtocolHandler %s &");
    }
    let status = cmd.status().await.map_err(start_error)?;
    if !status.success() {
        bail!("gcloud did not finish the sign-in. If Google showed \"This app is blocked\", this account cannot use --gcloud. Use your own client file instead (see README.md)");
    }
    let token = Provider::new(program, email.clone()).token().await?;
    auth::check_account(about, &token, &email).await.context(
        "gcloud signed in, but Google Drive did not accept this login. Nothing was saved. Use your own client file instead (see README.md)",
    )?;
    store.save_login(&email, &SavedLogin::Gcloud { gcloud: true })
}

pub(crate) fn provider(email: String) -> impl TokenProvider {
    Provider::new(program(), email)
}

struct Provider {
    program: OsString,
    email: String,
    /// The lock is held while gcloud runs, so many callers share one run.
    cache: Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    /// Access token and when it ends.
    token: Option<(String, chrono::DateTime<chrono::Utc>)>,
    /// Google refused the last token, so gcloud must not hand out its saved one.
    force: bool,
}

impl Provider {
    fn new(program: OsString, email: String) -> Self {
        Self { program, email, cache: Default::default() }
    }

    async fn ask(&self, force: bool) -> Result<(String, chrono::DateTime<chrono::Utc>)> {
        let email = &self.email;
        let mut cmd = Command::new(&self.program);
        cmd.args(["config", "config-helper", "--format=json", "--quiet"]);
        cmd.arg(format!("--account={email}"));
        // gcloud accepts only one of these.
        cmd.arg(if force { "--force-auth-refresh" } else { "--min-expiry=10m" });
        cmd.stdin(Stdio::null()).kill_on_drop(true);
        let out = timeout(Duration::from_secs(60), cmd.output())
            .await
            .map_err(|_| anyhow!("gcloud did not answer within 60 seconds"))?
            .map_err(start_error)?;
        if !out.status.success() {
            // Only stderr is shown: stdout could hold a token.
            let text = String::from_utf8_lossy(&out.stderr);
            let line = text.lines().find(|l| l.starts_with("ERROR")).unwrap_or("no details");
            bail!("gcloud has no working login for {email}. Run `igd login --gcloud {email}`. gcloud said: {line}");
        }
        let bad = || anyhow!("unexpected answer from gcloud. Update it with `gcloud components update`");
        let json: Value = serde_json::from_slice(&out.stdout).map_err(|_| bad())?;
        let credential = &json["credential"];
        let token = credential["access_token"].as_str().filter(|t| !t.is_empty()).ok_or_else(bad)?;
        let until = credential["token_expiry"].as_str().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok());
        Ok((token.into(), until.ok_or_else(bad)?.to_utc()))
    }
}

#[async_trait]
impl TokenProvider for Provider {
    async fn token(&self) -> Result<String> {
        let mut cache = self.cache.lock().await;
        if let Some((token, until)) = &cache.token {
            if chrono::Utc::now() + MARGIN < *until {
                return Ok(token.clone());
            }
        }
        let new = self.ask(cache.force).await?;
        let token = new.0.clone();
        *cache = Cache { token: Some(new), force: false };
        Ok(token)
    }

    async fn invalidate(&self, rejected: &str) {
        let mut cache = self.cache.lock().await;
        if cache.token.as_ref().is_some_and(|(t, _)| t == rejected) {
            *cache = Cache { token: None, force: true };
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use axum::{http::HeaderMap, http::StatusCode, routing::get, Json, Router};
    use serde_json::json;
    use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

    struct Fake {
        dir: tempfile::TempDir,
        store: Store,
    }
    impl Fake {
        /// A stand-in for gcloud. It logs its arguments; `at<N>` is the token of the Nth token call.
        fn new(login_exit: u8, expiry: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path().display();
            let script = format!(
                r#"#!/bin/sh
echo "$*" >> {d}/log
case "$1" in
auth) exit {login_exit};;
config)
  case "$*" in *--force-auth-refresh*--min-expiry*|*--min-expiry*--force-auth-refresh*) exit 2;; esac
  [ -e {d}/broken ] && {{ echo secret; echo "ERROR: (gcloud) no credentials" >&2; exit 1; }}
  n=$(grep -c ^config {d}/log)
  echo '{{"credential":{{"access_token":"at'$n'","token_expiry":"{expiry}"}}}}';;
esac
"#
            );
            // Written by a child process: a file that this process has open for writing
            // cannot be started while another test starts a program ("text file busy").
            let run = std::process::Command::new("sh")
                .args(["-c", "printf %s \"$1\" > \"$2\" && chmod +x \"$2\"", "sh", &script])
                .arg(dir.path().join("gcloud"))
                .status();
            assert!(run.unwrap().success());
            assert!(fs::metadata(dir.path().join("gcloud")).unwrap().permissions().mode() & 0o100 != 0);
            let store = Store::open(Some(dir.path().join("cfg"))).unwrap();
            Self { dir, store }
        }
        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }
        fn log(&self) -> Vec<String> {
            fs::read_to_string(self.path("log")).unwrap().lines().map(Into::into).collect()
        }
        fn provider(&self) -> Provider {
            Provider::new(self.path("gcloud").into(), "me@x.com".into())
        }
        async fn login(&self, about: &str) -> Result<()> {
            login_with(&self.store, "Me@x.com", true, self.path("gcloud").into(), about).await
        }
    }

    async fn about(status: u16, body: Value) -> String {
        let app = Router::new().route(
            "/",
            get(move |h: HeaderMap| async move {
                assert_eq!(h["authorization"], "Bearer at1");
                (StatusCode::from_u16(status).unwrap(), Json(body))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    const LATER: &str = "2099-01-01T00:00:00Z";

    #[tokio::test]
    async fn login_saves_no_token() {
        let f = Fake::new(0, LATER);
        f.login(&about(200, json!({"user": {"emailAddress": "me@X.com"}})).await).await.unwrap();
        assert_eq!(f.store.accounts().unwrap(), ["me@x.com"]);
        assert!(f.store.uses_gcloud("me@x.com"));
        // Works without an OAuth client file.
        assert!(!f.store.has_client() && f.store.provider("me@x.com").is_ok());
        let saved = fs::read_to_string(f.store.dir.join("tokens/me@x.com.json")).unwrap();
        assert!(!saved.contains("at1"), "{saved}");
        assert!(f.log()[0].starts_with("auth login me@x.com --enable-gdrive-access"), "{:?}", f.log());
        // Signing out only removes our own note.
        f.store.logout("me@x.com").await.unwrap();
        assert!(f.store.accounts().unwrap().is_empty());
        assert!(!f.log().iter().any(|l| l.contains("revoke")));
    }

    #[tokio::test]
    async fn refused_logins_save_nothing() {
        let refused = about(403, json!({"error": {"message": "needs a quota project"}})).await;
        let other = about(200, json!({"user": {"emailAddress": "other@x.com"}})).await;
        for (exit, url, want) in [(1, "", "blocked"), (0, &*refused, "quota project"), (0, &*other, "other@x.com")] {
            let f = Fake::new(exit, LATER);
            let err = format!("{:#}", f.login(url).await.unwrap_err());
            assert!(err.contains(want), "{err}");
            assert!(f.store.accounts().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn tokens_are_shared_and_refreshed() {
        let f = Fake::new(0, LATER);
        let p = f.provider();
        let all = futures::future::join_all((0..50).map(|_| p.token())).await;
        assert!(all.into_iter().all(|t| t.unwrap() == "at1"));
        p.invalidate("old").await;
        assert_eq!(p.token().await.unwrap(), "at1");
        p.invalidate("at1").await;
        assert_eq!(p.token().await.unwrap(), "at2");
        let log = f.log();
        assert!(log.len() == 2 && !log[0].contains("--force-auth-refresh") && log[1].contains("--force-auth-refresh"));

        let soon = (chrono::Utc::now() + chrono::TimeDelta::minutes(2)).to_rfc3339();
        let p = Fake::new(0, &soon);
        let p = (p.provider(), p);
        assert_eq!((p.0.token().await.unwrap(), p.0.token().await.unwrap()), ("at1".into(), "at2".into()));
    }

    #[tokio::test]
    async fn clear_errors() {
        let f = Fake::new(0, LATER);
        fs::write(f.path("broken"), "").unwrap();
        let err = f.provider().token().await.unwrap_err().to_string();
        assert!(err.contains("igd login --gcloud me@x.com") && err.contains("no credentials"), "{err}");
        assert!(!err.contains("secret"));
        let missing = Provider::new(f.path("nothing").into(), "me@x.com".into());
        assert!(missing.token().await.unwrap_err().to_string().contains(INSTALL));
    }
}
