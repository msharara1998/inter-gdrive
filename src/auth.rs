//! OAuth login (browser, loopback redirect, PKCE) and token storage.
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{ErrorKind, IsTerminal, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Mutex},
    task::JoinSet,
    time::{sleep, timeout},
};
use url::Url;

const SCOPE: &str = "https://www.googleapis.com/auth/drive";
/// Tells which account a token belongs to.
pub(crate) const ABOUT: &str = "https://www.googleapis.com/drive/v3/about?fields=user(emailAddress)";
const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
/// Refresh this long before the access token expires.
const EXPIRY_MARGIN: Duration = Duration::from_secs(120);
const MAX_REQUEST: usize = 16 * 1024;

#[async_trait]
pub trait TokenProvider: Send + Sync {
    /// A valid access token. Refreshes when the cached one is close to expiry.
    async fn token(&self) -> Result<String>;
    /// Called after HTTP 401: drop `rejected` from the cache if it is still the current token.
    async fn invalidate(&self, rejected: &str);
}

/// Fixed token, for tests.
pub struct StaticToken(pub String);
#[async_trait]
impl TokenProvider for StaticToken {
    async fn token(&self) -> Result<String> {
        Ok(self.0.clone())
    }
    async fn invalidate(&self, _rejected: &str) {}
}

#[derive(Clone)]
struct Endpoints {
    auth: String,
    token: String,
    revoke: String,
    about: String,
}

impl Endpoints {
    fn google() -> Self {
        Self {
            auth: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token: "https://oauth2.googleapis.com/token".into(),
            revoke: "https://oauth2.googleapis.com/revoke".into(),
            about: ABOUT.into(),
        }
    }
}

// These hold secrets, so they must not derive Debug.
#[derive(Clone, Serialize, Deserialize)]
struct OAuthClient {
    client_id: String,
    client_secret: String,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum SavedLogin {
    OAuth {
        refresh_token: String,
    },
    /// gcloud holds the login. There is no secret in our file.
    Gcloud {
        gcloud: bool,
    },
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

/// Files under the config dir: client.json, tokens/<email>.json, grants.json.
#[derive(Clone)]
pub struct Store {
    pub dir: PathBuf,
}

impl Store {
    pub fn open(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(d) => d,
            None => {
                dirs::config_dir().context("cannot find your config folder; use --config-dir")?.join("inter-gdrive")
            }
        };
        create_private_dir(&dir)?;
        Ok(Self { dir })
    }

    /// Validate and save a Google "Desktop app" client JSON.
    pub fn import_client(&self, path: &Path) -> Result<()> {
        let text = fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let client = parse_client(&text).with_context(|| format!("in {}", path.display()))?;
        write_private(&self.client_path(), &serde_json::json!({ "installed": client }))
    }

    pub fn has_client(&self) -> bool {
        self.client_path().is_file()
    }

    /// Emails that have a saved login.
    pub fn accounts(&self) -> Result<Vec<String>> {
        let dir = self.dir.join("tokens");
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", dir.display())),
        };
        let mut out = vec![];
        for entry in entries {
            let name = entry?.file_name();
            if let Some(email) = name.to_str().and_then(|n| n.strip_suffix(".json")) {
                if normalize_email(email).is_ok_and(|n| n == email) {
                    out.push(email.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Error text tells the user to run `igd login <email>` when there is no login.
    pub fn provider(&self, email: &str) -> Result<Arc<dyn TokenProvider>> {
        self.provider_with(email, Endpoints::google())
    }

    /// The account signed in with `--gcloud`.
    pub fn uses_gcloud(&self, email: &str) -> bool {
        normalize_email(email).is_ok_and(|e| matches!(self.load_login(&e), Ok(SavedLogin::Gcloud { .. })))
    }

    fn provider_with(&self, email: &str, endpoints: Endpoints) -> Result<Arc<dyn TokenProvider>> {
        let email = normalize_email(email)?;
        let refresh_token = match self.load_login(&email)? {
            SavedLogin::OAuth { refresh_token } => refresh_token,
            SavedLogin::Gcloud { .. } => return Ok(Arc::new(crate::gcloud::provider(email))),
        };
        Ok(Arc::new(Provider {
            client: self.client()?,
            http: http_client()?,
            email,
            refresh_token,
            endpoints,
            cache: Mutex::new(None),
        }))
    }

    /// Revoke the token at Google (best effort) and delete the local file.
    /// A gcloud login stays in gcloud, because the user may need it for other work.
    pub async fn logout(&self, email: &str) -> Result<()> {
        self.logout_with(email, &Endpoints::google()).await
    }

    async fn logout_with(&self, email: &str, endpoints: &Endpoints) -> Result<()> {
        let email = normalize_email(email)?;
        let path = self.token_path(&email);
        if !path.exists() {
            bail!("{email} is not signed in");
        }
        let revoked = async {
            let SavedLogin::OAuth { refresh_token } = self.load_login(&email)? else {
                eprintln!("gcloud still has this login. To remove it there too, run: gcloud auth revoke {email}");
                return Ok(());
            };
            let http = http_client()?;
            let (status, body) = send(|| http.post(&endpoints.revoke).form(&[("token", &refresh_token)])).await?;
            // invalid_token: it was already revoked or has expired.
            if !status.is_success() && body["error"] != "invalid_token" {
                bail!("{}", describe(status, &body));
            }
            anyhow::Ok(())
        };
        if let Err(e) = revoked.await {
            eprintln!(
                "Could not revoke the login at Google ({e:#}). Remove it at https://myaccount.google.com/permissions"
            );
        }
        fs::remove_file(&path).with_context(|| format!("cannot delete {}", path.display()))
    }

    fn client_path(&self) -> PathBuf {
        self.dir.join("client.json")
    }

    /// `email` must be normalised.
    fn token_path(&self, email: &str) -> PathBuf {
        self.dir.join("tokens").join(format!("{email}.json"))
    }

    fn client(&self) -> Result<OAuthClient> {
        let path = self.client_path();
        let text = fs::read_to_string(&path)
            .with_context(|| format!("cannot read {}; run `igd login <email> --client-secret FILE`", path.display()))?;
        parse_client(&text).with_context(|| format!("in {}", path.display()))
    }

    fn load_login(&self, email: &str) -> Result<SavedLogin> {
        match fs::read_to_string(self.token_path(email)) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|_| anyhow!("the saved login for {email} is damaged; run `igd login {email}`")),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                bail!("{email} is not signed in; run `igd login {email}`")
            }
            Err(e) => Err(e).with_context(|| format!("cannot read the saved login for {email}")),
        }
    }

    pub(crate) fn save_login(&self, email: &str, login: &SavedLogin) -> Result<()> {
        create_private_dir(&self.dir.join("tokens"))?;
        write_private(&self.token_path(email), login)
    }
}

/// Run the browser login for `email` and save the token. Fails if the user signs in as another account.
pub async fn login(store: &Store, email: &str, open_browser: bool) -> Result<()> {
    let mut stdin = match stdin_lines() {
        Some(m) => Some(m.lock().await),
        None => None,
    };
    if let Some(lines) = &mut stdin {
        while lines.try_recv().is_ok() {} // typed before this login
    }
    let can_paste = stdin.is_some();
    login_with(store, email, &Endpoints::google(), stdin.as_deref_mut(), |url| {
        eprintln!("\nSign in as {email}. Open this link in your browser:\n\n{url}\n");
        if can_paste {
            eprintln!("If the browser cannot load the last page (127.0.0.1), copy its full address and paste it here.");
        }
        if open_browser {
            spawn_browser(url.to_string());
        }
    })
    .await
}

async fn login_with(
    store: &Store,
    email: &str,
    endpoints: &Endpoints,
    pasted: Option<&mut mpsc::UnboundedReceiver<String>>,
    show: impl FnOnce(&Url),
) -> Result<()> {
    let email = normalize_email(email)?;
    let client = store.client()?;
    let http = http_client()?;
    let listener = TcpListener::bind("127.0.0.1:0").await.context("cannot listen on 127.0.0.1")?;
    let redirect = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
    let (state, verifier) = (random_string(), random_string());

    let url = Url::parse_with_params(
        &endpoints.auth,
        [
            ("client_id", client.client_id.as_str()),
            ("redirect_uri", &redirect),
            ("response_type", "code"),
            ("scope", SCOPE),
            ("state", &state),
            ("code_challenge", &challenge(&verifier)),
            ("code_challenge_method", "S256"),
            ("access_type", "offline"),
            ("prompt", "consent"),
            ("login_hint", &email),
        ],
    )?;
    show(&url);
    let code = timeout(LOGIN_TIMEOUT, wait_for_code(listener, &state, pasted))
        .await
        .map_err(|_| anyhow!("no sign-in within 5 minutes; run `igd login {email}` again"))??;

    let (status, body) = send(|| {
        http.post(&endpoints.token).form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", &client.client_id),
            ("client_secret", &client.client_secret),
            ("redirect_uri", &redirect),
            ("code_verifier", &verifier),
        ])
    })
    .await?;
    let token = parse_token(status, body).map_err(|e| anyhow!("Google refused the sign-in: {e}"))?;
    if token.scope.as_deref().is_some_and(|s| !s.split_whitespace().any(|s| s == SCOPE)) {
        bail!("Google Drive access was not allowed. Run `igd login {email}` again and tick the Google Drive box");
    }

    check_account(&endpoints.about, &token.access_token, &email).await?;
    let refresh_token = token.refresh_token.context("Google sent no refresh token; try again")?;
    store.save_login(&email, &SavedLogin::OAuth { refresh_token })
}

/// Fails if the token cannot use Drive or belongs to another account than `email`.
pub(crate) async fn check_account(about_url: &str, token: &str, email: &str) -> Result<()> {
    let http = http_client()?;
    let (status, about) = send(|| http.get(about_url).bearer_auth(token)).await?;
    if !status.is_success() {
        bail!("cannot check which account signed in: {}", describe(status, &about));
    }
    let actual = about["user"]["emailAddress"].as_str().context("Google did not say which account signed in")?;
    if !actual.eq_ignore_ascii_case(email) {
        bail!(
            "you signed in as {actual}, but this login is for {email}. Nothing was saved. Try again and choose {email}"
        );
    }
    Ok(())
}

struct Provider {
    client: OAuthClient,
    http: Client,
    email: String,
    refresh_token: String,
    endpoints: Endpoints,
    /// Access token and the time to refresh it. The lock is held during a refresh, so callers share it.
    cache: Mutex<Option<(String, Instant)>>,
}

#[async_trait]
impl TokenProvider for Provider {
    async fn token(&self) -> Result<String> {
        let mut cache = self.cache.lock().await;
        if let Some((token, until)) = &*cache {
            if Instant::now() < *until {
                return Ok(token.clone());
            }
        }
        let started = Instant::now();
        let (status, body) = send(|| {
            self.http.post(&self.endpoints.token).form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &self.refresh_token),
                ("client_id", &self.client.client_id),
                ("client_secret", &self.client.client_secret),
            ])
        })
        .await
        .with_context(|| format!("cannot refresh the login for {}", self.email))?;
        let email = &self.email;
        if body["error"] == "invalid_grant" {
            bail!("the login for {email} has expired or was revoked. Run `igd login {email}`. Note: if your Google app is in \"Testing\" status, logins end after 7 days");
        }
        let token = parse_token(status, body).map_err(|e| {
            anyhow!(
                "cannot refresh the login for {email}: {e}. If you changed the OAuth client, run `igd login {email}`"
            )
        })?;
        let life = Duration::from_secs(token.expires_in.unwrap_or(3600)).saturating_sub(EXPIRY_MARGIN);
        *cache = Some((token.access_token.clone(), started + life));
        Ok(token.access_token)
    }

    async fn invalidate(&self, rejected: &str) {
        let mut cache = self.cache.lock().await;
        if cache.as_ref().is_some_and(|(t, _)| t == rejected) {
            *cache = None;
        }
    }
}

// ---- HTTP ----

fn http_client() -> Result<Client> {
    Ok(Client::builder().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30)).build()?)
}

/// Send and retry network errors, 429 and 5xx. Other statuses are returned with the JSON body (Null if not JSON).
async fn send(build: impl Fn() -> RequestBuilder) -> Result<(StatusCode, Value)> {
    let mut delay = Duration::from_millis(500);
    for attempt in 1.. {
        let result = async {
            let r = build().send().await?;
            Ok::<_, reqwest::Error>((r.status(), r.bytes().await?))
        };
        let err = match result.await {
            Ok((s, _)) if s.is_server_error() || s == StatusCode::TOO_MANY_REQUESTS => {
                anyhow!("Google answered HTTP {s}")
            }
            Ok((s, body)) => return Ok((s, serde_json::from_slice(&body).unwrap_or(Value::Null))),
            Err(e) => anyhow::Error::new(e.without_url()).context("network problem"),
        };
        if attempt == 4 {
            return Err(err);
        }
        tracing::debug!("login request failed, trying again: {err:#}");
        sleep(delay).await;
        delay *= 2;
    }
    unreachable!()
}

fn parse_token(status: StatusCode, body: Value) -> Result<TokenResponse, String> {
    if !status.is_success() {
        return Err(describe(status, &body));
    }
    // The serde error could quote the body, so it is not shown.
    serde_json::from_value(body).map_err(|_| "unexpected answer from Google".into())
}

/// Error text from the OAuth form {error, error_description} or the API form {error: {message}}.
fn describe(status: StatusCode, body: &Value) -> String {
    let err = &body["error"];
    let text = body["error_description"].as_str().or(err["message"].as_str()).or(err.as_str());
    text.map_or_else(|| format!("HTTP {status}"), |t| format!("{t} (HTTP {})", status.as_u16()))
}

// ---- Browser redirect ----

enum Callback {
    Code(String),
    Failed(String),
    BadState,
    Unrelated,
}

fn parse_callback(url: &Url, state: &str) -> Callback {
    let get = |key: &str| url.query_pairs().find(|(k, _)| k == key).map(|(_, v)| v.into_owned());
    let (code, error) = (get("code"), get("error"));
    if url.path() != "/" || (code.is_none() && error.is_none()) {
        return Callback::Unrelated;
    }
    if get("state").as_deref() != Some(state) {
        return Callback::BadState;
    }
    match (error, code) {
        (Some(e), _) => Callback::Failed(e),
        (None, Some(c)) => Callback::Code(c),
        (None, None) => Callback::Unrelated,
    }
}

/// Wait for a redirect with the right state. Anything else is ignored, so other local programs cannot stop the login.
async fn wait_for_code(
    listener: TcpListener,
    state: &str,
    mut pasted: Option<&mut mpsc::UnboundedReceiver<String>>,
) -> Result<String> {
    let mut conns = JoinSet::new();
    loop {
        let callback = tokio::select! {
            conn = listener.accept(), if conns.len() < 32 => {
                match conn {
                    Ok((stream, _)) => { conns.spawn(serve(stream, state.to_string())); }
                    Err(_) => sleep(Duration::from_millis(100)).await,
                }
                continue;
            }
            Some(done) = conns.join_next() => done.unwrap_or(Callback::Unrelated),
            line = next_line(&mut pasted) => {
                if line.trim().is_empty() {
                    continue;
                }
                let callback = Url::parse(line.trim()).map_or(Callback::Unrelated, |u| parse_callback(&u, state));
                match callback {
                    Callback::Unrelated => eprintln!("That is not the final address. It starts with http://127.0.0.1 and contains code="),
                    Callback::BadState => eprintln!("That address belongs to another sign-in. Use the link above and try again."),
                    _ => {}
                }
                callback
            }
        };
        match callback {
            Callback::Code(code) => return Ok(code),
            Callback::Failed(e) if e == "access_denied" => bail!("access was denied in the browser. If Google says the app is being tested, add this account as a test user"),
            Callback::Failed(e) => bail!("Google reported a sign-in error: {}", e.escape_debug()),
            Callback::BadState | Callback::Unrelated => {}
        }
    }
}

/// The next pasted line. Never finishes when there is no input.
async fn next_line(pasted: &mut Option<&mut mpsc::UnboundedReceiver<String>>) -> String {
    if let Some(rx) = pasted {
        if let Some(line) = rx.recv().await {
            return line;
        }
    }
    std::future::pending().await
}

/// Answer one browser connection with a fixed page.
async fn serve(mut stream: TcpStream, state: String) -> Callback {
    let mut buf = Vec::new();
    let read = async {
        let mut chunk = [0u8; 2048];
        while buf.len() < MAX_REQUEST {
            match stream.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return false,
            }
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return true;
            }
        }
        false
    };
    if !timeout(Duration::from_secs(5), read).await.unwrap_or(false) {
        return Callback::Unrelated;
    }
    let line = String::from_utf8_lossy(&buf);
    let target = line.strip_prefix("GET ").and_then(|l| l.split(' ').next()).filter(|t| t.starts_with('/'));
    let callback = target
        .and_then(|t| Url::parse(&format!("http://127.0.0.1{t}")).ok())
        .map_or(Callback::Unrelated, |u| parse_callback(&u, &state));
    let (status, text) = match callback {
        Callback::Code(_) => ("200 OK", "Sign-in received. You can close this tab and go back to the terminal."),
        Callback::Failed(_) => ("200 OK", "Sign-in did not finish. Go back to the terminal for details."),
        Callback::BadState => ("400 Bad Request", "This sign-in link is old. Use the newest link from the terminal."),
        Callback::Unrelated => ("404 Not Found", "Nothing here."),
    };
    let html = format!("<!doctype html><meta charset=utf-8><title>igd</title><body style=\"font:18px sans-serif;margin:3em\"><p>{text}</p>");
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = timeout(Duration::from_secs(2), async {
        stream.write_all(reply.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
    callback
}

/// Lines typed in the terminal; None when stdin is not one. A single plain thread serves every login:
/// a blocked read cannot be cancelled, and tokio's stdin would delay the program's exit.
fn stdin_lines() -> Option<&'static Mutex<mpsc::UnboundedReceiver<String>>> {
    static LINES: OnceLock<Mutex<mpsc::UnboundedReceiver<String>>> = OnceLock::new();
    std::io::stdin().is_terminal().then(|| {
        LINES.get_or_init(|| {
            let (tx, rx) = mpsc::unbounded_channel();
            std::thread::spawn(move || {
                for line in std::io::stdin().lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
            Mutex::new(rx)
        })
    })
}

pub(crate) fn is_wsl() -> bool {
    cfg!(target_os = "linux")
        && (std::env::var_os("WSL_DISTRO_NAME").is_some()
            || fs::read_to_string("/proc/version").is_ok_and(|v| v.to_lowercase().contains("microsoft")))
}

/// Open the default browser from a separate thread. Failures are ignored, because the link is also printed.
fn spawn_browser(url: String) {
    const HANDLER: &[&str] = &["url.dll,FileProtocolHandler"];
    let programs: &[(&str, &[&str])] = if is_wsl() {
        &[
            ("wslview", &[]),
            ("rundll32.exe", HANDLER),
            ("/mnt/c/Windows/System32/rundll32.exe", HANDLER),
            ("xdg-open", &[]),
        ]
    } else if cfg!(windows) {
        &[("rundll32.exe", HANDLER)]
    } else if cfg!(target_os = "macos") {
        &[("open", &[])]
    } else {
        &[("xdg-open", &[])]
    };
    std::thread::spawn(move || {
        for (program, args) in programs {
            let mut cmd = Command::new(program);
            cmd.args(*args).arg(&url).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            // The exit code of rundll32 has no meaning, so starting it counts as success.
            if cmd.status().is_ok_and(|s| s.success() || program.ends_with("rundll32.exe")) {
                break;
            }
        }
    });
}

// ---- Small helpers ----

fn random_string() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier))
}

/// Lowercase the email and make sure it is safe as a file name and as a program argument.
pub(crate) fn normalize_email(email: &str) -> Result<String> {
    let e = email.trim().to_lowercase();
    let shape =
        e.split_once('@').is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'));
    let chars = e.chars().all(|c| c.is_ascii_graphic() && !r#"/\:*?"<>|"#.contains(c));
    if !shape || !chars || e.starts_with(['.', '-']) || e.len() > 200 {
        bail!("{email:?} is not a valid email address");
    }
    Ok(e)
}

fn parse_client(text: &str) -> Result<OAuthClient> {
    // serde errors could quote the secret, so they are not shown.
    let json: Value = serde_json::from_str(text).map_err(|_| anyhow!("the OAuth client file is not valid JSON"))?;
    if json.get("web").is_some() {
        bail!("this is a \"Web application\" OAuth client. In Google Cloud Console create a client of type \"Desktop app\" and use its JSON file");
    }
    OAuthClient::deserialize(&json["installed"])
        .ok()
        .filter(|c| !c.client_id.is_empty() && !c.client_secret.is_empty())
        .context("this is not an OAuth client file. In Google Cloud Console create a client of type \"Desktop app\" and download its JSON file")
}

fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).with_context(|| format!("cannot create {}", dir.display()))
}

/// Write JSON to a temp file that only the user can read, then rename it over `path`.
fn write_private(path: &Path, value: &impl Serialize) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)?;
    let tmp = path.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = options
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(&data)?;
            f.sync_all()
        })
        .and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::Form, http::StatusCode as Code, routing, Json, Router};
    use serde_json::json;
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicUsize, Ordering::SeqCst},
    };

    type Params = HashMap<String, String>;

    fn store() -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(Some(tmp.path().join("cfg"))).unwrap();
        let file = tmp.path().join("in.json");
        fs::write(&file, r#"{"installed":{"client_id":"cid","client_secret":"sec","token_uri":"x"}}"#).unwrap();
        store.import_client(&file).unwrap();
        (tmp, store)
    }

    /// Local Google. `token` answers the token endpoint with (status, body); the second value counts its calls.
    async fn google(
        email: &'static str,
        token: impl Fn(usize, Params) -> (u16, Value) + Clone + Send + Sync + 'static,
    ) -> (Endpoints, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let app = Router::new()
            .route(
                "/token",
                routing::post(move |Form(p): Form<Params>| async move {
                    let (status, body) = token(count.fetch_add(1, SeqCst) + 1, p);
                    sleep(Duration::from_millis(30)).await;
                    (Code::from_u16(status).unwrap(), Json(body))
                }),
            )
            .route("/about", routing::get(move || async move { Json(json!({"user": {"emailAddress": email}})) }))
            .route("/revoke", routing::post(|| async { (Code::BAD_REQUEST, Json(json!({"error": "invalid_token"}))) }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let ep = |p: &str| format!("{base}/{p}");
        (Endpoints { auth: ep("auth"), token: ep("token"), revoke: ep("revoke"), about: ep("about") }, calls)
    }

    fn query(url: &Url) -> Params {
        url.query_pairs().into_owned().collect()
    }

    /// Plays the browser: noise first, then a wrong state, then the real redirect.
    fn browser(url: &Url, answer: &'static str) {
        let q = query(url);
        tokio::spawn(async move {
            let (base, state) = (&q["redirect_uri"], &q["state"]);
            let _idle = TcpStream::connect(base.strip_prefix("http://").unwrap()).await.unwrap();
            let status = |u: String| async { reqwest::get(u).await.unwrap().status().as_u16() };
            assert_eq!(status(format!("{base}/favicon.ico")).await, 404);
            assert_eq!(status(format!("{base}/?code=evil&state=wrong")).await, 400);
            let page = reqwest::get(format!("{base}/?state={state}&{answer}")).await.unwrap();
            assert!(!page.text().await.unwrap().contains("SECRET"));
        });
    }

    #[test]
    fn pkce_known_vector() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(random_string().len(), 43);
    }

    #[test]
    fn emails() {
        assert_eq!(normalize_email(" Moe.X+1@Gmail.com ").unwrap(), "moe.x+1@gmail.com");
        for bad in
            ["", "a", "@x", "a@", "a@b@c", "../a@x", ".a@x", "a/b@x", "a\\b@x", "a@x/../y", "a b@x", "a\0@x", "c:a@x"]
        {
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn client_json() {
        let err = |s: &str| format!("{:#}", parse_client(s).err().unwrap());
        assert_eq!(parse_client(r#"{"installed":{"client_id":"a","client_secret":"b"}}"#).ok().unwrap().client_id, "a");
        assert!(err(r#"{"web":{"client_id":"a","client_secret":"b"}}"#).contains("Desktop app"));
        assert!(err(r#"{"installed":{"client_id":"a"}}"#).contains("Desktop app"));
        assert!(err("[]").contains("Desktop app") && err("nope").contains("JSON"));
    }

    #[test]
    fn callback_state() {
        let parse = |s: &str| parse_callback(&Url::parse(s).unwrap(), "good");
        assert!(matches!(parse("http://127.0.0.1:1/?state=good&code=a%2Fb"), Callback::Code(c) if c == "a/b"));
        assert!(matches!(parse("http://127.0.0.1:1/?state=bad&code=x"), Callback::BadState));
        assert!(matches!(parse("http://127.0.0.1:1/?code=x"), Callback::BadState));
        assert!(matches!(parse("http://127.0.0.1:1/?error=access_denied"), Callback::BadState));
        assert!(matches!(parse("http://127.0.0.1:1/?error=access_denied&state=good"), Callback::Failed(_)));
        assert!(matches!(parse("http://127.0.0.1:1/favicon.ico"), Callback::Unrelated));
    }

    #[cfg(unix)]
    #[test]
    fn private_files() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, store) = store();
        store.save_login("a@x.com", &SavedLogin::OAuth { refresh_token: "r".into() }).unwrap();
        store.save_login("a@x.com", &SavedLogin::OAuth { refresh_token: "r2".into() }).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&store.dir), mode(&store.dir.join("tokens"))), (0o700, 0o700));
        assert_eq!((mode(&store.client_path()), mode(&store.token_path("a@x.com"))), (0o600, 0o600));
        assert_eq!(fs::read_dir(store.dir.join("tokens")).unwrap().count(), 1, "temp file left behind");
        assert_eq!(store.accounts().unwrap(), ["a@x.com"]);
        assert!(
            matches!(store.load_login("a@x.com"), Ok(SavedLogin::OAuth { refresh_token }) if refresh_token == "r2")
        );
        assert!(store.provider("b@x.com").err().unwrap().to_string().contains("igd login b@x.com"));
    }

    #[tokio::test]
    async fn login_then_logout() {
        let (_tmp, store) = store();
        let challenge_seen = Arc::new(std::sync::Mutex::new(String::new()));
        let seen = challenge_seen.clone();
        let (ep, _) = google("Me@X.com", move |_, p| {
            assert_eq!((p["code"].as_str(), p["client_secret"].as_str()), ("SECRET", "sec"));
            assert_eq!(challenge(&p["code_verifier"]), *seen.lock().unwrap());
            (200, json!({"access_token": "at", "expires_in": 3600, "refresh_token": "rt", "scope": format!("openid {SCOPE}")}))
        })
        .await;
        let show = |url: &Url| {
            *challenge_seen.lock().unwrap() = query(url)["code_challenge"].clone();
            browser(url, "code=SECRET");
        };
        login_with(&store, "ME@x.com", &ep, None, show).await.unwrap();
        assert!(
            matches!(store.load_login("me@x.com"), Ok(SavedLogin::OAuth { refresh_token }) if refresh_token == "rt")
        );
        assert!(!store.uses_gcloud("me@x.com"));
        store.logout_with("me@x.com", &ep).await.unwrap();
        assert!(store.accounts().unwrap().is_empty());
        assert!(store.logout_with("me@x.com", &ep).await.is_err());
    }

    #[tokio::test]
    async fn rejected_logins_save_nothing() {
        let (_tmp, store) = store();
        let reply = |scope: &'static str| {
            move |_, _| (200, json!({"access_token": "at", "refresh_token": "rt", "scope": scope}))
        };
        let (ep, calls) = google("other@x.com", reply(SCOPE)).await;
        let err =
            login_with(&store, "me@x.com", &ep, None, |u| browser(u, "code=SECRET")).await.unwrap_err().to_string();
        assert!(err.contains("other@x.com") && err.contains("me@x.com"), "{err}");
        let err = login_with(&store, "me@x.com", &ep, None, |u| browser(u, "error=access_denied"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("denied") && calls.load(SeqCst) == 1, "{err}");
        let (ep, _) = google("me@x.com", reply("openid")).await;
        let err =
            login_with(&store, "me@x.com", &ep, None, |u| browser(u, "code=SECRET")).await.unwrap_err().to_string();
        assert!(err.contains("tick"), "{err}");
        assert!(store.accounts().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pasted_url() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        for line in ["", "hello", "http://127.0.0.1:1/?code=evil&state=bad", " http://127.0.0.1:1/?state=good&code=ok "]
        {
            tx.send(line.to_string()).unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(wait_for_code(listener, "good", Some(&mut rx)).await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn one_refresh_for_many_callers() {
        let (_tmp, store) = store();
        store.save_login("me@x.com", &SavedLogin::OAuth { refresh_token: "rt".into() }).unwrap();
        // Call 1 fails with a 503 and must be retried.
        let (ep, calls) = google("me@x.com", |n, p| {
            assert_eq!(p["refresh_token"], "rt");
            (if n == 1 { 503 } else { 200 }, json!({"access_token": format!("at{n}"), "expires_in": 3600}))
        })
        .await;
        let p = store.provider_with("me@x.com", ep).unwrap();
        let tokens = futures::future::join_all((0..50).map(|_| p.token())).await;
        assert!(tokens.into_iter().all(|t| t.unwrap() == "at2"));
        assert_eq!(calls.load(SeqCst), 2);
        p.invalidate("old").await;
        assert_eq!(p.token().await.unwrap(), "at2");
        p.invalidate("at2").await;
        assert_eq!(p.token().await.unwrap(), "at3");
    }

    #[tokio::test]
    async fn short_lived_and_revoked_tokens() {
        let (_tmp, store) = store();
        store.save_login("me@x.com", &SavedLogin::OAuth { refresh_token: "rt".into() }).unwrap();
        // 100 s is inside the 2 minute margin, so the second call refreshes again.
        let (ep, _) = google("me@x.com", |n, _| match n {
            1 => (200, json!({"access_token": "at", "expires_in": 100})),
            _ => (400, json!({"error": "invalid_grant", "error_description": "Token has been expired or revoked."})),
        })
        .await;
        let p = store.provider_with("me@x.com", ep).unwrap();
        assert_eq!(p.token().await.unwrap(), "at");
        let err = p.token().await.unwrap_err().to_string();
        assert!(err.contains("igd login me@x.com") && err.contains("7 days"), "{err}");
    }
}
